"""Per-network detector bundles: the unit fusion loads, decides with and records.

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.9-d. A network's model versions (Isolation Forest,
Autoencoder, and later its novelty baseline, known-threat model and fusion calibration)
are not activated one by one: a calibration is valid only for the exact models it was
measured with, so a network decides with one immutable **bundle** of them.

* ``create`` records a bundle; its id derives from the network and the member versions,
  so recording the same set twice gives the same bundle. Every member must be a
  validated version of its family trained for that network (also enforced by trigger
  ``guard_detector_bundle``), and a calibration must name exactly the bundle's models.
* ``activate`` makes a bundle the network's own in one transaction: each family's
  previous active version in the network is retired, each member activated, the active
  bundle replaced and the change journaled. Every member's artifact is verified first.
* ``set_mode`` moves a network between ``learning``, ``shadow`` and ``enforcing``. Leaving
  learning needs an active bundle; enforcing needs a calibrated one. The statistical
  acceptance gates of Step 2.12 are checked by the control plane before it asks.
* A bundle of feature set 5.0 (Step 2.21-a) may add **role models**: an Isolation Forest
  and an Autoencoder per address-range role, each a validated version of its network
  *and role*. Such a bundle records the ranges and roles it was trained with (``scope``)
  and their fingerprint; activating it switches the role models too.
"""

import json
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Final
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError as SqlIntegrityError
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database import Database
from packages.database.models import (
    BUNDLE_MEMBERS,
    DetectorBundleRecord,
    DetectorBundleRoleRecord,
    ModelStatus,
    ModelVersionRecord,
    NetworkActiveBundleRecord,
    NetworkDetectionEventRecord,
    NetworkProfileRecord,
)
from packages.database.models.control import DETECTION_MODES
from packages.database.models.detection_scope import ROLE_FAMILIES
from packages.database.repositories.model_versions import ModelVersionRepository, snapshot
from packages.features.roles import scope_fingerprint
from packages.fusion.calibration import calibrated_models_of
from packages.model_registry.domain import AuditContext, ModelKey, ModelVersion
from packages.model_registry.errors import (
    InvalidTransitionError,
    RegistryConflictError,
    RegistryDatabaseError,
    UnknownVersionError,
)
from packages.model_registry.service import ModelRegistry

BUNDLE_NAMESPACE: Final = UUID("8b3f1c52-6a0e-4d7b-9c21-5e4f7a9d2b60")
"""Namespace of content-derived bundle ids. Never change it."""
FAMILIES: Final = tuple(family for _column, family in BUNDLE_MEMBERS)
COLUMNS: Final = {family: column for column, family in BUNDLE_MEMBERS}
REQUIRED: Final = ("isolation_forest", "autoencoder")
CALIBRATION: Final = "fusion_calibration"
CALIBRATED_MODELS: Final = "calibrated_models"
"""Metadata key of a calibration version: ``{family: version id}`` it was measured with."""
_VALIDATED: Final = frozenset({ModelStatus.CANDIDATE, ModelStatus.ACTIVE, ModelStatus.RETIRED})


class BundleError(InvalidTransitionError):
    """A bundle request is inconsistent: wrong family, network, status or calibration."""


class DetectorBundle(BaseModel):
    """A detached, immutable bundle snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    id: UUID
    network_id: UUID
    members: dict[str, UUID]
    """Family → registry version id, for the families the bundle holds."""
    created_by: str
    reason: str
    created_at: datetime
    roles: dict[str, dict[str, UUID]] = {}
    """Role → family → registry version id of the role models (feature set 5.0)."""
    feature_set: str | None = None
    """The members' feature set (None: a bundle recorded before Step 2.21-a)."""
    scope: dict[str, list[Any]] | None = None
    """``{"cidrs": [...], "range_roles": [...]}`` the role models were trained with."""
    scope_fingerprint: str | None = None

    @property
    def calibrated(self) -> bool:
        """Whether the bundle carries a fusion calibration (required to enforce)."""
        return CALIBRATION in self.members


def bundle_id(
    network_id: UUID,
    members: Mapping[str, UUID],
    *,
    roles: Mapping[str, Mapping[str, UUID]] | None = None,
    fingerprint: str | None = None,
) -> UUID:
    """The deterministic id of ``members`` for ``network_id``.

    Role models and the scope fingerprint take part only when present, so the id of every
    bundle without them is the one it always had.
    """
    document: dict[str, Any] = {
        "network_id": str(network_id),
        "members": {family: str(version) for family, version in sorted(members.items())},
    }
    if roles:
        document["roles"] = {
            role: {family: str(version) for family, version in sorted(models.items())}
            for role, models in sorted(roles.items())
        }
    if fingerprint is not None:
        document["scope_fingerprint"] = fingerprint
    content = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return uuid5(BUNDLE_NAMESPACE, content)


def _bundle(row: DetectorBundleRecord, roles: Sequence[DetectorBundleRoleRecord]) -> DetectorBundle:
    members = {
        family: version
        for family, column in COLUMNS.items()
        if (version := getattr(row, column)) is not None
    }
    by_role: dict[str, dict[str, UUID]] = {}
    for item in roles:
        by_role.setdefault(item.role, {})[item.family] = item.model_version_id
    return DetectorBundle(
        id=row.id,
        network_id=row.network_id,
        members=members,
        created_by=row.created_by,
        reason=row.reason,
        created_at=row.created_at,
        roles=by_role,
        feature_set=row.feature_set,
        scope=row.scope,
        scope_fingerprint=row.scope_fingerprint,
    )


async def _roles_of(session: AsyncSession, identity: UUID) -> Sequence[DetectorBundleRoleRecord]:
    return (
        await session.scalars(
            select(DetectorBundleRoleRecord).where(DetectorBundleRoleRecord.bundle_id == identity)
        )
    ).all()


class DetectorBundles:
    """Bundles and detection modes of networks, over the one model registry."""

    def __init__(self, database: Database, registry: ModelRegistry) -> None:
        self._database = database
        self._registry = registry

    @property
    def registry(self) -> ModelRegistry:
        """The registry the bundles' members live in."""
        return self._registry

    async def journal(
        self,
        network_id: UUID,
        action: str,
        *,
        bundle_id: UUID | None,
        audit: AuditContext,
        details: dict[str, Any],
    ) -> None:
        """Append a lifecycle event (a TEST start, a gate evaluation) to the journal.

        The network's mode is recorded unchanged; mode changes go through :meth:`set_mode`.
        """
        async with self._unit() as session:
            profile = await session.get(NetworkProfileRecord, network_id)
            if profile is None:
                raise UnknownVersionError("network is unknown")
            session.add(
                NetworkDetectionEventRecord(
                    network_id=network_id,
                    action=action,
                    from_mode=profile.detection_mode,
                    to_mode=profile.detection_mode,
                    bundle_id=bundle_id,
                    actor=audit.actor,
                    reason=audit.reason,
                    details=json.loads(json.dumps(details, default=str)),
                )
            )

    @asynccontextmanager
    async def _unit(self) -> AsyncIterator[AsyncSession]:
        try:
            async with self._database.transaction() as session:
                yield session
        except SqlIntegrityError:
            raise RegistryConflictError(
                "a bundle uniqueness or integrity constraint rejected the write"
            ) from None
        except (SQLAlchemyError, OSError, TimeoutError):
            raise RegistryDatabaseError("detector bundle database operation failed") from None

    async def create(
        self,
        network_id: UUID,
        members: Mapping[str, ModelKey],
        *,
        audit: AuditContext,
        roles: Mapping[str, Mapping[str, ModelKey]] | None = None,
        scope: Mapping[str, Sequence[Any]] | None = None,
        feature_set: str | None = None,
    ) -> DetectorBundle:
        """Record the bundle of ``members`` for ``network_id`` (idempotent).

        ``roles`` adds role models (Step 2.21-a) and needs ``scope``: the network's
        ``cidrs`` and ``range_roles`` they were trained with. ``feature_set``, when given,
        must be every model's. A calibration of a bundle with role models must have been
        measured with every role model too (``family@role``, Step 2.23).
        """
        roles = roles or {}
        if roles and scope is None:
            raise BundleError("role models need the scope they were trained with")
        unknown = sorted(set(members) - set(FAMILIES))
        if unknown:
            raise BundleError(f"unknown bundle families: {', '.join(unknown)}")
        missing = [family for family in REQUIRED if family not in members]
        if missing:
            raise BundleError(f"a bundle needs {', '.join(missing)}")
        versions: dict[str, ModelVersion] = {}
        for family, key in members.items():
            version = await self._registry.get_version(key)
            if version.model_type != family:
                raise BundleError(f"{key.model_name}/{key.version} is not a {family} version")
            if version.network_id != network_id:
                raise BundleError(f"{family} version was not trained for this network")
            if version.status not in _VALIDATED or version.validated_at is None:
                raise BundleError(f"{family} version is not a validated candidate")
            if version.scope_role is not None:
                raise BundleError(f"{family} version is a role model, not the network's")
            versions[family] = version
        role_versions: dict[str, dict[str, ModelVersion]] = {}
        for role, models in roles.items():
            if set(models) != set(ROLE_FAMILIES):
                raise BundleError(f"role {role} needs exactly {', '.join(ROLE_FAMILIES)}")
            for family, key in models.items():
                version = await self._registry.get_version(key)
                if (
                    version.model_type != family
                    or version.network_id != network_id
                    or version.scope_role != role
                ):
                    raise BundleError(f"{family} of role {role} was not trained for it")
                if version.status not in _VALIDATED or version.validated_at is None:
                    raise BundleError(f"{family} of role {role} is not a validated candidate")
                role_versions.setdefault(role, {})[family] = version
        if feature_set is not None and any(
            version.feature_schema_version != feature_set
            for version in (
                *versions.values(),
                *(version for models in role_versions.values() for version in models.values()),
            )
            if version.model_type in ROLE_FAMILIES
        ):
            raise BundleError(f"every model must be trained on feature set {feature_set}")
        stored_scope: dict[str, list[Any]] | None = None
        fingerprint: str | None = None
        if scope is not None:
            stored_scope = {
                "cidrs": list(scope.get("cidrs", ())),
                "range_roles": list(scope.get("range_roles", ())),
            }
            fingerprint = scope_fingerprint(stored_scope["cidrs"], stored_scope["range_roles"])
        role_ids = {
            role: {family: version.id for family, version in models.items()}
            for role, models in role_versions.items()
        }
        if CALIBRATION in versions:
            measured = versions[CALIBRATION].metadata.get(CALIBRATED_MODELS)
            expected = calibrated_models_of(
                {
                    family: version.id
                    for family, version in versions.items()
                    if family != CALIBRATION
                },
                role_ids,
            )
            if measured != expected:
                raise BundleError("the calibration was measured with other models than these")
        ids = {family: version.id for family, version in versions.items()}
        identity = bundle_id(network_id, ids, roles=role_ids, fingerprint=fingerprint)
        async with self._unit() as session:
            created = await session.execute(
                insert(DetectorBundleRecord)
                .values(
                    id=identity,
                    network_id=network_id,
                    created_by=audit.actor,
                    reason=audit.reason,
                    feature_set=feature_set,
                    scope=stored_scope,
                    scope_fingerprint=fingerprint,
                    **{COLUMNS[family]: version for family, version in ids.items()},
                )
                .on_conflict_do_nothing()
                .returning(DetectorBundleRecord.id)
            )
            if created.scalar_one_or_none() is not None and role_ids:
                await session.execute(
                    insert(DetectorBundleRoleRecord),
                    [
                        {
                            "bundle_id": identity,
                            "network_id": network_id,
                            "role": role,
                            "family": family,
                            "model_version_id": version,
                        }
                        for role, models in sorted(role_ids.items())
                        for family, version in sorted(models.items())
                    ],
                )
        return await self.get(identity)

    async def get(self, identity: UUID) -> DetectorBundle:
        """One bundle; :class:`UnknownVersionError` when it does not exist."""
        async with self._unit() as session:
            row = await session.get(DetectorBundleRecord, identity)
            if row is None:
                raise UnknownVersionError("requested detector bundle is unknown")
            return _bundle(row, await _roles_of(session, identity))

    async def active(self, network_id: UUID) -> DetectorBundle | None:
        """The bundle ``network_id`` decides with, if any."""
        async with self._unit() as session:
            row = await session.scalar(
                select(DetectorBundleRecord)
                .join(
                    NetworkActiveBundleRecord,
                    NetworkActiveBundleRecord.bundle_id == DetectorBundleRecord.id,
                )
                .where(NetworkActiveBundleRecord.network_id == network_id)
            )
            return None if row is None else _bundle(row, await _roles_of(session, row.id))

    async def scope_fingerprint(self, network_id: UUID) -> str:
        """The fingerprint of the network's current ranges and role assignments."""
        async with self._unit() as session:
            profile = await session.get(NetworkProfileRecord, network_id)
            if profile is None:
                raise UnknownVersionError("network is unknown")
            return scope_fingerprint(profile.cidrs, profile.range_roles)

    async def role_keys(self, bundle: DetectorBundle) -> dict[str, dict[str, ModelKey]]:
        """The registry identity of every role model, by role and family."""
        ids = [version for models in bundle.roles.values() for version in models.values()]
        if not ids:
            return {}
        async with self._unit() as session:
            rows = (
                await session.scalars(
                    select(ModelVersionRecord).where(ModelVersionRecord.id.in_(ids))
                )
            ).all()
        by_id = {row.id: snapshot(row).key for row in rows}
        return {
            role: {family: by_id[version] for family, version in models.items()}
            for role, models in bundle.roles.items()
        }

    async def member_keys(self, bundle: DetectorBundle) -> dict[str, ModelKey]:
        """The registry identity of every member."""
        async with self._unit() as session:
            rows = (
                await session.scalars(
                    select(ModelVersionRecord).where(
                        ModelVersionRecord.id.in_(list(bundle.members.values()))
                    )
                )
            ).all()
        by_id = {row.id: snapshot(row).key for row in rows}
        return {family: by_id[version] for family, version in bundle.members.items()}

    async def activate(self, identity: UUID, *, audit: AuditContext) -> DetectorBundle:
        """Make the bundle its network's own: one transaction, every family switched."""
        bundle = await self.get(identity)
        keys = await self.member_keys(bundle)
        role_keys = await self.role_keys(bundle)
        for key in (*keys.values(), *(k for models in role_keys.values() for k in models.values())):
            await self._registry.resolve_artifact(key)  # verify before deploying
        network = bundle.network_id
        async with self._unit() as session:
            repo = ModelVersionRepository(session)
            for family in sorted(FAMILIES):
                await repo.lock_family(family, network)
            profile = await session.get(NetworkProfileRecord, network, with_for_update=True)
            if profile is None:
                raise UnknownVersionError("the bundle's network is unknown")
            for family in FAMILIES:
                target = bundle.members.get(family)
                current = await repo.active(family, network)
                if current is not None and current.id != target:
                    current.status, current.is_active = ModelStatus.RETIRED.value, False
                    await repo.flush()
                    repo.record_event(current, "model_retired", ModelStatus.ACTIVE.value, audit)
                if target is None or (current is not None and current.id == target):
                    continue
                row = await session.get(ModelVersionRecord, target, with_for_update=True)
                if (
                    row is None
                    or row.validated_at is None
                    or row.status
                    not in (
                        ModelStatus.CANDIDATE,
                        ModelStatus.RETIRED,
                    )
                ):
                    raise BundleError(f"{family} member is no longer eligible for activation")
                previous = row.status
                row.status, row.is_active = ModelStatus.ACTIVE.value, True
                row.activated_at = datetime.now(UTC)
                await repo.flush()
                repo.record_event(row, "model_activated", previous, audit)
            await self._switch_roles(session, repo, bundle, audit)
            await session.execute(
                insert(NetworkActiveBundleRecord)
                .values(network_id=network, bundle_id=bundle.id, activated_by=audit.actor)
                .on_conflict_do_update(
                    index_elements=[NetworkActiveBundleRecord.network_id],
                    set_={
                        "bundle_id": bundle.id,
                        "activated_by": audit.actor,
                        "activated_at": datetime.now(UTC),
                        "critical_verified": False,  # the gate is per bundle
                    },
                )
            )
            session.add(
                NetworkDetectionEventRecord(
                    network_id=network,
                    action="bundle_activated",
                    from_mode=profile.detection_mode,
                    to_mode=profile.detection_mode,
                    bundle_id=bundle.id,
                    actor=audit.actor,
                    reason=audit.reason,
                    details={
                        "members": {family: str(key.version) for family, key in keys.items()},
                        **(
                            {
                                "roles": {
                                    role: {family: key.version for family, key in models.items()}
                                    for role, models in role_keys.items()
                                }
                            }
                            if role_keys
                            else {}
                        ),
                    },
                )
            )
        return bundle

    @staticmethod
    async def _switch_roles(
        session: AsyncSession,
        repo: ModelVersionRepository,
        bundle: DetectorBundle,
        audit: AuditContext,
    ) -> None:
        """Retire the network's active role models the bundle lacks; activate its own."""
        targets = {version for models in bundle.roles.values() for version in models.values()}
        active = (
            await session.scalars(
                select(ModelVersionRecord)
                .where(
                    ModelVersionRecord.network_id == bundle.network_id,
                    ModelVersionRecord.scope_role.is_not(None),
                    ModelVersionRecord.is_active.is_(True),
                )
                .with_for_update()
            )
        ).all()
        for row in active:
            if row.id not in targets:
                row.status, row.is_active = ModelStatus.RETIRED.value, False
                await repo.flush()
                repo.record_event(row, "model_retired", ModelStatus.ACTIVE.value, audit)
        running = {row.id for row in active}
        for version in sorted(targets - running):
            target = await session.get(ModelVersionRecord, version, with_for_update=True)
            if (
                target is None
                or target.validated_at is None
                or target.status not in (ModelStatus.CANDIDATE, ModelStatus.RETIRED)
            ):
                raise BundleError("a role model is no longer eligible for activation")
            previous = target.status
            target.status, target.is_active = ModelStatus.ACTIVE.value, True
            target.activated_at = datetime.now(UTC)
            await repo.flush()
            repo.record_event(target, "model_activated", previous, audit)

    async def critical_verified(self, network_id: UUID) -> bool:
        """Whether the network's critical gate passed for its active bundle."""
        async with self._unit() as session:
            row = await session.get(NetworkActiveBundleRecord, network_id)
            return bool(row is not None and row.critical_verified)

    async def verify_critical(
        self,
        network_id: UUID,
        bundle_id: UUID,
        *,
        audit: AuditContext,
        details: dict[str, Any],
    ) -> None:
        """Record that the critical gate passed for ``bundle_id`` (Step 2.12's gate job).

        Refused when the network's active bundle is another one: the measurement must be
        of the set that runs.
        """
        async with self._unit() as session:
            row = await session.get(NetworkActiveBundleRecord, network_id, with_for_update=True)
            profile = await session.get(NetworkProfileRecord, network_id)
            if row is None or profile is None or row.bundle_id != bundle_id:
                raise BundleError("the critical gate was measured on another bundle")
            row.critical_verified = True
            session.add(
                NetworkDetectionEventRecord(
                    network_id=network_id,
                    action="critical_gate_passed",
                    from_mode=profile.detection_mode,
                    to_mode=profile.detection_mode,
                    bundle_id=bundle_id,
                    actor=audit.actor,
                    reason=audit.reason,
                    details=details,
                )
            )

    async def mode(self, network_id: UUID) -> str:
        """The network's detection mode."""
        async with self._unit() as session:
            profile = await session.get(NetworkProfileRecord, network_id)
            if profile is None:
                raise UnknownVersionError("network is unknown")
            return profile.detection_mode

    async def set_mode(
        self,
        network_id: UUID,
        mode: str,
        *,
        audit: AuditContext,
        details: dict[str, Any] | None = None,
    ) -> str:
        """Move the network to ``mode``; returns the previous mode.

        Returning to ``learning`` is always allowed. ``shadow`` needs an active bundle and
        ``enforcing`` a calibrated active bundle.
        """
        if mode not in DETECTION_MODES:
            raise BundleError(f"unknown detection mode {mode!r}")
        active = await self.active(network_id)
        if mode != "learning" and active is None:
            raise BundleError("the network has no active detector bundle")
        if mode == "enforcing" and active is not None and not active.calibrated:
            raise BundleError("enforcing needs a calibrated detector bundle")
        async with self._unit() as session:
            profile = await session.get(NetworkProfileRecord, network_id, with_for_update=True)
            if profile is None:
                raise UnknownVersionError("network is unknown")
            previous = profile.detection_mode
            if previous == mode:
                return previous
            profile.detection_mode = mode
            profile.updated_at = datetime.now(UTC)
            session.add(
                NetworkDetectionEventRecord(
                    network_id=network_id,
                    action="mode_changed",
                    from_mode=previous,
                    to_mode=mode,
                    bundle_id=None if active is None else active.id,
                    actor=audit.actor,
                    reason=audit.reason,
                    details=details or {},
                )
            )
        return previous
