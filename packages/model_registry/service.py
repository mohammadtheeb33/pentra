"""Authoritative model lifecycle: database transactions, validation and private artifacts."""

import asyncio
import hashlib
import hmac
import logging
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from sqlalchemy.exc import IntegrityError as SqlIntegrityError
from sqlalchemy.exc import SQLAlchemyError

from packages.database import Database
from packages.database.models.model_versions import ModelStatus, ModelVersionRecord
from packages.database.repositories.model_versions import ModelVersionRepository, snapshot
from packages.model_registry.domain import (
    AuditContext,
    JsonObject,
    ModelKey,
    ModelVersion,
    RegistryEvent,
    TrainingRun,
    checked_json,
)
from packages.model_registry.errors import (
    ArtifactExistsError,
    CompatibilityError,
    IntegrityError,
    InvalidTransitionError,
    NoActiveModelError,
    RegistryConflictError,
    RegistryDatabaseError,
    RegistryError,
    UnknownVersionError,
)
from packages.model_registry.storage import MAX_OBJECT_BYTES, ModelArtifactStorage

logger = logging.getLogger(__name__)


class ArtifactValidator(Protocol):
    """Family-specific validation, injected into the single generic registry service."""

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        """Refuse unsupported runtime schemas, malformed artifacts or metadata mismatches."""
        ...


@dataclass(frozen=True, slots=True)
class ResolvedArtifact:
    """Verified bytes and the exact authoritative version used to resolve them."""

    entry: ModelVersion
    data: bytes


class ModelRegistry:
    """One registry for all model families; training never implicitly activates a version.

    The caller owns the Database and Storage lifetimes. Database state and its journal
    change atomically. Object upload is a separate immutable operation: uncertain
    uploads can be retried only with identical bytes, never overwritten or auto-deleted.
    """

    def __init__(
        self,
        database: Database,
        storage: ModelArtifactStorage,
        *,
        validators: Mapping[str, ArtifactValidator],
    ) -> None:
        self._database = database
        self._storage = storage
        self._validators = dict(validators)

    @asynccontextmanager
    async def _unit(self) -> AsyncIterator[ModelVersionRepository]:
        try:
            async with self._database.transaction() as session:
                yield ModelVersionRepository(session)
        except SqlIntegrityError:
            raise RegistryConflictError(
                "registry uniqueness or integrity constraint rejected the write"
            ) from None
        except (SQLAlchemyError, OSError, TimeoutError):
            raise RegistryDatabaseError("model registry database operation failed") from None

    @staticmethod
    async def _required(
        repo: ModelVersionRepository, key: ModelKey, *, lock: bool = False
    ) -> ModelVersionRecord:
        row = await repo.find_version(key, lock=lock)
        if row is None:
            raise UnknownVersionError("requested model identity or version is unknown")
        return row

    @staticmethod
    async def _finish(
        repo: ModelVersionRepository,
        row: ModelVersionRecord,
        action: str,
        previous: str | None,
        audit: AuditContext,
    ) -> ModelVersion:
        await repo.flush()
        repo.record_event(row, action, previous, audit)
        await repo.flush()
        await repo.session.refresh(row)
        return snapshot(row)

    @staticmethod
    def _log(action: str, entry: ModelVersion) -> None:
        logger.info(
            "model registry lifecycle event",
            extra={
                "action": action,
                "model_type": entry.model_type,
                "model_name": entry.model_name,
                "model_version": entry.version,
                "registry_version_id": str(entry.id),
                "model_status": entry.status.value,
            },
        )

    async def register_training_run(self, run: TrainingRun, *, audit: AuditContext) -> ModelVersion:
        """Reserve an immutable identity/version before fitting; duplicates fail explicitly."""
        run = TrainingRun.model_validate(run.model_dump())
        async with self._unit() as repo:
            await repo.lock_family(run.key.model_type, run.network_id)
            if await repo.find_version(run.key) is not None:
                raise RegistryConflictError("model version already exists; choose a new version")
            row = repo.add(
                ModelVersionRecord(
                    **run.key.model_dump(),
                    network_id=run.network_id,
                    scope_role=run.scope_role,
                    feature_schema_version=run.feature_schema_version,
                    preprocessing_version=run.preprocessing_version,
                    training_dataset=run.training_dataset,
                    hyperparameters=run.hyperparameters,
                    training_started_at=run.training_started_at,
                    status=ModelStatus.TRAINING.value,
                )
            )
            entry = await self._finish(repo, row, "model_registered", None, audit)
        self._log("model_registered", entry)
        return entry

    async def get_version(self, key: ModelKey) -> ModelVersion:
        """Return an exact version, never an implicit latest or arbitrary fallback."""
        async with self._unit() as repo:
            return snapshot(await self._required(repo, key))

    async def get_active_version(
        self, model_type: str, *, model_name: str | None = None, network_id: UUID | None = None
    ) -> ModelVersion:
        """Select the active family version of one network (None: the lab).

        Optionally require a specific model name. A network never falls back to the lab.
        """
        async with self._unit() as repo:
            row = await repo.active(model_type, network_id)
            if row is None or (model_name is not None and row.model_name != model_name):
                raise NoActiveModelError(
                    "no active model matches the requested family and identity"
                )
            return snapshot(row)

    async def list_versions(
        self,
        *,
        model_type: str | None = None,
        model_name: str | None = None,
        after: UUID | None = None,
        limit: int = 100,
    ) -> list[ModelVersion]:
        """List a bounded stable page; versions remain visible after retirement or failure."""
        async with self._unit() as repo:
            return [
                snapshot(row)
                for row in await repo.list_versions(
                    model_type=model_type,
                    model_name=model_name,
                    after=after,
                    limit=limit,
                )
            ]

    async def history(
        self, key: ModelKey, *, after: UUID | None = None, limit: int = 100
    ) -> list[RegistryEvent]:
        """Read the version's committed, append-only lifecycle journal."""
        async with self._unit() as repo:
            row = await self._required(repo, key)
            return await repo.history(row.id, after=after, limit=limit)

    async def register_model_version(
        self,
        key: ModelKey,
        data: bytes,
        *,
        metadata: JsonObject,
        metrics: JsonObject,
        audit: AuditContext,
    ) -> ModelVersion:
        """Upload and seal a completed training artifact, without making it a candidate.

        Upload precedes metadata commit. Identical retries can attach an orphan object;
        a differing existing object fails integrity checks. A failed DB commit never
        deletes an object that another caller may have successfully registered.
        """
        if not data or len(data) > MAX_OBJECT_BYTES:
            raise IntegrityError("empty or oversized model artifact")
        metadata, metrics = checked_json(metadata), checked_json(metrics)
        before = await self.get_version(key)
        digest = hashlib.sha256(data).hexdigest()
        if before.artifact_checksum is not None:
            if (
                before.artifact_checksum != digest
                or before.metadata != metadata
                or before.metrics != metrics
            ):
                raise IntegrityError("an artifact version cannot be replaced")
            await self.resolve_artifact(key)
            return before
        if before.status != ModelStatus.TRAINING:
            raise InvalidTransitionError("only a training run can register an artifact")
        completed = datetime.now(UTC)
        if completed < before.training_started_at:
            raise InvalidTransitionError("training cannot complete before it starts")
        prepared = before.model_copy(
            update={
                "artifact_path": key.artifact_path,
                "artifact_bucket": self._storage.bucket,
                "artifact_checksum": digest,
                "training_completed_at": completed,
                "metadata": metadata,
                "metrics": metrics,
            }
        )
        await self._validate(prepared, data)
        try:
            await self._storage.write(key.artifact_path, data)
        except ArtifactExistsError:
            existing = await self._storage.read(key.artifact_path)
            if not hmac.compare_digest(hashlib.sha256(existing).hexdigest(), digest):
                raise IntegrityError("existing immutable object has different content") from None
        async with self._unit() as repo:
            await repo.lock_family(key.model_type, prepared.network_id)
            row = await self._required(repo, key, lock=True)
            current = snapshot(row)
            if current.artifact_checksum is not None:
                if (
                    current.artifact_checksum != digest
                    or current.metadata != metadata
                    or current.metrics != metrics
                ):
                    raise IntegrityError("concurrent registration attached a different artifact")
                return current
            if current != before:
                raise RegistryConflictError(
                    "training metadata changed during artifact upload; retry explicitly"
                )
            row.artifact_path, row.artifact_bucket, row.artifact_checksum = (
                key.artifact_path,
                self._storage.bucket,
                digest,
            )
            row.training_completed_at = completed
            row.metadata_json, row.metrics = metadata, metrics
            entry = await self._finish(repo, row, "model_artifact_registered", row.status, audit)
        self._log("model_artifact_registered", entry)
        return entry

    async def _validate(self, entry: ModelVersion, data: bytes) -> None:
        try:
            if (
                entry.artifact_path != entry.key.artifact_path
                or entry.artifact_bucket != self._storage.bucket
                or entry.artifact_checksum is None
                or not data
                or len(data) > MAX_OBJECT_BYTES
                or not hmac.compare_digest(
                    hashlib.sha256(data).hexdigest(), entry.artifact_checksum
                )
            ):
                raise IntegrityError("model artifact checksum, location or size mismatch")
            validator = self._validators.get(entry.model_type)
            if validator is None:
                raise CompatibilityError("no runtime validator is installed for this model family")
            await asyncio.to_thread(validator.validate, data, entry)
        except RegistryError as error:
            logger.error(
                "model artifact validation failed",
                extra={
                    "action": "model_artifact_validation_failed",
                    "registry_version_id": str(entry.id),
                    "model_type": entry.model_type,
                    "model_version": entry.version,
                    "error_type": type(error).__name__,
                },
            )
            raise

    async def resolve_artifact(self, key: ModelKey) -> ResolvedArtifact:
        """Download and validate against the independent whole-bundle registry checksum."""
        entry = await self.get_version(key)
        if entry.artifact_path is None:
            raise InvalidTransitionError("model version has no registered artifact")
        if (
            entry.artifact_path != key.artifact_path
            or entry.artifact_bucket != self._storage.bucket
        ):
            raise IntegrityError(
                "registry artifact location is incompatible with the configured store"
            )
        data = await self._storage.read(entry.artifact_path)
        await self._validate(entry, data)
        return ResolvedArtifact(entry, data)

    async def resolve_active_artifact(
        self,
        model_type: str,
        *,
        model_name: str | None = None,
        expected_version: str | None = None,
        network_id: UUID | None = None,
    ) -> ResolvedArtifact:
        """Resolve one explicitly active snapshot; fail if deployment changes while loading."""
        active = await self.get_active_version(
            model_type, model_name=model_name, network_id=network_id
        )
        if expected_version is not None and active.version != expected_version:
            raise NoActiveModelError("active model does not match the configured version pin")
        resolved = await self.resolve_artifact(active.key)
        latest = await self.get_active_version(
            model_type, model_name=model_name, network_id=network_id
        )
        if latest.id != active.id or resolved.entry.status != ModelStatus.ACTIVE:
            raise RegistryConflictError(
                "active model changed during loading; restart to resolve again"
            )
        return resolved

    async def mark_candidate(self, key: ModelKey, *, audit: AuditContext) -> ModelVersion:
        """Validate the sealed artifact and freeze its evaluation; never activate it."""
        before = await self.get_version(key)
        if before.status not in (ModelStatus.TRAINING, ModelStatus.CANDIDATE):
            raise InvalidTransitionError("only completed training can become a candidate")
        await self.resolve_artifact(key)
        async with self._unit() as repo:
            await repo.lock_family(key.model_type, before.network_id)
            row = await self._required(repo, key, lock=True)
            if row.status == ModelStatus.CANDIDATE:
                return snapshot(row)
            if row.status != ModelStatus.TRAINING:
                raise InvalidTransitionError("model is no longer training")
            row.status = ModelStatus.CANDIDATE.value
            row.validated_at = datetime.now(UTC)
            entry = await self._finish(
                repo, row, "model_candidate_created", ModelStatus.TRAINING.value, audit
            )
        self._log("model_candidate_created", entry)
        return entry

    async def activate_version(self, key: ModelKey, *, audit: AuditContext) -> ModelVersion:
        """Explicitly approve a validated candidate or roll back to a retired version.

        Serialization covers the entire family, not just one name. Retiring the previous
        active row and promoting the target commit together; failures roll back both.
        """
        before = await self.get_version(key)
        if before.network_id is not None:
            raise InvalidTransitionError(
                "a network's model versions are activated through its detector bundle"
            )
        if before.status not in (ModelStatus.CANDIDATE, ModelStatus.RETIRED, ModelStatus.ACTIVE):
            raise InvalidTransitionError(
                "activation requires a candidate or previously active version"
            )
        await self.resolve_artifact(key)
        retired: ModelVersion | None = None
        async with self._unit() as repo:
            await repo.lock_family(key.model_type)
            target = await self._required(repo, key, lock=True)
            if target.status == ModelStatus.ACTIVE:
                return snapshot(target)
            if (
                target.status not in (ModelStatus.CANDIDATE, ModelStatus.RETIRED)
                or target.validated_at is None
            ):
                raise InvalidTransitionError("model is no longer eligible for activation")
            active = await repo.active(key.model_type)
            if active is not None:
                active.status, active.is_active = ModelStatus.RETIRED.value, False
                retired = await self._finish(
                    repo, active, "model_retired", ModelStatus.ACTIVE.value, audit
                )
            previous = target.status
            target.status, target.is_active = ModelStatus.ACTIVE.value, True
            target.activated_at = datetime.now(UTC)
            entry = await self._finish(repo, target, "model_activated", previous, audit)
        if retired is not None:
            self._log("model_retired", retired)
        self._log("model_activated", entry)
        return entry

    async def retire_version(self, key: ModelKey, *, audit: AuditContext) -> ModelVersion:
        """Retire an active version explicitly; no automatic fallback is selected.

        A network's versions are retired by activating another bundle, never one by one:
        the active bundle must always describe what fusion loads.
        """
        if (await self.get_version(key)).network_id is not None:
            raise InvalidTransitionError(
                "a network's model versions are retired through its detector bundle"
            )
        return await self._transition(
            key, ModelStatus.ACTIVE, ModelStatus.RETIRED, "model_retired", audit
        )

    async def mark_failed(self, key: ModelKey, *, audit: AuditContext) -> ModelVersion:
        """Fail unfinished training or an unapproved candidate; never mutate a deployment."""
        before = await self.get_version(key)
        if before.status not in (ModelStatus.TRAINING, ModelStatus.CANDIDATE):
            raise InvalidTransitionError("only training or candidate models may be failed")
        return await self._transition(
            key, before.status, ModelStatus.FAILED, "model_training_failed", audit
        )

    async def _transition(
        self,
        key: ModelKey,
        expected: ModelStatus,
        target: ModelStatus,
        action: str,
        audit: AuditContext,
    ) -> ModelVersion:
        network_id = (await self.get_version(key)).network_id
        async with self._unit() as repo:
            await repo.lock_family(key.model_type, network_id)
            row = await self._required(repo, key, lock=True)
            if row.status != expected:
                raise InvalidTransitionError(
                    "model lifecycle state does not permit this transition"
                )
            row.status, row.is_active = target.value, False
            entry = await self._finish(repo, row, action, expected.value, audit)
        self._log(action, entry)
        return entry

    async def store_metrics(
        self, key: ModelKey, metrics: JsonObject, *, audit: AuditContext
    ) -> ModelVersion:
        """Record evaluation before candidate creation; approved evidence is immutable."""
        return await self._store_json(key, checked_json(metrics), "metrics", audit)

    async def store_hyperparameters(
        self, key: ModelKey, hyperparameters: JsonObject, *, audit: AuditContext
    ) -> ModelVersion:
        """Change training parameters only before an artifact is sealed."""
        return await self._store_json(key, checked_json(hyperparameters), "hyperparameters", audit)

    async def _store_json(
        self, key: ModelKey, value: JsonObject, field: str, audit: AuditContext
    ) -> ModelVersion:
        network_id = (await self.get_version(key)).network_id
        async with self._unit() as repo:
            await repo.lock_family(key.model_type, network_id)
            row = await self._required(repo, key, lock=True)
            if row.status != ModelStatus.TRAINING or (
                field == "hyperparameters" and row.artifact_checksum is not None
            ):
                raise InvalidTransitionError("model metadata is sealed in this lifecycle state")
            setattr(row, field, value)
            entry = await self._finish(repo, row, f"model_{field}_stored", row.status, audit)
        self._log(f"model_{field}_stored", entry)
        return entry
