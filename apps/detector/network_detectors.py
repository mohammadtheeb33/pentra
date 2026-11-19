"""Each network's detectors, loaded from its active bundle and swapped live (Step 2.9-d).

docs/PHASE2_DEVELOPMENT_PLAN.md, review item 21. A decision must never pair a new model
with an old calibration, so the unit is an immutable :class:`NetworkDetectorSet` built
from exactly one bundle:

* :meth:`NetworkDetectorProvider.snapshot` returns the network's current set. The caller
  takes it once per vector (or batch) and uses it for every component of that decision;
  the set never changes under it.
* Every ``refresh_seconds`` the active bundle and mode are read again. A different bundle
  is loaded and verified completely (every member artifact through the registry) before
  the new set replaces the old one, as one reference. A failed load keeps the old set
  and is counted; a network that never loaded has no set and its loading error is
  raised, so the caller decides (fusion v6 abstains the models, never borrows the lab's).
* Loads of one network are serialized; the cache holds at most ``cache_size`` networks
  (least recently used first out; a returning network is loaded again).
* A bundle of feature set 5.0 (Step 2.21-a) decides entity windows: its set carries
  :class:`WindowModels` (the network's models and each role's) and never decides
  per-event vectors. Its scope fingerprint is compared with the network's current
  ranges and roles at every refresh (``scope_changed``).
"""

import asyncio
import dataclasses
import logging
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from apps.detector.interfaces import DetectorRuntime, ModelRuntime
from packages.features import EventFeatureVector
from packages.features.roles import RoleMap
from packages.features.windows import FEATURE_SET_V5
from packages.fusion.calibration import FusionCalibration, calibrated_models_of
from packages.fusion.network import KnownInput, OperatingPoint
from packages.fusion.novelty import NoveltyBaseline
from packages.known_threat.model_input import matrix, schema_of
from packages.model_registry.bundles import DetectorBundle
from packages.model_registry.domain import ModelKey
from packages.model_registry.service import ResolvedArtifact
from packages.supervised import SupervisedModel

logger = logging.getLogger(__name__)

Loader = Callable[[str, ResolvedArtifact], Awaitable[ModelRuntime]]
"""Builds the runtime of one family from a verified artifact."""
LOADED_FAMILIES = ("isolation_forest", "autoencoder")
"""Families the provider loads as detector runtimes; the others join in later steps."""


class BundleSource(Protocol):
    """The bundle state of networks (:class:`packages.model_registry.bundles.DetectorBundles`)."""

    async def active(self, network_id: UUID) -> DetectorBundle | None:
        """The network's active bundle."""
        ...

    async def mode(self, network_id: UUID) -> str:
        """The network's detection mode."""
        ...

    async def member_keys(self, bundle: DetectorBundle) -> dict[str, ModelKey]:
        """Registry identities of the bundle's members."""
        ...

    async def critical_verified(self, network_id: UUID) -> bool:
        """Whether the network's critical gate passed for its active bundle."""
        ...

    async def role_keys(self, bundle: DetectorBundle) -> dict[str, dict[str, ModelKey]]:
        """Registry identities of the bundle's role models."""
        ...

    async def scope_fingerprint(self, network_id: UUID) -> str:
        """The fingerprint of the network's current ranges and roles."""
        ...


@dataclass(frozen=True, slots=True)
class WindowModels:
    """A feature set 5.0 bundle's models: the network's and each role's (Step 2.21-a)."""

    network: Mapping[str, ModelRuntime]
    roles: Mapping[str, Mapping[str, ModelRuntime]]
    role_map: RoleMap
    """The ranges and roles the models were trained for (the bundle's scope)."""

    def for_entity(self, host_id: str) -> tuple[str | None, Mapping[str, ModelRuntime]]:
        """The role of ``host_id`` with its models; the network's when the role has none."""
        role = self.role_map.role_of(host_id)
        if role is not None and role in self.roles:
            return role, self.roles[role]
        return None, self.network


@dataclass(frozen=True, slots=True)
class KnownModel:
    """A bundle's known-threat classifier and whether it may raise a level (Step 2.13)."""

    model: SupervisedModel
    eligible: bool
    model_name: str
    model_version: str
    registry_version_id: UUID

    def view(self, vector: EventFeatureVector) -> KnownInput | None:
        """The model's probability for ``vector``; None for a vector of another feature set."""
        schema = self.model.metadata.schema_
        point = self.model.metadata.operating_point
        if point is None or schema != schema_of(vector.feature_schema_version):
            return None
        probability = float(self.model.predict_proba(matrix(schema, [vector]))[0])
        return KnownInput(
            probability=min(1.0, max(0.0, probability)),
            threshold=point.threshold,
            eligible=self.eligible,
            model_name=self.model_name,
            model_version=self.model_version,
            registry_version_id=self.registry_version_id,
        )


@dataclass(frozen=True, slots=True)
class NetworkDetectorSet:
    """One network's detectors from one bundle: everything a decision uses."""

    network_id: UUID
    bundle_id: UUID
    mode: str
    calibrated: bool
    detectors: dict[str, DetectorRuntime]
    """Family → loaded runtime (Isolation Forest, Autoencoder)."""
    novelty_baseline: NoveltyBaseline | None = None
    calibration: FusionCalibration | None = None
    calibration_id: UUID | None = None
    critical_verified: bool = False
    known: KnownModel | None = None
    feature_set: str | None = None
    """The bundle's feature set (None: recorded before Step 2.21-a, per-event)."""
    windows: WindowModels | None = None
    """The models of entity windows (a feature set 5.0 bundle); None otherwise."""
    scope_changed: bool = False
    """The network's ranges or roles differ from those the bundle was trained for."""

    @property
    def decides_windows(self) -> bool:
        """Whether the set decides entity windows (and never per-event vectors)."""
        return self.windows is not None

    @property
    def operating_point(self) -> OperatingPoint | None:
        """The calibrated operating point (None: uncalibrated, enforcing decides as shadow)."""
        return None if self.calibration is None else self.calibration.operating_point


@dataclass(slots=True)
class _Entry:
    checked_at: float
    current: NetworkDetectorSet | None


class NetworkDetectorProvider:
    """Cached, live-refreshed detector sets per network.

    Args:
        bundles: The bundle state.
        resolve: Downloads and verifies one registry artifact.
        load: Builds a runtime from a verified artifact.
        refresh_seconds: How long a set is used before the bundle and mode are re-read.
        cache_size: Networks kept loaded at most.
        clock: Monotonic seconds.
        on_load_failure: Called with the network id when a refresh could not load.
    """

    def __init__(
        self,
        bundles: BundleSource,
        *,
        resolve: Callable[[ModelKey], Awaitable[ResolvedArtifact]],
        load: Loader,
        refresh_seconds: float,
        cache_size: int,
        clock: Callable[[], float] = time.monotonic,
        on_load_failure: Callable[[UUID], None] = lambda network: None,
    ) -> None:
        if cache_size < 1:
            raise ValueError("cache_size must be at least 1")
        self._bundles = bundles
        self._resolve = resolve
        self._load = load
        self._refresh_seconds = refresh_seconds
        self._cache_size = cache_size
        self._clock = clock
        self._on_load_failure = on_load_failure
        self._entries: OrderedDict[UUID, _Entry] = OrderedDict()
        self._locks: dict[UUID, asyncio.Lock] = {}

    @property
    def loaded(self) -> int:
        """Networks with a cached set."""
        return sum(entry.current is not None for entry in self._entries.values())

    async def snapshot(self, network_id: UUID) -> NetworkDetectorSet | None:
        """The network's current set; ``None`` when it has no active bundle.

        Raises:
            Exception: Whatever loading raised, when the network has no earlier set.
        """
        entry = self._fresh(network_id)
        if entry is not None:
            return entry.current
        lock = self._locks.setdefault(network_id, asyncio.Lock())
        async with lock:
            entry = self._fresh(network_id)  # another task may have refreshed meanwhile
            if entry is not None:
                return entry.current
            current = await self._refresh(network_id)
            self._entries[network_id] = _Entry(self._clock(), current)
            self._entries.move_to_end(network_id)
            while len(self._entries) > self._cache_size:
                evicted, _ = self._entries.popitem(last=False)
                self._locks.pop(evicted, None)
            return current

    def _fresh(self, network_id: UUID) -> _Entry | None:
        entry = self._entries.get(network_id)
        if entry is None or self._clock() - entry.checked_at >= self._refresh_seconds:
            return None
        self._entries.move_to_end(network_id)
        return entry

    async def _refresh(self, network_id: UUID) -> NetworkDetectorSet | None:
        previous = self._entries.get(network_id)
        old = None if previous is None else previous.current
        bundle = await self._bundles.active(network_id)
        if bundle is None:
            return None
        mode = await self._bundles.mode(network_id)
        critical = await self._bundles.critical_verified(network_id)
        changed = (
            bundle.scope_fingerprint is not None
            and await self._bundles.scope_fingerprint(network_id) != bundle.scope_fingerprint
        )
        if old is not None and old.bundle_id == bundle.id:
            if (old.mode, old.critical_verified, old.scope_changed) == (mode, critical, changed):
                return old
            return dataclasses.replace(
                old, mode=mode, critical_verified=critical, scope_changed=changed
            )
        try:
            keys = await self._bundles.member_keys(bundle)
            loaded: dict[str, ModelRuntime] = {}
            for family in LOADED_FAMILIES:
                resolved = await self._resolve(keys[family])
                loaded[family] = await self._load(family, resolved)
            detectors: dict[str, DetectorRuntime] = dict(loaded)
            windows = await self._windows(bundle, loaded)
            baseline = calibration = None
            known = None
            if "known_threat" in keys:
                resolved = await self._resolve(keys["known_threat"])
                known = KnownModel(
                    model=SupervisedModel.from_bytes(
                        resolved.data, expected_version=resolved.entry.version
                    ),
                    eligible=resolved.entry.metadata.get("known_eligible") is True,
                    model_name=resolved.entry.model_name,
                    model_version=resolved.entry.version,
                    registry_version_id=resolved.entry.id,
                )
            if "novelty_baseline" in keys:
                resolved = await self._resolve(keys["novelty_baseline"])
                baseline = NoveltyBaseline.model_validate_json(resolved.data)
            if "fusion_calibration" in keys:
                resolved = await self._resolve(keys["fusion_calibration"])
                calibration = FusionCalibration.model_validate_json(resolved.data)
                expected = calibrated_models_of(
                    {
                        family: version
                        for family, version in bundle.members.items()
                        if family != "fusion_calibration"
                    },
                    bundle.roles,
                )
                if calibration.calibrated_models != expected:
                    raise ValueError("the bundle's calibration was measured with other models")
        except Exception as error:
            self._on_load_failure(network_id)
            logger.warning(
                "network detector bundle could not be loaded",
                extra={
                    "action": "fusion_network_bundle_load_failed",
                    "network_id": str(network_id),
                    "bundle_id": str(bundle.id),
                    "kept_bundle_id": None if old is None else str(old.bundle_id),
                    "error_type": type(error).__name__,
                },
            )
            if old is None:
                raise
            return old
        logger.info(
            "network detector bundle loaded",
            extra={
                "action": "fusion_network_bundle_loaded",
                "network_id": str(network_id),
                "bundle_id": str(bundle.id),
                "replaced_bundle_id": None if old is None else str(old.bundle_id),
                "mode": mode,
            },
        )
        return NetworkDetectorSet(
            network_id=network_id,
            bundle_id=bundle.id,
            mode=mode,
            calibrated=bundle.calibrated,
            detectors=detectors,
            novelty_baseline=baseline,
            calibration=calibration,
            calibration_id=bundle.members.get("fusion_calibration"),
            critical_verified=critical,
            known=known,
            feature_set=bundle.feature_set,
            windows=windows,
            scope_changed=changed,
        )

    async def _windows(
        self, bundle: DetectorBundle, network: dict[str, ModelRuntime]
    ) -> WindowModels | None:
        """The role models of a feature set 5.0 bundle, verified and loaded like the rest."""
        if bundle.feature_set != FEATURE_SET_V5:
            return None
        if bundle.scope is None:
            raise ValueError("a feature set 5.0 bundle records its scope")
        roles: dict[str, dict[str, ModelRuntime]] = {}
        for role, keys in (await self._bundles.role_keys(bundle)).items():
            roles[role] = {}
            for family in LOADED_FAMILIES:
                roles[role][family] = await self._load(family, await self._resolve(keys[family]))
        return WindowModels(
            network=network,
            roles=roles,
            role_map=RoleMap.of(bundle.scope["cidrs"], bundle.scope["range_roles"]),
        )
