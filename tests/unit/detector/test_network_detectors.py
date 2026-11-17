"""Live, consistent per-network detector sets (docs/PHASE2_DEVELOPMENT_PLAN.md 2.9-d)."""

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest

from apps.detector.interfaces import ModelRuntime
from apps.detector.network_detectors import NetworkDetectorProvider
from packages.features.roles import scope_fingerprint
from packages.model_registry.bundles import DetectorBundle
from packages.model_registry.domain import ModelKey
from packages.model_registry.service import ResolvedArtifact

NETWORK = uuid4()


def _bundle(network: UUID = NETWORK, *, calibrated: bool = False) -> DetectorBundle:
    members = {"isolation_forest": uuid4(), "autoencoder": uuid4()}
    if calibrated:
        members["fusion_calibration"] = uuid4()
    return DetectorBundle(
        id=uuid4(),
        network_id=network,
        members=members,
        created_by="tester",
        reason="test",
        created_at=datetime.now(UTC),
    )


@dataclass
class _Bundles:
    active_bundle: dict[UUID, DetectorBundle] = field(default_factory=dict)
    modes: dict[UUID, str] = field(default_factory=dict)
    verified: set[UUID] = field(default_factory=set)
    fingerprints: dict[UUID, str] = field(default_factory=dict)
    reads: int = 0

    async def active(self, network_id: UUID) -> DetectorBundle | None:
        self.reads += 1
        return self.active_bundle.get(network_id)

    async def mode(self, network_id: UUID) -> str:
        return self.modes.get(network_id, "learning")

    async def critical_verified(self, network_id: UUID) -> bool:
        return network_id in self.verified

    async def member_keys(self, bundle: DetectorBundle) -> dict[str, ModelKey]:
        return {
            family: ModelKey(model_type=family, model_name=family, version=f"v-{version.hex[:8]}")
            for family, version in bundle.members.items()
        }

    async def role_keys(self, bundle: DetectorBundle) -> dict[str, dict[str, ModelKey]]:
        return {
            role: {
                family: ModelKey(
                    model_type=family, model_name=f"{family}-{role}", version=f"v-{v.hex[:8]}"
                )
                for family, v in models.items()
            }
            for role, models in bundle.roles.items()
        }

    async def scope_fingerprint(self, network_id: UUID) -> str:
        return self.fingerprints[network_id]


@dataclass
class _Clock:
    now: float = 0.0

    def __call__(self) -> float:
        return self.now


@dataclass
class _Loads:
    """Records loads; ``broken`` versions fail to resolve."""

    resolved: list[ModelKey] = field(default_factory=list)
    broken: set[str] = field(default_factory=set)
    gate: asyncio.Event | None = None

    async def resolve(self, key: ModelKey) -> ResolvedArtifact:
        if self.gate is not None:
            await self.gate.wait()
        self.resolved.append(key)
        if key.version in self.broken:
            raise ValueError("artifact checksum mismatch")
        return ResolvedArtifact(entry=None, data=key.version.encode())  # type: ignore[arg-type]

    async def load(self, family: str, resolved: ResolvedArtifact) -> ModelRuntime:
        return f"{family}:{resolved.data.decode()}"  # type: ignore[return-value]


def _provider(
    bundles: _Bundles, loads: _Loads, clock: _Clock, failures: list[UUID] | None = None, **kw: int
) -> NetworkDetectorProvider:
    return NetworkDetectorProvider(
        bundles,
        resolve=loads.resolve,
        load=loads.load,
        refresh_seconds=30,
        cache_size=kw.get("cache_size", 8),
        clock=clock,
        on_load_failure=(failures.append if failures is not None else lambda network: None),
    )


async def test_a_network_without_a_bundle_has_no_set() -> None:
    provider = _provider(_Bundles(), _Loads(), _Clock())
    assert await provider.snapshot(NETWORK) is None


async def test_a_set_is_reused_until_the_refresh_interval() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    bundles.active_bundle[NETWORK] = _bundle()
    provider = _provider(bundles, loads, clock)

    first = await provider.snapshot(NETWORK)
    clock.now = 29
    assert await provider.snapshot(NETWORK) is first
    assert bundles.reads == 1
    assert len(loads.resolved) == 2


async def test_a_new_bundle_replaces_the_set_as_one_unit_and_the_old_snapshot_is_intact() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    old_bundle, new_bundle = _bundle(), _bundle()
    bundles.active_bundle[NETWORK] = old_bundle
    provider = _provider(bundles, loads, clock)
    old = await provider.snapshot(NETWORK)
    assert old is not None

    bundles.active_bundle[NETWORK] = new_bundle
    clock.now = 30
    new = await provider.snapshot(NETWORK)

    assert new is not None
    assert new.bundle_id == new_bundle.id
    assert set(new.detectors.values()).isdisjoint(old.detectors.values())
    assert old.bundle_id == old_bundle.id  # a decision holding it is unaffected


async def test_a_failed_reload_keeps_the_working_set_and_is_reported() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    failures: list[UUID] = []
    bundles.active_bundle[NETWORK] = _bundle()
    provider = _provider(bundles, loads, clock, failures)
    working = await provider.snapshot(NETWORK)

    broken = _bundle()
    bundles.active_bundle[NETWORK] = broken
    keys = await bundles.member_keys(broken)
    loads.broken.add(keys["autoencoder"].version)
    clock.now = 30

    assert await provider.snapshot(NETWORK) is working
    assert failures == [NETWORK]


async def test_a_first_load_failure_is_raised_never_hidden() -> None:
    bundles, loads = _Bundles(), _Loads()
    bundle = _bundle()
    bundles.active_bundle[NETWORK] = bundle
    loads.broken.add((await bundles.member_keys(bundle))["isolation_forest"].version)
    with pytest.raises(ValueError, match="checksum"):
        await _provider(bundles, loads, _Clock()).snapshot(NETWORK)


async def test_a_mode_change_needs_no_reload() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    bundles.active_bundle[NETWORK] = _bundle()
    provider = _provider(bundles, loads, clock)
    first = await provider.snapshot(NETWORK)

    bundles.modes[NETWORK] = "shadow"
    clock.now = 30
    second = await provider.snapshot(NETWORK)

    assert first is not None
    assert second is not None
    assert (first.mode, second.mode) == ("learning", "shadow")
    assert second.detectors == first.detectors
    assert len(loads.resolved) == 2


async def test_concurrent_snapshots_load_a_network_once() -> None:
    bundles, loads = _Bundles(), _Loads(gate=asyncio.Event())
    bundles.active_bundle[NETWORK] = _bundle()
    provider = _provider(bundles, loads, _Clock())

    pending = [asyncio.create_task(provider.snapshot(NETWORK)) for _ in range(5)]
    await asyncio.sleep(0)
    assert loads.gate is not None
    loads.gate.set()
    sets = await asyncio.gather(*pending)

    assert len({id(item) for item in sets}) == 1
    assert len(loads.resolved) == 2


async def test_the_cache_is_bounded() -> None:
    bundles, loads = _Bundles(), _Loads()
    networks = [uuid4() for _ in range(4)]
    for network in networks:
        bundles.active_bundle[network] = _bundle(network)
    provider = _provider(bundles, loads, _Clock(), cache_size=2)
    for network in networks:
        await provider.snapshot(network)
    assert provider.loaded == 2


async def test_the_critical_gate_is_read_without_a_reload() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    bundles.active_bundle[NETWORK] = _bundle()
    provider = _provider(bundles, loads, clock)
    first = await provider.snapshot(NETWORK)

    bundles.verified.add(NETWORK)
    clock.now = 30
    second = await provider.snapshot(NETWORK)

    assert first is not None
    assert second is not None
    assert (first.critical_verified, second.critical_verified) == (False, True)
    assert len(loads.resolved) == 2


async def test_an_invalid_calibration_artifact_keeps_the_working_set() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    failures: list[UUID] = []
    bundles.active_bundle[NETWORK] = _bundle()
    provider = _provider(bundles, loads, clock, failures)
    working = await provider.snapshot(NETWORK)

    bundles.active_bundle[NETWORK] = _bundle(calibrated=True)  # its artifact is not JSON
    clock.now = 30

    assert await provider.snapshot(NETWORK) is working
    assert failures == [NETWORK]


SCOPE = {"cidrs": ["10.20.0.0/16"], "range_roles": [{"cidr": "10.20.5.0/24", "role": "lab"}]}


def _window_bundle(*, roles: tuple[str, ...] = ("lab",)) -> DetectorBundle:
    return DetectorBundle(
        id=uuid4(),
        network_id=NETWORK,
        members={"isolation_forest": uuid4(), "autoencoder": uuid4()},
        created_by="tester",
        reason="test",
        created_at=datetime.now(UTC),
        roles={role: {"isolation_forest": uuid4(), "autoencoder": uuid4()} for role in roles},
        feature_set="5.0",
        scope=SCOPE,  # type: ignore[arg-type]
        scope_fingerprint=scope_fingerprint(SCOPE["cidrs"], SCOPE["range_roles"]),  # type: ignore[arg-type]
    )


async def test_a_window_bundle_loads_its_role_models_and_picks_them_by_address() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    bundle = _window_bundle()
    bundles.active_bundle[NETWORK] = bundle
    bundles.fingerprints[NETWORK] = bundle.scope_fingerprint or ""
    current = await _provider(bundles, loads, clock).snapshot(NETWORK)

    assert current is not None
    assert current.windows is not None
    assert current.decides_windows
    assert not current.scope_changed
    assert len(loads.resolved) == 4  # the network's pair and the lab's pair, all verified
    role, models = current.windows.for_entity("ip:10.20.5.7")
    assert role == "lab"
    assert str(models["isolation_forest"]) == "isolation_forest:" + loads.resolved[2].version
    assert current.windows.for_entity("ip:10.20.9.9") == (None, current.windows.network)


async def test_a_bundle_without_role_models_decides_windows_with_the_networks() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    bundle = _window_bundle(roles=())
    bundles.active_bundle[NETWORK] = bundle
    bundles.fingerprints[NETWORK] = bundle.scope_fingerprint or ""
    current = await _provider(bundles, loads, clock).snapshot(NETWORK)

    assert current is not None
    assert current.windows is not None
    assert current.windows.for_entity("ip:10.20.5.7") == (None, current.windows.network)


async def test_changed_ranges_or_roles_are_seen_at_the_next_refresh_without_a_reload() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    bundle = _window_bundle()
    bundles.active_bundle[NETWORK] = bundle
    bundles.fingerprints[NETWORK] = bundle.scope_fingerprint or ""
    provider = _provider(bundles, loads, clock)
    first = await provider.snapshot(NETWORK)
    assert first is not None
    assert not first.scope_changed

    bundles.fingerprints[NETWORK] = scope_fingerprint(["10.20.0.0/16"], [])
    clock.now = 30
    changed = await provider.snapshot(NETWORK)

    assert changed is not None
    assert changed.scope_changed
    assert changed.windows is first.windows  # the same models, not loaded again
    assert len(loads.resolved) == 4


async def test_a_per_event_bundle_has_no_window_models() -> None:
    bundles, loads, clock = _Bundles(), _Loads(), _Clock()
    bundles.active_bundle[NETWORK] = _bundle()
    current = await _provider(bundles, loads, clock).snapshot(NETWORK)

    assert current is not None
    assert current.windows is None
    assert not current.decides_windows
