"""What an operator may ask the control plane to do, and the shape of each request.

Every request is validated here twice: by the operator API before it is recorded, and by
the control worker before it is executed (the worker trusts nothing it reads back from
the database). Parameters are closed models (``extra="forbid"``): an unknown key is an
error, never silently ignored.
"""

from datetime import date, timedelta
from ipaddress import ip_network
from typing import Annotated, Any, Final, Literal, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)

from packages.features import FEATURE_SET_VERSIONS
from packages.features.roles import MAX_ASSIGNMENTS, RoleName
from packages.features.windows import FEATURE_SET_V5

JobKind = Literal[
    "train_isolation_forest",
    "train_autoencoder",
    "learn_novelty_baseline",
    "check_novelty_drift",
    "activate_model",
    "retire_model",
    "service_action",
    "start_sensor",
    "stop_sensor",
    "train_network_detectors",
    "calibrate_network_fusion",
    "activate_detector_bundle",
    "start_detection_test",
    "evaluate_detection_gates",
    "set_detection_mode",
    "monitor_detection",
    "train_known_threat",
    "retention_run",
    "build_profiles",
    "manage_context_entry",
    "set_range_roles",
]
NETWORK_JOBS: Final[frozenset[str]] = frozenset(
    {
        "start_sensor",
        "stop_sensor",
        "train_network_detectors",
        "calibrate_network_fusion",
        "activate_detector_bundle",
        "start_detection_test",
        "evaluate_detection_gates",
        "set_detection_mode",
        "monitor_detection",
        "train_known_threat",
        "build_profiles",
        "manage_context_entry",
        "set_range_roles",
    }
)
"""Jobs on one network: requested by an administrator of its workspace."""
JobStatus = Literal["queued", "running", "succeeded", "failed", "cancelled"]
FINISHED: Final[frozenset[str]] = frozenset({"succeeded", "failed", "cancelled"})
SourceKind = Literal["live_capture", "netflow", "syslog", "pcap", "windows_logs", "log_files"]
ENTITY_SOURCES: Final[frozenset[str]] = frozenset({"live_capture", "netflow", "pcap"})
"""Sources reporting flows of many machines under one host: detected per entity by default."""

SERVICES: Final[tuple[str, ...]] = (
    "api",
    "normalizer",
    "feature-generator",
    "fusion",
    "immune-engine",
    "response-engine",
)
"""Pipeline services an administrator may start, stop or restart. Infrastructure (Kafka,
Redis, Prometheus, Grafana) and the test databases are deliberately absent."""

LabelName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]
ProfileName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")]
DEFAULT_EMBARGO_SECONDS: Final = 86_400.0
"""The split's default gap: the longest feature look-back window (one day)."""


class _Closed(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class TrainParams(_Closed):
    """A registry training run on the stored feature vectors of this deployment.

    Mirrors ``ml.training.split.SplitPlan``: strictly increasing cutoffs separated by
    more than the embargo. The worker writes these values to the split plan file.
    """

    since: AwareDatetime
    train_until: AwareDatetime
    validation_until: AwareDatetime
    test_until: AwareDatetime
    model_name: LabelName
    model_version: LabelName
    require_calendar_coverage: bool = True
    max_vectors: Annotated[int, Field(ge=1_000, le=1_000_000)] = 100_000
    embargo_seconds: Annotated[float, Field(ge=300, le=7 * 86_400)] = DEFAULT_EMBARGO_SECONDS

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if not self.since < self.train_until < self.validation_until < self.test_until:
            raise ValueError("split cutoffs must strictly increase")
        gap = timedelta(seconds=self.embargo_seconds)
        if (
            self.validation_until - self.train_until <= gap
            or self.test_until - self.validation_until <= gap
        ):
            raise ValueError("validation and test intervals must each exceed the embargo")
        return self

    def split_plan(self) -> dict[str, Any]:
        """The JSON ``python -m ml.training --split-plan`` reads."""
        return {
            "since": self.since.isoformat(),
            "train_until": self.train_until.isoformat(),
            "validation_until": self.validation_until.isoformat(),
            "test_until": self.test_until.isoformat(),
            "embargo_seconds": self.embargo_seconds,
            "require_calendar_coverage": self.require_calendar_coverage,
        }


class AutoencoderTrainParams(TrainParams):
    """Autoencoder training: without labels it fits only hosts the operator vouches for.

    ``normal_hosts`` becomes the ``reviewed_normal`` NormalDataPolicy cohort; the job's
    reason is recorded as the policy's reason.
    """

    normal_hosts: Annotated[
        list[Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._:-]{0,254}$")]],
        Field(min_length=1, max_length=100),
    ]

    @model_validator(mode="after")
    def _distinct_hosts(self) -> Self:
        if len(set(self.normal_hosts)) != len(self.normal_hosts):
            raise ValueError("duplicate normal-cohort hosts")
        return self


class NoveltyLearnParams(_Closed):
    """Learn a benign baseline from a period the operator declares clean."""

    since: AwareDatetime
    until: AwareDatetime
    budgets: tuple[
        Annotated[float, Field(gt=0, lt=0.5)],
        Annotated[float, Field(gt=0, lt=0.5)],
        Annotated[float, Field(gt=0, lt=0.5)],
    ] = (0.01, 0.001, 0.0001)
    max_vectors: Annotated[int, Field(ge=200, le=1_000_000)] = 1_000_000

    @model_validator(mode="after")
    def _window(self) -> Self:
        if not self.since < self.until:
            raise ValueError("since must be before until")
        if not self.budgets[0] > self.budgets[1] > self.budgets[2]:
            raise ValueError("budgets must decrease: medium > high > critical")
        return self


class NoveltyCheckParams(_Closed):
    """Measure drift of a later period against a baseline a finished job learned."""

    baseline_job_id: UUID
    since: AwareDatetime
    until: AwareDatetime
    max_vectors: Annotated[int, Field(ge=200, le=1_000_000)] = 1_000_000

    @model_validator(mode="after")
    def _window(self) -> Self:
        if not self.since < self.until:
            raise ValueError("since must be before until")
        return self


HostName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._:-]{0,254}$")]


def _known_feature_set(value: str) -> str:
    if value not in FEATURE_SET_VERSIONS:
        raise ValueError(f"feature set must be one of {', '.join(FEATURE_SET_VERSIONS)}")
    return value


def _trainable_feature_set(value: str) -> str:
    if value not in (*FEATURE_SET_VERSIONS, FEATURE_SET_V5):
        raise ValueError(
            f"feature set must be one of {', '.join((*FEATURE_SET_VERSIONS, FEATURE_SET_V5))}"
        )
    return value


class PeriodParam(_Closed):
    """``[since, until)`` of one host, or of every host when ``host_id`` is omitted."""

    since: AwareDatetime
    until: AwareDatetime
    host_id: HostName | None = None
    label: Annotated[str, Field(max_length=200)] = ""

    @model_validator(mode="after")
    def _window(self) -> Self:
        if not self.since < self.until:
            raise ValueError("since must be before until")
        return self


class NetworkTrainParams(_Closed):
    """Train a network's novelty baseline, Isolation Forest and Autoencoder (Step 2.12-b).

    The split is planned from the network's own data (``DETECTION_*_DAYS``); ``since``
    starts TRAIN earlier. ``clean_periods`` declare the clean periods (without them, the
    job's range is declared clean by the request's reason), ``exclusions`` mark unclean
    ones; ``normal_hosts`` are the hosts the operator vouches for (the Autoencoder's
    cohort). ``override_reason`` continues past a stop condition, in writing.

    ``feature_set`` 5.0 trains on the network's entity windows (Step 2.21-a): an Isolation
    Forest and an Autoencoder for the network and for each role of its ranges with
    enough data; ``normal_hosts`` are then addresses (``ip:<address>``).
    """

    network_id: UUID
    model_version: LabelName
    normal_hosts: Annotated[list[HostName], Field(min_length=1, max_length=100)]
    feature_set: Annotated[str, AfterValidator(_trainable_feature_set)] = "4.0"
    since: AwareDatetime | None = None
    clean_periods: Annotated[list[PeriodParam], Field(max_length=64)] = []
    exclusions: Annotated[list[PeriodParam], Field(max_length=256)] = []
    novelty_budgets: tuple[
        Annotated[float, Field(gt=0, lt=0.5)],
        Annotated[float, Field(gt=0, lt=0.5)],
        Annotated[float, Field(gt=0, lt=0.5)],
    ] = (0.01, 0.001, 0.0001)
    max_vectors: Annotated[int, Field(ge=1_000, le=2_000_000)] = 500_000
    override_reason: Annotated[str, Field(min_length=10, max_length=500)] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(set(self.normal_hosts)) != len(self.normal_hosts):
            raise ValueError("duplicate normal-cohort hosts")
        if not self.novelty_budgets[0] > self.novelty_budgets[1] > self.novelty_budgets[2]:
            raise ValueError("budgets must decrease: medium > high > critical")
        return self


class NetworkCalibrateParams(_Closed):
    """Jointly calibrate the network's active bundle on its shadow results of ``[since, until)``."""

    network_id: UUID
    model_version: LabelName
    since: AwareDatetime
    until: AwareDatetime
    pick: Literal["most_sensitive", "strictest"] = "most_sensitive"
    exclusions: Annotated[list[PeriodParam], Field(max_length=256)] = []
    demoted_rules: Annotated[
        list[Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]], Field(max_length=32)
    ] = []

    @model_validator(mode="after")
    def _window(self) -> Self:
        if not self.since < self.until:
            raise ValueError("since must be before until")
        return self


class KnownTrainParams(_Closed):
    """Train the network's known-threat classifier on its labelled ``[since, until)`` (2.13).

    ``clean_periods`` bound the presumed-benign vectors (without them, the whole period);
    ``exclusions`` are left out like confirmed threats.
    """

    network_id: UUID
    model_version: LabelName
    since: AwareDatetime
    until: AwareDatetime
    feature_set: Annotated[str, AfterValidator(_known_feature_set)] = "4.0"
    clean_periods: Annotated[list[PeriodParam], Field(max_length=64)] = []
    exclusions: Annotated[list[PeriodParam], Field(max_length=256)] = []
    max_vectors: Annotated[int, Field(ge=1_000, le=2_000_000)] = 1_000_000

    @model_validator(mode="after")
    def _window(self) -> Self:
        if not self.since < self.until:
            raise ValueError("since must be before until")
        return self


class BundleActivationParams(_Closed):
    """Make one of the network's detector bundles the one it decides with."""

    network_id: UUID
    bundle_id: UUID


class DetectionTestParams(_Closed):
    """Start a TEST attempt of the network's active calibrated bundle now."""

    network_id: UUID


class DetectionGateParams(_Closed):
    """Evaluate the gates of the network's current TEST attempt."""

    network_id: UUID


class DetectionModeParams(_Closed):
    """Move the network to a detection mode (``enforcing`` only through its gates)."""

    network_id: UUID
    mode: Literal["learning", "shadow", "enforcing"]


class DetectionMonitorParams(_Closed):
    """Compare an enforcing network's recent days with its alert budgets."""

    network_id: UUID


def _allowlisted(value: str) -> str:
    if value not in SERVICES:
        raise ValueError(f"service must be one of {', '.join(SERVICES)}")
    return value


class ModelActionParams(_Closed):
    """Activate or retire one exact registry version."""

    model_name: LabelName
    version: LabelName


class ServiceActionParams(_Closed):
    """Start, stop or restart one allowlisted pipeline service."""

    service: Annotated[str, AfterValidator(_allowlisted)]
    action: Literal["start", "stop", "restart"]


class SensorParams(_Closed):
    """Start or stop the sensor of one network profile on the control worker's host."""

    network_id: UUID


class RetentionParams(_Closed):
    """One retention pass (packages/database/retention.py); a dry run only counts."""

    dry_run: bool = True


class BuildProfilesParams(_Closed):
    """Build one closed day's entity profiles of a network (packages/database/profiles.py)."""

    network_id: UUID
    day: date


ContextClass = Literal[
    "scan_sweep", "credential", "exfil_volume", "flood_burst", "beaconing", "anomaly_other"
]
ContextEntity = Annotated[str, Field(pattern=r"^ip:[0-9A-Fa-f:.]{2,45}$")]


class ContextEntryParams(_Closed):
    """Create, extend or revoke one detection context entry (packages/fusion/context.py).

    ``create`` names the entity (an address inside the network's ranges), the one evidence
    class it mutes, its scope, owner and expiry (within 180 days); ``extend`` moves an
    entry's expiry (still within 180 days of its creation); ``revoke`` ends it now. The
    job's reason is the written justification kept with the request.
    """

    network_id: UUID
    action: Literal["create", "extend", "revoke"]
    entry_id: UUID | None = None
    entity: ContextEntity | None = None
    evidence_class: ContextClass | None = None
    target_scope: Literal["internal_only", "any"] = "internal_only"
    owner: Annotated[str, Field(min_length=1, max_length=128)] | None = None
    expires_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def _complete(self) -> Self:
        if self.action == "create":
            if None in (self.entity, self.evidence_class, self.owner, self.expires_at):
                raise ValueError("create needs entity, evidence_class, owner and expires_at")
            if self.entry_id is not None:
                raise ValueError("create assigns the entry id itself")
        elif self.entry_id is None:
            raise ValueError(f"{self.action} needs entry_id")
        elif self.action == "extend" and self.expires_at is None:
            raise ValueError("extend needs expires_at")
        elif self.action == "revoke" and self.expires_at is not None:
            raise ValueError("revoke takes no expires_at")
        return self


class RangeRoleParam(_Closed):
    """One address range of the network and its role."""

    cidr: Annotated[str, Field(min_length=3, max_length=49)]
    role: RoleName


class RangeRolesParams(_Closed):
    """Replace the roles of a network's address ranges (packages/features/roles.py).

    Every range lies inside the network's ranges, at most once; an empty list removes
    every role. The models of an active bundle trained with other roles keep the network
    out of ``enforcing`` until it is trained again (``SCOPE_DEFINITION_CHANGED``).
    """

    network_id: UUID
    ranges: Annotated[list[RangeRoleParam], Field(max_length=MAX_ASSIGNMENTS)]


PARAMS: Final[dict[str, type[_Closed]]] = {
    "train_isolation_forest": TrainParams,
    "train_autoencoder": AutoencoderTrainParams,
    "learn_novelty_baseline": NoveltyLearnParams,
    "check_novelty_drift": NoveltyCheckParams,
    "activate_model": ModelActionParams,
    "retire_model": ModelActionParams,
    "service_action": ServiceActionParams,
    "start_sensor": SensorParams,
    "stop_sensor": SensorParams,
    "train_network_detectors": NetworkTrainParams,
    "calibrate_network_fusion": NetworkCalibrateParams,
    "activate_detector_bundle": BundleActivationParams,
    "start_detection_test": DetectionTestParams,
    "evaluate_detection_gates": DetectionGateParams,
    "set_detection_mode": DetectionModeParams,
    "monitor_detection": DetectionMonitorParams,
    "train_known_threat": KnownTrainParams,
    "retention_run": RetentionParams,
    "build_profiles": BuildProfilesParams,
    "manage_context_entry": ContextEntryParams,
    "set_range_roles": RangeRolesParams,
}


def parse_params(kind: str, params: dict[str, Any]) -> _Closed:
    """Validate ``params`` for ``kind``.

    Raises:
        ValueError: Unknown kind or invalid parameters (a ``ValidationError`` is one).
    """
    model = PARAMS.get(kind)
    if model is None:
        raise ValueError(f"unknown job kind {kind!r}")
    return model.model_validate(params)


def canonical_params(kind: str, params: dict[str, Any]) -> dict[str, Any]:
    """The validated parameters as stored: defaults filled in, datetimes as ISO strings."""
    return parse_params(kind, params).model_dump(mode="json")


# --- network profiles ---------------------------------------------------------------


def _cidr(value: str) -> str:
    return str(ip_network(value, strict=False))


Cidr = Annotated[str, AfterValidator(_cidr)]
_HOST_PORT = r"^(?:\[[0-9A-Fa-f:.]+\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5}$"
ListenAddress = Annotated[str, Field(pattern=_HOST_PORT)]
_EXPORTER = r"^[a-z0-9][a-z0-9._-]{0,62}=[0-9A-Fa-f:.]{2,45}$"


class LiveCaptureSettings(_Closed):
    """Flows from packets on one interface of the sensor host (needs Npcap or libpcap)."""

    interface: Annotated[str, Field(min_length=1, max_length=256)]
    promiscuous: bool = False
    snaplen: Annotated[int, Field(ge=96, le=65_535)] = 160


class NetflowSettings(_Closed):
    """NetFlow v5/v9 or IPFIX exported by routers or switches to the sensor."""

    exporters: Annotated[
        list[Annotated[str, Field(pattern=_EXPORTER)]], Field(min_length=1, max_length=64)
    ]
    listen: ListenAddress = "127.0.0.1:2055"
    goflow2_path: Annotated[str, Field(max_length=512)] = ""
    records_file: Annotated[str, Field(max_length=512)] = ""

    @model_validator(mode="after")
    def _one_input(self) -> Self:
        if bool(self.goflow2_path.strip()) == bool(self.records_file.strip()):
            raise ValueError("set exactly one of goflow2_path or records_file")
        return self


class SyslogSettings(_Closed):
    """Syslog (RFC 5424/3164) from servers and network devices."""

    udp_listen: ListenAddress | Literal[""] = "127.0.0.1:5514"
    tcp_listen: ListenAddress | Literal[""] = ""
    allowed_senders: Annotated[list[Cidr], Field(min_length=1, max_length=256)]

    @model_validator(mode="after")
    def _listening(self) -> Self:
        if not self.udp_listen and not self.tcp_listen:
            raise ValueError("listen on UDP, TCP or both")
        return self


class PcapSettings(_Closed):
    """Capture files on the sensor host, read once and again when they change."""

    files: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=512)]],
        Field(min_length=1, max_length=64),
    ]


class WindowsLogsSettings(_Closed):
    """Windows Event Log channels of the sensor host, optionally the Security log."""

    channels: Annotated[
        list[Annotated[str, Field(pattern=r"^[A-Za-z0-9 /_.-]{1,128}$")]],
        Field(max_length=32),
    ] = ["System", "Application"]
    security_enabled: bool = False
    backfill_minutes: Annotated[int, Field(ge=0, le=10_080)] = 0

    @model_validator(mode="after")
    def _something(self) -> Self:
        if not self.channels and not self.security_enabled:
            raise ValueError("choose at least one channel or the Security log")
        return self


class LogFilesSettings(_Closed):
    """Application or system log files tailed on the sensor host."""

    files: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=512)]],
        Field(min_length=1, max_length=64),
    ]
    read_from_start: bool = False


SOURCE_SETTINGS: Final[dict[str, type[_Closed]]] = {
    "live_capture": LiveCaptureSettings,
    "netflow": NetflowSettings,
    "syslog": SyslogSettings,
    "pcap": PcapSettings,
    "windows_logs": WindowsLogsSettings,
    "log_files": LogFilesSettings,
}


class NetworkProfileInput(_Closed):
    """What an administrator submits to register a monitored network."""

    name: ProfileName
    description: Annotated[str, Field(max_length=500)] = ""
    source_kind: SourceKind
    cidrs: Annotated[list[Cidr], Field(max_length=256)]
    settings: dict[str, Any]
    deployment: Literal["this_host", "remote_host"] = "this_host"
    authorization_note: Annotated[str, Field(min_length=10, max_length=1000)]
    authorized: Literal[True]
    """The administrator confirms the organization owns, or is authorized to monitor,
    every listed network. ``False`` is not a valid value."""
    scope_mode: Literal["host", "entity"] | None = None
    """What detection is keyed by (Step 2.19): ``entity``, each internal address in
    ``cidrs``, or ``host``, the reporting host. Omitted: ``entity`` for the sensors that
    see a whole network (:data:`ENTITY_SOURCES`) when ``cidrs`` are listed, else ``host``."""

    @property
    def effective_scope_mode(self) -> Literal["host", "entity"]:
        """The scope mode to store (the default applied)."""
        if self.scope_mode is not None:
            return self.scope_mode
        return "entity" if self.source_kind in ENTITY_SOURCES and self.cidrs else "host"

    @model_validator(mode="after")
    def _source(self) -> Self:
        SOURCE_SETTINGS[self.source_kind].model_validate(self.settings)
        if self.scope_mode == "entity" and not self.cidrs:
            raise ValueError("entity scope needs the network's address ranges (cidrs)")
        if self.source_kind == "live_capture":
            capture = LiveCaptureSettings.model_validate(self.settings)
            if capture.promiscuous and not self.cidrs:
                raise ValueError("promiscuous capture needs the monitored networks listed")
        return self

    def stored_settings(self) -> dict[str, Any]:
        """Normalized collector settings plus the deployment choice."""
        settings = SOURCE_SETTINGS[self.source_kind].model_validate(self.settings)
        return {**settings.model_dump(mode="json"), "deployment": self.deployment}


def source_settings(source_kind: str, stored: dict[str, Any]) -> _Closed:
    """Re-validate stored collector settings (the worker never trusts the database)."""
    model = SOURCE_SETTINGS.get(source_kind)
    if model is None:
        raise ValueError(f"unknown source kind {source_kind!r}")
    values = {key: value for key, value in stored.items() if key != "deployment"}
    return model.model_validate(values)


def first_error(error: ValidationError | ValueError) -> str:
    """A short, safe description of a validation failure for an HTTP 422 body."""
    if isinstance(error, ValidationError):
        detail = error.errors(include_url=False, include_input=False)[0]
        where = ".".join(str(part) for part in detail.get("loc", ()))
        return f"{where}: {detail['msg']}" if where else str(detail["msg"])
    return str(error)
