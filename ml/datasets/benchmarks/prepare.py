"""Prepare each dataset: parse, clean, normalize labels, audit, split, and describe it.

The results are deterministic: preparing twice yields byte-identical manifests. Nothing
here fits a statistic (see the package docstring).
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks import cicids2017, lab, nsl_kdd
from ml.datasets.benchmarks.common import (
    DatasetError,
    DatasetId,
    DatasetManifest,
    FileManifest,
    TabularDataset,
    TimeSpan,
    binary_counts,
    concatenate,
    counts,
    normalized_sha256,
    row_digests,
    sha256_file,
    sha256_text,
)
from ml.datasets.benchmarks.labels import LABEL_MAP_VERSION, label_map_sha256
from ml.datasets.benchmarks.quality import (
    QualityReport,
    any_negative,
    audit,
    duplicates,
    not_binary,
    outside_unit_interval,
)
from ml.datasets.benchmarks.splits import (
    SEED,
    Split,
    SplitManifest,
    finish,
    split_cicids2017,
    split_nsl_kdd,
)
from ml.datasets.lab_scenarios import LabScenarioConfig
from packages.features import FEATURE_SET_VERSION, feature_names

DATASETS_DIR_VARIABLE: Final = "ADIS_PUBLIC_DATASETS_DIR"
_LOCAL_COPY: Final = (
    "local copy supplied by the project owner; row counts match the published sizes, but no "
    "official checksum was available to verify its origin"
)


def public_root() -> Path:
    """The directory holding the public dataset copies (``ADIS_PUBLIC_DATASETS_DIR``).

    Raises:
        DatasetError: The variable is unset or does not name a directory.
    """
    value = os.environ.get(DATASETS_DIR_VARIABLE, "").strip()
    if not value:
        raise DatasetError(f"{DATASETS_DIR_VARIABLE} is not set")
    root = Path(value)
    if not root.is_dir():
        raise DatasetError(f"{DATASETS_DIR_VARIABLE} does not name a directory")
    return root


def file_manifest(root: Path, name: str, rows: int) -> FileManifest:
    """Size, checksum and data rows of one source file."""
    path = root / name
    return FileManifest(
        name=name, size_bytes=path.stat().st_size, sha256=sha256_file(path), data_rows=rows
    )


@dataclass(frozen=True, slots=True)
class Prepared:
    """One prepared dataset."""

    manifest: DatasetManifest
    quality: tuple[QualityReport, ...]
    split: SplitManifest
    extra: dict[str, object]


# ---------------------------------------------------------------------------- NSL-KDD

_NSL_RATES: Final = tuple(name for name in nsl_kdd.NUMERIC if name.endswith("_rate"))
_NSL_FLAGS: Final = ("land", "logged_in", "root_shell", "is_host_login", "is_guest_login")
_NSL_COUNTS: Final = tuple(
    name for name in nsl_kdd.NUMERIC if name not in _NSL_RATES and name not in _NSL_FLAGS
)
NSL_KDD_RULES: Final = {
    "negative_count_or_size": any_negative(_NSL_COUNTS),
    "rate_outside_0_1": outside_unit_interval(_NSL_RATES),
    "flag_not_0_or_1": not_binary(_NSL_FLAGS),
    "su_attempted_not_0_or_1": not_binary(("su_attempted",)),
}
_NO_TIME: Final = "no timestamp column: temporal checks are not applicable"


def prepare_nsl_kdd(root: Path) -> tuple[Prepared, TabularDataset, TabularDataset, Split]:
    """Parse KDDTrain+ and KDDTest+, audit both, and split (plan §3.2)."""
    train, test = nsl_kdd.load(root)
    both = concatenate([train, test])
    split = split_nsl_kdd(train, test, seed=SEED)
    novel = sorted(set(test.labels.tolist()) - set(train.labels.tolist()))
    manifest = DatasetManifest(
        dataset_id="nsl_kdd",
        title="NSL-KDD",
        edition="KDDTrain+ / KDDTest+ (41 features, label, difficulty)",
        source_identifier="Canadian Institute for Cybersecurity, NSL-KDD (Tavallaee et al., 2009)",
        origin_note=_LOCAL_COPY,
        parser_version=nsl_kdd.PARSER_VERSION,
        label_map_version=f"{LABEL_MAP_VERSION}:{label_map_sha256()}",
        files=(
            file_manifest(root, nsl_kdd.TRAIN_FILE, len(train)),
            file_manifest(root, nsl_kdd.TEST_FILE, len(test)),
        ),
        data_rows=len(both),
        feature_names=nsl_kdd.NUMERIC,
        categorical_names=nsl_kdd.CATEGORICAL,
        metadata_columns=(nsl_kdd.DIFFICULTY_COLUMN,),
        label_vocabulary=counts(both.labels.tolist()),
        binary_counts=binary_counts(both.binary),
        family_counts=counts(both.family.tolist()),
        time_span=TimeSpan(available=False, note=_NO_TIME),
        normalized_sha256=normalized_sha256(both),
        caveats=(
            "No timestamps, hosts, addresses or sessions: ADIS feature set 1.0 cannot be "
            "computed; only dataset-native detector benchmarks are possible.",
            "difficulty is derived from labels and learners; it is metadata, never a feature.",
            f"{len(novel)} attack names of KDDTest+ never occur in KDDTrain+.",
            "KDDTrain+ is about 47 % attacks; anomaly detectors are fitted on its normal rows.",
            "Derived from KDD Cup 1999 (1998 DARPA traffic); old and synthetic by today's "
            "standards.",
        ),
        details={"novel_test_attack_names": ",".join(novel)},
    )
    quality = (
        audit(train, scope=nsl_kdd.TRAIN_FILE, impossible=NSL_KDD_RULES, timestamp_note=_NO_TIME),
        audit(test, scope=nsl_kdd.TEST_FILE, impossible=NSL_KDD_RULES, timestamp_note=_NO_TIME),
    )
    return Prepared(manifest, quality, split.manifest, {}), train, test, split


# ------------------------------------------------------------------------- CICIDS-2017

_CIC_SENTINEL: Final = ("Init_Win_bytes_forward", "Init_Win_bytes_backward")
_CIC_NONNEGATIVE: Final = tuple(name for name in cicids2017.FEATURES if name not in _CIC_SENTINEL)
CICIDS_RULES: Final = {
    "negative_in_nonnegative_column": any_negative(_CIC_NONNEGATIVE),
    "negative_flow_duration": any_negative(("Flow Duration",)),
    "init_win_below_minus_one": lambda data: np.asarray(
        (data.numeric[:, [data.feature_names.index(n) for n in _CIC_SENTINEL]] < -1).any(axis=1),
        dtype=np.bool_,
    ),
}
_CIC_TIME: Final = (
    "no timestamp column; the only time information is the capture day of each file "
    "(Monday 2017-07-03 to Friday 2017-07-07 per the dataset description)"
)
VALIDATION_DAYS: Final = ("tuesday", "wednesday")
TEST_DAYS: Final = ("thursday", "friday")


def without_features(dataset: TabularDataset) -> TabularDataset:
    """The rows without their feature values (labels and ids only)."""
    count = len(dataset)
    return TabularDataset(
        dataset_id=dataset.dataset_id,
        sources=dataset.sources,
        feature_names=(),
        numeric=np.empty((count, 0), dtype=np.float64),
        categorical_names=(),
        categorical=dataset.categorical[:, :0],
        labels=dataset.labels,
        binary=dataset.binary,
        family=dataset.family,
        source=dataset.source,
        row=dataset.row,
    )


@dataclass(frozen=True, slots=True)
class CleanDay:
    """The cleaned rows of one day and their feature digests."""

    dataset: TabularDataset
    digests: NDArray[np.bytes_]


def clean_days(root: Path, days: tuple[str, ...]) -> CleanDay:
    """Parse and clean every file of ``days`` (rows kept with their feature values)."""
    parts = [cicids2017.clean(cicids2017.load(root, (day,))).dataset for day in days]
    dataset = concatenate(parts)
    return CleanDay(dataset, row_digests(dataset))


def prepare_cicids2017(root: Path) -> tuple[Prepared, Split]:
    """Parse, audit and clean every file one at a time, then split (plan §3.3).

    Feature values are released after each file, so memory stays bounded by one file.
    """
    files: list[FileManifest] = []
    quality: list[QualityReport] = []
    file_hashes: list[str] = []
    light_raw: list[TabularDataset] = []
    raw_digests: list[NDArray[np.bytes_]] = []
    clean_parts: dict[str, list[tuple[TabularDataset, NDArray[np.bytes_]]]] = {}
    excluded: dict[str, int] = {}
    base = root / cicids2017.SUBDIRECTORY
    for index, (day, name) in enumerate(cicids2017.FILES):
        raw = cicids2017.parse_file(base / name, source_index=index)
        files.append(file_manifest(base, name, len(raw)))
        file_hashes.append(normalized_sha256(raw))
        raw_digest = row_digests(raw)
        quality.append(
            audit(raw, scope=name, impossible={}, timestamp_note=_CIC_TIME, digests=raw_digest)
        )
        light_raw.append(without_features(raw))
        raw_digests.append(raw_digest)
        result = cicids2017.clean(raw)
        clean_digest = row_digests(result.dataset)
        quality.append(
            audit(
                result.dataset,
                scope=f"{name} (cleaned)",
                impossible=CICIDS_RULES,
                timestamp_note=_CIC_TIME,
                digests=clean_digest,
            )
        )
        excluded[f"nonfinite:{name}"] = result.excluded_nonfinite
        for label, count in result.excluded_by_label.items():
            excluded[f"nonfinite:{label}"] = excluded.get(f"nonfinite:{label}", 0) + count
        clean_parts.setdefault(day, []).append((without_features(result.dataset), clean_digest))
        del raw, result

    def gather(days: tuple[str, ...]) -> tuple[TabularDataset, NDArray[np.bytes_]]:
        items = [item for day in days for item in clean_parts[day]]
        return (
            concatenate([data for data, _ in items]),
            np.concatenate([digest for _, digest in items]),
        )

    monday, monday_digests = gather(("monday",))
    validation, validation_digests = gather(VALIDATION_DAYS)
    test, test_digests = gather(TEST_DAYS)
    split = split_cicids2017(
        monday,
        validation,
        test,
        excluded=excluded,
        digests=(monday_digests, validation_digests, test_digests),
        seed=SEED,
    )
    everything = concatenate(light_raw)
    global_duplicates = duplicates(everything, np.concatenate(raw_digests))
    manifest = DatasetManifest(
        dataset_id="cicids2017",
        title="CICIDS-2017",
        edition="MachineLearningCVE CSV (78 flow features and a label, 8 files)",
        source_identifier="Canadian Institute for Cybersecurity, CIC-IDS2017 "
        "(Sharafaldin et al., 2018)",
        origin_note=_LOCAL_COPY,
        parser_version=f"{cicids2017.PARSER_VERSION}+{cicids2017.CLEANING_VERSION}",
        label_map_version=f"{LABEL_MAP_VERSION}:{label_map_sha256()}",
        files=tuple(files),
        data_rows=len(everything),
        feature_names=cicids2017.FEATURES,
        categorical_names=(),
        metadata_columns=(),
        label_vocabulary=counts(everything.labels.tolist()),
        binary_counts=binary_counts(everything.binary),
        family_counts=counts(everything.family.tolist()),
        time_span=TimeSpan(available=False, start="2017-07-03", end="2017-07-07", note=_CIC_TIME),
        normalized_sha256=sha256_text(file_hashes),
        caveats=(
            "No timestamps, addresses, ports of the source or flow ids: ADIS feature set "
            "1.0 cannot be computed; only dataset-native detector benchmarks are possible.",
            "Web-attack labels contain U+FFFD where the original had an en dash.",
            "Fwd Header Length is duplicated; the copy is dropped by cleaning.",
            "Flow Bytes/s and Flow Packets/s contain NaN and Infinity; those rows are "
            "excluded by cleaning.",
            f"{global_duplicates.feature_duplicate_rows} rows repeat an earlier row's "
            "features exactly; published analyses also report labelling errors in this "
            "dataset (for example Engelen et al., 2021), which this copy is not corrected for.",
            "normalized_sha256 is the SHA-256 of the per-file normalized hashes in capture "
            "order (files are processed one at a time).",
        ),
        details={
            "global_feature_duplicate_rows": global_duplicates.feature_duplicate_rows,
            "global_exact_duplicate_rows": global_duplicates.exact_duplicate_rows,
            "global_conflicting_label_groups": global_duplicates.conflicting_label_groups,
            "global_conflicting_label_rows": global_duplicates.conflicting_label_rows,
        },
    )
    return Prepared(manifest, tuple(quality), split.manifest, {}), split


# -------------------------------------------------------------- ADIS-LAB-v1 and -v2


@dataclass(frozen=True, slots=True)
class _LabEdition:
    dataset_id: DatasetId
    title: str
    edition: str
    config: LabScenarioConfig
    feature_set_version: str
    caveats: tuple[str, ...]


_LAB_COMMON_CAVEATS: Final = (
    "On-time delivery is assumed (received_at = timestamp); real collection delay "
    "and lateness (OD-24) are not represented.",
    "A malicious label covers the attack's events and every event of the host up to "
    "5 minutes after the attack (the feature window), as the generator defines.",
)
_LAB_V1: Final = _LabEdition(
    dataset_id="adis_lab_v1",
    title="ADIS-LAB-v1",
    edition="synthetic lab run replayed on time, feature set 1.0",
    config=lab.LAB_CONFIG,
    feature_set_version=FEATURE_SET_VERSION,
    caveats=(
        "Synthetic: describes the lab simulator, not production traffic. Benign "
        "behaviour is stationary (no daily or weekly pattern).",
        "The simulator emits no process events: process features are always 0.",
        *_LAB_COMMON_CAVEATS,
    ),
)
_LAB_V2: Final = _LabEdition(
    dataset_id="adis_lab_v2",
    title="ADIS-LAB-v2",
    edition="synthetic lab run with the operations profile, replayed on time, feature set 2.0",
    config=lab.LAB_V2_CONFIG,
    feature_set_version=lab.LAB_V2_FEATURE_SET,
    caveats=(
        "Synthetic: describes the lab simulator, not production traffic. Benign "
        "behaviour has a daily and weekly schedule of operations (one role per host) on "
        "top of stationary background activity.",
        "Process events come only from deployment runs.",
        *_LAB_COMMON_CAVEATS,
    ),
)


def prepare_lab() -> tuple[Prepared, lab.LabDataset, lab.LabPartitions]:
    """Generate and replay ADIS-LAB-v1, audit its vectors, and split (plan §3.1)."""
    return _prepare_lab(_LAB_V1)


def prepare_lab_v2() -> tuple[Prepared, lab.LabDataset, lab.LabPartitions]:
    """Generate and replay ADIS-LAB-v2 (remediation plan §1.3), audit it and split it."""
    return _prepare_lab(_LAB_V2)


def _prepare_lab(spec: _LabEdition) -> tuple[Prepared, lab.LabDataset, lab.LabPartitions]:
    dataset = lab.build(spec.config, feature_set_version=spec.feature_set_version)
    parts = lab.partition(dataset)
    table = lab.as_table(dataset, dataset_id=spec.dataset_id)
    names = feature_names(spec.feature_set_version)
    position = {vector.id: index for index, vector in enumerate(dataset.vectors)}
    constant = [
        name
        for column, name in enumerate(names)
        if np.all(table.numeric[:, column] == table.numeric[0, column])
    ]
    late = sum(event.received_at != event.timestamp for event in dataset.events)
    manifest = DatasetManifest(
        dataset_id=spec.dataset_id,
        title=spec.title,
        edition=spec.edition,
        source_identifier=f"ml.datasets.lab_scenarios ({spec.config.run_id})",
        origin_note="generated deterministically in this repository; ground truth by construction",
        parser_version=lab.BUILDER_VERSION,
        label_map_version=f"{LABEL_MAP_VERSION}:{label_map_sha256()}",
        files=(),
        data_rows=len(dataset.vectors),
        feature_names=names,
        categorical_names=(),
        metadata_columns=(),
        label_vocabulary=counts(table.labels.tolist()),
        binary_counts=binary_counts(table.binary),
        family_counts=counts(table.family.tolist()),
        time_span=TimeSpan(
            available=True,
            start=min(e.timestamp for e in dataset.events).isoformat(),
            end=max(e.timestamp for e in dataset.events).isoformat(),
            note="event time; received_at equals timestamp after the on-time replay",
        ),
        normalized_sha256=normalized_sha256(table),
        caveats=spec.caveats,
        details={
            "config": spec.config.model_dump_json(),
            "events": len(dataset.events),
            "attacks": len(dataset.attacks),
            "events_sha256": lab.events_sha256(dataset.events),
            "vectors_sha256": lab.vectors_sha256(dataset.vectors),
            "constant_features": ",".join(constant),
            "events_received_late": late,
        },
    )
    quality = (
        audit(
            table,
            scope="all vectors",
            impossible={"negative_feature": any_negative(names)},
            timestamp_note=f"{late} events with received_at different from timestamp; "
            "vectors are in chronological order",
        ),
    )
    partitions = {
        name: (
            table.take(np.asarray([position[v.id] for v in rows], dtype=np.int64)),
            use,
        )
        for (name, rows), use in zip(
            parts.parts.items(),
            (
                "IF fit (all rows) and AE fit (benign rows)",
                "AE checkpoint selection and threshold (benign rows)",
                "operating points, detector comparison, tier calibration",
                "locked test, read once",
            ),
            strict=True,
        )
    }
    split = finish(
        spec.dataset_id,
        "chronological 10/3/4/4 days, 600 s embargo, known_at cutoff, attack-group purge",
        None,
        partitions,
        excluded={
            "embargo_or_known_at": parts.embargoed,
            **{f"group_purged:{name}": count for name, count in parts.group_purged.items()},
        },
        duplicate_overlap={},
        controls={
            "temporal": "window_end and known_at strictly before each cutoff; 600 s embargo",
            "session": "each injected attack is a group; later partitions drop seen groups",
            "labels_in_features": "vectors are computed from events only; labels attach after",
            **{
                f"vectors_sha256:{name}": lab.vectors_sha256(rows)
                for name, rows in parts.parts.items()
            },
        },
    )
    return Prepared(manifest, quality, split, {}), dataset, parts
