"""Phase 7.1 quality audit and splits: counted policies, reproducible, groups kept apart."""

from pathlib import Path

import numpy as np
import pytest

from ml.datasets.benchmarks import cicids2017, nsl_kdd
from ml.datasets.benchmarks.common import TabularDataset, concatenate, row_digests
from ml.datasets.benchmarks.prepare import CICIDS_RULES, NSL_KDD_RULES
from ml.datasets.benchmarks.quality import audit, duplicates
from ml.datasets.benchmarks.splits import grouped_sample, split_cicids2017, split_nsl_kdd
from tests.unit.benchmarks.samples import cic_row, kdd_row, write_cic, write_kdd


def kdd_train(tmp_path: Path, rows: int = 200) -> Path:
    lines = []
    for index in range(rows):
        if index % 4 == 0:
            lines.append(kdd_row("neptune", flag="S0", src_bytes=index % 7))
        elif index % 10 == 1:
            lines.append(kdd_row("satan", src_bytes=1000 + index))
        else:
            lines.append(kdd_row(src_bytes=index % 37))  # many exact duplicates
    return write_kdd(tmp_path / "train.csv", lines)


def test_audit_counts_duplicates_conflicts_and_impossible_values(tmp_path: Path) -> None:
    path = write_kdd(
        tmp_path / "a.csv",
        [
            kdd_row(),
            kdd_row(),  # exact duplicate
            kdd_row("neptune"),  # same features, other class: a conflict
            kdd_row(rate=1.5),  # impossible rate
            kdd_row(src_bytes=-3),  # impossible size
        ],
    )
    data = nsl_kdd.parse(path, source_index=0)
    report = audit(data, scope="a", impossible=NSL_KDD_RULES, timestamp_note="none")

    assert report.duplicates.feature_duplicate_rows == 2
    assert report.duplicates.exact_duplicate_rows == 1
    assert report.duplicates.conflicting_label_groups == 1
    assert report.duplicates.conflicting_label_rows == 3
    assert report.impossible_values["rate_outside_0_1"] == 1
    assert report.impossible_values["negative_count_or_size"] == 1
    assert report.binary_counts == {"benign": 4, "malicious": 1}
    assert report.imbalance_ratio == 4.0
    constant = {column.name for column in report.columns if column.constant}
    assert "duration" in constant
    assert "src_bytes" not in constant
    service = next(column for column in report.columns if column.name == "service")
    assert (service.kind, service.distinct) == ("categorical", 1)


def test_audit_reports_missing_and_infinite_values(tmp_path: Path) -> None:
    path = write_cic(tmp_path / "d.csv", [cic_row(), cic_row(rate="NaN"), cic_row(rate="Infinity")])
    raw = cicids2017.parse_file(path, source_index=0)
    report = audit(raw, scope="raw", impossible={}, timestamp_note="none")
    flow_bytes = next(c for c in report.columns if c.name == "Flow Bytes/s")
    assert (flow_bytes.missing, flow_bytes.positive_infinite) == (1, 1)
    assert (report.rows_with_missing, report.rows_with_infinite) == (1, 1)
    cleaned = cicids2017.clean(raw).dataset
    rules = audit(cleaned, scope="clean", impossible=CICIDS_RULES, timestamp_note="none")
    # The -1 window sentinel is legitimate; nothing else is negative in the fixture.
    assert rules.impossible_values["negative_in_nonnegative_column"] == 0
    assert rules.impossible_values["init_win_below_minus_one"] == 0


def test_grouped_sampling_is_reproducible_and_keeps_groups_whole() -> None:
    groups = np.repeat(np.arange(50, dtype=np.int64), 4)
    strata = np.zeros(200, dtype=np.int64)
    first = grouped_sample(groups, strata, 0.2, seed=1)
    assert np.array_equal(first, grouped_sample(groups, strata, 0.2, seed=1))
    assert not np.array_equal(first, grouped_sample(groups, strata, 0.2, seed=2))
    for group in range(50):
        assert len(set(first[groups == group].tolist())) == 1
    assert 40 <= first.sum() <= 44
    with pytest.raises(ValueError, match="fraction"):
        grouped_sample(groups, strata, 1.0, seed=1)


def test_nsl_kdd_split_is_reproducible_and_separates_duplicates(tmp_path: Path) -> None:
    train = nsl_kdd.parse(kdd_train(tmp_path), source_index=0)
    test = nsl_kdd.parse(
        write_kdd(tmp_path / "test.csv", [kdd_row(), kdd_row("apache2")]), source_index=1
    )
    first = split_nsl_kdd(train, test, seed=5)
    second = split_nsl_kdd(train, test, seed=5)

    assert first.manifest == second.manifest
    assert first.manifest.split_sha256 != split_nsl_kdd(train, test, seed=6).manifest.split_sha256
    assert first.manifest.duplicate_overlap["FIT_ALL->VAL"] == 0
    fit, validation = first.indices["FIT"], first.indices["VAL"]
    assert not set(fit.tolist()) & set(validation.tolist())
    assert (train.binary[fit] == 0).all()  # normal-only fit
    digests = row_digests(train)
    assert not np.isin(digests[validation], digests[fit]).any()
    assert first.manifest.partitions["TEST"].rows == 2
    assert first.manifest.controls["temporal"].startswith("UNVERIFIED")


def test_cicids_split_follows_the_days_and_refuses_a_malicious_monday(tmp_path: Path) -> None:
    def day(name: str, rows: list[str], source: int) -> TabularDataset:
        raw = cicids2017.parse_file(write_cic(tmp_path / name, rows), source_index=source)
        return cicids2017.clean(raw).dataset

    monday = day("mon.csv", [cic_row(port=p) for p in range(1, 41)], 0)
    validation = concatenate([day("tue.csv", [cic_row(), cic_row("FTP-Patator", port=21)], 1)])
    test = day("fri.csv", [cic_row("PortScan", port=8080), cic_row(port=1)], 6)
    split = split_cicids2017(monday, validation, test, excluded={}, seed=3)

    assert (
        split.manifest == split_cicids2017(monday, validation, test, excluded={}, seed=3).manifest
    )
    assert split.manifest.duplicate_overlap["FIT->CAL"] == 0
    assert split.manifest.partitions["FIT"].rows + split.manifest.partitions["CAL"].rows == 40
    assert split.manifest.duplicate_overlap["FIT->TEST"] in (0, 1)  # port 1 may be in CAL
    assert split.manifest.partitions["VAL"].source_counts == {cicids2017.SOURCES[1]: 2}
    attacked = day("bad.csv", [cic_row("DDoS")], 0)
    with pytest.raises(ValueError, match="benign"):
        split_cicids2017(attacked, validation, test, excluded={}, seed=3)


def test_duplicates_of_an_empty_table_are_zero(tmp_path: Path) -> None:
    data = nsl_kdd.parse(write_kdd(tmp_path / "x.csv", [kdd_row()]), source_index=0)
    empty = data.take(np.zeros(1, dtype=np.bool_))
    assert duplicates(empty).feature_duplicate_rows == 0
