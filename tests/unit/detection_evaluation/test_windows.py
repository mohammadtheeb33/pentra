"""Window context: counting, bursts against the baseline, and the UNSW-NB15 parser."""

from pathlib import Path

import numpy as np
import pytest

from ml.datasets.benchmarks import unsw_nb15
from ml.datasets.benchmarks.common import DatasetError
from ml.evaluation.detection import windows


def test_group_and_distinct_counts() -> None:
    group = np.asarray([1, 1, 1, 2, 2], dtype=np.uint64)
    value = np.asarray([10, 10, 11, 10, 12], dtype=np.int64)
    assert windows.group_count(group).tolist() == [3, 3, 3, 2, 2]
    assert windows.distinct_count(group, value).tolist() == [2, 2, 2, 2, 2]


def test_stable_codes_do_not_depend_on_the_other_values() -> None:
    first = windows.stable_codes(np.asarray(["10.0.0.1", "10.0.0.2"]))
    second = windows.stable_codes(np.asarray(["10.0.0.9", "10.0.0.1"]))
    assert first[0] == second[1]
    assert np.all(first >= 0)


def test_a_burst_of_a_rare_signature_scores_above_its_usual_share() -> None:
    minute = 60 * 1000
    usual = np.zeros(100, dtype=np.uint64) + np.uint64(7)
    flood = np.zeros(400, dtype=np.uint64) + np.uint64(99)
    signature = np.concatenate([usual, usual, flood])
    start = np.r_[np.full(100, minute), np.full(100, minute + 60), np.full(400, minute + 60)]
    service = np.zeros(len(signature), dtype=np.int64)
    context = windows.Context(start=start.astype(np.int64), service=service, port=service)
    baseline = windows.Baseline.fit(usual, np.zeros(100, dtype=np.int64))
    out = windows.features(context, signature, baseline)
    burst = out["window_burst_signature"]
    assert burst[-1] == pytest.approx(np.log(401 / (0.5 / 100 * 500 + 1)))
    assert burst[-1] > 4
    assert abs(burst[0]) < 0.1  # the usual signature at its usual share
    assert "window_source_rate" not in out  # no addresses, no address windows


def test_address_windows_count_fan_out() -> None:
    start = np.full(6, 120, dtype=np.int64)
    port = np.asarray([22, 23, 24, 25, 80, 80], dtype=np.int64)
    source = np.asarray([1, 1, 1, 1, 2, 3], dtype=np.int64)
    destination = np.asarray([9, 9, 9, 9, 9, 9], dtype=np.int64)
    context = windows.Context(start, port, port, source, destination)
    signature = np.arange(6, dtype=np.uint64)
    out = windows.features(context, signature, windows.Baseline.fit(signature, port))
    assert out["window_source_ports"].tolist() == [4, 4, 4, 4, 1, 1]
    assert out["window_source_rate"].tolist() == [4, 4, 4, 4, 1, 1]
    assert out["window_destination_sources"].tolist() == [3] * 6


def unsw_row(**values: str) -> str:
    row = dict.fromkeys(unsw_nb15.COLUMNS, "0")
    row.update(
        srcip="10.0.0.1", dstip="10.0.0.2", proto="tcp", state="FIN", service="-",
        Stime="1421927414", attack_cat="", Label="0",
    )  # fmt: skip
    row.update(values)
    return ",".join(row[name] for name in unsw_nb15.COLUMNS)


def test_unsw_parser_rules(tmp_path: Path) -> None:
    path = tmp_path / "UNSW-NB15_1.csv"
    path.write_text(
        "\n".join(
            [
                unsw_row(dsport="0x000b", ct_ftp_cmd=" "),
                unsw_row(dsport="-", attack_cat=" Fuzzers ", Label="1"),
                unsw_row(attack_cat="Backdoors", Label="1"),
                unsw_row(attack_cat="Backdoor", Label="1"),
            ]
        )
        + "\n"
    )
    parsed = unsw_nb15.parse_file(path)
    port = unsw_nb15.NUMERIC_WITH_TTL.index("dsport")
    assert parsed.numeric[:, port].tolist() == [11, -1, 0, 0]
    assert parsed.category.tolist() == ["benign", "fuzzers", "backdoor", "backdoor"]
    assert parsed.start.tolist() == [1421927414] * 4
    assert not set(unsw_nb15.TTL_FEATURES) & set(unsw_nb15.NUMERIC)
    assert "srcip" not in unsw_nb15.NUMERIC_WITH_TTL


def test_unsw_parser_refuses_a_short_row(tmp_path: Path) -> None:
    path = tmp_path / "UNSW-NB15_1.csv"
    path.write_text("1,2,3\n")
    with pytest.raises(DatasetError):
        unsw_nb15.parse_file(path)
