"""Phase 7.1 ingestion: deterministic parsing, stable schemas, labels kept out of features."""

import ast
from pathlib import Path
from typing import Final

import numpy as np
import pytest

from ml.datasets.benchmarks import cicids2017, labels, nsl_kdd
from ml.datasets.benchmarks.common import DatasetError, normalized_sha256, row_digests
from tests.unit.benchmarks.samples import cic_row, kdd_row, write_cic, write_kdd

PACKAGE: Final = Path(__file__).resolve().parents[3] / "ml" / "datasets" / "benchmarks"


# ------------------------------------------------------------------------ label maps


def test_label_tables_are_closed_and_deterministic() -> None:
    assert labels.normalize("nsl_kdd", "normal") == (0, "benign")
    assert labels.normalize("nsl_kdd", "neptune") == (1, "dos")
    assert labels.normalize("nsl_kdd", "snmpguess") == (1, "r2l")
    assert labels.normalize("cicids2017", "BENIGN") == (0, "benign")
    assert labels.normalize("cicids2017", "SSH-Patator") == (1, "brute_force")
    assert labels.normalize("adis_lab_v1", "port_scan") == (1, "port_scan")
    with pytest.raises(DatasetError, match="outside"):
        labels.normalize("nsl_kdd", "Normal")  # case matters: no guessing
    with pytest.raises(DatasetError, match="outside"):
        labels.normalize("cicids2017", "benign")
    with pytest.raises(DatasetError, match="unknown dataset"):
        labels.normalize("unsw_nb15", "Normal")
    # The fingerprint only changes when a table changes.
    assert labels.label_map_sha256() == labels.label_map_sha256()


def test_web_attack_labels_with_the_replacement_character_are_one_family() -> None:
    for kind in ("Brute Force", "XSS", "Sql Injection"):
        assert labels.normalize("cicids2017", f"Web Attack \ufffd {kind}") == (1, "web_attack")
        assert labels.normalize("cicids2017", f"Web Attack \u2013 {kind}") == (1, "web_attack")


def test_every_attack_family_of_nsl_kdd_is_malicious() -> None:
    for name, family in labels.NSL_KDD_FAMILY.items():
        assert (name == "normal") == (family == "benign")


# ------------------------------------------------------------------------- NSL-KDD


def test_nsl_kdd_parse_is_deterministic_and_keeps_labels_apart(tmp_path: Path) -> None:
    path = write_kdd(
        tmp_path / "train.csv",
        [
            kdd_row(),
            kdd_row("neptune", flag="S0", difficulty=19),
            kdd_row("smurf", protocol="icmp"),
        ],
    )
    first = nsl_kdd.parse(path, source_index=0)
    second = nsl_kdd.parse(path, source_index=0)

    assert normalized_sha256(first) == normalized_sha256(second)
    assert first.feature_names == nsl_kdd.NUMERIC
    assert len(first.feature_names) == 38
    assert first.categorical_names == ("protocol_type", "service", "flag")
    for forbidden in ("label", "difficulty"):
        assert forbidden not in first.feature_names
        assert forbidden not in first.categorical_names
    assert first.labels.tolist() == ["normal", "neptune", "smurf"]
    assert first.binary.tolist() == [0, 1, 1]
    assert first.metadata["difficulty"].tolist() == [21.0, 19.0, 21.0]
    assert first.row.tolist() == [1, 2, 3]


def test_nsl_kdd_rejects_malformed_rows_without_quoting_them(tmp_path: Path) -> None:
    short = write_kdd(tmp_path / "short.csv", [kdd_row()[:-5]])
    with pytest.raises(DatasetError, match="row 1 has"):
        nsl_kdd.parse(short, source_index=0)
    unknown = write_kdd(tmp_path / "unknown.csv", [kdd_row("secret-attack-x")])
    with pytest.raises(DatasetError) as caught:
        nsl_kdd.parse(unknown, source_index=0)
    assert "secret-attack-x" not in str(caught.value)
    non_numeric = write_kdd(tmp_path / "text.csv", [kdd_row().replace(",200,", ",abc,", 1)])
    with pytest.raises(DatasetError, match="non-numeric"):
        nsl_kdd.parse(non_numeric, source_index=0)


def test_nsl_kdd_schema_is_stable() -> None:
    assert len(nsl_kdd.COLUMNS) == 41
    assert nsl_kdd.COLUMNS[:4] == ("duration", "protocol_type", "service", "flag")
    assert nsl_kdd.COLUMNS[-1] == "dst_host_srv_rerror_rate"


def test_parsing_fits_nothing_a_row_does_not_depend_on_other_rows(tmp_path: Path) -> None:
    alone = nsl_kdd.parse(write_kdd(tmp_path / "a.csv", [kdd_row(src_bytes=7)]), source_index=0)
    many = nsl_kdd.parse(
        write_kdd(
            tmp_path / "b.csv",
            [kdd_row(src_bytes=7), *(kdd_row("neptune", src_bytes=9e9) for _ in range(5))],
        ),
        source_index=0,
    )
    assert np.array_equal(alone.numeric[0], many.numeric[0])
    assert alone.categorical[0].tolist() == many.categorical[0].tolist()


# --------------------------------------------------------------------- CICIDS-2017


def test_cicids_parse_is_deterministic(tmp_path: Path) -> None:
    path = write_cic(tmp_path / "day.csv", [cic_row(), cic_row("PortScan", port=22)])
    first = cicids2017.parse_file(path, source_index=0)
    second = cicids2017.parse_file(path, source_index=0)

    assert normalized_sha256(first) == normalized_sha256(second)
    assert first.feature_names == cicids2017.RAW_FEATURES
    assert len(first.feature_names) == 78
    assert "Label" not in first.feature_names
    assert first.binary.tolist() == [0, 1]
    assert first.family.tolist() == ["benign", "portscan"]


def test_cicids_rejects_a_different_header_and_malformed_rows(tmp_path: Path) -> None:
    other = tmp_path / "other.csv"
    other.write_text("a,b,Label\n1,2,BENIGN\n", encoding="utf-8")
    with pytest.raises(DatasetError, match="header"):
        cicids2017.parse_file(other, source_index=0)
    short = write_cic(tmp_path / "short.csv", [cic_row().split(",", 1)[1]])
    with pytest.raises(DatasetError, match="malformed"):
        cicids2017.parse_file(short, source_index=0)


def test_cicids_cleaning_drops_the_twin_column_and_nonfinite_rows(tmp_path: Path) -> None:
    path = write_cic(
        tmp_path / "day.csv",
        [cic_row(), cic_row(rate="Infinity"), cic_row("DDoS", rate="NaN"), cic_row("DDoS")],
    )
    result = cicids2017.clean(cicids2017.parse_file(path, source_index=0))

    assert result.dataset.feature_names == cicids2017.FEATURES
    assert len(cicids2017.FEATURES) == 77
    assert result.dataset.feature_names.count("Fwd Header Length") == 1
    assert result.excluded_nonfinite == 2
    assert result.excluded_by_label == {"BENIGN": 1, "DDoS": 1}
    assert np.isfinite(result.dataset.numeric).all()
    assert result.dataset.row.tolist() == [1, 4]  # original row numbers survive


def test_cicids_cleaning_refuses_twin_columns_that_differ(tmp_path: Path) -> None:
    row = cic_row().split(",")
    row[cicids2017.DUPLICATE_COLUMN] = "41"
    path = write_cic(tmp_path / "day.csv", [",".join(row)])
    with pytest.raises(DatasetError, match="differ"):
        cicids2017.clean(cicids2017.parse_file(path, source_index=0))


def test_row_digests_ignore_labels_and_find_duplicates(tmp_path: Path) -> None:
    path = write_cic(tmp_path / "day.csv", [cic_row(), cic_row("DDoS"), cic_row(port=80)])
    digests = row_digests(cicids2017.parse_file(path, source_index=0))
    assert digests[0] == digests[1]  # same features, different labels
    assert digests[0] != digests[2]


# ------------------------------------------------------------- structural guarantees


def test_the_ingestion_package_never_fits_a_model() -> None:
    forbidden_modules = ("sklearn", "torch", "ml.training.isolation_forest")
    for path in PACKAGE.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                names = [alias.name for alias in node.names]
                module = node.module if isinstance(node, ast.ImportFrom) else None
                for name in [module, *names]:
                    assert not (name or "").startswith(forbidden_modules), path.name
            if isinstance(node, ast.Attribute):
                assert node.attr not in {"fit", "fit_transform", "partial_fit"}, path.name
