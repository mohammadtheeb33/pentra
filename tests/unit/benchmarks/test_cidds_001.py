"""CIDDS-001 parser: byte suffix, flag bits, category mapping and the row contract."""

from pathlib import Path

import numpy as np
import pytest

from ml.datasets.benchmarks import cidds_001
from ml.datasets.benchmarks.common import DatasetError

HEADER = ",".join(cidds_001.COLUMNS)


def row(**values: str) -> str:
    base = dict.fromkeys(cidds_001.COLUMNS, "0")
    base.update(
        {
            "Date first seen": "2017-03-15 00:01:16.632",
            "Duration": "0.004",
            "Proto": "TCP  ",
            "Src IP Addr": "192.168.220.15",
            "Src Pt": "48888",
            "Dst IP Addr": "192.168.100.5",
            "Dst Pt": "445",
            "Packets": "2",
            "Bytes": "174",
            "Flows": "1",
            "Flags": ".AP...",
            "Tos": "0",
            "class": "normal",
            "attackType": "---",
            "attackID": "---",
            "attackDescription": "---",
        }
    )
    base.update(values)
    return ",".join(base[name] for name in cidds_001.COLUMNS)


def write(tmp_path: Path, *rows: str) -> Path:
    path = tmp_path / cidds_001.FILES[0]
    path.write_text(HEADER + "\n" + "\n".join(rows) + "\n")
    return path


def test_parse_bytes_and_flags() -> None:
    assert cidds_001.parse_bytes("174") == 174
    assert cidds_001.parse_bytes("2.1 M") == 2_100_000
    assert cidds_001.parse_flags(".AP...") == (0, 1, 1, 0, 0, 0)
    assert cidds_001.parse_flags("......") == (0,) * 6
    assert cidds_001.parse_flags("0x16") == (0,) * 6  # not six flag characters


def test_parser_contract(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        row(),
        row(**{"Bytes": "2.1 M", "class": "attacker", "attackType": "dos", "Dst Pt": "80"}),
        row(**{"class": "victim", "attackType": "portScan", "Proto": "UDP  "}),
    )
    parsed = cidds_001.parse_file(path)
    assert parsed.numeric.shape == (3, len(cidds_001.NUMERIC))
    byte_col = cidds_001.NUMERIC.index("bytes")
    assert parsed.numeric[:, byte_col].tolist() == [174, 2_100_000, 174]
    ack = cidds_001.NUMERIC.index("flag_ack")
    assert parsed.numeric[:, ack].tolist() == [1, 1, 1]
    assert parsed.category.tolist() == ["benign", "dos", "portscan"]
    assert parsed.binary.tolist() == [0, 1, 1]
    assert parsed.categorical[:, 0].tolist() == ["TCP", "TCP", "UDP"]
    assert parsed.destination_port.tolist() == [445, 80, 445]
    assert parsed.start[0] == np.datetime64("2017-03-15T00:01:16").astype("datetime64[s]").astype(
        int
    )
    assert parsed.source_ip[0] == "192.168.220.15"


def test_identities_are_not_model_features() -> None:
    assert "src_port" not in cidds_001.NUMERIC
    assert not {"Src IP Addr", "Dst IP Addr", "Date first seen"} & set(cidds_001.NUMERIC)
    assert cidds_001.NUMERIC[:5] == ("duration", "dst_port", "packets", "bytes", "tos")


def test_a_bad_header_and_a_short_row_are_refused(tmp_path: Path) -> None:
    bad = tmp_path / cidds_001.FILES[0]
    bad.write_text("a,b,c\n1,2,3\n")
    with pytest.raises(DatasetError):
        cidds_001.parse_file(bad)
    short = tmp_path / cidds_001.FILES[1]
    short.write_text(HEADER + "\n1,2,3\n")
    with pytest.raises(DatasetError):
        cidds_001.parse_file(short)


def test_an_unexpected_class_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DatasetError):
        cidds_001.parse_file(write(tmp_path, row(**{"class": "suspicious"})))
