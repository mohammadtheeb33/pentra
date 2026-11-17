"""The level-3 readers on rows in each dataset's documented format (no dataset is read)."""

from pathlib import Path

import pytest

from ml.evaluation.level3.flows import ctu13_label, port_of, protocol_of, read_ctu13, read_ton_iot

CTU_HEADER = (
    "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,"
    "sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
)
TON_HEADER = (
    "ts,src_ip,src_port,dst_ip,dst_port,proto,service,duration,"
    "src_bytes,dst_bytes,conn_state,label,type\n"
)
CTU_ROWS = (
    "2011/08/10 09:46:53.047277,3.5,tcp,147.32.84.165,1027,   ->,74.125.232.195,80,"
    "FSPA_FSPA,0,0,10,1500,600,flow=From-Botnet-V42-TCP-HTTP\n"
    "2011/08/10 09:46:54.000000,0,icmp,147.32.84.2,0x0303,   ->,147.32.84.165,0x0003,"
    "URP,0,0,1,70,70,flow=Background\n"
    "2011/08/10 09:46:55.000000,1,udp,147.32.84.170,53,  <->,147.32.80.9,53,"
    "CON,0,0,2,200,100,flow=Normal-V42-UDP-DNS\n"
    "not,a,row\n"
)
TON_ROWS = (
    "1554198358,192.168.1.37,4444,192.168.1.193,49178,tcp,-,290.371539,101568,2592,OTH,0,normal\n"
    "1554198359,192.168.1.30,51000,192.168.1.1,22,tcp,ssh,0.5,300,100,S0,1,password\n"
)


def test_ctu13_rows_become_flows_with_labels(tmp_path: Path) -> None:
    path = tmp_path / "capture.binetflow"
    path.write_text(CTU_HEADER + CTU_ROWS, encoding="utf-8")
    table = read_ctu13(path)
    assert len(table) == 3
    assert table.unreadable == 1
    assert table.label.tolist() == [1, -1, 0]
    assert table.end[0] - table.start[0] == pytest.approx(3.5)
    assert (table.sent[0], table.received[0]) == (600, 900)
    assert table.sport[1] == 0  # ICMP carries no port
    assert table.protocol.tolist() == ["tcp", "icmp", "udp"]


def test_ton_iot_rows_become_flows_with_families(tmp_path: Path) -> None:
    path = tmp_path / "Network_dataset_1.csv"
    path.write_text(TON_HEADER + TON_ROWS, encoding="utf-8")
    table = read_ton_iot([path])
    assert table.label.tolist() == [0, 1]
    assert table.family.tolist() == ["normal", "password"]
    assert table.received[0] == 2592


def test_a_byte_order_mark_does_not_hide_the_header(tmp_path: Path) -> None:
    """The TON_IoT files start with a UTF-8 BOM; the first column must still be found."""
    path = tmp_path / "Network_dataset_2.csv"
    path.write_text("﻿" + TON_HEADER + TON_ROWS, encoding="utf-8")
    table = read_ton_iot([path])
    assert (len(table), table.unreadable) == (2, 0)
    ctu = tmp_path / "bom.binetflow"
    ctu.write_text("﻿" + CTU_HEADER + CTU_ROWS, encoding="utf-8")
    assert len(read_ctu13(ctu)) == 3


def test_ports_protocols_and_labels() -> None:
    assert port_of("0x0050", "tcp") == 80
    assert port_of("", "tcp") == 0
    assert protocol_of("ipv6-icmp") == "icmpv6"
    assert protocol_of("rtp") == "other"
    assert ctu13_label("flow=To-Botnet-V42") == (-1, "unknown")
    with pytest.raises(ValueError, match="range"):
        port_of("70000", "udp")
