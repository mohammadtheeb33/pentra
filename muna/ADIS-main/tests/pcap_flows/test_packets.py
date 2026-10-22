"""Reading packet header metadata from the safe fixture captures."""

from dataclasses import fields
from pathlib import Path

import pytest

from adis.collectors.pcap.packets import CaptureFileError, PacketMeta, ReadStats, read_packets

from .build_fixtures import FIXTURES, T0, write_fixtures


def read_all(path: Path) -> tuple[list[PacketMeta], ReadStats]:
    stats = ReadStats()
    return list(read_packets(path, stats)), stats


def test_counts_ip_non_ip_and_malformed_packets(capture):
    packets, stats = read_all(capture)

    assert stats.capture_format == capture.suffix.lstrip(".")
    assert (stats.packets, stats.ip_packets, stats.non_ip, stats.malformed) == (24, 21, 1, 2)
    assert stats.damaged is None
    assert len(packets) == 21


def test_pcap_and_pcapng_give_identical_metadata():
    from_pcap, _ = read_all(FIXTURES / "lab_sample.pcap")
    from_pcapng, _ = read_all(FIXTURES / "lab_sample.pcapng")

    assert from_pcap == from_pcapng


def test_first_tcp_packet_metadata(pcap_file):
    first = read_all(pcap_file)[0][0]

    assert first == PacketMeta(
        timestamp_ns=int(T0) * 1_000_000_000,  # 2026-10-01T10:00:00Z
        ip_version=4,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        protocol=6,
        src_port=51000,
        dst_port=443,
        ip_length=40,
        wire_length=54,
        tcp_flags=0x02,  # SYN
        fragment=False,
    )


def test_ipv6_ports_are_found_behind_extension_headers(pcap_file):
    packets, _ = read_all(pcap_file)

    hop_by_hop = next(p for p in packets if p.dst_ip == "2001:db8::30")
    assert (hop_by_hop.protocol, hop_by_hop.src_port, hop_by_hop.dst_port) == (17, 5353, 5353)
    assert hop_by_hop.ip_length == 76


def test_vlan_tagged_frames_are_decoded(pcap_file):
    packets, _ = read_all(pcap_file)

    tagged = next(p for p in packets if p.src_ip == "192.0.2.30")
    assert (tagged.dst_port, tagged.wire_length) == (9999, 56)  # 4 extra bytes for the tag


def test_protocols_without_ports_and_later_fragments(pcap_file):
    packets, _ = read_all(pcap_file)

    icmp = next(p for p in packets if p.protocol == 1)
    gre = next(p for p in packets if p.protocol == 47)
    fragment = next(p for p in packets if p.fragment)
    assert (icmp.src_port, icmp.dst_port, icmp.tcp_flags) == (None, None, None)
    assert (gre.src_port, gre.dst_port) == (None, None)
    assert (fragment.protocol, fragment.src_port, fragment.ip_length) == (17, None, 120)


def test_only_header_metadata_is_kept():
    names = {field.name for field in fields(PacketMeta)}

    assert not names & {"payload", "data", "raw", "load", "content"}


def test_truncated_file_keeps_the_packets_before_the_damage(tmp_path, pcap_file):
    damaged = tmp_path / "damaged.pcap"
    damaged.write_bytes(pcap_file.read_bytes()[:1000])

    packets, stats = read_all(damaged)

    assert 0 < stats.packets < 24
    assert len(packets) == stats.ip_packets


def test_max_packets_limits_reading(pcap_file):
    stats = ReadStats()

    list(read_packets(pcap_file, stats, max_packets=5))

    assert stats.packets == 5


@pytest.mark.parametrize("content", [b"", b"this is not a capture file at all"])
def test_non_capture_files_are_rejected(tmp_path, content):
    path = tmp_path / "notes.pcap"
    path.write_bytes(content)

    with pytest.raises(CaptureFileError):
        list(read_packets(path, ReadStats()))


def test_missing_file_is_rejected(tmp_path):
    with pytest.raises(CaptureFileError, match="does not exist"):
        list(read_packets(tmp_path / "missing.pcap", ReadStats()))


def test_fixtures_are_reproducible(tmp_path):
    for written in write_fixtures(tmp_path):
        assert written.read_bytes() == (FIXTURES / written.name).read_bytes()
