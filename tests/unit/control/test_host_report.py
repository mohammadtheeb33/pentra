"""The detected local network is re-validated before the console shows or reuses it."""

from apps.control_worker.host import _local_network

HOME = {
    "interface": "Wi-Fi",
    "description": "Wireless adapter",
    "address": "192.168.8.169",
    "gateway": "192.168.8.1",
    "cidr": "192.168.8.0/24",
}


def test_a_private_network_with_this_host_inside_is_kept() -> None:
    assert _local_network(HOME) == HOME


def test_anything_else_is_dropped() -> None:
    assert _local_network(None) is None
    assert _local_network("192.168.8.0/24") is None
    assert _local_network({**HOME, "cidr": "8.8.8.0/24", "address": "8.8.8.8"}) is None
    assert _local_network({**HOME, "address": "10.0.0.5"}) is None  # not in the subnet
    assert _local_network({**HOME, "cidr": "192.168.8.1/24"}) is None  # host bits set
    assert _local_network({key: value for key, value in HOME.items() if key != "gateway"}) is None


def test_long_names_are_bounded() -> None:
    report = _local_network({**HOME, "interface": "x" * 1000})
    assert report is not None
    assert len(report["interface"]) == 256
