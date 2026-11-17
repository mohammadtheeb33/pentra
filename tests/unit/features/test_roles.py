"""Roles of a network's address ranges (Step 2.21-a, packages/features/roles.py)."""

import pytest

from packages.control.contracts import NETWORK_JOBS, PARAMS, RangeRolesParams, parse_params
from packages.features.roles import ROLES, RoleError, RoleMap, scope_fingerprint

CIDRS = ["10.20.0.0/16", "192.0.2.0/24"]


def _map(*pairs: tuple[str, str]) -> RoleMap:
    return RoleMap.of(CIDRS, [{"cidr": cidr, "role": role} for cidr, role in pairs])


def test_the_most_specific_assigned_range_gives_the_role() -> None:
    roles = _map(("10.20.0.0/16", "staff"), ("10.20.5.0/24", "lab"), ("10.20.5.128/25", "servers"))
    assert roles.role_of("ip:10.20.9.9") == "staff"
    assert roles.role_of("ip:10.20.5.7") == "lab"
    assert roles.role_of("ip:10.20.5.200") == "servers"
    assert roles.role_of("ip:192.0.2.10") is None  # inside the network, no role: its models
    assert roles.role_of("sensor-1") is None  # not an entity
    assert roles.roles == ("servers", "lab", "staff")  # in ROLES order


@pytest.mark.parametrize(
    ("assignment", "message"),
    [
        ({"cidr": "10.30.0.0/24", "role": "lab"}, "inside the network"),
        ({"cidr": "10.20.0.1/24", "role": "lab"}, "without host bits"),
        ({"cidr": "10.20.0.0/24", "role": "students"}, "role must be one of"),
        ({"cidr": 42, "role": "lab"}, "CIDR string"),
    ],
)
def test_assignments_are_validated_against_the_networks_ranges(
    assignment: dict[str, object], message: str
) -> None:
    with pytest.raises(RoleError, match=message):
        RoleMap.of(CIDRS, [assignment])


def test_a_range_has_one_role() -> None:
    with pytest.raises(RoleError, match="one role"):
        _map(("10.20.1.0/24", "lab"), ("10.20.1.0/24", "wifi"))


def test_the_fingerprint_ignores_order_and_changes_with_any_role_or_range() -> None:
    first = _map(("10.20.1.0/24", "lab"), ("10.20.2.0/24", "wifi"))
    second = _map(("10.20.2.0/24", "wifi"), ("10.20.1.0/24", "lab"))
    assert first.fingerprint == second.fingerprint
    assert first.fingerprint == scope_fingerprint(list(reversed(CIDRS)), second.as_json())
    assert _map(("10.20.1.0/24", "staff"), ("10.20.2.0/24", "wifi")).fingerprint != (
        first.fingerprint
    )
    assert scope_fingerprint(CIDRS[:1], first.as_json()) != first.fingerprint
    assert scope_fingerprint(CIDRS, []) != first.fingerprint


def test_the_range_roles_job_is_a_network_job_with_known_roles() -> None:
    assert PARAMS["set_range_roles"] is RangeRolesParams
    assert "set_range_roles" in NETWORK_JOBS  # an administrator of the workspace
    parsed = parse_params(
        "set_range_roles",
        {
            "network_id": "6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d",
            "ranges": [{"cidr": "10.20.1.0/24", "role": role} for role in ROLES],
        },
    )
    assert isinstance(parsed, RangeRolesParams)
    with pytest.raises(ValueError, match="role"):
        parse_params(
            "set_range_roles",
            {
                "network_id": "6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d",
                "ranges": [{"cidr": "10.20.1.0/24", "role": "students"}],
            },
        )


def test_network_training_accepts_feature_set_5() -> None:
    parsed = parse_params(
        "train_network_detectors",
        {
            "network_id": "6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d",
            "model_version": "w1",
            "normal_hosts": ["ip:10.20.1.5"],
            "feature_set": "5.0",
        },
    )
    assert getattr(parsed, "feature_set", None) == "5.0"
    with pytest.raises(ValueError, match="feature set"):  # the known-threat layer: 1.0-4.0
        parse_params(
            "train_known_threat",
            {
                "network_id": "6a1f2c3d-4e5b-4a69-8c7d-0e1f2a3b4c5d",
                "model_version": "k1",
                "since": "2026-11-01T00:00:00Z",
                "until": "2026-11-08T00:00:00Z",
                "feature_set": "5.0",
            },
        )
