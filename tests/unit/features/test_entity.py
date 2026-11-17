"""Orientation, projection and provenance of the entity scope (Step 2.19), pure functions."""

from ipaddress import ip_address
from typing import Any

import pytest

from packages.events.canonical import NetworkFlowEvent
from packages.features.entity import (
    EntityScope,
    entities,
    entity_address,
    entity_id,
    is_reply,
    orient,
    same_source,
    view,
)
from tests.unit.features.timeline import flow, icmp_flow

SCOPE = EntityScope.of(["10.20.0.0/16", "2001:db8::/48"])
UNI = {"metadata": {"direction_model": "unidirectional"}}


def _flow(src: str, sport: int, dst: str, dport: int, **extra: Any) -> NetworkFlowEvent:  # noqa: ANN401
    return flow(src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, **extra)


def test_entity_ids_round_trip_and_ignore_other_hosts() -> None:
    assert entity_id(ip_address("10.20.3.17")) == "ip:10.20.3.17"
    assert entity_address("ip:2001:db8::1") == ip_address("2001:db8::1")
    assert entity_address("web-1") is None
    assert entity_address("ip:not-an-address") is None


@pytest.mark.parametrize(
    ("sport", "dport", "reply"),
    [
        (51_514, 443, False),  # client to a well-known service: a request
        (443, 51_514, True),  # the service answering
        (8_080, 51_514, True),  # both high: the lower port is the service
        (51_514, 8_080, False),
        (53, 53, False),  # equal ports: the source initiates
    ],
)
def test_unidirectional_records_are_requests_or_replies(
    sport: int, dport: int, reply: bool
) -> None:
    assert is_reply(_flow("10.20.0.5", sport, "8.8.8.8", dport, **UNI)) is reply


def test_bidirectional_records_name_their_initiator() -> None:
    assert is_reply(_flow("10.20.0.5", 443, "8.8.8.8", 51_514)) is False  # no direction model


def test_icmp_replies_are_recognised_by_type() -> None:
    echo = icmp_flow(
        src_ip="8.8.8.8", dst_ip="10.20.0.5", metadata={**UNI["metadata"], "icmp_type": 0}
    )
    request = icmp_flow(
        src_ip="10.20.0.5", dst_ip="8.8.8.8", metadata={**UNI["metadata"], "icmp_type": 8}
    )
    assert (is_reply(echo), is_reply(request)) == (True, False)


def test_a_reply_is_turned_into_its_initiators_view() -> None:
    reply = _flow("8.8.8.8", 443, "10.20.0.5", 51_514, bytes_sent=9_000, bytes_received=None, **UNI)
    oriented = orient(reply)
    assert oriented.reply
    swapped = oriented.event
    assert (str(swapped.src_ip), swapped.src_port, str(swapped.dst_ip), swapped.dst_port) == (
        "10.20.0.5",
        51_514,
        "8.8.8.8",
        443,
    )
    assert (swapped.bytes_sent, swapped.bytes_received) == (0, 9_000)
    assert swapped.event_id == reply.event_id


def test_entities_are_the_internal_endpoints_initiator_first() -> None:
    outbound = _flow("10.20.0.5", 51_514, "8.8.8.8", 443)
    inbound = _flow("203.0.113.9", 40_000, "10.20.0.7", 22)
    internal = _flow("10.20.0.5", 51_514, "10.20.0.7", 445)
    outside = _flow("192.168.1.2", 51_514, "8.8.8.8", 443)  # private, yet not this network's
    assert entities(outbound, SCOPE) == ("ip:10.20.0.5",)
    assert entities(inbound, SCOPE) == ("ip:10.20.0.7",)
    assert entities(internal, SCOPE) == ("ip:10.20.0.5", "ip:10.20.0.7")
    assert entities(outside, SCOPE) == ()


def test_a_view_changes_only_the_host() -> None:
    event = flow(
        src_ip="10.20.0.5", src_port=51_514, dst_ip="8.8.8.8", dst_port=443, host="campus-core"
    )
    seen = view(event, "ip:10.20.0.5")
    assert seen.host_id == "ip:10.20.0.5"
    assert seen.model_dump(exclude={"host_id"}) == event.model_dump(exclude={"host_id"})


def test_provenance_accepts_the_host_or_an_entity_at_an_endpoint() -> None:
    assert same_source("campus-core", "campus-core", None, None)
    assert same_source("ip:10.20.0.5", "campus-core", "10.20.0.5", "8.8.8.8")
    assert same_source("ip:10.20.0.7", "campus-core", "203.0.113.9", "10.20.0.7")
    assert not same_source("ip:10.20.0.9", "campus-core", "10.20.0.5", "8.8.8.8")
    assert not same_source("web-2", "web-1", "10.20.0.5", "8.8.8.8")
