"""Corroboration and accumulated risk (Step 2.21-d), on hand-computed examples."""

import math
from datetime import UTC, datetime, timedelta

import pytest

from packages.fusion.corroboration import CorroborationPolicy, Window, corroborated, decide, risk

T0 = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
POLICY = CorroborationPolicy(k=3, n=5, half_life=timedelta(hours=6), class_cap=2.0)


def _w(minute: int, **levels: str) -> Window:
    return Window(T0 + timedelta(minutes=minute), dict(levels))  # type: ignore[arg-type]


def test_a_single_odd_window_is_watched_not_alerted() -> None:
    decision = decide(_w(0, anomaly_other="medium"), "medium", [], POLICY)
    assert (decision.level, decision.reasons) == ("low", ("UNCORROBORATED",))
    assert decision.window_level == "medium"


def test_two_classes_in_one_window_corroborate_each_other() -> None:
    assert corroborated(
        _w(0, scan_sweep="medium", anomaly_other="medium"), [], POLICY, validated_high=False
    )


def test_the_same_class_in_three_of_five_windows_corroborates() -> None:
    previous = [_w(1, scan_sweep="medium"), _w(2), _w(3, scan_sweep="high")]
    assert corroborated(_w(4, scan_sweep="medium"), previous, POLICY, validated_high=False)
    assert not corroborated(_w(4, scan_sweep="medium"), previous[:1], POLICY, validated_high=False)


def test_windows_older_than_n_do_not_count() -> None:
    previous = [_w(0, scan_sweep="medium"), _w(1, scan_sweep="medium"), _w(2), _w(3), _w(4), _w(5)]
    assert not corroborated(_w(6, scan_sweep="medium"), previous, POLICY, validated_high=False)


def test_a_validated_rule_is_never_held_back() -> None:
    decision = decide(_w(0, scan_sweep="critical"), "critical", [], POLICY, validated_critical=True)
    assert (decision.level, decision.reasons) == ("critical", ())
    assert decide(_w(0, scan_sweep="high"), "high", [], POLICY, validated_high=True).level == "high"


def test_risk_decays_by_half_life_and_is_capped_per_class() -> None:
    windows = [Window(T0 - timedelta(hours=6), {"beaconing": "low"}, {"beaconing": 1.0})]
    assert risk(T0, windows, POLICY) == pytest.approx(0.5)
    steady = [Window(T0 - timedelta(minutes=m), {"anomaly_other": "low"}) for m in range(60)]
    assert risk(T0, steady, POLICY) <= POLICY.class_cap  # 60 weak windows, capped at 2
    stale = [Window(T0 - timedelta(days=1, minutes=1), {"beaconing": "high"})]
    assert risk(T0, stale, POLICY) == 0.0


def test_quiet_evidence_of_several_classes_builds_an_incident() -> None:
    """Beaconing, a rare destination and DNS volume, each weak, over six hours."""
    classes = ("beaconing", "rare_destination", "dns_volume")
    windows = [
        Window(T0 - timedelta(hours=h), dict.fromkeys(classes, "low")) for h in (5, 4, 3, 2, 1)
    ]
    current = Window(T0, dict.fromkeys(classes, "low"))
    decision = decide(current, "low", windows, POLICY)
    # Each class reaches its cap of 2 in its two newest windows (now and an hour ago).
    expected = 3 * (1.0 + math.pow(2.0, -1 / 6))
    assert decision.risk == pytest.approx(expected, abs=1e-6)
    assert POLICY.risk_medium < decision.risk < POLICY.risk_high
    assert (decision.level, decision.reasons) == ("medium", ("RISK_ACCUMULATED",))


def test_policy_bounds_are_checked() -> None:
    with pytest.raises(ValueError, match="k <= n"):
        CorroborationPolicy(k=6, n=5)
    with pytest.raises(ValueError, match="risk thresholds"):
        CorroborationPolicy(risk_medium=5.0, risk_high=4.0)


def test_risk_counts_only_evidence_since_the_latest_alert() -> None:
    """Evidence that already alerted belongs to its incident: it never raises later windows."""
    before = [
        Window(T0 - timedelta(hours=3), {"scan_sweep": "critical"}, {"scan_sweep": 1.0}, True),
        Window(T0 - timedelta(hours=2), {"anomaly": "low"}, {"anomaly": 0.5}),
    ]
    assert risk(T0, before, POLICY) == pytest.approx(0.5 * math.pow(2.0, -2 / 6))
    quiet = decide(_w(0), "none", before, POLICY)
    assert (quiet.level, quiet.reasons) == ("none", ())
