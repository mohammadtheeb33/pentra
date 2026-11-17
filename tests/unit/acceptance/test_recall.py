"""Zero-day proxy recall: counts, clustered intervals and the sample floor (pre-registration §5)."""

from ml.evaluation.acceptance.recall import Instance, design_effect, summarize, wilson


def test_wilson_matches_a_known_interval() -> None:
    low, high = wilson(90, 100)
    assert round(low, 3) == 0.826
    assert round(high, 3) == 0.945


def test_correlated_runs_widen_the_interval() -> None:
    independent = [Instance("beacon", str(index), index % 10 != 0) for index in range(300)]
    clustered = [Instance("beacon", str(index // 30), (index // 30) != 0) for index in range(300)]
    assert design_effect(independent) == 1.0
    assert design_effect(clustered) > 1.0
    wide = summarize(clustered)["overall"]["interval"]
    narrow = summarize(independent)["overall"]["interval"]
    assert wide[1] - wide[0] > narrow[1] - narrow[0]


def test_too_few_incidents_never_meet_the_target() -> None:
    few = [Instance("dns_tunnel", str(index), True) for index in range(20)]
    result = summarize(few)
    assert result["families"]["dns_tunnel"]["sufficient_sample"] is False
    assert result["met"] is False
    assert "do not prove" in result["statement"]


def test_enough_detections_meet_the_target() -> None:
    families = ["beacon", "dns_tunnel", "lateral", "spray", "slow_dos", "staging"]
    instances = [
        Instance(family, f"{family}-{index}", index % 25 != 0)
        for family in families
        for index in range(60)
    ]
    result = summarize(instances)
    assert result["overall"]["total"] == 360
    assert result["met"]
