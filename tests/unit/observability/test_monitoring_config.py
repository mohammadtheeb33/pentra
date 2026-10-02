"""Provisioned monitoring refers to metrics the workers really export, on scraped ports."""

import json
import re
from pathlib import Path
from typing import Final

from prometheus_client import CollectorRegistry

from apps.api.metrics import ApiMetrics
from apps.detector.fusion_metrics import FusionMetrics
from apps.feature_generator.metrics import FeatureGeneratorMetrics
from apps.immune_engine.metrics import ImmuneMetrics
from apps.normalizer.metrics import NormalizerMetrics
from apps.response_engine.metrics import ResponseMetrics
from packages.config import (
    FeatureGeneratorSettings,
    FusionSettings,
    ImmuneSettings,
    NormalizerSettings,
    ResponseEngineSettings,
)

ROOT: Final = Path(__file__).resolve().parents[3]
DASHBOARD: Final = ROOT / "infrastructure/grafana/provisioning/dashboards/json/adis-pipeline.json"
PROMETHEUS: Final = ROOT / "infrastructure/prometheus/prometheus.yml"
_SUFFIXES: Final = {
    "counter": ("_total", "_created"),
    "histogram": ("_bucket", "_sum", "_count", "_created"),
    "gauge": ("",),
}


def _exported(registry: CollectorRegistry) -> set[str]:
    return {
        family.name + suffix
        for family in registry.collect()
        for suffix in _SUFFIXES.get(family.type, ("",))
    }


def _dashboard_metrics() -> set[str]:
    dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    expressions = [
        target["expr"] for panel in dashboard["panels"] for target in panel.get("targets", [])
    ]
    return {name for expr in expressions for name in re.findall(r"\badis_[a-z0-9_]+", expr)}


def test_every_dashboard_query_uses_an_exported_metric() -> None:
    api = CollectorRegistry()
    ApiMetrics(api)
    normalizer = CollectorRegistry()
    NormalizerMetrics(normalizer)
    exported = (
        _exported(api)
        | _exported(normalizer)
        | _exported(FeatureGeneratorMetrics().registry)
        | _exported(FusionMetrics().registry)
        | _exported(ImmuneMetrics().registry)
        | _exported(ResponseMetrics().registry)
    )

    assert _dashboard_metrics() - exported == set()


def test_dashboard_panels_have_unique_ids() -> None:
    panels = json.loads(DASHBOARD.read_text(encoding="utf-8"))["panels"]
    assert len({panel["id"] for panel in panels}) == len(panels)


def test_every_phase_worker_is_scraped_on_its_default_port() -> None:
    config = PROMETHEUS.read_text(encoding="utf-8")
    ports = {
        "normalizer": NormalizerSettings.model_fields["normalizer_health_port"].default,
        "feature-generator": FeatureGeneratorSettings.model_fields[
            "feature_generator_health_port"
        ].default,
        "fusion": FusionSettings.model_fields["fusion_health_port"].default,
        "immune-engine": ImmuneSettings.model_fields["immune_health_port"].default,
        "response-engine": ResponseEngineSettings.model_fields[
            "response_engine_health_port"
        ].default,
    }
    for service, port in ports.items():
        assert f'"{service}:{port}"' in config


def test_the_response_engine_has_dashboard_panels() -> None:
    """Phase 4 is monitored like the other workers (ADIS-P4-008)."""
    assert {
        "adis_response_dry_run",
        "adis_response_lab_mode",
        "adis_response_status",
        "adis_response_gate_denials_total",
    } <= _dashboard_metrics()
