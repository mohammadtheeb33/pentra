"""Freeze the detection design before any unseen family or dataset is run (annex C).

``python -m ml.evaluation.acceptance.design_freeze [--out manifest.json]`` prints, and
optionally writes, the SHA-256 of each part of the design the zero-day protocol freezes
(pre-registration §5): the feature definitions of set 4.0, the models' hyperparameters,
the fusion weights and ``weighted-mean-v6`` policy, the danger rules, the joint calibration
procedure, and the known-threat rules. Defaults come from the code and the central
settings without any environment (``.env`` is not read), so the manifest describes the
design, not one deployment. A later change of any part changes its fingerprint and
invalidates the zero-day results measured with the earlier one.
"""

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ml.training.fusion_calibration import DEFAULT_GRID
from packages.autoencoder.metadata import AEParameters
from packages.config import (
    DetectionLifecycleSettings,
    Environment,
    FusionSettings,
    KnownThreatSettings,
)
from packages.detection.model import ForestParameters
from packages.features import feature_catalog
from packages.fusion.network import OperatingPoint
from packages.fusion.policy import FusionPolicy
from packages.supervised import SupervisedParameters


def _sha(value: Any) -> str:  # noqa: ANN401 - any JSON value
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode()).hexdigest()


def parts() -> dict[str, Any]:
    """Each frozen part of the design, as JSON values."""
    fusion = FusionSettings.model_validate(
        {"app_env": Environment.TEST, "fusion_algorithm": "weighted-mean-v6"}
    )
    policy = FusionPolicy.from_settings(fusion)
    lifecycle = DetectionLifecycleSettings.model_validate({"app_env": Environment.TEST})
    known = KnownThreatSettings.model_validate({"app_env": Environment.TEST})
    return {
        "features_4_0": [spec.model_dump(mode="json") for spec in feature_catalog("4.0")],
        "isolation_forest": ForestParameters().model_dump(mode="json"),
        "autoencoder": AEParameters().model_dump(mode="json"),
        "known_threat_model": SupervisedParameters().model_dump(mode="json"),
        "fusion_policy_v6": {"version": policy.version, "policy": policy.model_dump(mode="json")},
        "fusion_weights": dict(policy.weights),
        "danger_rules": [rule.model_dump(mode="json") for rule in fusion.fusion_danger_rules],
        "calibration": {
            "grid": list(DEFAULT_GRID),
            "pick": "most_sensitive",
            "operating_point": OperatingPoint(scale=0.0).model_dump(mode="json")
            | {"scale": "chosen per network"},
            "vector_margin": lifecycle.detection_calibration_vector_margin,
            "gates": {
                level: (
                    getattr(lifecycle, f"detection_gate_{level}_days"),
                    getattr(lifecycle, f"detection_gate_{level}_max_incidents"),
                )
                for level in ("medium", "high", "critical")
            },
        },
        "known_threat_rules": known.model_dump(mode="json", exclude={"app_env"}),
    }


def manifest() -> dict[str, Any]:
    """The fingerprint of every part and of the whole design."""
    values = parts()
    prints = {name: _sha(value) for name, value in values.items()}
    return {
        "parts": prints,
        "design_sha256": _sha(prints),
        "fusion_version": values["fusion_policy_v6"]["version"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Print the manifest; ``--out`` also writes it (never over an existing file)."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    document = manifest()
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as output:
            output.write(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
