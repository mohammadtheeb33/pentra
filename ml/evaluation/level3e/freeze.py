"""Freeze annex H: the entity path's design and code, by SHA-256 (Step 2.23).

``python -m ml.evaluation.level3e.freeze --out <manifest.json>`` writes, never over an
existing file, the fingerprint of each part the independent runs depend on:

* the design, from the code and the central settings without any environment (``.env``
  is not read): feature set 5.0 with its contract constants, the window danger rules,
  the ``weighted-mean-v7`` window policy (corroboration and risk included), the seasonal
  detector, the models' hyperparameters, the calibration grid and budgets;
* every source file of the path (:data:`CODE`).

:func:`verify` compares a manifest with the current tree; an independent dataset is run
only when nothing differs (``ml.evaluation.level3e.__main__``).
"""

import argparse
import dataclasses
import hashlib
import json
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from ml.evaluation.level3e.pipeline import settings
from ml.evaluation.level3e.protocol import Protocol
from ml.training.fusion_calibration import DEFAULT_GRID
from packages.autoencoder.metadata import AEParameters
from packages.detection.model import ForestParameters
from packages.features.windows import FEATURE_CATALOG_V5
from packages.fusion.policy import FusionPolicy

ROOT: Final = Path(__file__).resolve().parents[3]
CODE: Final = (
    "ml/evaluation/level3e/__init__.py",
    "ml/evaluation/level3e/__main__.py",
    "ml/evaluation/level3e/freeze.py",
    "ml/evaluation/level3e/pipeline.py",
    "ml/evaluation/level3e/protocol.py",
    "ml/evaluation/level3/flows.py",
    "ml/evaluation/level3/pipeline.py",
    "ml/evaluation/detection/windows_v5.py",
    "ml/training/fusion_calibration.py",
    "packages/features/windows.py",
    "packages/features/window_state.py",
    "packages/features/entity.py",
    "packages/fusion/corroboration.py",
    "packages/fusion/danger.py",
    "packages/fusion/engine.py",
    "packages/fusion/network.py",
    "packages/fusion/incidents.py",
    "packages/statistical/seasonal.py",
    "apps/detector/fusion.py",
)
"""The path's own code and the system code its numbers depend on most directly."""


def _sha(value: Any) -> str:  # noqa: ANN401 - any JSON value
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode()).hexdigest()


def file_sha(path: str) -> str:
    """SHA-256 of a source file, line endings normalized (a checkout may convert them)."""
    data = (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def parts() -> dict[str, Any]:
    """Each frozen part of the entity path's design, as JSON values."""
    fusion, lifecycle, seasonal = settings()
    policy = FusionPolicy.from_settings(fusion)
    return {
        "features_5_0": [spec.model_dump(mode="json") for spec in FEATURE_CATALOG_V5],
        "isolation_forest": ForestParameters().model_dump(mode="json"),
        "autoencoder": AEParameters().model_dump(mode="json"),
        "fusion_policy_v7_windows": {
            "version": policy.version,
            "policy": policy.model_dump(mode="json"),
        },
        "window_danger_rules": [
            rule.model_dump(mode="json") for rule in fusion.fusion_window_danger_rules
        ],
        "seasonal": seasonal.model_dump(mode="json", exclude={"app_env"}),
        "calibration": {
            "grid": list(DEFAULT_GRID),
            "pick": "most_sensitive",
            "vector_margin": lifecycle.detection_calibration_vector_margin,
            "max_incomplete_share": lifecycle.detection_calibration_max_incomplete_share,
            "gates": {
                level: (
                    getattr(lifecycle, f"detection_gate_{level}_days"),
                    getattr(lifecycle, f"detection_gate_{level}_max_incidents"),
                )
                for level in ("medium", "high", "critical")
            },
        },
        "protocol": dataclasses.asdict(Protocol()),
    }


def manifest() -> dict[str, Any]:
    """The fingerprint of every design part, of the whole design and of every file."""
    values = parts()
    prints = {name: _sha(value) for name, value in values.items()}
    return {
        "annex": "H (docs/PHASE2_DEV_PREREGISTRATION.md)",
        "parts": prints,
        "design_sha256": _sha(prints),
        "fusion_version": values["fusion_policy_v7_windows"]["version"],
        "code": {path: file_sha(path) for path in CODE},
    }


def verify(document: dict[str, Any]) -> list[str]:
    """What differs between a frozen manifest and the current tree (empty: nothing)."""
    current = manifest()
    found = [
        f"design part {name}"
        for name, value in current["parts"].items()
        if document.get("parts", {}).get(name) != value
    ]
    found += [
        f"file {path}"
        for path, value in current["code"].items()
        if document.get("code", {}).get(path) != value
    ]
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Print the manifest; ``--out`` also writes it (never over an existing file)."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    document = manifest() | {"frozen_at": datetime.now(UTC).isoformat()}
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("x", encoding="utf-8") as output:
            output.write(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
