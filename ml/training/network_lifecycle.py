"""Run one detection lifecycle job of the control plane (Step 2.12).

``python -m ml.training.network_lifecycle --job job.json --report report.json``

``job.json`` holds the stored job: ``kind``, ``params``, ``actor`` and ``reason``. The
parameters are validated again here (nothing read back is trusted). Runs in the fusion
image, like every training and registry command, so artifacts match the runtime and the
same fusion settings are read. The report is written in every case: on a refusal it holds
the reason and whatever was measured (for example the exclusion report of a training
data set that does not represent the network).
"""

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from ml.datasets.features import DatabaseFeatureSource
from ml.training.known_threat import KnownThreatRefusedError, train_known_threat
from ml.training.network_calibration import CalibrationRefusedError, calibrate_network_fusion
from ml.training.network_detectors import NotRepresentativeError, train_network_detectors
from ml.training.novelty_baseline import check
from ml.training.role_detectors import train_window_detectors
from packages.config import (
    ConfigurationError,
    DetectionLifecycleSettings,
    FeatureGeneratorSettings,
    FusionSettings,
    KnownThreatSettings,
    load_settings,
)
from packages.control.contracts import (
    BundleActivationParams,
    DetectionGateParams,
    DetectionModeParams,
    DetectionMonitorParams,
    DetectionTestParams,
    KnownTrainParams,
    NetworkCalibrateParams,
    NetworkTrainParams,
    parse_params,
)
from packages.database import Database
from packages.database.repositories.network_scope import NetworkScope
from packages.detection_lifecycle.clean import safety_rules, window_safety_rules
from packages.detection_lifecycle.service import DetectionLifecycle, LifecycleConfig, LifecycleError
from packages.detection_lifecycle.split import InsufficientDataError
from packages.features.windows import FEATURE_SET_V5
from packages.fusion.calibration import CalibrationInfeasibleError
from packages.fusion.novelty import NoveltyBaseline
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.model_registry.bundles import DetectorBundles
from packages.model_registry.domain import AuditContext
from packages.model_registry.errors import RegistryError
from packages.model_registry.service import ModelRegistry
from packages.observability import configure_logging

logger = logging.getLogger("adis.training.lifecycle")
REFUSALS = (
    LifecycleError,
    CalibrationRefusedError,
    CalibrationInfeasibleError,
    InsufficientDataError,
    NotRepresentativeError,
    KnownThreatRefusedError,
    RegistryError,
    ValidationError,
    ValueError,
)


class LifecycleJobSettings(
    RegistrySettings,
    FusionSettings,
    DetectionLifecycleSettings,
    KnownThreatSettings,
    FeatureGeneratorSettings,
):
    """The registry, fusion, the lifecycle, the known-threat layer and the generator.

    The generator's allowed lateness gives stored entity windows their ``known_at``.
    """


async def _drift(
    database: Database,
    registry: ModelRegistry,
    bundles: DetectorBundles,
    network: UUID,
    now: datetime,
) -> dict[str, Any] | None:
    bundle = await bundles.active(network)
    if bundle is None or "novelty_baseline" not in bundle.members:
        return None
    keys = await bundles.member_keys(bundle)
    resolved = await registry.resolve_artifact(keys["novelty_baseline"])
    baseline = NoveltyBaseline.model_validate_json(resolved.data)
    today = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    source = DatabaseFeatureSource(
        database, max_vectors=2_000_000, network=NetworkScope(network), complete_only=True
    )
    try:
        return await check(source, baseline, since=today - timedelta(days=1), until=today)
    except ValueError as error:  # no vectors yesterday: reported, not fatal
        return {"error": str(error)}


async def run_job(
    database: Database,
    registry: ModelRegistry,
    settings: LifecycleJobSettings,
    *,
    kind: str,
    params: dict[str, Any],
    audit: AuditContext,
    now: datetime,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute one lifecycle job and return its report."""
    parsed = parse_params(kind, params)
    bundles = DetectorBundles(database, registry)
    lifecycle = DetectionLifecycle(
        database, bundles, LifecycleConfig.from_settings(settings, settings)
    )
    match parsed:
        case NetworkTrainParams() if parsed.feature_set == FEATURE_SET_V5:
            return await train_window_detectors(
                database,
                registry,
                params=parsed,
                settings=settings,
                danger=window_safety_rules(settings),
                lateness_seconds=settings.feature_generator_allowed_lateness_seconds,
                audit=audit,
                work_dir=work_dir,
            )
        case NetworkTrainParams():
            return await train_network_detectors(
                database,
                registry,
                params=parsed,
                settings=settings,
                danger=safety_rules(settings),
                audit=audit,
                work_dir=work_dir,
            )
        case KnownTrainParams():
            return await train_known_threat(
                database,
                registry,
                params=parsed,
                known=settings,
                lifecycle=settings,
                danger=safety_rules(settings),
                audit=audit,
            )
        case NetworkCalibrateParams():
            return await calibrate_network_fusion(
                database,
                registry,
                params=parsed,
                settings=settings,
                fusion=settings,
                audit=audit,
                now=now,
            )
        case BundleActivationParams():
            return await lifecycle.activate_bundle(parsed.network_id, parsed.bundle_id, audit=audit)
        case DetectionTestParams():
            return await lifecycle.start_test(parsed.network_id, audit=audit, now=now)
        case DetectionGateParams():
            return await lifecycle.evaluate(parsed.network_id, audit=audit, now=now)
        case DetectionModeParams():
            return await lifecycle.set_mode(parsed.network_id, parsed.mode, audit=audit, now=now)
        case DetectionMonitorParams():
            report = await lifecycle.monitor(parsed.network_id, audit=audit, now=now)
            if report.get("monitored"):
                report["novelty_drift"] = await _drift(
                    database, registry, bundles, parsed.network_id, now
                )
            return report
    raise ValueError(f"{kind} is not a detection lifecycle job")


def _write(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, default=str, allow_nan=False)
        output.write("\n")


async def _main(
    settings: LifecycleJobSettings, job: dict[str, Any], args: argparse.Namespace
) -> int:
    audit = AuditContext(actor=str(job["actor"]), reason=str(job["reason"])[:512])
    async with (
        Database.from_settings(settings, application_name=settings.app_name) as database,
        create_storage(settings) as storage,
    ):
        try:
            report = await run_job(
                database,
                create_registry(database, storage),
                settings,
                kind=str(job["kind"]),
                params=dict(job["params"]),
                audit=audit,
                now=datetime.now(UTC),
                work_dir=args.work_dir,
            )
        except REFUSALS as error:
            partial = getattr(error, "report", None)
            await asyncio.to_thread(
                _write,
                args.report,
                {
                    "ok": False,
                    "error": str(error)[:2_000],
                    "error_type": type(error).__name__,
                    "report": partial,
                },
            )
            logger.warning(
                "lifecycle job refused",
                extra={"action": "lifecycle_job_refused", "error_type": type(error).__name__},
            )
            return 2
    await asyncio.to_thread(_write, args.report, {"ok": True, **report})
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--job", type=Path, required=True, help="the stored job as JSON")
    parser.add_argument("--report", type=Path, required=True, help="new JSON path")
    parser.add_argument("--work-dir", type=Path, help="job files (checkpoints)")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(LifecycleJobSettings)
        configure_logging(settings)
        job = json.loads(args.job.read_text(encoding="utf-8"))
        return asyncio.run(_main(settings, job, args))
    except (ConfigurationError, OSError, SQLAlchemyError, ValueError) as error:
        logger.error(
            "lifecycle job failed",
            extra={"action": "lifecycle_job_failed", "error_type": type(error).__name__},
        )
        return 3


if __name__ == "__main__":
    sys.exit(main())
