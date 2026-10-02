"""The response engine worker's lifecycle: configuration audit, cycles, health and metrics.

The worker records the configuration in force (``config.loaded``, or ``config.changed``
when it differs from the last one), then runs :meth:`ResponseEngine.run_once` every
``RESPONSE_ENGINE_POLL_INTERVAL_SECONDS``. A database outage is retried with backoff;
after ``RESPONSE_ENGINE_MAX_TRANSIENT_ATTEMPTS`` consecutive failures the worker stops
(its supervisor restarts it). Nothing is lost: every cycle starts from what is committed,
and reconciliation completes whatever an outage interrupted.

The lab controller exists only with ``RESPONSE_LAB_MODE=true``; without it no high-impact
action can pass the safety gate.
"""

import asyncio
import contextlib
import json
import logging
from typing import Self

from apps.response_engine.engine import EngineConfig, ResponseEngine, record_configuration
from apps.response_engine.lab import LabController, SimulatedLabController
from apps.response_engine.metrics import ResponseMetrics
from apps.response_engine.notifications import LogNotificationProvider, NotificationProvider
from apps.response_engine.settings import ResponseEngineServiceSettings
from packages.database import Database
from packages.database.errors import is_transient_database_error
from packages.observability.health_server import HealthServer, HttpResult
from packages.observability.metrics import METRICS_CONTENT_TYPE, render

logger = logging.getLogger("adis.response_engine")

_MAX_BACKOFF_SECONDS = 30.0


def default_lab(settings: ResponseEngineServiceSettings) -> LabController | None:
    """The simulated lab controller, only in lab mode, knowing only the allowlisted targets."""
    if not settings.response_lab_mode:
        return None
    return SimulatedLabController(
        settings.lab_targets(), state_path=settings.response_lab_state_path
    )


class ResponseService:
    """Own one response engine; restart to change its configuration."""

    def __init__(
        self,
        *,
        settings: ResponseEngineServiceSettings,
        database: Database,
        engine: ResponseEngine,
    ) -> None:
        self._settings = settings
        self._database = database
        self._engine = engine
        self._running = False
        self._ready = False
        routes = {"/health": self._health, "/ready": self._readiness}
        if settings.prometheus_enabled:
            routes["/metrics"] = self._metrics_page
        self.health = (
            HealthServer(
                host=settings.response_engine_health_host,
                port=settings.response_engine_health_port,
                routes=routes,
            )
            if settings.response_engine_health_port
            else None
        )

    @classmethod
    def from_settings(
        cls,
        settings: ResponseEngineServiceSettings,
        database: Database,
        *,
        lab: LabController | None = None,
        notifier: NotificationProvider | None = None,
        metrics: ResponseMetrics | None = None,
    ) -> Self:
        """Wire the engine from the settings (the simulated lab only in lab mode)."""
        engine = ResponseEngine(
            database,
            EngineConfig.from_settings(settings),
            lab=lab if lab is not None else default_lab(settings),
            notifier=notifier or LogNotificationProvider(),
            metrics=metrics,
            adapter_timeout_seconds=settings.response_adapter_timeout_seconds,
        )
        return cls(settings=settings, database=database, engine=engine)

    @property
    def engine(self) -> ResponseEngine:
        """The engine this service runs."""
        return self._engine

    async def run(self, stop: asyncio.Event) -> None:
        """Run cycles until ``stop`` is set or the database stays unavailable too long."""
        if self._running:
            raise RuntimeError("the response engine is already running")
        self._running = True
        try:
            if stop.is_set():
                return
            if self.health is not None:
                await self.health.start()
            config = self._engine.config
            logger.info(
                "response engine starting",
                extra={
                    "action": "response_engine_started",
                    "dry_run": config.dry_run,
                    "lab_mode": config.lab_mode,
                    "config_version": config.config_version,
                },
            )
            failures = 0
            recorded = False
            while not stop.is_set():
                try:
                    if not recorded:
                        changed = await record_configuration(self._database, self._settings)
                        recorded = True
                        if changed:
                            logger.warning(
                                "response engine configuration changed since the last start",
                                extra={"action": "response_config_changed"},
                            )
                    summary = await self._engine.run_once()
                except Exception as error:
                    if not (
                        is_transient_database_error(error)
                        or isinstance(error, OSError | TimeoutError)
                    ):
                        raise
                    failures += 1
                    self._ready = False
                    self._engine.metrics.transient.labels("database").inc()
                    logger.warning(
                        "response engine cycle failed on a transient error",
                        extra={
                            "action": "response_cycle_retry",
                            "error_type": type(error).__name__,
                            "attempt": failures,
                        },
                    )
                    if failures >= self._settings.response_engine_max_transient_attempts:
                        raise
                    delay = min(_MAX_BACKOFF_SECONDS, 0.5 * 2 ** min(failures, 10))
                else:
                    failures = 0
                    self._ready = True
                    if summary.did_work:
                        logger.info(
                            "response engine cycle",
                            extra={
                                "action": "response_cycle",
                                # Not "created": a LogRecord attribute, which logging
                                # refuses as an extra key (KeyError) whenever INFO is on.
                                "responses_created": summary.created,
                                "succeeded": summary.succeeded,
                                "simulated": summary.simulated,
                                "awaiting_approval": summary.awaiting_approval,
                                "cancelled": summary.cancelled,
                                "failed": summary.failed,
                                "rolled_back": summary.rolled_back,
                                "reconciled": summary.reconciled,
                            },
                        )
                    delay = self._settings.response_engine_poll_interval_seconds
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), timeout=delay)
        finally:
            self._ready = False
            if self.health is not None:
                await self.health.stop()
            self._running = False
            logger.info("response engine stopped", extra={"action": "response_engine_stopped"})

    async def _health(self) -> HttpResult:
        return HttpResult(200, b'{"status":"ok"}')

    async def _readiness(self) -> HttpResult:
        database = await self._database.health_check()
        ready = self._ready and database.healthy
        config = self._engine.config
        return HttpResult(
            200 if ready else 503,
            json.dumps(
                {
                    "status": "ready" if ready else "not_ready",
                    "database": database.healthy,
                    "dry_run": config.dry_run,
                    "lab_mode": config.lab_mode,
                    "config_version": config.config_version,
                }
            ).encode(),
        )

    async def _metrics_page(self) -> HttpResult:
        return HttpResult(200, render(self._engine.metrics.registry), METRICS_CONTENT_TYPE)
