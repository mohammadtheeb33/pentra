"""The browser-test stack (ADIS-P7-003): every service the operator console talks to, for real.

``python -m tests.browser.stack serve`` is Playwright's ``webServer`` (frontend/
playwright.config.ts). It needs ``TEST_DATABASE_URL`` (the disposable database, which it
migrates and empties) and then:

1. generates a viewer and an analyst account (random passwords) and an RSA signing key
   for the loopback Auth fixture (``apps.demo_auth``), under the git-ignored
   ``.verification/browser-e2e``; Playwright reads ``accounts.json`` from there;
2. seeds a lab host's event, anomaly, threat and an authoritative ``rate_limit``
   decision that the response engine turns into a response waiting for approval;
3. starts the Auth fixture (port 46321), the operator API (8011), the response engine
   worker (lab mode for that one host, the simulated lab controller, DRY_RUN off only
   here) and a production build of the console (3100), built from a copy of
   ``frontend/`` so the developer's own ``frontend/.next`` is never touched;
4. blocks until stopped, then stops every process it started.

``python -m tests.browser.stack insert-event`` stores one new security event and prints
its host, for the live-stream journey. Nothing here reaches a hosted service.
"""

import argparse
import asyncio
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from uuid import uuid4

from alembic import command
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from sqlalchemy import text

from apps.demo_auth import issuer
from packages.config import DatabaseSettings
from packages.database import Database
from packages.database.repositories import SecurityEventRepository
from packages.events.canonical import parse_canonical_event
from tests.integration.database.conftest import alembic_config
from tests.integration.response_engine.support import LAB_HOST, lab_workspace, make_decision
from tests.unit.events.canonical.samples import authentication

ROOT: Final = Path(__file__).resolve().parents[2]
STATE: Final = ROOT / ".verification" / "browser-e2e"
AUTH_PORT: Final = 46321
API_PORT: Final = 8011
WEB_PORT: Final = 3100
WEB_ORIGIN: Final = f"http://127.0.0.1:{WEB_PORT}"
_COPY_IGNORED: Final = (
    "node_modules",
    ".next",
    ".env.local",
    "test-results",
    "playwright-report",
    "*.tsbuildinfo",
)


def _database_url() -> str:
    url = os.environ.get("TEST_DATABASE_URL", "").strip()
    if not url:
        raise SystemExit("TEST_DATABASE_URL (the disposable test database) is required")
    return url


def _database() -> Database:
    settings = DatabaseSettings.model_validate(
        {"app_env": "test", "supabase_db_url": _database_url()}
    )
    return Database.from_settings(settings, application_name="adis-browser-tests")


# ------------------------------------------------------------------------- accounts


def _accounts() -> list[dict[str, str]]:
    """Three operators with fresh random passwords; the Auth config holds only hashes.

    The admin exercises the setup journey; no control worker runs in this stack, so it can
    request nothing that executes.
    """
    accounts: list[dict[str, str]] = []
    config_accounts: list[dict[str, str]] = []
    for role in ("viewer", "analyst", "admin"):
        password = secrets.token_urlsafe(18)
        salt = secrets.token_bytes(16)
        subject = str(uuid4())
        email = f"{role}.browser@adis.invalid"
        accounts.append({"role": role, "email": email, "password": password, "subject": subject})
        config_accounts.append(
            {
                "subject": subject,
                "email": email,
                "password_salt": salt.hex(),
                "password_hash": hashlib.pbkdf2_hmac(
                    "sha256", password.encode(), salt, 600_000
                ).hex(),
            }
        )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    auth = STATE / "auth.json"
    auth.write_text(
        json.dumps(
            {
                "accounts": config_accounts,
                "private_key_pem": key.private_bytes(
                    Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
                ).decode(),
                "kid": secrets.token_hex(8),
            }
        ),
        encoding="utf-8",
    )
    auth.chmod(0o600)
    target = STATE / "accounts.json"
    target.write_text(json.dumps({"accounts": accounts, "lab_host": LAB_HOST}), encoding="utf-8")
    target.chmod(0o600)
    return accounts


# ------------------------------------------------------------------------- database


async def _reset_and_seed(subjects: Sequence[str]) -> None:
    """Migrate, empty every ADIS table, then seed the journeys' data.

    The seeded telemetry belongs to no network, so it is lab data: the accounts join the
    lab workspace (as analysts there; their operator role still bounds what they may do).
    """
    await asyncio.to_thread(command.upgrade, alembic_config(), "head")
    database = _database()
    try:
        async with database.transaction() as session:
            await session.execute(text("SET LOCAL adis.audit_retention = 'on'"))
            tables: list[str] = list(
                (
                    await session.execute(
                        text(
                            "SELECT tablename FROM pg_tables WHERE schemaname = 'adis' "
                            "AND tablename <> 'alembic_version'"
                        )
                    )
                ).scalars()
            )
            names = ", ".join(f"adis.{name}" for name in tables)
            await session.execute(text(f"TRUNCATE {names} CASCADE"))
        await make_decision(database, action="rate_limit", host=LAB_HOST)
        await _store_events(database, [f"browser-host-{index}" for index in range(1, 6)])
        await lab_workspace(database, *subjects)
    finally:
        await database.dispose()


async def _store_events(database: Database, hosts: Sequence[str]) -> None:
    now = datetime.now(UTC).isoformat()
    events = [
        parse_canonical_event(authentication(host_id=host, timestamp=now, received_at=now))
        for host in hosts
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)


# ------------------------------------------------------------------------ processes


def _environment(accounts: Sequence[Mapping[str, str]]) -> dict[str, str]:
    operators = {account["subject"]: account["role"] for account in accounts}
    return {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "APP_ENV": "test",
        "SUPABASE_DB_URL": _database_url(),
        "JWT_ISSUER": issuer(AUTH_PORT),
        "JWT_AUDIENCE": "authenticated",
        "ADIS_DEMO_AUTH_CONFIG": str(STATE / "auth.json"),
        "ADIS_DEMO_AUTH_PORT": str(AUTH_PORT),
        "ADIS_DEMO_AUTH_ORIGINS": WEB_ORIGIN,
        "OPERATOR_API_PORT": str(API_PORT),
        "OPERATOR_CORS_ORIGINS": WEB_ORIGIN,
        "RESPONSE_OPERATORS": json.dumps(operators),
        "DRY_RUN": "false",
        "RESPONSE_LAB_MODE": "true",
        "RESPONSE_LAB_TARGETS": LAB_HOST,
        "RESPONSE_LAB_STATE_PATH": str(STATE / "lab-state.json"),
        "RESPONSE_ENABLED_ACTIONS": "monitor,alert,rate_limit,block",
        "RESPONSE_AUTOMATIC_ACTIONS": "monitor,alert",
        "RESPONSE_ENGINE_HEALTH_PORT": "0",
        "RESPONSE_ENGINE_POLL_INTERVAL_SECONDS": "0.5",
        "NEXT_PUBLIC_SUPABASE_URL": f"http://127.0.0.1:{AUTH_PORT}",
        "NEXT_PUBLIC_SUPABASE_ANON_KEY": "public-browser-test-only",
        "NEXT_PUBLIC_OPERATOR_API_URL": f"http://127.0.0.1:{API_PORT}",
        "NEXT_PUBLIC_DEMO_MODE": "false",
        "NEXT_TELEMETRY_DISABLED": "1",
    }


def _copy_frontend() -> Path:
    """A copy of the console sources sharing ``frontend/node_modules`` (linked)."""
    source = ROOT / "frontend"
    target = STATE / "frontend"
    if target.exists():
        link = target / "node_modules"
        if link.is_junction() or link.is_symlink():
            link.unlink() if link.is_symlink() else os.rmdir(link)
        shutil.rmtree(target)
    shutil.copytree(source, target, ignore=shutil.ignore_patterns(*_COPY_IGNORED))
    modules = target / "node_modules"
    if sys.platform == "win32":
        subprocess.run(  # noqa: S603 - fixed arguments, local paths
            ["cmd", "/c", "mklink", "/J", str(modules), str(source / "node_modules")],  # noqa: S607
            check=True,
            capture_output=True,
        )
    else:
        modules.symlink_to(source / "node_modules", target_is_directory=True)
    return target


def _start(
    name: str, arguments: Sequence[str], environment: Mapping[str, str], cwd: Path
) -> subprocess.Popen[bytes]:
    log = (STATE / f"{name}.log").open("wb")
    return subprocess.Popen(  # noqa: S603 - fixed module or Node entry points
        list(arguments), cwd=cwd, env=dict(environment), stdout=log, stderr=subprocess.STDOUT
    )


def _listening(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(0.5)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def _ready(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310 - loopback
            return bool(response.status == 200)
    except OSError:
        return False


def _stop(processes: Sequence[subprocess.Popen[bytes]]) -> None:
    for process in processes:
        if process.poll() is None:
            if sys.platform == "win32":
                subprocess.run(  # noqa: S603 - fixed arguments
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],  # noqa: S607
                    capture_output=True,
                    check=False,
                )
            else:
                process.terminate()
    for process in processes:
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


def _isolate() -> None:
    """Point every settings load (Alembic's included) at the disposable database only.

    Settings read ``.env`` from the working directory, and a developer's ``.env`` may name
    a hosted project: the stack runs from its state directory, which holds none, with the
    test database as ``SUPABASE_DB_URL``.
    """
    STATE.mkdir(parents=True, exist_ok=True)
    if (STATE / ".env").exists():
        raise SystemExit("the browser-test state directory must not hold a .env file")
    os.environ["APP_ENV"] = "test"
    os.environ["SUPABASE_DB_URL"] = _database_url()
    os.chdir(STATE)


def serve() -> int:
    """Prepare, start and supervise the stack (see the module docstring)."""
    for port in (AUTH_PORT, API_PORT, WEB_PORT):
        if _listening(port):
            raise SystemExit(f"port {port} is already in use")
    _isolate()
    accounts = _accounts()
    asyncio.run(_reset_and_seed([account["subject"] for account in accounts]))
    environment = _environment(accounts)
    python = sys.executable
    frontend = _copy_frontend()
    next_bin = str(frontend / "node_modules" / "next" / "dist" / "bin" / "next")
    node = shutil.which("node")
    if node is None:
        raise SystemExit("node is required")
    build = subprocess.run(  # noqa: S603 - fixed Node entry point
        [node, next_bin, "build"],
        cwd=frontend,
        env=environment,
        stdout=(STATE / "build.log").open("wb"),
        stderr=subprocess.STDOUT,
        check=False,
    )
    if build.returncode != 0:
        raise SystemExit("the console build failed: see .verification/browser-e2e/build.log")
    processes = [
        _start("auth", [python, "-m", "apps.demo_auth"], environment, STATE),
        _start("api", [python, "-m", "apps.operator_api"], environment, STATE),
        _start("engine", [python, "-m", "apps.response_engine", "run"], environment, STATE),
        _start(
            "web",
            [node, next_bin, "start", "--hostname", "127.0.0.1", "--port", str(WEB_PORT)],
            environment,
            frontend,
        ),
    ]
    stopping = False

    def stop(*_: Any) -> None:  # noqa: ANN401 - signal handler signature
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        deadline = time.monotonic() + 120
        while not (
            _ready(f"http://127.0.0.1:{AUTH_PORT}/health")
            and _listening(API_PORT)
            and _ready(f"{WEB_ORIGIN}/login")
        ):
            if time.monotonic() > deadline or any(p.poll() is not None for p in processes):
                raise SystemExit("the browser stack did not start: see .verification/browser-e2e")
            time.sleep(0.5)
        print(f"browser stack ready at {WEB_ORIGIN}", flush=True)  # noqa: T201
        while not stopping and all(process.poll() is None for process in processes):
            time.sleep(0.5)
        return 0 if stopping else 1
    finally:
        _stop(processes)


def insert_event() -> int:
    """Store one new security event of a fresh host and print that host."""
    _isolate()
    host = f"live-{secrets.token_hex(4)}"

    async def run() -> None:
        database = _database()
        try:
            await _store_events(database, [host])
        finally:
            await database.dispose()

    asyncio.run(run())
    print(host)  # noqa: T201
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """``serve`` or ``insert-event``."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=("serve", "insert-event"))
    args = parser.parse_args(argv)
    return serve() if args.command == "serve" else insert_event()


if __name__ == "__main__":
    sys.exit(main())
