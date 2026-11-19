"""Run private Storage tests on disposable Docker services; never uses hosted credentials.

Usage: python scripts/storage_test.py [pytest arguments]. The existing named test
database is retained; this script's Storage containers and test artifacts are removed.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "infrastructure/docker/storage-test.compose.yml"
ENV_FILE = ROOT / ".verification/storage-test.env"
MIGRATION = ROOT / "supabase/migrations/20260927010000_private_model_artifacts.sql"


def _command(args: list[str], *, stdin: str | None = None) -> str:
    result = subprocess.run(  # noqa: S603 -- fixed Docker commands; no shell
        args, input=stdin, capture_output=True, text=True, cwd=ROOT, check=False
    )
    if result.returncode:
        # Service diagnostics may contain URLs/credentials. Keep them out of console logs.
        raise RuntimeError("disposable Storage setup command failed")
    return result.stdout.strip()


def _token(secret: str, role: str) -> str:
    def encoded(value: bytes) -> bytes:
        return base64.urlsafe_b64encode(value).rstrip(b"=")

    message = (
        encoded(b'{"alg":"HS256","typ":"JWT"}')
        + b"."
        + encoded(
            json.dumps(
                {
                    "role": role,
                    "iss": "supabase",
                    "iat": int(time.time()),
                    "exp": int(time.time()) + 86400,
                }
            ).encode()
        )
    )
    return (
        message + b"." + encoded(hmac.new(secret.encode(), message, hashlib.sha256).digest())
    ).decode()


def main() -> int:
    """Create random test credentials, run real Storage, apply its policy, then test."""
    _command(
        [
            "docker",
            "compose",
            "--profile",
            "supabase-test",
            "up",
            "-d",
            "--wait",
            "supabase-db-test",
        ]
    )
    container = _command(
        ["docker", "compose", "--profile", "supabase-test", "ps", "-q", "supabase-db-test"]
    )
    config = json.loads(_command(["docker", "inspect", container]))[0]
    database_env = dict(item.split("=", 1) for item in config["Config"]["Env"] if "=" in item)
    storage_password, secret = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    _command(
        [
            "docker",
            "exec",
            "-i",
            container,
            "psql",
            "-U",
            "supabase_admin",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
        ],
        stdin=("ALTER ROLE supabase_storage_admin WITH PASSWORD '" + storage_password + "';"),
    )
    values = {
        "TEST_STORAGE_DATABASE_URL": "postgresql://supabase_storage_admin:"
        + storage_password
        + "@supabase-db-test:5432/postgres",
        "TEST_STORAGE_JWT_SECRET": secret,
        "TEST_STORAGE_ANON_KEY": _token(secret, "anon"),
        "TEST_STORAGE_AUTHENTICATED_KEY": _token(secret, "authenticated"),
        "TEST_STORAGE_SERVICE_ROLE_KEY": _token(secret, "service_role"),
        "TEST_SUPABASE_STORAGE_URL": "http://127.0.0.1:"
        + os.environ.get("TEST_STORAGE_HOST_PORT", "55434"),
    }
    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write("".join(name + "=" + value + "\n" for name, value in values.items()))
    compose = ["docker", "compose", "--env-file", str(ENV_FILE), "-f", str(COMPOSE)]
    try:
        _command([*compose, "up", "-d"])
        for attempt in range(60):
            try:
                with urlopen(  # noqa: S310 -- fixed loopback HTTP
                    values["TEST_SUPABASE_STORAGE_URL"] + "/storage/v1/status", timeout=2
                ) as response:
                    if response.status == 200:
                        break
            except OSError:
                pass
            if attempt == 59:
                raise RuntimeError("disposable Storage did not become ready")
            time.sleep(1)
        present = _command(
            [
                "docker",
                "exec",
                container,
                "psql",
                "-U",
                "supabase_admin",
                "-d",
                "postgres",
                "-Atc",
                "SELECT count(*) FROM pg_policies WHERE schemaname='storage' "
                "AND policyname='adis_models_backend_objects'",
            ]
        )
        if present == "0":
            _command(
                [
                    "docker",
                    "exec",
                    "-i",
                    container,
                    "psql",
                    "-U",
                    "supabase_admin",
                    "-d",
                    "postgres",
                    "-v",
                    "ON_ERROR_STOP=1",
                ],
                stdin=MIGRATION.read_text(),
            )
        port = os.environ.get("TEST_SUPABASE_DB_HOST_PORT", "55433")
        environment = {
            **os.environ,
            **values,
            "ADIS_REQUIRE_SERVICES": "1",
            "TEST_DATABASE_IS_SUPABASE": "1",
            "APP_ENV": "test",
            "DB_SSL_MODE": "disable",
            "TEST_DATABASE_URL": "postgresql://postgres:"
            + quote(database_env["POSTGRES_PASSWORD"], safe="")
            + "@127.0.0.1:"
            + port
            + "/postgres",
        }
        arguments = sys.argv[1:] or ["tests/integration/storage", "-q"]
        return subprocess.call(  # noqa: S603 -- explicit pytest argument list, no shell
            [sys.executable, "-m", "pytest", *arguments], env=environment, cwd=ROOT
        )
    finally:
        _command([*compose, "down", "--volumes"])


if __name__ == "__main__":
    sys.exit(main())
