"""Phase 7.5 secret scan: python scripts/phase7_secret_scan.py [--out FILE] [--history].

Looks for credentials where they must never be:

1. **Known values.** Every secret configured in ``.env`` (and ``frontend/.env.local``) is
   searched for, byte for byte, in every file of the working tree outside ``.git``,
   ``.venv``, ``node_modules`` and the two env files themselves, including the built
   frontend bundle (``frontend/.next``), Docker files, logs and test fixtures. With
   ``--history`` the whole git history is searched too.
2. **Patterns.** Private-key blocks, JWTs whose payload claims ``service_role``, DSNs with
   an inline password that is not a placeholder, and assignments of long random values
   to names ending in ``KEY``, ``SECRET``, ``TOKEN`` or ``PASSWORD``.

The report lists file paths and finding kinds, never a value. The Supabase anon key is
public by design and is reported separately, not as a leak. Exit code 0 when nothing was
found, 1 when something was, 2 on error.
"""

import argparse
import base64
import json
import re
import subprocess
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Final
from urllib.parse import unquote, urlsplit

ROOT: Final = Path(__file__).resolve().parents[1]
SKIP_DIRS: Final = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "__pycache__",
}
ENV_FILES: Final = (ROOT / ".env", ROOT / "frontend" / ".env.local")
SECRET_NAME: Final = re.compile(r"(PASSWORD|SECRET|TOKEN|TOKENS|_KEY|SERVICE_ROLE)$")
PUBLIC_NAMES: Final = {"SUPABASE_ANON_KEY", "NEXT_PUBLIC_SUPABASE_ANON_KEY"}
URL_NAMES: Final = re.compile(r"_URL$")
MIN_SECRET_LENGTH: Final = 8
MAX_FILE_BYTES: Final = 20 * 1024 * 1024

PRIVATE_KEY: Final = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
JWT: Final = re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")
DSN: Final = re.compile(
    rb"\b(?:postgres(?:ql)?(?:\+asyncpg)?|redis|rediss|amqp|kafka)://[^\s:/@'\"]+:([^\s@'\"]+)@"
)
ASSIGNMENT: Final = re.compile(
    rb"\b[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD)\b[ \t]*[=:][ \t]*['\"]?([A-Za-z0-9+/_\-]{24,})"
)
PLACEHOLDERS: Final = re.compile(
    rb"^(?:<[^>]+>|\$\{[^}]+\}|\$[A-Z_]+|x+|unused|password|postgres|secret|changeme|test|"
    rb"redacted|\*+|\.\.\.|placeholder|example)$",
    re.IGNORECASE,
)


def env_values(path: Path) -> dict[str, str]:
    """``NAME=value`` pairs of an env file (quotes stripped; comments ignored)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" not in line or line.lstrip().startswith("#"):
            continue
        name, _, value = line.partition("=")
        values[name.strip()] = value.strip().strip('"').strip("'")
    return values


def known_secrets() -> dict[str, bytes]:
    """Name → value of every configured secret worth searching for."""
    secrets: dict[str, bytes] = {}
    for path in ENV_FILES:
        for name, value in env_values(path).items():
            if not value or name in PUBLIC_NAMES:
                continue
            if URL_NAMES.search(name):
                parts = urlsplit(value)
                if parts.password:
                    secrets[f"{name}:password"] = unquote(parts.password).encode()
                continue
            if not SECRET_NAME.search(name):
                continue
            if name.endswith("TOKENS"):
                for index, entry in enumerate(value.split(",")):
                    token = entry.split(":", 1)[-1].strip()
                    secrets[f"{name}[{index}]"] = token.encode()
                continue
            secrets[name] = value.encode()
    return {k: v for k, v in secrets.items() if len(v) >= MIN_SECRET_LENGTH}


def public_values() -> dict[str, bytes]:
    """Values that are public by design (the anon key)."""
    found: dict[str, bytes] = {}
    for path in ENV_FILES:
        for name, value in env_values(path).items():
            if name in PUBLIC_NAMES and len(value) >= MIN_SECRET_LENGTH:
                found[name] = value.encode()
    return found


def files() -> Iterator[Path]:
    """Every scanned file of the working tree."""
    for path in ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        if path in ENV_FILES or not path.is_file():
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        yield path


def jwt_claims_service_role(segment: bytes) -> bool:
    """Whether a JWT payload segment claims the service role."""
    try:
        padded = segment + b"=" * (-len(segment) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
    except (ValueError, json.JSONDecodeError):
        return False
    return isinstance(payload, dict) and payload.get("role") == "service_role"


def scan_bytes(data: bytes, secrets: dict[str, bytes]) -> list[str]:
    """Finding kinds in ``data`` (names of matched secrets, pattern kinds)."""
    kinds = [f"known:{name}" for name, value in secrets.items() if value in data]
    if PRIVATE_KEY.search(data):
        kinds.append("pattern:private_key")
    for match in JWT.finditer(data):
        if jwt_claims_service_role(match.group(1)):
            kinds.append("pattern:service_role_jwt")
    for match in DSN.finditer(data):
        if not PLACEHOLDERS.match(match.group(1)):
            kinds.append("pattern:dsn_with_password")
    for match in ASSIGNMENT.finditer(data):
        value = match.group(1)
        if not PLACEHOLDERS.match(value) and len(set(value)) > 12:
            kinds.append("pattern:secret_assignment")
    return sorted(set(kinds))


def scan_tree(secrets: dict[str, bytes], public: dict[str, bytes]) -> dict[str, object]:
    """Scan the working tree."""
    findings: dict[str, list[str]] = {}
    public_hits: dict[str, list[str]] = {}
    scanned = 0
    for path in files():
        try:
            data = path.read_bytes()
        except OSError:
            continue
        scanned += 1
        relative = path.relative_to(ROOT).as_posix()
        kinds = scan_bytes(data, secrets)
        if kinds:
            findings[relative] = kinds
        hits = [name for name, value in public.items() if value in data]
        if hits:
            public_hits[relative] = hits
    return {"files_scanned": scanned, "findings": findings, "public_key_locations": public_hits}


def scan_history(secrets: dict[str, bytes]) -> dict[str, list[str]]:
    """Commits whose patches contain a known secret value."""
    log = subprocess.run(
        ["git", "log", "--all", "-p", "--format=commit %H"],  # noqa: S607 - git from PATH
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    hits: dict[str, list[str]] = {}
    for chunk in log.split(b"\ncommit ")[0:]:
        commit = chunk.split(b"\n", 1)[0].removeprefix(b"commit ").decode(errors="replace")[:12]
        names = [name for name, value in secrets.items() if value in chunk]
        if names:
            hits[commit] = names
    return hits


def main(argv: Sequence[str] | None = None) -> int:
    """Run the scan; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path)
    parser.add_argument("--history", action="store_true")
    args = parser.parse_args(argv)
    try:
        secrets = known_secrets()
        report: dict[str, object] = {
            "known_secret_names": sorted(secrets),
            **scan_tree(secrets, public_values()),
        }
        if args.history:
            report["history_findings"] = scan_history(secrets)
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"error: {type(error).__name__}", file=sys.stderr)  # noqa: T201
        return 2
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)  # noqa: T201 - the report holds paths and kinds only
    found = bool(report["findings"]) or bool(report.get("history_findings"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
