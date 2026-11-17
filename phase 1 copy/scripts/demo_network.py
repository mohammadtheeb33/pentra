"""Phase 1 demo network: a simulated company network whose logs and packets ADIS collects.

Commands (from the repository root; only the standard library and Docker are needed):

    python scripts/demo_network.py up          # secrets, build, start, wait for the API
    python scripts/demo_network.py status      # containers and stored events per source
    python scripts/demo_network.py watch       # live table of the newest stored events
    python scripts/demo_network.py logs [SERVICE ...]   # follow container logs
    python scripts/demo_network.py captures    # the gateway's PCAP files (for Wireshark)
    python scripts/demo_network.py report [--out FILE]  # counts per source/type as JSON
    python scripts/demo_network.py down [--volumes]     # stop (and optionally wipe) it

The network (infrastructure/demo/compose.yaml) is a separate compose project with its own
database and broker; the developer's .env and any hosted Supabase project are never used.
Secrets are random, live in .adis-demo/demo.env (git-ignored) and are never printed.
"""

import argparse
import contextlib
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

REPO: Final = Path(__file__).resolve().parents[1]
DEMO_DIR: Final = REPO / ".adis-demo"
DEMO_ENV: Final = DEMO_DIR / "demo.env"
CAPTURES: Final = DEMO_DIR / "captures"
COMPOSE_FILE: Final = REPO / "infrastructure/demo/compose.yaml"
SENSOR_INTERFACE: Final = "lan-servers"
PSQL: Final = ("exec", "-T", "postgres", "psql", "-U", "adis_demo", "-d", "adis_demo", "-X", "-q")
VIEWERS: Final = (
    ("Kafka UI (topics and messages)", "DEMO_KAFKA_UI_PORT", "18080", ""),
    ("pgweb (security_events table, read-only)", "DEMO_PGWEB_PORT", "18081", ""),
    ("Grafana (pipeline metrics, user admin)", "DEMO_GRAFANA_PORT", "13000", ""),
    ("Prometheus", "DEMO_PROMETHEUS_PORT", "19090", ""),
    ("Ingestion API health", "DEMO_API_PORT", "18100", "/health"),
)
WATCH_SQL: Final = """
SELECT to_char(timestamp AT TIME ZONE 'UTC', 'HH24:MI:SS') AS time_utc,
       source_type AS source,
       event_type AS type,
       coalesce(host(src_ip) || coalesce(':' || src_port, ''), '-') AS src,
       coalesce(host(dst_ip) || coalesce(':' || dst_port, ''), '-') AS dst,
       coalesce(protocol, '-') AS proto,
       left(regexp_replace(CASE payload->>'category'
         WHEN 'network' THEN coalesce(payload->>'bytes_sent', '0') || ' B out / '
              || coalesce(payload->>'bytes_received', '0') || ' B in'
         WHEN 'authentication' THEN coalesce(payload->>'username', '?') || ' '
              || CASE WHEN (payload->>'success')::boolean THEN 'OK'
                      ELSE 'FAILED ' || coalesce(payload->>'failure_reason', '') END
         ELSE coalesce(payload->'metadata'->>'app_name' || ': ', '')
              || coalesce(payload->'metadata'->>'message', payload->'metadata'->>'name', '')
       END, '\\s+', ' ', 'g'), 80) AS detail
FROM adis.security_events ORDER BY received_at DESC, timestamp DESC LIMIT {limit};
"""
SUMMARY_SQL: Final = """
SELECT source_type AS source, event_type AS type, count(*) AS events,
       to_char(max(timestamp) AT TIME ZONE 'UTC', 'HH24:MI:SS') AS last_utc
FROM adis.security_events GROUP BY 1, 2 ORDER BY 1, 3 DESC;
"""
REPORT_SQL: Final = """
SELECT json_build_object(
  'totals', (SELECT json_build_object('events', count(*), 'hosts', count(DISTINCT host_id))
             FROM adis.security_events),
  'agents', (SELECT coalesce(json_agg(json_build_object('name', name, 'status', status,
             'last_seen', last_seen)), '[]') FROM adis.agents),
  'by_source', (SELECT coalesce(json_agg(r), '[]') FROM (
      SELECT source_type, event_type, count(*) AS events FROM adis.security_events
      GROUP BY 1, 2 ORDER BY 1, 3 DESC) r),
  'top_talkers', (SELECT coalesce(json_agg(r), '[]') FROM (
      SELECT host(src_ip) AS src_ip, count(*) AS events FROM adis.security_events
      WHERE src_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 10) r));
"""


def _demo_secrets() -> dict[str, str]:
    """The demo's settings, with secrets created once with ``secrets.token_urlsafe``."""
    DEMO_DIR.mkdir(exist_ok=True)
    CAPTURES.mkdir(exist_ok=True)
    if not DEMO_ENV.exists():
        values = {
            "DEMO_DB_PASSWORD": secrets.token_urlsafe(24),
            "DEMO_AGENT_TOKEN": secrets.token_urlsafe(32),
            "DEMO_GRAFANA_PASSWORD": secrets.token_urlsafe(18),
        }
        DEMO_ENV.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
        DEMO_ENV.chmod(0o600)
    entries = (line.partition("=") for line in DEMO_ENV.read_text(encoding="utf-8").splitlines())
    return {key: value for key, _, value in entries if key and not key.startswith("#")}


def _compose(*arguments: str) -> list[str]:
    return [
        "docker",
        "compose",
        "-f",
        str(COMPOSE_FILE),
        "--env-file",
        str(DEMO_ENV),
        *arguments,
    ]


def _run(command: list[str], *, capture: bool = False) -> str:
    """Run a fixed docker command from the repository root; raise on failure."""
    result = subprocess.run(  # noqa: S603 - fixed commands
        command, check=True, cwd=REPO, capture_output=capture, text=True, encoding="utf-8"
    )
    return result.stdout if capture else ""


def _psql(sql: str, *extra: str) -> str:
    return _run(_compose(*PSQL, *extra, "-c", sql), capture=True)


def _wait_for_api(port: str, timeout: float = 240.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3):
                return True
        except (urllib.error.URLError, OSError):
            time.sleep(3)
    return False


def _viewer_lines(demo: dict[str, str]) -> list[str]:
    return [
        f"  {label:<42} http://127.0.0.1:{demo.get(key, default)}{path}"
        for label, key, default, path in VIEWERS
    ]


def _sensor_sees_lan() -> bool:
    """Whether the agent is still in the gateway's network namespace.

    The agent shares the router's namespace; when the router container is recreated, a
    running agent is left with only a loopback interface until it is recreated as well.
    """
    interfaces = _run(_compose("exec", "-T", "agent", "cat", "/proc/net/dev"), capture=True)
    return SENSOR_INTERFACE in interfaces


def up() -> int:
    """Build and start the whole demo network, then wait until the ingestion API answers."""
    demo = _demo_secrets()
    _run(_compose("up", "-d", "--build", "--remove-orphans"))
    if not _sensor_sees_lan():
        sys.stdout.write("re-attaching the agent to the gateway's network namespace\n")
        _run(_compose("up", "-d", "--force-recreate", "--no-deps", "agent"))
    sys.stdout.write("waiting for the ingestion API ...\n")
    if not _wait_for_api(demo.get("DEMO_API_PORT", "18100")):
        sys.stderr.write("the ingestion API did not answer; see: demo_network.py logs api\n")
        return 1
    sys.stdout.write("demo network is up. Events appear within about 30 seconds.\n")
    sys.stdout.write("\n".join(_viewer_lines(demo)) + "\n")
    sys.stdout.write(f"  Grafana password: in {DEMO_ENV.relative_to(REPO)}\n")
    sys.stdout.write(f"  PCAP files:       {CAPTURES.relative_to(REPO)}\n")
    return 0


def status() -> int:
    """Show the containers and the stored events per source and type."""
    _demo_secrets()
    _run(_compose("ps", "--format", "table {{.Service}}\t{{.State}}\t{{.Status}}"))
    sys.stdout.write(_psql(SUMMARY_SQL))
    return 0


def watch(interval: float, limit: int) -> int:
    """Redraw the newest stored events every ``interval`` seconds until Ctrl+C."""
    _demo_secrets()
    try:
        while True:
            table = _psql(WATCH_SQL.format(limit=limit))
            total = _psql("SELECT count(*) FROM adis.security_events;", "-At").strip()
            now = datetime.now(UTC).strftime("%H:%M:%S")
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.write(f"ADIS Phase 1 - stored security events: {total}  ({now} UTC)\n")
            sys.stdout.write(table)
            sys.stdout.flush()
            time.sleep(interval)
    except KeyboardInterrupt:
        return 0


def logs(services: list[str]) -> int:
    """Follow the logs of the given services (all when none)."""
    _demo_secrets()
    with contextlib.suppress(KeyboardInterrupt):
        _run(_compose("logs", "-f", "--tail", "50", *services))
    return 0


def captures() -> int:
    """List the gateway's PCAP files."""
    _demo_secrets()
    files = sorted(CAPTURES.glob("*.pcap"))
    for path in files:
        sys.stdout.write(f"{path.stat().st_size:>12,}  {path.relative_to(REPO)}\n")
    sys.stdout.write(f"{len(files)} file(s); open them with Wireshark.\n")
    return 0


def report(out: Path | None) -> int:
    """Print (and optionally save) the stored-event counts as JSON."""
    _demo_secrets()
    result = json.loads(_psql(REPORT_SQL, "-At"))
    result["generated_at"] = datetime.now(UTC).isoformat()
    text = json.dumps(result, indent=2, default=str)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    sys.stdout.write(text + "\n")
    return 0


def down(volumes: bool) -> int:
    """Stop the demo network; with ``volumes`` also delete its database and broker data."""
    _demo_secrets()
    _run(_compose("down", "--remove-orphans", *(["--volumes"] if volumes else [])))
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse ``argv`` and run the command."""
    parser = argparse.ArgumentParser(prog="python scripts/demo_network.py")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("up")
    commands.add_parser("status")
    watching = commands.add_parser("watch")
    watching.add_argument("--interval", type=float, default=3.0)
    watching.add_argument("--limit", type=int, default=25)
    following = commands.add_parser("logs")
    following.add_argument("services", nargs="*")
    commands.add_parser("captures")
    reporting = commands.add_parser("report")
    reporting.add_argument("--out", type=Path, default=None)
    stopping = commands.add_parser("down")
    stopping.add_argument("--volumes", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "up":
            return up()
        if arguments.command == "status":
            return status()
        if arguments.command == "watch":
            return watch(arguments.interval, arguments.limit)
        if arguments.command == "logs":
            return logs(arguments.services)
        if arguments.command == "captures":
            return captures()
        if arguments.command == "report":
            return report(arguments.out)
        return down(arguments.volumes)
    except FileNotFoundError:
        sys.stderr.write("docker was not found on PATH; install and start Docker Desktop\n")
        return 2
    except subprocess.CalledProcessError as error:
        sys.stderr.write(f"docker command failed (exit {error.returncode})\n")
        return error.returncode or 1


if __name__ == "__main__":
    sys.exit(main())
