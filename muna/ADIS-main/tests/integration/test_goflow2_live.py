"""The real GoFlow2 binary decoding SYNTHETIC exports on 127.0.0.1, read by the ADIS pipeline.

Opt in (GoFlow2 from deploy/goflow2/windows/goflow2-setup.ps1 must be present):
    $env:ADIS_GOFLOW2_LIVE = "1"; python -m pytest -m goflow2
Everything stays on loopback: GoFlow2 listens on 127.0.0.1, the simulated exporters send from
127.0.0.11-14 and 127.0.0.99. Nothing is sent to the gateway (a fake receives the batches).
"""

import os
import threading
import time
from pathlib import Path

import pytest

from adis.collectors.flowcollector.config import FlowCollectorConfig
from adis.collectors.flowcollector.goflow2 import GoFlow2Process, command_line, fetch_metrics
from adis.collectors.flowcollector.service import FlowCollectorPipeline
from adis.collectors.gateway_client import BatchDelivery, Delivery, DeliveryResult
from adis.flowsim import scenario
from adis.flowsim.__main__ import send

ROOT = Path(__file__).resolve().parents[2]
EXECUTABLE = ROOT / ".adis" / "goflow2" / "goflow2-2.2.7-windows-amd64.exe"
PORT, METRICS = 2056, "127.0.0.1:18081"

pytestmark = [
    pytest.mark.goflow2,
    pytest.mark.skipif(
        os.environ.get("ADIS_GOFLOW2_LIVE") != "1",
        reason="runs the real GoFlow2 binary; set ADIS_GOFLOW2_LIVE=1 to run",
    ),
    pytest.mark.skipif(not EXECUTABLE.is_file(), reason="GoFlow2 not downloaded"),
]


def delivered(payloads):
    return BatchDelivery([DeliveryResult(Delivery.DELIVERED, "test")] * len(payloads))


def test_goflow2_decodes_simulated_exporters_end_to_end(tmp_path):
    from adis.collectors.base_config import read_toml

    data = read_toml(ROOT / "config" / "flow_collector.toml")
    data["listen"] = {"address": "127.0.0.1", "netflow_port": PORT}
    data["goflow2"] = {"metrics_address": METRICS, "workers": 1}
    data["batch_max_wait_seconds"] = 0.05
    config = FlowCollectorConfig.model_validate(data)
    pipeline = FlowCollectorPipeline(config, delivered)
    sender = threading.Thread(target=pipeline.run_sender, daemon=True)
    sender.start()
    goflow2 = GoFlow2Process(command_line(config.goflow2, config.listen, ROOT))
    goflow2.start()
    try:
        assert goflow2.process and goflow2.process.stdout
        reader = threading.Thread(
            target=lambda: [pipeline.handle_line(line) for line in goflow2.process.stdout],
            daemon=True,
        )
        reader.start()
        time.sleep(1.5)  # GoFlow2 start-up
        assert goflow2.running(), "GoFlow2 exited (port 2056 or 18081 in use?)"
        send(scenario.build(int(time.time()), edge_cases=True), ("127.0.0.1", PORT), 0.03)
        deadline = time.monotonic() + 15
        while pipeline.counters.values["lines_read"] < 22 and time.monotonic() < deadline:
            time.sleep(0.1)
        metrics = fetch_metrics(METRICS)
    finally:
        goflow2.stop()
    pipeline.finish_input()
    sender.join(timeout=10)

    c = pipeline.counters.values
    assert c["lines_read"] == 22
    assert (c["records_accepted"], c["duplicates_skipped"], c["records_unauthorized"]) == (18, 3, 1)
    assert c["published"] == 18
    assert metrics is not None
    edge = metrics["per_exporter"]["127.0.0.11"]
    assert edge["packets_received"] == 5  # templates, flows, truncated, unknown template, change
    assert edge.get("processing_errors", 0) + edge.get("decoder_errors", 0) >= 1
