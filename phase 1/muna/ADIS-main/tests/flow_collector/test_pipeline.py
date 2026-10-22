"""The collector pipeline with a fake gateway: checks, retries, backpressure, shutdown."""

import json
import threading
import time

from adis.collectors.flowcollector.service import (
    FlowCollectorPipeline,
    status_line,
    write_status,
)
from adis.collectors.gateway_client import BatchDelivery, Delivery, DeliveryResult

from .conftest import LAB_LINES, lab_config, raw


def answer(outcome: Delivery, detail: str = ""):
    def respond(payloads):
        return BatchDelivery([DeliveryResult(outcome, detail or outcome.value)] * len(payloads))

    return respond


class FakeGateway:
    """Answers batches from a script (default: everything published)."""

    def __init__(self, *script, delay: float = 0.0):
        self.script = list(script)
        self.delay = delay
        self.batches: list[list[dict]] = []
        self.lock = threading.Lock()

    def __call__(self, payloads):
        if self.delay:
            time.sleep(self.delay)
        with self.lock:
            self.batches.append(list(payloads))
            step = self.script.pop(0) if self.script else answer(Delivery.DELIVERED)
        return step(payloads)

    @property
    def delivered_uids(self) -> list[str]:
        return [p["event_uid"] for batch in self.batches for p in batch]


def run(pipeline: FlowCollectorPipeline, lines) -> None:
    sender = threading.Thread(target=pipeline.run_sender, daemon=True)
    sender.start()
    for line in lines:
        pipeline.handle_line(line)
    pipeline.finish_input()
    sender.join(timeout=10)
    assert not sender.is_alive()


def counters(pipeline: FlowCollectorPipeline) -> dict:
    return dict(pipeline.counters.values)


def test_lab_exports_are_checked_deduplicated_and_delivered():
    gateway = FakeGateway()
    pipeline = FlowCollectorPipeline(lab_config(), gateway)

    run(pipeline, LAB_LINES)

    c = counters(pipeline)
    assert c["lines_read"] == 22
    assert c["records_accepted"] == 18
    assert c["duplicates_skipped"] == 3
    assert c["records_unauthorized"] == 1
    assert c["published"] == 18
    assert len(set(gateway.delivered_uids)) == 18
    assert dict(pipeline.registry.unauthorized) == {"127.0.0.99": 1}


def test_exporter_coverage_and_sequence_findings():
    pipeline = FlowCollectorPipeline(lab_config(), FakeGateway())
    run(pipeline, LAB_LINES)

    snapshot = pipeline.snapshot(goflow2=None, state="stopped")
    exporters = {e["exporter_id"]: e for e in snapshot["exporters"]}
    (edge,) = exporters["lab-edge-router"]["streams"]
    (core,) = exporters["lab-core-switch"]["streams"]
    assert edge["records_missing_estimate"] == 2  # truncated message + unknown template
    assert (core["reordered_exports"], core["restarts_detected"]) == (1, 1)
    assert exporters["lab-access-router"]["counters"]["duplicates_skipped"] == 3
    assert exporters["lab-core-switch"]["sampling"]["netflow_v9/7"]["sampling_interval"] == 100
    assert snapshot["counters"]["dropped_by_adis"] == 0
    assert "exporters active" in status_line(snapshot)


def test_unavailable_gateway_is_retried_until_it_answers():
    gateway = FakeGateway(answer(Delivery.RETRY, "gateway unreachable"), answer(Delivery.RETRY))
    pipeline = FlowCollectorPipeline(lab_config(), gateway)

    run(pipeline, LAB_LINES)

    assert counters(pipeline)["published"] == 18
    assert counters(pipeline)["retries"] == 2
    assert pipeline.undelivered == []


def test_rejected_flows_are_counted_and_not_resent():
    def first_rejected(payloads):
        results = [DeliveryResult(Delivery.DELIVERED, "ok")] * len(payloads)
        results[0] = DeliveryResult(Delivery.REJECTED, "validation_error (timestamp_in_future)")
        return BatchDelivery(results)

    gateway = FakeGateway(first_rejected)
    pipeline = FlowCollectorPipeline(lab_config(batch_size=1000), gateway)

    run(pipeline, LAB_LINES)

    c = counters(pipeline)
    assert (c["rejected_by_gateway"], c["published"]) == (1, 17)
    assert len(gateway.batches) == 1


def test_batch_refused_as_too_large_is_split():
    def too_large(payloads):
        return BatchDelivery([DeliveryResult(Delivery.RETRY, "HTTP 413")] * len(payloads), True)

    gateway = FakeGateway(too_large)
    pipeline = FlowCollectorPipeline(lab_config(batch_size=1000), gateway)

    run(pipeline, LAB_LINES)

    assert counters(pipeline)["published"] == 18
    assert [len(batch) for batch in gateway.batches] == [18, 9, 9]


def test_flows_left_at_shutdown_are_written_and_can_be_replayed(tmp_path):
    down = FakeGateway(*[answer(Delivery.RETRY, "gateway unreachable")] * 1000)
    pipeline = FlowCollectorPipeline(lab_config(shutdown_timeout_seconds=0.1), down)
    run(pipeline, LAB_LINES)
    target = tmp_path / "undelivered.jsonl"

    written = pipeline.write_undelivered(target)

    assert written == 18
    payloads = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
    assert len({p["event_uid"] for p in payloads}) == 18
    replayer = FlowCollectorPipeline(lab_config(), FakeGateway())
    sender = threading.Thread(target=replayer.run_sender, daemon=True)
    sender.start()
    replayer.replay(payloads)
    replayer.finish_input()
    sender.join(timeout=10)
    assert counters(replayer)["published"] == 18


def test_full_queue_makes_the_reader_wait_instead_of_dropping():
    lines = []
    for port in range(1, 301):
        record = raw(11)
        record["src_port"] = port
        lines.append(json.dumps(record))
    gateway = FakeGateway(delay=0.01)
    pipeline = FlowCollectorPipeline(lab_config(max_pending_flows=100, batch_size=10), gateway)

    run(pipeline, lines)

    c = counters(pipeline)
    assert c["published"] == 300
    assert c["backpressure_waits"] >= 1
    assert pipeline.undelivered == []


def test_invalid_lines_are_counted_by_reason():
    pipeline = FlowCollectorPipeline(lab_config(), FakeGateway())
    record = raw(0)
    record["src_addr"] = ""

    run(pipeline, ["garbage", json.dumps(record), "   "])

    assert counters(pipeline)["records_invalid"] == 2
    assert dict(pipeline.counters.invalid_by_reason) == {"unparseable": 1, "missing_addresses": 1}


def test_status_file_is_written_atomically(tmp_path):
    pipeline = FlowCollectorPipeline(lab_config(), FakeGateway())
    run(pipeline, LAB_LINES)
    path = tmp_path / "status.json"

    write_status(path, pipeline.snapshot(goflow2=None, state="stopped"))

    status = json.loads(path.read_text(encoding="utf-8"))
    assert status["counters"]["published"] == 18
    assert status["unauthorized_sources"] == {"127.0.0.99": 1}
    assert not path.with_suffix(".json.tmp").exists()
