"""A batch is fused exactly as its records one at a time (Step 2.14).

The batch path looks every vector up in one query and commits the delivery receipts in
one statement; the decisions, saved results and published order must not change.
"""

import asyncio
from collections.abc import Sequence
from dataclasses import replace
from typing import Any
from uuid import UUID

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.fusion_pipeline import FusionPipeline
from apps.detector.interfaces import DetectorRuntime
from packages.database.repositories.incidents import IncidentInput
from packages.features import EventFeatureVector
from packages.features.window_record import AnyFeatureVector
from packages.fusion.contracts import DetectorResult, FusionResult
from packages.fusion.policy import DETECTORS, DetectorName
from packages.fusion.storage import StoredAnomaly, VectorScope
from packages.kafka import deserialize_envelope
from tests.unit.detection.test_service import FAST_RETRY, record_of
from tests.unit.fusion.helpers import MemoryScoreHistory, policy, results, version
from tests.unit.kafka.fakes import FakeProducerClient, fake_producer


class PerVector:
    """A detector fake that answers for whichever vector it receives."""

    def __init__(self, name: DetectorName) -> None:
        self.name = name
        self.model_version = version(results()[name])

    async def detect_async(self, record: EventFeatureVector) -> DetectorResult:
        return results(record)[self.name]

    async def healthy(self) -> bool:
        return True


def runtime(store: "BatchStore", metrics: FusionMetrics) -> FusionRuntime:
    detectors: dict[DetectorName, DetectorRuntime | None] = {
        name: PerVector(name) for name in DETECTORS
    }
    return FusionRuntime(
        policy(),
        detectors,
        store=store,
        metrics=metrics,
        history=MemoryScoreHistory(),
    )


class BatchStore:
    """A store that answers batch lookups and keeps every result."""

    def __init__(self) -> None:
        self.results: dict[UUID, StoredAnomaly] = {}
        self.operations: list[str] = []
        self.saved: StoredAnomaly | None = None  # read by the runtime's scope fakes

    async def find(self, vector: AnyFeatureVector, version: str) -> StoredAnomaly | None:
        self.operations.append("find")
        return self.results.get(vector.id)

    async def find_many(
        self, vectors: Sequence[AnyFeatureVector], version: str
    ) -> dict[UUID, StoredAnomaly | None]:
        self.operations.append("find_many")
        return {vector.id: self.results.get(vector.id) for vector in vectors}

    async def scope(self, vector: AnyFeatureVector) -> VectorScope:
        return VectorScope(network_id=None)

    async def save(
        self,
        vector: AnyFeatureVector,
        result: FusionResult,
        *,
        producer: str,
        trace_id: str,
        incident: IncidentInput | None = None,
    ) -> StoredAnomaly:
        self.operations.append("save")
        stored = StoredAnomaly(
            result, result.to_envelope(producer=producer, trace_id=trace_id), False
        )
        return self.results.setdefault(vector.id, stored)

    def _publish(self, result_id: UUID) -> None:
        for key, stored in self.results.items():
            if stored.result.id == result_id:
                self.results[key] = replace(stored, published=True)

    async def mark_published(self, result_id: UUID) -> None:
        self.operations.append("mark")
        self._publish(result_id)

    async def mark_published_many(self, result_ids: Sequence[UUID]) -> None:
        self.operations.append("mark_many")
        for result_id in result_ids:
            self._publish(result_id)

    async def healthy(self) -> bool:
        return True

    async def pending(self) -> tuple[StoredAnomaly, ...]:
        return ()


async def _run(batches: list[list[Any]]) -> tuple[BatchStore, list[str]]:
    store = BatchStore()
    metrics = FusionMetrics()
    detector = runtime(store, metrics)
    sent = FakeProducerClient()
    async with fake_producer(sent) as producer:
        pipeline = FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        for batch in batches:
            await pipeline(batch)
    published = [str(deserialize_envelope(record.value).payload["id"]) for record in sent.sent]
    return store, published


RECORDS = [record_of(index, offset=index) for index in range(1, 7)]


def _decisions(store: BatchStore) -> dict[UUID, dict[str, Any]]:
    """Each saved result's decision (the fakes' model identities are random per call)."""
    fields = (
        "if_score",
        "ae_score",
        "stat_score",
        "final_anomaly_score",
        "detection_level",
        "level_evidence",
        "reason_codes",
    )
    return {
        key: {"id": stored.result.id} | {name: stored.result.evidence()[name] for name in fields}
        for key, stored in store.results.items()
    }


async def test_a_batch_equals_its_records_one_by_one() -> None:
    batched, batched_published = await _run([[*RECORDS, RECORDS[2]]])
    single, single_published = await _run([[record] for record in [*RECORDS, RECORDS[2]]])
    assert batched_published == single_published  # same results, same order, once each
    assert len(batched_published) == len(RECORDS)
    assert _decisions(batched) == _decisions(single)
    assert all(value.published for value in batched.results.values())
    assert batched.operations.count("find_many") == 1
    assert batched.operations.count("mark_many") == 1
    assert "find" not in batched.operations  # every vector answered by the batch lookup


async def test_results_saved_earlier_are_delivered_not_recomputed() -> None:
    first, _ = await _run([RECORDS[:3]])
    store = first
    metrics = FusionMetrics()
    for key, stored in list(store.results.items()):
        store.results[key] = replace(stored, published=False)
    for stored in list(store.results.values())[:2]:
        store._publish(stored.result.id)
    detector = runtime(store, metrics)
    sent = FakeProducerClient()
    store.operations.clear()
    async with fake_producer(sent) as producer:
        await FusionPipeline(
            detector=detector,
            store=store,
            producer=producer,
            producer_name="fusion",
            consumer_group="fusion-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )(RECORDS[:3])
    assert "save" not in store.operations
    assert len(sent.sent) == 1  # only the saved, undelivered one
