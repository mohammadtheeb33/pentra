"""Export sequence tracking: gaps, reordering, restarts, wrap-around."""

from adis.collectors.flowcollector.exporters import SequenceStream


def records(window: int = 100) -> SequenceStream:
    return SequenceStream("ipfix", 1, "records", window)


def packets(window: int = 100) -> SequenceStream:
    return SequenceStream("netflow_v9", 7, "packets", window)


def feed(stream: SequenceStream, *exports: tuple[int, int], uptime: int | None = None) -> None:
    for sequence, count in exports:
        for _ in range(count):
            stream.observe(sequence, uptime_ms=uptime)


def test_consecutive_exports_have_no_gap():
    stream = records()
    feed(stream, (0, 5), (5, 3), (8, 1))

    assert stream.missing_estimate == 0
    assert stream.received == 9


def test_skipped_records_are_estimated_as_missing():
    stream = records()
    feed(stream, (0, 5), (7, 1))  # records 5 and 6 never arrived

    assert stream.missing_estimate == 2


def test_late_export_counts_as_reordered_not_missing():
    stream = records()
    feed(stream, (0, 2), (4, 1), (2, 2))

    assert stream.reordered == 1
    assert stream.missing_estimate == 0


def test_large_step_back_is_a_restart():
    stream = records(window=100)
    feed(stream, (5000, 1), (5001, 2), (0, 1))

    assert stream.restarts == 1
    assert stream.missing_estimate == 0
    assert stream.received == 1


def test_netflow_v9_counts_packets_not_records():
    stream = packets()
    feed(stream, (1, 4), (3, 1), (2, 1))

    assert (stream.received, stream.reordered, stream.missing_estimate) == (3, 1, 0)
    feed(stream, (6, 1))
    assert stream.missing_estimate == 2


def test_netflow_v9_uptime_back_to_minutes_is_a_restart():
    stream = packets()
    feed(stream, (10, 1), uptime=86_000_000)
    feed(stream, (8, 1), uptime=5_000)

    assert stream.restarts == 1


def test_reordered_v9_packet_with_similar_uptime_is_not_a_restart():
    stream = packets()
    feed(stream, (10, 1), uptime=86_000_000)
    feed(stream, (9, 1), uptime=86_001_000)

    assert (stream.restarts, stream.reordered) == (0, 1)


def test_sequence_numbers_wrap_around():
    stream = records()
    feed(stream, (2**32 - 2, 2), (0, 1))

    assert stream.restarts == 0
    assert stream.missing_estimate == 0
