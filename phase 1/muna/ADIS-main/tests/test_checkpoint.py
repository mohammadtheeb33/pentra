import json

import pytest

from adis.collectors.checkpoint import CheckpointStore


def test_missing_file_means_no_checkpoints(tmp_path):
    assert CheckpointStore(tmp_path / "state.json").load() == {}


def test_round_trip_creates_the_folder(tmp_path):
    store = CheckpointStore(tmp_path / "nested" / "state.json")

    store.save({"System": 85928, "Application": 52588})

    assert store.load() == {"System": 85928, "Application": 52588}
    data = json.loads(store.path.read_text(encoding="utf-8"))
    assert data["version"] == 1
    assert data["channels"]["System"]["updated_at"].endswith("Z")
    assert not (tmp_path / "nested" / "state.json.tmp").exists()


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "{}",
        '{"channels": {"System": {}}}',
        '{"channels": {"System": {"record_id": -1}}}',
        '{"channels": []}',
    ],
)
def test_corrupt_file_is_set_aside(tmp_path, content):
    path = tmp_path / "state.json"
    path.write_text(content, encoding="utf-8")

    assert CheckpointStore(path).load() == {}
    assert not path.exists()
    assert (tmp_path / "state.json.corrupt").read_text(encoding="utf-8") == content
