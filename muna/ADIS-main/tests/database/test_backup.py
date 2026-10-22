"""pg_dump backup and restore verification (temporary databases only)."""

import pytest

from adis.common.config import Settings
from adis.db.backup import backup, restore_test
from adis.db.engine import DbRole
from adis.db.writer import BatchWriter

from .conftest import fixture_payloads, kafka_records

pytestmark = pytest.mark.postgres


def settings_for(pg_settings: Settings, database: str) -> Settings:
    return Settings(_env_file=None, **{**pg_settings.model_dump(), "db_name": database})


def test_backup_restores_completely_into_a_temporary_database(clean, pg_settings, test_database,
                                                              tmp_path):
    BatchWriter(clean[DbRole.INGEST]).write(kafka_records(fixture_payloads()))
    settings = settings_for(pg_settings, test_database)

    report = backup(settings, output_dir=tmp_path)
    (dump,) = tmp_path.glob("*.dump")
    lines, ok = restore_test(settings, dump)

    assert any("archive readable" in line for line in report)
    assert (tmp_path / f"{dump.name}.sha256").is_file()
    assert ok, "\n".join(lines)
    text = "\n".join(lines)
    assert "SHA-256 matches" in text and "migration revision 0002" in text
    assert "network_flows                   31 / 31" in text
    assert "adis_db was not modified" in text


def test_a_damaged_backup_is_detected(clean, pg_settings, test_database, tmp_path):
    settings = settings_for(pg_settings, test_database)
    backup(settings, output_dir=tmp_path)
    (dump,) = tmp_path.glob("*.dump")
    data = bytearray(dump.read_bytes())
    data[len(data) // 2] ^= 0xFF
    dump.write_bytes(bytes(data))

    lines, ok = restore_test(settings, dump)

    assert not ok and "SHA-256 mismatch" in lines[0]
