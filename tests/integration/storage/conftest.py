"""Disposable real Supabase PostgreSQL and Storage fixtures."""

from collections.abc import AsyncIterator

import pytest
from pydantic import SecretStr

from packages.model_registry.storage import SupabaseArtifactStorage
from tests.integration.database.conftest import database, database_settings, migrated_database
from tests.services import require_variable

__all__ = ["database", "database_settings", "migrated_database"]


@pytest.fixture
async def storage() -> AsyncIterator[SupabaseArtifactStorage]:
    """Backend-only storage adapter; tests must point at the disposable Storage harness."""
    async with SupabaseArtifactStorage(
        url=require_variable("TEST_SUPABASE_STORAGE_URL"),
        bucket="adis-models",
        service_role_key=SecretStr(require_variable("TEST_STORAGE_SERVICE_ROLE_KEY")),
    ) as adapter:
        yield adapter
