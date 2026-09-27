"""Small immutable in-memory object adapter for database lifecycle tests."""

from packages.model_registry.errors import ArtifactExistsError, ArtifactNotFoundError


class MemoryStorage:
    """Implement the same create-only semantics as private Supabase Storage."""

    bucket = "adis-models"

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    async def write(self, path: str, data: bytes) -> None:
        if path in self.objects:
            raise ArtifactExistsError("already exists")
        self.objects[path] = data

    async def read(self, path: str) -> bytes:
        if path not in self.objects:
            raise ArtifactNotFoundError("missing object")
        return self.objects[path]
