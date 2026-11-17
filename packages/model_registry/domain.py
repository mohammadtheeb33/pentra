"""Validated model identities and immutable registry snapshots, independent of estimators."""

import json
from datetime import datetime
from typing import Annotated, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from packages.database.models.model_versions import ModelStatus
from packages.events.canonical.v1 import UtcDatetime

SafeName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]
FamilyName = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
JsonObject = dict[str, JsonValue]


def checked_json(value: JsonObject) -> JsonObject:
    """Copy finite JSON objects, bounded to 256 KiB; never retain a caller's mutable map."""
    try:
        encoded = json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except (ValueError, TypeError, RecursionError):
        raise ValueError("registry metadata must be finite JSON") from None
    if len(encoded.encode()) > 256 * 1024:
        raise ValueError("registry metadata exceeds 256 KiB")
    return json.loads(encoded)  # type: ignore[no-any-return]


class ModelKey(BaseModel):
    """Identity and version are distinct; a family can contain multiple named models."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    model_type: FamilyName
    model_name: SafeName
    version: SafeName

    @property
    def artifact_path(self) -> str:
        """The only permitted object path for this version, relative to its private bucket."""
        return f"{self.model_type}/{self.model_name}/{self.version}/artifact.bin"


class AuditContext(BaseModel):
    """Trusted backend caller attribution; this is not an authentication mechanism."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    actor: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")]
    reason: Annotated[str, Field(min_length=1, max_length=512)]

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("audit reason must not be blank")
        return value.strip()


class TrainingRun(BaseModel):
    """The inputs known before training; contains no credentials or event payloads."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    key: ModelKey
    feature_schema_version: Annotated[str, Field(min_length=1, max_length=64)]
    preprocessing_version: Annotated[str, Field(min_length=1, max_length=64)]
    training_dataset: JsonObject
    hyperparameters: JsonObject
    training_started_at: UtcDatetime
    network_id: UUID | None = None
    """The network the model is trained for (None: the lab). Immutable once registered;
    a network's versions are activated only through its detector bundle."""
    scope_role: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")] | None = None
    """The address-range role of a network's role model (Step 2.21-a); None: the whole
    network. Requires ``network_id``; immutable once registered."""

    @model_validator(mode="after")
    def _role_of_network(self) -> Self:
        if self.scope_role is not None and self.network_id is None:
            raise ValueError("a role model belongs to a network")
        return self

    @field_validator("training_dataset", "hyperparameters")
    @classmethod
    def _json(cls, value: JsonObject) -> JsonObject:
        return checked_json(value)


class ModelVersion(BaseModel):
    """A detached registry snapshot; state changes go through ModelRegistry transactions."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    id: UUID
    model_type: FamilyName
    model_name: SafeName
    version: SafeName
    artifact_path: str | None
    artifact_bucket: str | None
    artifact_checksum: str | None
    feature_schema_version: str
    preprocessing_version: str
    training_dataset: JsonObject
    training_started_at: UtcDatetime
    training_completed_at: UtcDatetime | None
    metrics: JsonObject
    hyperparameters: JsonObject
    metadata: JsonObject
    status: ModelStatus
    is_active: bool
    validated_at: UtcDatetime | None
    activated_at: UtcDatetime | None
    created_at: UtcDatetime
    updated_at: UtcDatetime
    network_id: UUID | None = None
    scope_role: str | None = None

    @property
    def key(self) -> ModelKey:
        """Return the immutable identity of this version."""
        return ModelKey(
            model_type=self.model_type, model_name=self.model_name, version=self.version
        )


class RegistryEvent(BaseModel):
    """One committed lifecycle or metadata event, in id order."""

    model_config = ConfigDict(frozen=True, from_attributes=True)
    id: UUID
    version_id: UUID
    action: str
    from_status: str | None
    to_status: str
    actor: str
    reason: str
    created_at: datetime
