"""Registry records are compared as parsed contracts, so contracts can gain fields."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from packages.model_registry.records import describes


class Contract(BaseModel):
    """A recorded contract that later gained ``added``."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    widths: tuple[int, ...]
    rate: Annotated[float, Field(gt=0)]
    added: bool = False


def test_a_record_written_before_a_field_existed_still_describes_the_artifact() -> None:
    assert describes({"widths": [8, 4], "rate": 0.1}, Contract(widths=(8, 4), rate=0.1))


def test_disagreeing_or_invalid_records_do_not_describe_the_artifact() -> None:
    actual = Contract(widths=(8, 4), rate=0.1)

    assert not describes({"widths": [8, 4], "rate": 0.2}, actual)
    assert not describes({"widths": [8, 4], "rate": 0.1, "added": True}, actual)
    assert not describes({"widths": [8, 4], "rate": 0.1, "unknown": 1}, actual)
    assert not describes({"widths": [8, 4], "rate": -1}, actual)
    assert not describes(None, actual)
    assert not describes([8, 4], actual)
