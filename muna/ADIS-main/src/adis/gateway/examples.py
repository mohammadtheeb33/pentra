"""Non-sensitive example events, shared by Swagger UI and the test suite.

They are JSON files in ``adis/examples/events/{valid,invalid}`` and use only documentation
IP ranges (RFC 5737 and RFC 3849) with made-up lab host and user names.
"""

import json
from importlib.resources import files
from typing import Any, Literal

ExampleKind = Literal["valid", "invalid"]


def load_examples(kind: ExampleKind) -> dict[str, dict[str, Any]]:
    """Return ``{name: event}`` for every example of the given kind, sorted by name."""
    folder = files("adis").joinpath("examples", "events", kind)
    return {
        entry.name.removesuffix(".json"): json.loads(entry.read_text(encoding="utf-8"))
        for entry in sorted(folder.iterdir(), key=lambda item: item.name)
        if entry.name.endswith(".json")
    }


def openapi_examples() -> dict[str, dict[str, Any]]:
    """Examples for the Swagger UI drop-down: every valid event, then every invalid one."""
    examples = {
        name: {"summary": f"Valid: {name}", "value": value}
        for name, value in load_examples("valid").items()
    }
    for name, value in load_examples("invalid").items():
        examples[f"invalid_{name}"] = {"summary": f"Invalid (expect 422): {name}", "value": value}
    return examples
