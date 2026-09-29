"""Compare registry-recorded contracts with the contracts an artifact carries."""

import json
from collections.abc import Mapping

from pydantic import BaseModel, ValidationError


def describes[ContractT: BaseModel](recorded: object, actual: ContractT) -> bool:
    """Whether registry JSON ``recorded`` parses to exactly ``actual``.

    Parsing (instead of comparing raw dictionaries) lets a contract gain fields with
    defaults: an artifact registered before the field existed still matches, while any
    recorded value that disagrees, or a record that no longer validates, does not.
    """
    if not isinstance(recorded, Mapping):
        return False
    try:
        return type(actual).model_validate_json(json.dumps(recorded)) == actual
    except (ValidationError, TypeError, ValueError):
        return False
