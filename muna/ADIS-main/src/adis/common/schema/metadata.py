"""Checks for the free-form ``metadata`` object carried by every security event."""

import re
from collections.abc import Iterator
from functools import lru_cache
from typing import Any

# Reserved metadata keys with a fixed meaning and type (validated in security_event.py).
WINDOWS_EVENT_ID_KEY = "windows_event_id"
WINDOWS_RECORD_ID_KEY = "windows_record_id"
WINDOWS_CHANNEL_KEY = "windows_channel"

# Key names are compared in a compact form: lower-cased, with everything except letters and
# digits removed. "Password", "user_password", "api-key" and "X-Api-Key" all match.
_SECRET_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "secret",
    "privatekey",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "sessiontoken",
    "bearertoken",
    "authtoken",
    "csrftoken",
    "sessionkey",
)
# Short names that are only secret-like as an exact match ("token_elevation_type" is fine).
_SECRET_KEYS = frozenset(
    {
        "pwd",
        "pass",
        "token",
        "authorization",
        "proxyauthorization",
        "cookie",
        "setcookie",
        "credential",
        "credentials",
        "nthash",
        "lmhash",
        "ntlmhash",
    }
)
# Well-known Windows / Active Directory fields that mention passwords but never contain one.
_NON_SECRET_KEYS = frozenset(
    {
        "passwordlastset",
        "passwordneverexpires",
        "passwordnotrequired",
        "passwordexpired",
    }
)

_NOT_ALPHANUMERIC = re.compile(r"[^a-z0-9]")


def compact_key(key: str) -> str:
    """Lower-case ``key`` and drop every character that is not a letter or digit."""
    return _NOT_ALPHANUMERIC.sub("", key.lower())


@lru_cache(maxsize=4096)  # pure function of the name; the same keys repeat in every event
def is_secret_key(key: str) -> bool:
    """True if a metadata key name suggests it holds a password, token or other secret."""
    compact = compact_key(key)
    if compact in _NON_SECRET_KEYS:
        return False
    return compact in _SECRET_KEYS or any(fragment in compact for fragment in _SECRET_KEY_FRAGMENTS)


def iter_keys(metadata: dict[str, Any], root: str = "metadata") -> Iterator[tuple[str, str]]:
    """Yield ``(path, key)`` for every object key in ``metadata``, nested ones included.

    Walks with an explicit stack instead of recursion, so hostile nesting cannot exhaust it.
    """
    stack: list[tuple[Any, str]] = [(metadata, root)]
    while stack:
        value, path = stack.pop()
        if isinstance(value, dict):
            for key, child in value.items():
                child_path = f"{path}.{key}"
                yield child_path, key
                stack.append((child, child_path))
        elif isinstance(value, list):
            stack.extend((child, f"{path}[{index}]") for index, child in enumerate(value))


def nesting_depth(value: Any) -> int:
    """Count nested objects and arrays: a scalar is 0, ``{}`` is 1, ``{"a": {"b": 1}}`` is 2."""
    deepest = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, level = stack.pop()
        if isinstance(current, dict):
            children = list(current.values())
        elif isinstance(current, list):
            children = current
        else:
            continue
        deepest = max(deepest, level)
        stack.extend((child, level + 1) for child in children)
    return deepest
