"""Custom request headers (apiKey / X-User / X-Token style): parsing and redaction."""
from __future__ import annotations

import re
from typing import Any

REDACTED = "<redacted>"
SENSITIVE_RE = re.compile(r"token|secret|password|passwd|api[-_]?key|auth|cookie|session|credential", re.IGNORECASE)


def parse_header(text: str) -> tuple[str, str]:
    """'Name: value' -> (name, value). Raises ValueError on a malformed pair."""
    name, sep, value = text.partition(":")
    name, value = name.strip(), value.strip()
    if not sep or not name or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
        raise ValueError(f"invalid header {name or text!r}: expected 'Name: value'")
    return name, value


def is_sensitive(name: str, spec_api_keys: frozenset[str] | set[str] = frozenset()) -> bool:
    return name.lower() in spec_api_keys or bool(SENSITIVE_RE.search(name))


def redact_custom(headers: dict[str, str], custom: set[str], spec_api_keys: set[str] | frozenset[str] = frozenset()) -> dict[str, str]:
    """Mask values of sensitive *custom* headers. Authorization (Bearer) is left to existing behavior."""
    return {k: (REDACTED if k.lower() in custom and is_sensitive(k, spec_api_keys) else v) for k, v in headers.items()}


def body_env(field: str) -> str:
    return "CATENA_BODY_" + re.sub(r"[^A-Za-z0-9]", "_", field).upper()


def env_name(header: str) -> str:
    return "CATENA_HDR_" + re.sub(r"[^A-Za-z0-9]", "_", header).upper()


BODY_SECRET_RE = re.compile(r"token|secret|passw|api[-_]?key|credential", re.IGNORECASE)


def mask_body(obj: Any, extra: frozenset[str] | set[str] = frozenset()) -> Any:
    """Copy of a JSON value with string values of secret-looking keys (token, password, ...) masked."""
    if isinstance(obj, dict):
        return {k: (REDACTED if isinstance(v, str) and v and (BODY_SECRET_RE.search(k) or k.lower() in extra)
                    else mask_body(v, extra)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_body(v, extra) for v in obj]
    return obj


def scrub(obj: Any, secrets: set[str] | frozenset[str]) -> Any:
    """Copy of a JSON value with any string equal to a known secret masked."""
    if not secrets:
        return obj
    if isinstance(obj, str):
        return REDACTED if obj in secrets else obj
    if isinstance(obj, dict):
        return {k: scrub(v, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v, secrets) for v in obj]
    return obj
