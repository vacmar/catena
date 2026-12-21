"""Minimal JSON-schema subset checks shared by the oracles and SLM patch validation."""
from __future__ import annotations

from typing import Any

_T = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "array": list, "object": dict}


def validate(schema: Any, v: Any, path: str = "$") -> list[str]:
    """Minimal JSON-schema subset check. Messages carry paths, never values."""
    if not isinstance(schema, dict):
        return []
    t = schema.get("type")
    types = t if isinstance(t, list) else [t]
    if v is None:
        return [] if schema.get("nullable") or "null" in types or t is None else [f"{path}: null"]
    t = next((x for x in types if x in _T), None)
    if t:
        ok = isinstance(v, _T[t]) and not (t in ("integer", "number") and isinstance(v, bool))
        if not ok:
            return [f"{path}: expected {t}"]
    errs: list[str] = []
    if "enum" in schema and v not in schema["enum"]:
        errs.append(f"{path}: enum")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        if "minimum" in schema and v < schema["minimum"]:
            errs.append(f"{path}: minimum")
        if "maximum" in schema and v > schema["maximum"]:
            errs.append(f"{path}: maximum")
    if isinstance(v, str):
        if "minLength" in schema and len(v) < schema["minLength"]:
            errs.append(f"{path}: minLength")
        if "maxLength" in schema and len(v) > schema["maxLength"]:
            errs.append(f"{path}: maxLength")
    if isinstance(v, dict):
        errs += [f"{path}.{k}: required" for k in schema.get("required", []) if k not in v]
        for k, ps in schema.get("properties", {}).items():
            if k in v:
                errs += validate(ps, v[k], f"{path}.{k}")
    if isinstance(v, list) and "items" in schema:
        for n, it in enumerate(v):
            errs += validate(schema["items"], it, f"{path}[]")
    return sorted(set(errs))


def validate_patch(schema: Any, patch: dict[str, Any]) -> list[str]:
    """Errors for an SLM patch against an object request schema (empty list = acceptable).

    - key not in `properties` -> rejected, unless additionalProperties is true or a schema (then it is validated)
    - value type/enum/range mismatch against the property schema -> rejected
    - schema missing or without declared properties -> nothing to check against, patch accepted
    """
    if not isinstance(schema, dict):
        return []
    props = schema.get("properties") or {}
    extra = schema.get("additionalProperties")
    errs: list[str] = []
    for k, v in patch.items():
        if k in props:
            errs += validate(props[k], v, f"$.{k}")
        elif props and extra in (None, False):
            errs.append(f"$.{k}: unknown key")
        elif isinstance(extra, dict):
            errs += validate(extra, v, f"$.{k}")
    return errs
