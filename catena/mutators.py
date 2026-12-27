"""Value generation and request mutations."""
from __future__ import annotations

import copy
from typing import Any, Iterator

from .regex_gen import from_pattern
from .resource_pool import ResourcePool
from .spec_parser import Operation

UUID0 = "00000000-0000-4000-8000-000000000001"


def generate(schema: Any) -> Any:
    """Minimal valid value for a schema (objects: required props, else all)."""
    if not isinstance(schema, dict):
        return "a"
    if "enum" in schema:
        return schema["enum"][0]
    t, fmt = schema.get("type"), schema.get("format")
    if t is None and "properties" in schema:
        t = "object"
    if t == "object":
        props = schema.get("properties", {})
        keys = schema.get("required") or list(props)
        return {k: generate(props.get(k, {})) for k in keys}
    if t == "array":
        n = schema.get("minItems", 0)
        return [generate(schema.get("items", {})) for _ in range(n)]
    if t in ("integer", "number"):
        lo, hi = schema.get("minimum"), schema.get("maximum")
        v = 0 if lo is None or lo <= 0 else lo
        if hi is not None and v > hi:
            v = hi
        return v
    if t == "boolean":
        return True
    if isinstance(schema.get("pattern"), str) and t in (None, "string"):
        v = from_pattern(schema["pattern"], schema.get("minLength", 0), schema.get("maxLength"))
        if v is not None:  # a pattern-compliant value; unsupported regexes fall through to the old defaults
            return v
    if fmt == "uuid":
        return UUID0
    if fmt == "date":
        return "2024-01-01"
    if fmt == "date-time":
        return "2024-01-01T00:00:00Z"
    if fmt == "email":
        return "a@example.com"
    v = "a" * max(schema.get("minLength", 1), 1)
    hi = schema.get("maxLength")
    return v[:hi] if isinstance(hi, int) and not isinstance(hi, bool) and 0 <= hi < len(v) else v


def _uniq(vals: list) -> list:
    out: list = []
    for v in vals:
        if v not in out:
            out.append(v)
    return out


def boundary_values(schema: dict) -> list:
    t = schema.get("type")
    out: list = []
    if t in ("integer", "number"):
        lo, hi = schema.get("minimum"), schema.get("maximum")
        if lo is not None:
            out += [lo - 1, lo]
        if hi is not None:
            out += [hi, hi + 1]
        out += [0, -1, 2**31, 2**63]
    elif t == "string":
        lo, hi = schema.get("minLength"), schema.get("maxLength")
        out += [""]
        if lo:
            out.append("a" * (lo - 1))
        if hi is not None:
            out += ["a" * hi, "a" * (hi + 1)]
        else:
            out.append("a" * 10000)
    elif t == "array":
        out += [[]]
        if schema.get("maxItems") is not None:
            out.append([generate(schema.get("items", {}))] * (schema["maxItems"] + 1))
    if "enum" in schema:
        out.append("__invalid__")
    return _uniq(out)


def type_confusion_values(schema: dict) -> list:
    t = schema.get("type")
    wrong = {"integer": ["1", 1.5, True], "number": ["1", True], "string": [1, True, ["a"]],
             "boolean": ["true", 1], "array": ["a", {}], "object": ["a", []]}.get(t, [1, "a"])
    return _uniq(wrong + [None])


def mutate_body(op: Operation, body: Any, limit: int = 30) -> Iterator[tuple[str, Any]]:
    """Yield (mutation_name, mutated_body) for boundary, type confusion, missing required."""
    schema = op.request_schema or {}
    props = schema.get("properties", {})
    if not isinstance(body, dict) or not props:
        return
    n = 0
    for name in schema.get("required", []):
        if name in body:
            b = copy.deepcopy(body)
            del b[name]
            yield f"missing:{name}", b
            n += 1
    for name, ps in props.items():
        for kind, vals in (("boundary", boundary_values(ps)), ("type", type_confusion_values(ps))):
            for v in vals:
                if n >= limit:
                    return
                b = copy.deepcopy(body)
                b[name] = v
                yield f"{kind}:{name}", b
                n += 1


def out_of_order(seq: list[str]) -> list[list[str]]:
    """Reordered/repeated variants: reversed, last-first, skip-first, repeat-last."""
    cands = [seq[::-1], seq[-1:] + seq[:-1], seq[1:], seq + seq[-1:]]
    out: list[list[str]] = []
    for c in cands:
        if c and c != seq and c not in out:
            out.append(c)
    return out


def cross_user_headers(pool: ResourcePool, user: str, op: Operation | None = None) -> dict[str, str] | None:
    """Headers carrying another user's credentials (Bearer token and custom headers), or None if no other user exists."""
    if pool.user_headers:
        other = pool.other_user(user)
        return (pool.headers_for(other, op) or None) if other else None
    tok = pool.sample_cross_user_token(user)
    return {"Authorization": f"Bearer {tok}"} if tok else None
