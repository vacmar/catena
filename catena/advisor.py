"""Optional, bounded LLM advisor with local RAG-style context for 400/422/403 responses.

Strictly an input-side helper. It never sees header values or known secrets, its output must pass a strict schema
check or it is dropped (the deterministic path then continues unchanged), and it has no access to oracles,
findings or reproducer assertions. It can only (a) patch request-body fields that the operation's schema defines
and (b) name which body field feeds which known header for created-user auth adoption.
"""
from __future__ import annotations

import json
import logging
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from .headers import mask_body, scrub
from .resource_pool import ResourcePool
from .schema_check import validate
from .spec_parser import Operation, _resolve

log = logging.getLogger(__name__)
LLM = Callable[[str], str]

ADVICE_SCHEMA = {  # documented answer format sent in the prompt; enforced by validate_advice
    "type": "object", "additionalProperties": False,
    "properties": {"body_patch": {"type": "object"}, "adopt_map": {"type": "object"}, "note": {"type": "string", "maxLength": 200}},
}
_FIELD = re.compile(r"[A-Za-z0-9_.-]{1,64}")
MAX_VALUE_LEN = 256


@dataclass
class Advice:
    body_patch: dict[str, Any] = field(default_factory=dict)
    adopt_map: dict[str, str] = field(default_factory=dict)


def validate_advice(out: Any, op: Operation, headers: set[str], body_fields: set[str], secrets: set[str]) -> list[str]:
    """Errors for an advisor answer (empty list = acceptable). Messages never echo values."""
    if not isinstance(out, dict):
        return ["not an object"]
    errs = [f"unknown key {k}" for k in out if k not in ADVICE_SCHEMA["properties"]]
    props = (op.request_schema or {}).get("properties", {})
    patch, amap = out.get("body_patch", {}), out.get("adopt_map", {})
    if not isinstance(patch, dict):
        errs.append("body_patch: expected object")
        patch = {}
    if not isinstance(amap, dict):
        errs.append("adopt_map: expected object")
        amap = {}
    for k, v in patch.items():
        if k not in props:
            errs.append(f"body_patch.{k}: not a schema property")
            continue
        if isinstance(v, (dict, list)) or v is None:
            errs.append(f"body_patch.{k}: scalar required")
        elif isinstance(v, str) and (len(v) > MAX_VALUE_LEN or v in secrets or any(s in v for s in secrets)):
            errs.append(f"body_patch.{k}: rejected value")
        else:
            errs += validate(props[k], v, f"body_patch.{k}")
    low = {h.lower() for h in headers}
    for h, f in amap.items():
        if h.lower() not in low:
            errs.append(f"adopt_map.{h}: unknown header")
        elif not isinstance(f, str) or not _FIELD.fullmatch(f) or f not in body_fields:
            errs.append(f"adopt_map.{h}: unknown body field")
    if not isinstance(out.get("note", ""), str) or len(out.get("note", "")) > 200:
        errs.append("note: invalid")
    if not patch and not amap:
        errs.append("empty advice")
    return errs


class ContextStore:
    """Local retrieval over spec descriptions, prior 2xx request templates and recent error bodies."""

    def __init__(self, spec: dict[str, Any] | None = None, recent_errors: int = 8):
        self.chunks: list[tuple[str, str]] = []  # (label, text)
        self.templates: dict[str, dict] = {}  # op_id -> latest masked 2xx request body
        self.errors: deque[tuple[str, int, Any]] = deque(maxlen=recent_errors)
        if spec:
            self._index(_resolve(spec, spec))

    def _index(self, spec: dict[str, Any]) -> None:
        def walk(node: Any, label: str) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in ("description", "summary") and isinstance(v, str) and v.strip():
                        self.chunks.append((label, " ".join(v.split())))
                    elif k in ("example", "examples", "default", "enum"):
                        continue
                    else:
                        walk(v, f"{label}.{k}" if label else str(k))
            elif isinstance(node, list):
                for i in node:
                    walk(i, label)
        walk({k: spec[k] for k in ("info", "components", "securityDefinitions", "paths") if k in spec}, "")

    def observe(self, op_id: str, status: int | None, request_body: Any, response: Any, secrets: set[str]) -> None:
        if status is not None and 200 <= status < 300 and isinstance(request_body, dict):
            self.templates[op_id] = scrub(mask_body(request_body), secrets)
        elif status in (400, 403, 422):
            self.errors.append((op_id, status, scrub(mask_body(response), secrets)))

    def retrieve(self, query: str, op: Operation, limit_chars: int) -> list[str]:
        words = {w for w in re.findall(r"[a-z0-9]{3,}", f"{query} {op.op_id} {op.path}".lower())}
        scored = sorted(((len(words & set(re.findall(r"[a-z0-9]{3,}", f"{lab} {txt}".lower()))), i)
                         for i, (lab, txt) in enumerate(self.chunks)), reverse=True)
        out: list[str] = []
        used = 0
        for score, i in scored:
            if score == 0:
                break
            text = f"{self.chunks[i][0]}: {self.chunks[i][1]}"[:600]
            if used + len(text) > limit_chars:
                break
            out.append(text)
            used += len(text)
        return out


class Advisor:
    def __init__(self, llm: LLM, spec: dict[str, Any] | None = None, budget_per_op: int = 6, max_attempts: int = 2,
                 context_chars: int = 3000):
        self.llm, self.budget, self.max_attempts, self.context_chars = llm, budget_per_op, max_attempts, context_chars
        self.store = ContextStore(spec)
        self.spent: dict[str, int] = {}
        self._memo: dict[str, Advice | None] = {}
        self.stats = {"calls": 0, "accepted": 0, "rejected": 0, "errors": 0}

    def observe(self, rec: Any) -> None:  # a TraceRecord (already masked), kept as retrieval context
        self.store.observe(rec.op_id, rec.status, rec.request.get("body"), rec.response, set())

    def advise(self, op: Operation, body: Any, status: int, error: Any, pool: ResourcePool,
               ops: dict[str, Operation]) -> Advice | None:
        secrets = pool.secret_values()
        safe_err = scrub(mask_body(error), secrets)
        key = f"{op.op_id}|{status}|{json.dumps(safe_err, sort_keys=True, default=str)}"
        if key in self._memo:
            return self._memo[key]
        headers = {k for hs in pool.user_headers.values() for k in hs} | set(pool.spec_api_keys) | set(pool.adopt_map)
        body_fields = {f for o in ops.values() if o.method == "POST" and not o.path_params
                       for f in (o.request_schema or {}).get("properties", {})}
        query = json.dumps(safe_err, default=str)
        prompt = json.dumps({
            "task": "Fix the failing request. Reply with ONE JSON object: body_patch (schema properties to set) and/or "
                    "adopt_map (known header -> body field of the creating POST that supplies it). No other keys.",
            "operation": f"{op.method} {op.path}", "status": status, "request_schema": op.request_schema,
            "request_body": scrub(mask_body(body), secrets), "error": safe_err,
            "known_headers": sorted(headers), "body_fields": sorted(body_fields),
            "context": self.store.retrieve(query, op, self.context_chars),
            "last_success_template": self.store.templates.get(op.op_id),
            "recent_errors": [{"op": o, "status": s, "error": e} for o, s, e in self.store.errors][-3:],
            "answer_schema": ADVICE_SCHEMA}, default=str)
        advice: Advice | None = None
        for _ in range(max(min(self.max_attempts, self.budget - self.spent.get(op.op_id, 0)), 0)):
            self.spent[op.op_id] = self.spent.get(op.op_id, 0) + 1
            self.stats["calls"] += 1
            try:
                out = json.loads(self.llm(prompt))
            except (ValueError, TypeError, KeyError, IndexError, OSError, httpx.HTTPError):
                self.stats["errors"] += 1
                continue
            if (errs := validate_advice(out, op, headers, body_fields, secrets)):
                self.stats["rejected"] += 1
                log.warning("rejected advisor output for %s: %s", op.op_id, "; ".join(errs[:3]))
                continue
            self.stats["accepted"] += 1
            advice = Advice(dict(out.get("body_patch", {})), dict(out.get("adopt_map", {})))
            break
        self._memo[key] = advice
        return advice
