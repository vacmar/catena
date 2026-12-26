"""Precondition / blocked reporting: responses that say an external prerequisite is missing.

A 500 or 4xx caused by "number is not registered" or a missing credential says nothing about the API's logic. It must
be reported as Blocked, never counted as a finding (false positive) or as a missed bug (false negative).
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .sequence_runner import TraceRecord

BLOCKED_STATUSES = frozenset({412, 424, 428})  # Precondition Failed / Failed Dependency / Precondition Required
DEFAULT_PATTERNS = (
    r"\b(?:is|are|was)\s+not\s+registered\b", r"\bunregistered\b", r"\bnot\s+registered\b",
    r"\bno\s+(?:such\s+)?(?:registered\s+)?(?:account|user|number|device|session)\b",
    r"\b(?:account|number|device)\b.{0,40}\bnot\s+(?:found|linked|verified|registered|available)\b",
    r"\bmust\s+(?:be\s+)?(?:registered|linked|verified|logged\s+in)\b",
    r"\b(?:register|link|verify)\b.{0,30}\bfirst\b", r"\bcaptcha\b", r"\bverification\s+(?:code\s+)?(?:required|needed)\b",
    r"\bprerequisites?\b", r"\bprecondition\b", r"\brequires?\s+(?:a\s+)?(?:registered|linked|valid)\s+(?:account|number|device)\b",
)


@dataclass
class BlockedPolicy:
    patterns: list[re.Pattern] = field(default_factory=list)

    @classmethod
    def build(cls, extra: Iterable[str] = ()) -> BlockedPolicy:
        pats = []
        for p in (*DEFAULT_PATTERNS, *extra):
            try:
                pats.append(re.compile(p, re.IGNORECASE))
            except re.error:
                continue  # a bad user pattern never breaks a run
        return cls(pats)


def _text(resp: Any) -> str:
    if isinstance(resp, str):
        return resp[:4000]
    try:
        return json.dumps(resp, default=str)[:4000]
    except (TypeError, ValueError):
        return ""


def classify(status: int | None, response: Any, request_headers: dict[str, Any] | None, policy: BlockedPolicy) -> str | None:
    """Reason a response is a blocked precondition, else None."""
    if status is None:
        return None
    if status in BLOCKED_STATUSES:
        return f"status:{status}"
    if status in (401, 403) and not request_headers:
        return "auth_required"  # nothing was presented, so the API was never really exercised
    if status >= 400:
        text = _text(response)
        for rx in policy.patterns:
            if rx.search(text):
                return f"pattern:{rx.pattern[:40]}"
    return None


def classify_record(r: TraceRecord, policy: BlockedPolicy) -> str | None:
    if r.mutation:  # a mutated request is expected to be rejected
        return None
    return classify(r.status, r.response, r.request.get("headers"), policy)


def blocked_report(recs: list[TraceRecord], policy: BlockedPolicy) -> dict[str, Any]:
    idx, reasons, ops = [], {}, {}
    for i, r in enumerate(recs):
        why = classify_record(r, policy)
        if why is None:
            continue
        idx.append(i)
        reasons[why] = reasons.get(why, 0) + 1
        o = ops.setdefault(r.op_id, {"count": 0, "reasons": [], "first_trace_index": i})
        o["count"] += 1
        if why not in o["reasons"]:
            o["reasons"].append(why)
    return {"count": len(idx), "by_reason": reasons, "ops": ops, "trace_indices": idx}
