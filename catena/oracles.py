"""Oracles L1-L4 plus cross-user auth. Each takes the full trace and returns Findings (indices = trace positions)."""
from __future__ import annotations

import fnmatch
import hashlib
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel

from .schema_check import validate
from .sequence_runner import TraceRecord
from .spec_parser import Operation

Ops = dict[str, Operation]


class Finding(BaseModel):
    severity: str
    layer: str
    fingerprint: str
    evidence: dict[str, Any]
    trace_indices: list[int]


def _fp(*parts: Any) -> str:
    return hashlib.sha1("|".join(map(str, parts)).encode()).hexdigest()[:12]


def _ok(r: TraceRecord) -> bool:
    return r.status is not None and 200 <= r.status < 300


def _clip(x: Any, n: int = 300) -> str:
    return str(x)[:n]


# ---- L1 ----
def l1_crash(recs: list[TraceRecord], ops: Ops) -> list[Finding]:
    return [Finding(severity="high", layer="L1", fingerprint=_fp("L1", r.op_id, r.status),
                    evidence={"sub": "5xx", "op_id": r.op_id, "status": r.status, "response": _clip(r.response),
                              "mutation": r.mutation, "expect": {"kind": "status_lt", "value": 500}},
                    trace_indices=[i])
            for i, r in enumerate(recs) if r.status is not None and r.status >= 500]


# ---- L2 ----
def _code_ok(st: str, codes: list[str]) -> bool:
    return st in codes or "default" in codes or f"{st[0]}XX" in [c.upper() for c in codes]


def _media_ok(ct: str, allowed: list[str]) -> bool:
    return any(fnmatch.fnmatch(ct, a.lower()) for a in allowed)


def l2_conformance(recs: list[TraceRecord], ops: Ops) -> list[Finding]:
    out = []
    for i, r in enumerate(recs):
        op = ops.get(r.op_id)
        if not op or r.status is None or r.mutation:
            continue
        st = str(r.status)
        if op.response_codes and not _code_ok(st, op.response_codes):
            allowed = [int(c) for c in op.response_codes if c.isdigit()]
            out.append(Finding(severity="medium", layer="L2", fingerprint=_fp("L2", "status", r.op_id, st),
                               evidence={"sub": "undocumented_status", "op_id": r.op_id, "status": r.status,
                                         "declared": op.response_codes, "expect": {"kind": "status_in", "values": allowed}},
                               trace_indices=[i]))
            continue
        schema = op.response_schemas.get(st) or op.response_schemas.get("default")
        if schema and isinstance(r.response, (dict, list)):
            errs = validate(schema, r.response)
            if errs:
                out.append(Finding(severity="medium", layer="L2", fingerprint=_fp("L2", "schema", r.op_id, st, errs),
                                   evidence={"sub": "schema", "op_id": r.op_id, "status": r.status, "errors": errs,
                                             "expect": {"kind": "schema", "schema": schema}}, trace_indices=[i]))
        declared = op.response_content_types.get(st) or op.response_content_types.get("default")
        if declared and r.resp_content_type and r.status != 204:
            ct = r.resp_content_type.split(";")[0].strip().lower()
            if not _media_ok(ct, declared):
                out.append(Finding(severity="low", layer="L2", fingerprint=_fp("L2", "ctype", r.op_id, st, ct),
                                   evidence={"sub": "content_type", "op_id": r.op_id, "got": ct, "declared": declared,
                                             "expect": {"kind": "content_type", "allowed": declared}}, trace_indices=[i]))
    return out


# ---- L3 ----
_WRITES = {"POST", "PUT", "PATCH", "DELETE"}


def _key(r: TraceRecord, op: Operation) -> tuple[str, str] | None:
    if op.path_params:
        p = op.path_params[-1]
        v, tok = r.request["path_params"].get(p), "/{" + p + "}"
        return (op.path[: op.path.index(tok)], str(v)) if v is not None and tok in op.path else None
    if op.method == "POST" and _ok(r) and isinstance(r.response, dict) and "id" in r.response:
        return (op.path, str(r.response["id"]))
    return None


def _cmp_fields(exp: dict, got: Any) -> dict:
    if not isinstance(got, dict):
        return {}
    return {k: v for k, v in exp.items() if not k.lower().endswith("id") and k in got and got[k] != v}


def l3_metamorphic(recs: list[TraceRecord], ops: Ops) -> list[Finding]:
    out: list[Finding] = []
    st: dict[tuple[str, str], dict[str, Any]] = {}
    for i, r in enumerate(recs):
        op = ops.get(r.op_id)
        if not op or r.mutation or r.status is None:
            continue
        key = _key(r, op)
        if key is None:
            continue
        s = st.setdefault(key, {"fields": None, "deleted": False, "w": None, "wk": None, "put": None, "read": None})
        body = r.request.get("body")
        if op.method in _WRITES:
            if not _ok(r):
                continue
            if op.method == "PUT" and s["put"] and s["put"][1] == body and s["w"] == s["put"][0]:
                pi, _, pst, presp = s["put"]
                if pst != r.status or presp != r.response:
                    out.append(Finding(severity="medium", layer="L3", fingerprint=_fp("L3", "idempotency_put", r.op_id),
                                       evidence={"sub": "idempotency_put", "op_id": r.op_id, "first": [pst, _clip(presp)],
                                                 "second": [r.status, _clip(r.response)],
                                                 "expect": {"kind": "same_as", "prev": pi}}, trace_indices=[pi, i]))
            if op.method == "PUT":
                s["put"] = (i, body, r.status, r.response)
            s["w"], s["read"] = i, None
            if op.method == "POST":
                s.update(fields=dict(body) if isinstance(body, dict) else {}, deleted=False, wk="create")
            elif op.method == "PUT":
                s.update(fields=dict(body) if isinstance(body, dict) else {}, deleted=False, wk="update")
            elif op.method == "PATCH":
                s.update(fields={**(s["fields"] or {}), **(body if isinstance(body, dict) else {})}, wk="update")
            else:
                s.update(deleted=True, wk="delete")
                s["put"] = None
            continue
        if op.method != "GET":
            continue
        if s["deleted"]:
            if _ok(r):
                out.append(Finding(severity="high", layer="L3", fingerprint=_fp("L3", "delete_read", r.op_id),
                                   evidence={"sub": "delete_read", "op_id": r.op_id, "status": r.status,
                                             "expect": {"kind": "status_in", "values": [404, 410]}},
                                   trace_indices=[s["w"], i]))
            continue
        if s["w"] is not None and s["fields"] is not None:
            sub = "create_read" if s["wk"] == "create" else "update_read"
            if r.status == 404:
                out.append(Finding(severity="high", layer="L3", fingerprint=_fp("L3", sub, r.op_id, "missing"),
                                   evidence={"sub": sub, "op_id": r.op_id, "status": 404,
                                             "expect": {"kind": "status_in", "values": [200]}}, trace_indices=[s["w"], i]))
            elif _ok(r):
                bad = _cmp_fields(s["fields"], r.response)
                if bad:
                    out.append(Finding(severity="high", layer="L3", fingerprint=_fp("L3", sub, r.op_id, sorted(bad)),
                                       evidence={"sub": sub, "op_id": r.op_id,
                                                 "mismatch": {k: {"written": s["fields"][k], "read": r.response[k]} for k in bad},
                                                 "expect": {"kind": "fields_equal", "fields": {k: s["fields"][k] for k in bad}}},
                                       trace_indices=[s["w"], i]))
        if _ok(r):
            if s["read"] and s["read"][1] != r.response:
                out.append(Finding(severity="low", layer="L3", fingerprint=_fp("L3", "idempotency_get", r.op_id),
                                   evidence={"sub": "idempotency_get", "op_id": r.op_id,
                                             "expect": {"kind": "same_as", "prev": s["read"][0]}},
                                   trace_indices=[s["read"][0], i]))
            s["read"] = (i, r.response)
    return out


# ---- L4 ----
def l4_filter(recs: list[TraceRecord], ops: Ops) -> list[Finding]:
    out = []
    for j, r in enumerate(recs):
        op = ops.get(r.op_id)
        if not op or r.mutation or op.method != "GET" or not r.request["query"] or not _ok(r) or not isinstance(r.response, list):
            continue
        i = None
        for k in range(j - 1, -1, -1):
            p, pop = recs[k], ops.get(recs[k].op_id)
            if pop and pop.method in _WRITES and _ok(p):
                break
            if p.op_id == r.op_id and not p.request["query"] and _ok(p) and isinstance(p.response, list):
                i = k
                break
        if i is None:
            continue
        unf, flt = recs[i].response, r.response
        for param, val in r.request["query"].items():
            checks = {
                "filter_ignored": [x for x in flt if isinstance(x, dict) and param in x and str(x[param]) != str(val)],
                "filter_missing": [x for x in unf if isinstance(x, dict) and param in x and str(x[param]) == str(val) and x not in flt],
                "filter_not_subset": [x for x in flt if x not in unf],
            }
            for sub, bad in checks.items():
                if bad:
                    out.append(Finding(severity="medium", layer="L4", fingerprint=_fp("L4", sub, r.op_id, param),
                                       evidence={"sub": sub, "op_id": r.op_id, "param": param, "value": val,
                                                 "examples": [_clip(b, 120) for b in bad[:3]],
                                                 "expect": {"kind": "filter", "param": param, "value": val, "prev": i}},
                                       trace_indices=[i, j]))
    return out


# ---- auth (BOLA/IDOR) ----
def is_public(op: Operation) -> bool:
    """Spec explicitly says no authentication is needed (`security: []`, or no scheme in any requirement)."""
    return op.security_declared and not any(op.security)


def auth_cross_user(recs: list[TraceRecord], ops: Ops, security_aware: bool = False) -> list[Finding]:
    """A request sent with another user's token (cross_user_token mutation) was accepted.

    security_aware=False: every accepted swap is a high finding.
    security_aware=True, using each operation's declared security:
      explicitly public            -> no finding (the token is irrelevant)
      no security declared         -> downgraded to low (spec does not say the route needs auth)
      requires a security scheme   -> high
      operation not in `ops`       -> high
    """
    out = []
    for i, r in enumerate(recs):
        if r.mutation != "cross_user_token" or r.status is None or not 200 <= r.status < 300:
            continue
        sev, note = "high", None
        op = ops.get(r.op_id) if security_aware else None
        if op is not None:
            if is_public(op):
                continue
            if not op.security_declared:
                sev, note = "low", "spec declares no security for this operation; cannot tell if the resource is user-scoped"
        ev = {"sub": "cross_user_access", "op_id": r.op_id, "method": r.method, "url": r.url, "status": r.status,
              "expect": {"kind": "status_in", "values": [401, 403]}}
        if note:
            ev["note"] = note
        out.append(Finding(severity=sev, layer="auth", fingerprint=_fp("auth", "cross_user_access", r.op_id),
                           evidence=ev, trace_indices=[i]))
    return out


def run_oracles(recs: list[TraceRecord], ops: Ops, security_aware: bool | None = None,
                extra: Iterable[str] = (), slow_ms: float = 0) -> list[Finding]:
    """security_aware=None: on when the spec declares security anywhere; off keeps the old auth behavior.

    extra: opt-in oracles by name: "lifecycle" (create -> delete) and "consistency" (cross-field / localization)."""
    from . import oracles_ext as ext

    chosen = set(extra)
    if unknown := chosen - {"lifecycle", "consistency"}:
        raise ValueError(f"unknown oracle(s): {sorted(unknown)}")
    if security_aware is None:
        security_aware = any(o.security_declared for o in ops.values())
    seen: dict[str, Finding] = {}
    fns = [l1_crash, l2_conformance, l3_metamorphic, l4_filter, lambda r, o: auth_cross_user(r, o, security_aware)]
    if "lifecycle" in chosen:
        fns.append(lambda r, o: ext.lifecycle(r, o, slow_ms))
    if "consistency" in chosen:
        fns.append(ext.consistency)
    for fn in fns:
        for f in fn(recs, ops):
            seen.setdefault(f.fingerprint, f)
    return sorted(seen.values(), key=lambda f: (f.layer, f.trace_indices[-1]))
