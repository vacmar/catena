"""Delta-debug a trace to the smallest subset that still triggers a finding; export repros."""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .headers import REDACTED, body_env, env_name
from .oracles import Finding, Ops, run_oracles
from .resource_pool import CREATE_KEYS, NAME_KEYS
from .sequence_runner import TraceRecord


def ddmin(items: list[int], test: Callable[[list[int]], bool]) -> list[int]:
    n = 2
    while len(items) >= 2:
        size = -(-len(items) // n)
        chunks = [items[i:i + size] for i in range(0, len(items), size)]
        for c in chunks:
            if test(c):
                items, n = c, 2
                break
        else:
            for c in chunks:
                comp = [x for x in items if x not in c]
                if comp and test(comp):
                    items, n = comp, max(n - 1, 2)
                    break
            else:
                if n >= len(items):
                    break
                n = min(len(items), n * 2)
    return items


def close_deps(idxs: list[int], recs: list[TraceRecord]) -> list[int]:
    """Add earlier records that produced ids/tokens used by the selected ones."""
    keep, work = set(idxs), list(idxs)
    while work:
        i = work.pop()
        r = recs[i]
        needs = [str(v) for v in r.request["path_params"].values()]
        auth = r.request.get("headers", {}).get("Authorization", "")
        tok = auth.removeprefix("Bearer ") if auth else None
        if r.adopted_step is not None:  # the creation whose credentials this request used must stay
            for k in range(i):
                if recs[k].step == r.adopted_step and k not in keep:
                    keep.add(k)
                    work.append(k)
        for k in range(i - 1, -1, -1):
            p = recs[k]
            if p.status is None or not 200 <= p.status < 300 or not isinstance(p.response, dict):
                continue
            hit = str(p.response.get("id")) in needs or (tok and tok in p.response.values())
            body = p.request.get("body")
            hit = hit or (p.method == "POST" and isinstance(body, dict)  # created without Location/id: key sent in the request
                          and any(str(body.get(k)) in needs for k in CREATE_KEYS if body.get(k) is not None))
            hit = hit or (p.location and p.location.rstrip("/").rsplit("/", 1)[-1] in needs) \
                or any(p.response.get(k) is not None and str(p.response[k]) in needs for k in NAME_KEYS)
            if hit and k not in keep:
                keep.add(k)
                work.append(k)
                break
    return sorted(keep)


def minimize(recs: list[TraceRecord], finding: Finding, ops: Ops) -> list[int]:
    def test(idxs: list[int]) -> bool:
        return any(f.fingerprint == finding.fingerprint for f in run_oracles([recs[i] for i in idxs], ops))

    cand = list(range(max(finding.trace_indices) + 1))
    if not test(cand):
        return sorted(set(finding.trace_indices))
    small = ddmin(cand, test)
    closed = close_deps(small, recs)
    return closed if test(closed) else small


# ---- export ----
def _segments(url: str, idvars: dict[str, str], fmt: Callable[[str], str]) -> str:
    return "/".join(fmt(idvars[s]) if s in idvars else s for s in url.split("/"))


def _qs(r: TraceRecord) -> str:
    return "?" + urlencode(r.request["query"]) if r.request.get("query") else ""


def _secret_keys(body: Any) -> list[str]:
    return [k for k, v in body.items() if v == REDACTED] if isinstance(body, dict) else []


def _sh_body(body: Any) -> str:
    """Shell-quoted JSON body; masked top-level fields read CATENA_BODY_<FIELD> at replay time."""
    keys = _secret_keys(body)
    if not keys:
        return shlex.quote(json.dumps(body))
    marked = {k: (f"@@CATENA:{k}@@" if k in keys else v) for k, v in body.items()}
    parts = re.split(r"@@CATENA:(.*?)@@", json.dumps(marked))
    return "".join(shlex.quote(p) if n % 2 == 0 else f'"${{{body_env(p)}:-{REDACTED}}}"' for n, p in enumerate(parts))


def _py_body(body: Any) -> str:
    keys = _secret_keys(body)
    if not keys:
        return repr(body)
    return "{" + ", ".join(f"{k!r}: os.environ.get({body_env(k)!r}, {REDACTED!r})" if k in keys else f"{k!r}: {v!r}"
                           for k, v in body.items()) + "}"


def _sh(sub: list[TraceRecord], f: Finding, base: str) -> str:
    L = ["#!/usr/bin/env bash", f"# {f.layer} {f.evidence.get('sub')} fingerprint={f.fingerprint}",
         f': "${{BASE_URL:={base}}}"', ""]
    idv: dict[str, str] = {}
    for k, r in enumerate(sub, 1):
        url = _segments(r.url, idv, lambda v: "${%s}" % v) + _qs(r)
        c = f'curl -sS -X {r.method} "$BASE_URL{url}"'
        for h, v in r.request.get("headers", {}).items():
            if v == REDACTED or v.endswith(f" {REDACTED}"):  # secret supplied at replay time, never written here
                c += " -H " + f'"{h}: {v[:len(v) - len(REDACTED)]}${{{env_name(h)}:-{REDACTED}}}"'
            else:
                c += " -H " + shlex.quote(f"{h}: {v}")
        if r.request.get("body") is not None:
            c += " -H 'Content-Type: application/json' -d " + _sh_body(r.request["body"])
        L += [f"# step {k}: {r.method} {r.op_id}", f"resp=$({c} -w '\\n%{{http_code}}')",
              f"status_{k}=${{resp##*$'\\n'}}; body_{k}=${{resp%$'\\n'*}}",
              f'echo "[{k}] {r.method} {r.url} -> $status_{k} $body_{k}"']
        if r.status and 200 <= r.status < 300 and isinstance(r.response, dict) and "id" in r.response:
            L.append(f"ID_{k}=$(printf '%s' \"$body_{k}\" | python3 -c 'import sys,json; print(json.load(sys.stdin).get(\"id\",\"\"))' 2>/dev/null)")
            idv.setdefault(quote(str(r.response["id"]), safe=""), f"ID_{k}")
    n, e = len(sub), f.evidence["expect"]
    L.append("")
    if e["kind"] == "status_lt":
        L.append(f'[ "$status_{n}" -lt {e["value"]} ] && echo PASS || {{ echo "FAIL: bug reproduced"; exit 1; }}')
    elif e["kind"] == "status_in" and e["values"]:
        L.append(f'case "$status_{n}" in {"|".join(map(str, e["values"]))}) echo PASS;; *) echo "FAIL: bug reproduced"; exit 1;; esac')
    else:
        L.append("echo " + shlex.quote("expected: " + json.dumps(e, default=str)))
    return "\n".join(L) + "\n"


def _py(sub: list[TraceRecord], f: Finding, base: str) -> str:
    L = ["import fnmatch", "import os", "", "import httpx", "import pytest", "",
         f'BASE = os.environ.get("BASE_URL", "{base}")', "",
         "", "def _id(r):", "    try:", '        return r.json().get("id")', "    except Exception:", "        return None", "",
         "", f"def test_repro_{f.fingerprint}():  # {f.layer} {f.evidence.get('sub')}",
         "    c = httpx.Client(base_url=BASE, timeout=10)", "    ids, r = {}, {}"]
    idv: dict[str, str] = {}
    for k, r in enumerate(sub, 1):
        url = _segments(r.url, idv, lambda v: "{ids[%s]}" % v.split("_")[1])
        kw = f", params={r.request['query']!r}" if r.request.get("query") else ""
        if r.request.get("body") is not None:
            kw += f", json={_py_body(r.request['body'])}"
        if r.request.get("headers"):
            kw += ", headers={" + ", ".join(
                f"{h!r}: {v[:len(v) - len(REDACTED)]!r} + os.environ.get({env_name(h)!r}, {REDACTED!r})"
                if v == REDACTED or v.endswith(f" {REDACTED}") else f"{h!r}: {v!r}"
                for h, v in r.request["headers"].items()) + "}"
        L.append(f'    r[{k}] = c.request("{r.method}", f"{url}"{kw})')
        if r.status and 200 <= r.status < 300 and isinstance(r.response, dict) and "id" in r.response:
            L.append(f"    ids[{k}] = _id(r[{k}])")
            idv.setdefault(quote(str(r.response["id"]), safe=""), f"ID_{k}")
    n, e = len(sub), f.evidence["expect"]
    last = f"r[{n}]"
    A = {
        "status_lt": [f"assert {last}.status_code < {e.get('value')}"],
        "status_in": [f"assert {last}.status_code in {e.get('values')!r}"],
        "fields_equal": [f"body = {last}.json()",
                        f"for k, v in {({k: v for k, v in (e.get('fields') or {}).items() if v != REDACTED})!r}.items():",
                        "    assert body.get(k) == v"],  # masked secrets cannot be asserted against
        "schema": ['jsonschema = pytest.importorskip("jsonschema")', f"jsonschema.validate({last}.json(), {e.get('schema')!r})"],
        "content_type": [f'ct = {last}.headers["content-type"].split(";")[0].strip().lower()',
                         f"assert any(fnmatch.fnmatch(ct, a.lower()) for a in {e.get('allowed')!r})"],
        "no_conflict": ["from catena.oracles_ext import consistency_violations", "",
                        f"assert not consistency_violations({last}.json(), {e.get('subs')!r})"],
        "same_as": [f"prev = r[{e.get('prev', 0) + 1}]", f"assert {last}.status_code == prev.status_code",
                    f"assert {last}.text == prev.text"],
        "filter": [f"body = {last}.json()",
                   f"assert all(str(i.get({e.get('param')!r})) == str({e.get('value')!r}) for i in body if isinstance(i, dict) and {e.get('param')!r} in i)"],
    }[e["kind"]]
    return "\n".join(L + ["    " + a for a in A]) + "\n"


def export_reproducer(out_dir: Path, finding: Finding, recs: list[TraceRecord], ops: Ops, base_url: str) -> dict:
    idxs = minimize(recs, finding, ops)
    sub = [recs[i] for i in idxs]
    refound = next((x for x in run_oracles(sub, ops) if x.fingerprint == finding.fingerprint), None)
    if refound is None:  # minimization fallback: keep the original trace window
        idxs = list(range(max(finding.trace_indices) + 1))
        sub, refound = [recs[i] for i in idxs], finding
    out_dir.mkdir(parents=True, exist_ok=True)
    sh, py = out_dir / f"repro_{finding.fingerprint}.sh", out_dir / f"test_{finding.fingerprint}.py"
    sh.write_text(_sh(sub, refound, base_url))
    sh.chmod(0o755)
    py.write_text(_py(sub, refound, base_url))
    return {"fingerprint": finding.fingerprint, "trace_indices": idxs, "script": sh.name, "pytest": py.name}
