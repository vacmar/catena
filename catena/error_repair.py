"""400/422 repair: deterministic rules first, optional bounded SLM fallback."""
from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Callable

import httpx

from .config import Settings
from .mutators import generate
from .schema_check import validate_patch
from .spec_parser import Operation

SLM = Callable[[str], str]
log = logging.getLogger(__name__)
CACHE_VERSION = "v2"  # bump to invalidate every cached SLM patch

_ENUM = re.compile(r"(?:one of|must be|expected|allowed(?: values)?)[^\[\{(]*[\[\{(]([^\]\})]+)[\]\})]", re.I)
_MIN = re.compile(r"(?:>=|greater than or equal to|at least|minimum|min(?:imum)? (?:length|value)?)\D{0,12}?(-?\d+)", re.I)
_MAX = re.compile(r"(?:<=|less than or equal to|at most|maximum|max(?:imum)? (?:length|value)?)\D{0,12}?(-?\d+)", re.I)
_REQ = re.compile(r"""['"`](\w+)['"`]\s+is a required|required (?:property|field)[:\s]+['"`]?(\w+)|missing (?:required )?(?:field|parameter)[:\s]+['"`]?(\w+)""", re.I)


def _messages(err: Any) -> list[tuple[str | None, str]]:
    """Normalize error body to [(field|None, message)]."""
    if isinstance(err, dict):
        for key in ("detail", "errors", "violations"):
            items = err.get(key)
            if isinstance(items, list) and items and all(isinstance(i, dict) for i in items):
                out = []
                for i in items:
                    loc = i.get("loc") or i.get("path") or i.get("field")
                    f = None
                    if isinstance(loc, list) and loc:
                        f = str(loc[-1])
                    elif isinstance(loc, str):
                        f = loc.split(".")[-1]
                    out.append((f, str(i.get("msg") or i.get("message") or i)))
                return out
    return [(None, err if isinstance(err, str) else json.dumps(err, default=str))]


# a regex quoted in an error ("must match \"^[a-z]{6,}$\""), or an anchored one standing alone
_PAT_Q = re.compile(r"""(?:pattern|regexp?|regular expression|match(?:es)?)\W{0,6}?\\?["'`]([^"'`]*?)\\?["'`]""", re.IGNORECASE)
_PAT_ANCHORED = re.compile(r"(\^[^\s\"'`]*\$)")


def _pattern_hint(msg: str) -> str | None:
    for rx in (_PAT_ANCHORED, _PAT_Q):
        for m in rx.finditer(msg):
            cand = m.group(1)
            try:
                re.compile(cand)
            except re.error:
                continue
            if cand and any(c in cand for c in "[]^$\\+*{}()|"):  # looks like a regex, not a plain word
                return cand
    return None


ITEM_KEYS = ("errors", "violations", "detail", "details", "validationErrors", "fieldErrors")
LEARNABLE = ("pattern", "minLength", "maxLength", "format", "enum")


def _is_item(x: Any) -> bool:
    return isinstance(x, dict) and bool(x.get("keyword") or x.get("instance") or x.get("pointer"))


def error_items(err: Any) -> list[dict]:
    """Per-field validation error objects in a JSON error body (top-level list, `errors[]`, or one level down)."""
    if isinstance(err, list):
        return [i for i in err if _is_item(i)]
    if not isinstance(err, dict):
        return []
    for key in ITEM_KEYS:
        v = err.get(key)
        if isinstance(v, list) and (items := [i for i in v if _is_item(i)]):
            return items
    for v in err.values():
        if isinstance(v, dict) and (items := error_items(v)):
            return items
    return []


def _segments(ptr: Any) -> list[str] | None:
    """JSON pointer ('/name', '/a~1b'), dotted path ('.name', '$.name') or list -> path segments."""
    if isinstance(ptr, list):
        return [str(p) for p in ptr] or None
    if not isinstance(ptr, str) or not ptr.strip():
        return None
    p = ptr.strip()
    if p.startswith("/"):
        segs = [s.replace("~1", "/").replace("~0", "~") for s in p.split("/")[1:]]
    else:
        segs = [s for s in re.split(r"[.\[\]]", p.removeprefix("$").removeprefix("body")) if s]
    return segs or None


def item_field(item: dict) -> str | None:
    """Top-level body field an error item points at (None when it points at the root or a nested value)."""
    inst = item.get("instance")
    for cand in (inst.get("pointer") if isinstance(inst, dict) else inst, item.get("pointer"), item.get("instancePath"),
                 item.get("dataPath"), item.get("field"), item.get("path"), item.get("loc")):
        segs = _segments(cand)
        if segs:
            segs = [s for s in segs if s != "body"]
            return segs[0] if len(segs) == 1 else None
    return None


def _num(*vals: Any) -> int | None:
    return next((int(v) for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0), None)


def item_hints(item: dict) -> dict[str, Any]:
    """Constraint hints from one structured error: fge/networknt style (`regex`, `minLength`, ...) or ajv (`params`)."""
    kw = str(item.get("keyword") or "")
    params = item.get("params") if isinstance(item.get("params"), dict) else {}
    h: dict[str, Any] = {}
    if kw == "pattern":
        rx = item.get("regex") or item.get("pattern") or params.get("pattern")
        if isinstance(rx, str):
            try:
                re.compile(rx)
                h["pattern"] = rx
            except re.error:
                pass
    elif kw == "minLength":
        if (n := _num(item.get("minLength"), params.get("limit"), item.get("required"), item.get("min"))) is not None:
            h["minLength"] = n
    elif kw == "maxLength":
        if (n := _num(item.get("maxLength"), params.get("limit"), item.get("required"), item.get("max"))) is not None:
            h["maxLength"] = n
    elif kw == "format":
        f = item.get("attribute") or item.get("format") or params.get("format")
        if isinstance(f, str):
            h["format"] = f
    elif kw == "enum":
        vals = item.get("enum") or params.get("allowedValues")
        if isinstance(vals, list) and vals:
            h["enum"] = vals
    return h


def structured_hints(err: Any) -> dict[str, dict[str, Any]]:
    """{body field: merged hints} from structured validation errors; items without a usable field are skipped."""
    out: dict[str, dict[str, Any]] = {}
    for item in error_items(err):
        if (f := item_field(item)) and (h := item_hints(item)):
            out.setdefault(f, {}).update(h)
    return out


def _prop(props: dict, name: str) -> str | None:
    if name in props:
        return name
    return next((p for p in props if p.lower() == name.lower()), None)


def _hints(msg: str) -> dict[str, Any]:
    h: dict[str, Any] = {}
    m = _ENUM.search(msg)
    if m:
        vals = [v.strip().strip("'\"") for v in re.split(r"[,|]", m.group(1)) if v.strip()]
        if vals:
            h["enum"] = vals
    if (m := _MIN.search(msg)):
        h["minimum"] = int(m.group(1))
    if (m := _MAX.search(msg)):
        h["maximum"] = int(m.group(1))
    if (pat := _pattern_hint(msg)):
        h["pattern"] = pat
    low = msg.lower()
    if "uuid" in low and "pattern" not in h:
        h["format"] = "uuid"
    elif "date-time" in low or "datetime" in low:
        h["format"] = "date-time"
    elif "date" in low:
        h["format"] = "date"
    return h


def _apply(schema: dict, hints: dict) -> dict:
    s = copy.deepcopy(schema)
    if "enum" in hints:
        s["enum"] = hints["enum"]
    for k in ("minLength", "maxLength"):
        if k in hints and s.get("type") in ("string", None):
            s[k] = hints[k]
            s["type"] = "string"
    if s.get("type") in ("string", None) and ("minimum" in hints or "maximum" in hints):
        if "minimum" in hints:
            s["minLength"] = hints["minimum"]
    elif s.get("type") in ("integer", "number"):
        s.update({k: hints[k] for k in ("minimum", "maximum") if k in hints})
    if "pattern" in hints and s.get("type") in ("string", None):
        s["pattern"] = hints["pattern"]
        s["type"] = "string"
        s.pop("format", None)
    if "format" in hints and "pattern" not in hints and s.get("type", "string") == "string":
        s["format"] = hints["format"]
        s.setdefault("type", "string")
    return s


def repair_by_rules(op: Operation, body: Any, error: Any, learned: dict[str, dict] | None = None) -> dict | None:
    """learned (optional out-param): {field: schema constraints} discovered from the error, e.g. {"pattern": ...}."""
    schema = op.request_schema or {}
    props = schema.get("properties", {})
    if not props:
        return None
    new = copy.deepcopy(body) if isinstance(body, dict) else {}
    for name in schema.get("required", []):
        if name not in new:
            new[name] = generate(props.get(name, {}))
    done: set[str] = set()
    for field, hints in structured_hints(error).items():
        if (f := _prop(props, field)):
            patched = _apply(props[f], hints)
            new[f] = generate(patched)
            done.add(f)
            if learned is not None:  # remembered per operation and applied to every later body
                learned.setdefault(f, {}).update({k: patched[k] for k in LEARNABLE if k in hints and k in patched})
    for item in error_items(error):  # `required` errors list the missing fields
        for m in item.get("missing", []) if item.get("keyword") == "required" and isinstance(item.get("missing"), list) else []:
            if (f := _prop(props, str(m))) and f not in new:
                new[f] = generate(props[f])
    for field, msg in ([] if done else _messages(error)):  # structured errors are authoritative; no text guessing
        if field is None:
            fields = [m for m in (g for x in _REQ.findall(msg) for g in x) if m]
            fields += [p for p in props if re.search(rf"\b{re.escape(p)}\b", msg)]
        else:
            fields = [field]
        hints = _hints(msg)
        if not fields and "pattern" in hints:  # message names no field: the string field that violates it
            rx = re.compile(hints["pattern"])
            fields = [p for p, ps in props.items() if isinstance(new.get(p), str)
                      and ps.get("type", "string") == "string" and not rx.search(new[p])]
        for f in dict.fromkeys(fields):
            if f in props and f not in done:
                patched = _apply(props[f], hints)
                new[f] = generate(patched)
                if learned is not None and "pattern" in hints:
                    learned.setdefault(f, {}).update({k: patched[k] for k in ("pattern", "minLength") if k in patched})
    return new if new != body else None


def http_slm(base_url: str, model: str, api_key: str | None = None, timeout: float = 30.0,
             transport: httpx.BaseTransport | None = None) -> SLM:
    """OpenAI-compatible chat-completions backend (works with Ollama's /v1 endpoint), JSON mode, temperature 0."""
    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}

    def call(prompt: str) -> str:
        payload = {"model": model, "temperature": 0, "response_format": {"type": "json_object"},
                   "messages": [{"role": "system", "content": "Reply with a single JSON object and nothing else."},
                                {"role": "user", "content": prompt}]}
        with httpx.Client(timeout=timeout, transport=transport) as c:
            r = c.post(url, json=payload, headers=headers)
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
    return call


class RepairEngine:
    def __init__(self, settings: Settings | None = None, slm: SLM | None = None):
        self.settings = settings or Settings()
        st = self.settings
        if slm is None and st.slm_enabled and st.slm_base_url and st.slm_model:
            key = st.slm_api_key.get_secret_value() if st.slm_api_key else None  # only unwrapped here
            slm = http_slm(st.slm_base_url, st.slm_model, key)
        if slm is None and st.slm_enabled and not (st.slm_base_url and st.slm_model):
            missing = [n for n, v in (("slm_base_url", st.slm_base_url), ("slm_model", st.slm_model)) if not v]
            log.warning("slm_enabled=True but %s not set (CATENA_%s); SLM repair disabled, using rules only",
                        " and ".join(missing), " / CATENA_".join(m.upper() for m in missing))
        self.slm = slm
        self.slm_calls = 0
        self.learned: dict[str, dict[str, dict]] = {}  # op_id -> field -> constraints learned from errors (pattern, ...)
        self.spent: dict[str, int] = {}  # op_id -> SLM calls used (cap: slm_endpoint_budget)
        self._mem: dict[str, dict] = {}
        self._dir = Path(self.settings.cache_dir) / "repair"

    def schema_for(self, op: Operation) -> dict | None:
        """Request schema with constraints learned from earlier 400/422 errors merged in."""
        if not (learned := self.learned.get(op.op_id)) or not op.request_schema:
            return op.request_schema
        s = copy.deepcopy(op.request_schema)
        for f, c in learned.items():
            if f in s.get("properties", {}):
                s["properties"][f].update(c)
        return s

    @staticmethod
    def err_sig(status: int, error: Any) -> str:
        text = " ".join(m for _, m in _messages(error))
        cleaned = re.sub(r"\s+", " ", text).strip().lower()
        return f"{status}:{cleaned}"

    @staticmethod
    def _key(op: Operation, sig: str) -> str:
        """Per op, method, path, request schema and error, so patches do not leak across specs."""
        schema = json.dumps(op.request_schema, sort_keys=True, default=str)
        parts = (CACHE_VERSION, op.op_id, op.method, op.path, schema, sig)
        return hashlib.sha256("\0".join(parts).encode()).hexdigest()

    def _cache_get(self, key: str) -> dict | None:
        """Cached patch, or None on a miss or any unreadable/invalid entry."""
        if key in self._mem:
            return self._mem[key]
        try:
            patch = json.loads((self._dir / f"{key}.json").read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as e:  # unreadable or corrupt: a miss; rewritten on the next success
            log.warning("ignoring bad SLM cache entry %s: %s", key[:12], e)
            return None
        if not isinstance(patch, dict):
            log.warning("ignoring bad SLM cache entry %s: not a JSON object", key[:12])
            return None
        self._mem[key] = patch
        return patch

    def _cache_put(self, key: str, patch: dict) -> None:
        self._mem[key] = patch
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            tmp = self._dir / f"{key}.json.tmp"
            tmp.write_text(json.dumps(patch))
            os.replace(tmp, self._dir / f"{key}.json")  # atomic: no half-written entries
        except OSError as e:  # keep the in-memory copy; persistence is best effort
            log.warning("could not write SLM cache entry %s: %s", key[:12], e)

    def repair(self, op: Operation, body: Any, status: int, error: Any) -> dict | None:
        if status not in (400, 422):
            return None
        learned: dict[str, dict] = {}
        fixed = repair_by_rules(op, body, error, learned)
        for f, c in learned.items():
            self.learned.setdefault(op.op_id, {}).setdefault(f, {}).update(c)
        if fixed is not None:
            return fixed
        if not self.settings.slm_enabled or self.slm is None:
            return None
        key = self._key(op, self.err_sig(status, error))
        patch = self._cache_get(key)
        if patch is not None and (errs := validate_patch(op.request_schema, patch)):
            log.warning("ignoring cached SLM patch for %s: %s", op.op_id, "; ".join(errs[:3]))
            patch = None
        if patch is None:
            prompt = json.dumps({"task": "Return ONLY a JSON object of fields to set so the request passes validation.",
                                 "operation": f"{op.method} {op.path}", "schema": op.request_schema,
                                 "request_body": body, "error": error}, default=str)
            left = self.settings.slm_endpoint_budget - self.spent.get(op.op_id, 0)
            for _ in range(max(min(self.settings.slm_max_retries, left), 0)):
                self.slm_calls += 1
                self.spent[op.op_id] = self.spent.get(op.op_id, 0) + 1
                try:
                    out = json.loads(self.slm(prompt))
                except (ValueError, TypeError, KeyError, IndexError, httpx.HTTPError):
                    continue
                if not isinstance(out, dict):
                    continue
                if (errs := validate_patch(op.request_schema, out)):  # never cache or apply an invalid patch
                    log.warning("rejected SLM patch for %s: %s", op.op_id, "; ".join(errs[:3]))
                    continue
                patch = out
                self._cache_put(key, patch)
                break
        if patch is None:
            return None
        merged = {**(body if isinstance(body, dict) else {}), **patch}
        return merged if merged != body else None
