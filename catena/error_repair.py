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
    low = msg.lower()
    if "uuid" in low:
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
    if s.get("type") in ("string", None) and ("minimum" in hints or "maximum" in hints):
        if "minimum" in hints:
            s["minLength"] = hints["minimum"]
    elif s.get("type") in ("integer", "number"):
        s.update({k: hints[k] for k in ("minimum", "maximum") if k in hints})
    if "format" in hints and s.get("type", "string") == "string":
        s["format"] = hints["format"]
        s.setdefault("type", "string")
    return s


def repair_by_rules(op: Operation, body: Any, error: Any) -> dict | None:
    schema = op.request_schema or {}
    props = schema.get("properties", {})
    if not props:
        return None
    new = copy.deepcopy(body) if isinstance(body, dict) else {}
    for name in schema.get("required", []):
        if name not in new:
            new[name] = generate(props.get(name, {}))
    for field, msg in _messages(error):
        if field is None:
            fields = [m for m in (g for x in _REQ.findall(msg) for g in x) if m]
            fields += [p for p in props if re.search(rf"\b{re.escape(p)}\b", msg)]
        else:
            fields = [field]
        for f in dict.fromkeys(fields):
            if f in props:
                new[f] = generate(_apply(props[f], _hints(msg)))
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
        self.spent: dict[str, int] = {}  # op_id -> SLM calls used (cap: slm_endpoint_budget)
        self._mem: dict[str, dict] = {}
        self._dir = Path(self.settings.cache_dir) / "repair"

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
        fixed = repair_by_rules(op, body, error)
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
