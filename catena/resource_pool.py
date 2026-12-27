"""Typed pool of values observed at runtime: IDs, tokens, payloads, headers."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlparse

from pydantic import SecretStr

from .dependency_graph import _param_resource, _resource, _singular
from .headers import (
    BODY_SECRET_RE,
    REDACTED,
    is_sensitive,
    mask_body,
    redact_custom,
    scrub,
)
from .spec_parser import Operation

TOKEN_KEYS = {"token", "access_token", "jwt", "id_token"}
NAME_KEYS = {"username", "login", "slug", "uuid", "guid", "handle", "email"}  # natural keys used in paths
CREATE_KEYS = NAME_KEYS | {"name"}  # request-body fields that identify a created resource
WRAP_KEYS = ("data", "result", "item", "user")  # single-object envelopes


CRED_FIELDS = ("token", "access_token", "password", "passwd", "secret", "apikey", "api_key", "key", "pass")
IDENT_FIELDS = ("username", "name", "login", "user", "email")


def default_field(header: str, fields: dict[str, SecretStr]) -> tuple[str | None, bool]:
    """Body field that most plausibly feeds a header: ('token', True) for X-Token, ('name', False) for X-User."""
    h = re.sub(r"[^a-z0-9]", "", header.lower())
    is_cred = any(w in h for w in ("token", "key", "secret", "pass", "auth", "cred"))
    is_ident = any(w in h for w in ("user", "name", "login", "email"))
    by_norm = {re.sub(r"[^a-z0-9]", "", k.lower()): k for k in fields}
    for cands in ((CRED_FIELDS,) if is_cred else (IDENT_FIELDS,) if is_ident else ()):
        for c in cands:
            if (k := by_norm.get(re.sub(r"[^a-z0-9]", "", c))):
                return k, is_cred
    return None, is_cred


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def location_ref(location: str | None) -> tuple[str, str] | None:
    """('user', '42') from 'http://h/api/users/42?x=1'; None when the last segment is not an id-like leaf."""
    if not location:
        return None
    segs = [unquote(x) for x in urlparse(location).path.split("/") if x]
    if len(segs) < 2:
        return None
    return _singular(segs[-2].lower()), segs[-1]


@dataclass
class ResourcePool:
    ids: dict[str, list[Any]] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)  # user -> token
    payloads: dict[str, list[dict]] = field(default_factory=dict)  # resource -> bodies
    headers: dict[str, str] = field(default_factory=dict)
    correlate: bool = False  # opt-in: also learn ids from Location headers, natural keys and nested bodies
    user_headers: dict[str, dict[str, str]] = field(default_factory=dict)  # user -> custom headers (X-User, X-Token...)
    header_scope: str = "all"  # all | secured (effective security non-empty) | op-level (explicit op `security`)
    header_skip_ops: set[str] = field(default_factory=set)
    fixed_params: dict[str, str] = field(default_factory=dict)  # path param overrides (e.g. a registered phone number)
    adopt_auth: bool = False  # opt-in: authenticate later secured ops as the user a 2xx POST just created
    adopt_map: dict[str, str] = field(default_factory=dict)  # header -> body field overrides for adoption
    created: dict[str, tuple[dict[str, SecretStr], int]] = field(default_factory=dict)  # user -> (created fields, step)
    spec_api_keys: set[str] = field(default_factory=set)  # lower-case header names of spec apiKey schemes

    def set_token(self, user: str, token: str) -> None:
        self.tokens[user] = token

    def _add(self, key: str, v: Any) -> None:
        for k in ({key, _norm(key)} if self.correlate else {key}):
            self.ids.setdefault(k, []).append(v)

    def record_response(self, op: Operation, status: int, body: Any, user: str = "default",
                        location: str | None = None, request_body: Any = None) -> None:
        if not 200 <= status < 300:
            return
        n_before = sum(map(len, self.ids.values()))
        self._record_body(op, body, user)
        if self.correlate and (ref := location_ref(location)):  # Location is the authoritative path value: last wins
            for key in dict.fromkeys((_resource(op.path), ref[0])):
                if key:
                    self._add(key, ref[1])
                    self._add(key + "id", ref[1])
        elif self.correlate and op.method == "POST" and not op.path_params and isinstance(request_body, dict) \
                and sum(map(len, self.ids.values())) == n_before:
            # created without Location or an id in the response: the natural key sent in the request is the id
            res = _resource(op.path)
            name = next((request_body[k] for k in request_body if k.lower() in CREATE_KEYS
                         and isinstance(request_body[k], str) and request_body[k]), None)
            if res and name:
                self._add(res, name)

    def _record_body(self, op: Operation, body: Any, user: str) -> None:
        if self.correlate:
            while isinstance(body, dict) and len(body) == 1 and next(iter(body)) in WRAP_KEYS \
                    and isinstance(next(iter(body.values())), (dict, list)):
                body = next(iter(body.values()))
        if isinstance(body, list):
            body = next((b for b in body if isinstance(b, dict)), None)
        if not isinstance(body, dict):
            return
        res = _resource(op.path)
        self.payloads.setdefault(res, []).append(body)
        for k, v in body.items():
            kl = k.lower()
            if kl in TOKEN_KEYS and isinstance(v, str):
                self.tokens[user] = v
            elif kl == "id" and isinstance(v, (str, int)):
                self._add(res, v)
                if self.correlate and res:  # /groups/{groupid} <- POST /groups returning {"id": ...}
                    self._add(res + "id", v)
            elif (kl.endswith("id") and isinstance(v, (str, int))) or (
                    self.correlate and kl in NAME_KEYS and isinstance(v, str) and v):
                self._add(k, v)

    def lookup(self, name: str, resource: str = "") -> Any | None:
        for key in (name, resource):
            if key and self.ids.get(key):
                return self.ids[key][-1]
            if self.correlate and key and self.ids.get(_norm(key)):
                return self.ids[_norm(key)][-1]
        return None

    def resolve_refs(self, op: Operation) -> dict[str, Any]:
        """Path-param values available in the pool (missing params omitted)."""
        out = {}
        for p in op.path_params:
            if p in self.fixed_params:
                out[p] = self.fixed_params[p]
                continue
            v = self.lookup(p, _param_resource(op.path, p))
            if v is not None:
                out[p] = v
        return out

    def adopt(self, op: Operation, status: int, body: Any, user: str, step: int) -> bool:
        """Remember the credentials/identity in the body of a 2xx creation (POST, no path params)."""
        if not (self.adopt_auth and 200 <= status < 300 and op.method == "POST" and not op.path_params
                and isinstance(body, dict)):
            return False
        fields = {k: SecretStr(v) for k, v in body.items() if isinstance(v, str) and v}
        prev = self.created.get(user)
        self.created[user] = (fields, step)
        if not self.adopted_headers(user)[1]:  # nothing credential-like resolves: keep the previous context
            if prev:
                self.created[user] = prev
            else:
                del self.created[user]
            return False
        return True

    def adopted_headers(self, user: str) -> tuple[dict[str, str], set[str]]:
        """({header: value}, {credential header names}) the created user's fields give for the known headers."""
        if not self.adopt_auth or user not in self.created:
            return {}, set()
        fields = self.created[user][0]
        names: dict[str, str] = {k.lower(): k for k in self.user_headers.get(user, {})}
        for n in [*sorted(self.spec_api_keys), *self.adopt_map]:
            names.setdefault(n.lower(), n)
        mapping = {k.lower(): v for k, v in self.adopt_map.items()}
        out: dict[str, str] = {}
        creds: set[str] = set()
        for low, disp in names.items():
            f, is_cred = default_field(disp, fields)
            f = next((k for k in fields if k == mapping[low]), None) if low in mapping else f
            if f is not None:
                out[disp] = fields[f].get_secret_value()
                if is_cred or BODY_SECRET_RE.search(f):
                    creds.add(disp)
        return (out, creds) if creds else ({}, set())

    def adopted_step_for(self, user: str, headers: dict[str, str]) -> int | None:
        """Step of the creation whose credentials these request headers carry."""
        out, _ = self.adopted_headers(user)
        return self.created[user][1] if out and any(headers.get(k) == v for k, v in out.items()) else None

    def secret_values(self) -> set[str]:
        """Known secret strings (sensitive custom header values, adopted credential fields) of length >= 4."""
        vals = {v for hs in self.user_headers.values() for k, v in hs.items() if is_sensitive(k, self.spec_api_keys)}
        for fields, _ in self.created.values():
            vals |= {sv.get_secret_value() for k, sv in fields.items() if BODY_SECRET_RE.search(k)}
        for u in self.created:
            out, creds = self.adopted_headers(u)
            vals |= {out[c] for c in creds}
        return {v for v in vals if len(v) >= 4}

    def mask_request_body(self, body: Any) -> Any:
        """Trace copy of a request body: secret-looking fields and known secret values masked (adoption mode only)."""
        return scrub(mask_body(body), self.secret_values()) if self.adopt_auth else body

    def scrub_response(self, resp: Any) -> Any:
        return scrub(resp, self.secret_values()) if self.adopt_auth else resp

    def headers_for(self, user: str = "default", op: Operation | None = None) -> dict[str, str]:
        h = dict(self.headers)
        cand = {**self.user_headers.get(user, {}), **self.adopted_headers(user)[0]}
        for k, v in (cand if self._wants_custom(op) else {}).items():
            # a spec apiKey header goes only to ops that declare it; ops with no declaration get it too
            if op is not None and k.lower() in self.spec_api_keys and op.security_declared \
                    and k.lower() not in {x.lower() for x in op.api_key_headers}:
                continue
            h[k] = v
        if user in self.tokens:
            h["Authorization"] = f"Bearer {self.tokens[user]}"
        return h

    def _wants_custom(self, op: Operation | None) -> bool:
        """Custom headers are withheld from skipped ops and, in narrower scopes, from ops that need no auth."""
        if op is None:
            return True
        if op.op_id in self.header_skip_ops:
            return False
        needs_auth = any(req for req in op.security)
        if self.header_scope == "secured":
            return needs_auth
        if self.header_scope == "op-level":
            return needs_auth and op.security_op_level
        return True

    def redact(self, headers: dict[str, str]) -> dict[str, str]:
        """Copy of headers with sensitive custom header values masked (for traces and reproducers)."""
        custom = {k.lower() for hs in self.user_headers.values() for k in hs}
        secret = set(self.spec_api_keys)
        for u in self.created:
            out, creds = self.adopted_headers(u)
            custom |= {k.lower() for k in out}
            secret |= {c.lower() for c in creds}
        out = redact_custom(headers, custom, secret) if custom else headers
        if self.adopt_auth and (known := self.secret_values()):  # e.g. a Bearer token learned from an echoed credential
            out = {k: (REDACTED if v in known else f"Bearer {REDACTED}" if v.startswith("Bearer ") and v[7:] in known else v)
                   for k, v in out.items()}
        return out

    def other_user(self, user: str) -> str | None:
        return next((u for u in [*self.tokens, *self.user_headers] if u != user), None)

    def sample_cross_user_token(self, user: str) -> str | None:
        return next((t for u, t in self.tokens.items() if u != user), None)
