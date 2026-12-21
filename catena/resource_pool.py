"""Typed pool of values observed at runtime: IDs, tokens, payloads, headers."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .dependency_graph import _param_resource, _resource
from .spec_parser import Operation

TOKEN_KEYS = {"token", "access_token", "jwt", "id_token"}


@dataclass
class ResourcePool:
    ids: dict[str, list[Any]] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)  # user -> token
    payloads: dict[str, list[dict]] = field(default_factory=dict)  # resource -> bodies
    headers: dict[str, str] = field(default_factory=dict)

    def set_token(self, user: str, token: str) -> None:
        self.tokens[user] = token

    def record_response(self, op: Operation, status: int, body: Any, user: str = "default") -> None:
        if not 200 <= status < 300:
            return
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
                self.ids.setdefault(res, []).append(v)
            elif kl.endswith("id") and isinstance(v, (str, int)):
                self.ids.setdefault(k, []).append(v)

    def lookup(self, name: str, resource: str = "") -> Any | None:
        for key in (name, resource):
            if key and self.ids.get(key):
                return self.ids[key][-1]
        return None

    def resolve_refs(self, op: Operation) -> dict[str, Any]:
        """Path-param values available in the pool (missing params omitted)."""
        out = {}
        for p in op.path_params:
            v = self.lookup(p, _param_resource(op.path, p))
            if v is not None:
                out[p] = v
        return out

    def headers_for(self, user: str = "default") -> dict[str, str]:
        h = dict(self.headers)
        if user in self.tokens:
            h["Authorization"] = f"Bearer {self.tokens[user]}"
        return h

    def sample_cross_user_token(self, user: str) -> str | None:
        return next((t for u, t in self.tokens.items() if u != user), None)
