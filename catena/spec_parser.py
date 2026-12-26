"""Parse OpenAPI 2.0 / 3.x (JSON or YAML) into Operations."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


class Operation(BaseModel):
    op_id: str
    method: str
    path: str
    path_params: list[str] = Field(default_factory=list)
    query_params: list[str] = Field(default_factory=list)
    request_schema: dict[str, Any] | None = None
    response_schemas: dict[str, dict[str, Any]] = Field(default_factory=dict)
    security: list[dict[str, list[str]]] = Field(default_factory=list)
    security_declared: bool = False  # op-level or global `security` present (an empty list counts: explicit public)
    response_codes: list[str] = Field(default_factory=list)
    response_content_types: dict[str, list[str]] = Field(default_factory=dict)
    security_op_level: bool = False  # `security` set on the operation itself (not inherited from the global default)
    api_key_headers: list[str] = Field(default_factory=list)  # header names of apiKey schemes this op requires


def load_spec(path: str | Path) -> dict[str, Any]:
    text = Path(path).read_text()
    return json.loads(text) if str(path).endswith(".json") else yaml.safe_load(text)


def _resolve(node: Any, root: dict, seen: frozenset = frozenset()) -> Any:
    """Resolve local $ref recursively; cyclic refs are left as {}."""
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/"):
            if ref in seen:
                return {}
            target: Any = root
            for part in ref[2:].split("/"):
                target = target[part.replace("~1", "/").replace("~0", "~")]
            return _resolve(target, root, seen | {ref})
        return {k: _resolve(v, root, seen) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve(v, root, seen) for v in node]
    return node


def header_api_key_schemes(spec: dict[str, Any]) -> dict[str, str]:
    """{scheme name: header name} for apiKey security schemes located in a header."""
    defs = spec.get("securityDefinitions") if "swagger" in spec else (spec.get("components") or {}).get("securitySchemes")
    return {n: d["name"] for n, d in (defs or {}).items()
            if isinstance(d, dict) and d.get("type") == "apiKey" and d.get("in") == "header" and d.get("name")}


def parse_spec(spec: dict[str, Any]) -> list[Operation]:
    spec = _resolve(spec, spec)
    v2 = "swagger" in spec
    key_hdrs = header_api_key_schemes(spec)
    ops: list[Operation] = []
    for path, item in (spec.get("paths") or {}).items():
        shared = item.get("parameters", [])
        for method, op in item.items():
            if method.lower() not in METHODS or not isinstance(op, dict):
                continue
            eff_sec = op.get("security") if "security" in op else spec.get("security")
            params = shared + op.get("parameters", [])
            path_params = [p["name"] for p in params if p.get("in") == "path"]
            query_params = [p["name"] for p in params if p.get("in") == "query"]

            req = None
            if v2:
                body = next((p for p in params if p.get("in") == "body"), None)
                req = body.get("schema") if body else None
            else:
                content = (op.get("requestBody") or {}).get("content", {})
                media = content.get("application/json") or next(iter(content.values()), {})
                req = media.get("schema")

            resp: dict[str, dict[str, Any]] = {}
            codes: list[str] = []
            ctypes: dict[str, list[str]] = {}
            for code, r in (op.get("responses") or {}).items():
                codes.append(str(code))
                if v2:
                    schema = r.get("schema")
                    if schema:
                        ctypes[str(code)] = list(op.get("produces") or spec.get("produces") or [])
                else:
                    content = r.get("content", {})
                    media = content.get("application/json") or next(iter(content.values()), {})
                    schema = media.get("schema")
                    if content:
                        ctypes[str(code)] = list(content)
                if schema:
                    resp[str(code)] = schema

            op_id = op.get("operationId") or f"{method.lower()}_{path}".replace("/", "_").replace("{", "").replace("}", "").strip("_")
            ops.append(
                Operation(
                    op_id=op_id,
                    method=method.upper(),
                    path=path,
                    path_params=path_params,
                    query_params=query_params,
                    request_schema=req,
                    response_schemas=resp,
                    security=eff_sec or [],
                    security_declared=eff_sec is not None,
                    security_op_level="security" in op,
                    response_codes=codes,
                    response_content_types=ctypes,
                    api_key_headers=sorted({key_hdrs[n] for req_ in (eff_sec or []) if isinstance(req_, dict)
                                            for n in req_ if n in key_hdrs}),
                )
            )
    return ops


def parse_file(path: str | Path) -> list[Operation]:
    return parse_spec(load_spec(path))
