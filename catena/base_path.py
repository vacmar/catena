"""Resolve the base URL requests are sent to: the --target, plus a path prefix such as /rest when needed.

httpx joins `base_url` path and request path, so `--target http://h:8080/rest` plus op path `/users` already
works. Trouble starts when the spec disagrees with the target:
  * the spec's server/basePath is `/rest` but --target is a bare host      -> requests miss the prefix
  * the spec's paths already begin with `/rest` and --target also has it   -> `/rest/rest/users`
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit, urlunsplit

OFF = ""  # v1 behavior: use the target exactly as given
AUTO = "auto"


def _clean(path: str) -> str:
    """'/rest/' -> '/rest'; '' and '/' -> ''."""
    path = "/" + path.strip().strip("/") if path.strip().strip("/") else ""
    return re.sub(r"/{2,}", "/", path)


def server_base_paths(spec: dict[str, Any]) -> list[str]:
    """Path prefixes declared by the spec: OpenAPI 3 `servers[].url` (variables use their defaults) or 2.0 `basePath`."""
    if "swagger" in spec:
        return [p] if (p := _clean(str(spec.get("basePath") or ""))) else []
    out: list[str] = []
    for srv in spec.get("servers") or []:
        if not isinstance(srv, dict) or not isinstance(srv.get("url"), str):
            continue
        url = srv["url"]
        for name, var in (srv.get("variables") or {}).items():
            url = url.replace("{" + name + "}", str((var or {}).get("default", "")))
        path = urlsplit(url).path if "://" in url or url.startswith("//") else url.split("?")[0]
        if (p := _clean(path)) and p not in out:
            out.append(p)
    return out


def resolve_base_url(target: str, mode: str = OFF, server_paths: Iterable[str] = (), op_paths: Iterable[str] = ()) -> str:
    """mode: ''(off, v1) | 'auto' | an explicit prefix such as '/rest' (replaces any path in target)."""
    if not mode:
        return target
    parts = urlsplit(target)
    tp = _clean(parts.path)
    if mode != AUTO:
        return urlunsplit((parts.scheme, parts.netloc, _clean(mode), "", "")).rstrip("/")
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    paths = [p for p in op_paths if p]
    if tp and paths and all(p == tp or p.startswith(tp + "/") for p in paths):
        return origin  # the spec paths already carry the prefix
    if not tp and (sp := list(server_paths)):
        return origin + sp[0]
    return target.rstrip("/") if tp else target
