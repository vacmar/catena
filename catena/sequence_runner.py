"""Async dependency-ordered sequence execution."""
from __future__ import annotations

import random
import time
from typing import Any
from urllib.parse import quote

import httpx
import networkx as nx
from pydantic import BaseModel

from .advisor import Advisor
from .dependency_graph import DependencyGraph, _resource
from .error_repair import RepairEngine
from .mutators import cross_user_headers, generate, mutate_body
from .resource_pool import ResourcePool

MAX_REPAIRS = 3


class TraceRecord(BaseModel):
    step: int
    user: str
    op_id: str
    method: str
    url: str
    request: dict[str, Any]
    status: int | None
    response: Any = None
    error: str | None = None
    repaired: bool = False
    mutation: str | None = None
    elapsed_ms: float = 0.0
    resp_content_type: str | None = None
    t_s: float = 0.0  # seconds since runner start
    adopted_step: int | None = None  # step of the creation whose credentials this request carried (adoption mode)
    location: str | None = None  # response Location header (kept for correlation-aware minimization)


PHASE = {"POST": 0, "PUT": 1, "PATCH": 1, "GET": 2, "DELETE": 3}


def plan_sequences(graph: DependencyGraph, seeds: list[int]) -> list[list[str]]:
    """Topological orders (deduplicated). The first follows CRUD phase order
    (create, update, read, delete); the rest are seeded random orders."""
    g = graph.graph
    out: list[list[str]] = []
    for n, seed in enumerate(seeds):
        rng = random.Random(seed)
        rank = {k: (PHASE.get(graph.ops[k].method, 2), k) if n == 0 else rng.random() for k in g.nodes}
        try:
            seq = list(nx.lexicographical_topological_sort(g, key=rank.get))
        except nx.NetworkXUnfeasible:
            seq = sorted(g.nodes, key=rank.get)
        if seq not in out:
            out.append(seq)
    return out


class SequenceRunner:
    def __init__(self, client: httpx.AsyncClient, graph: DependencyGraph,
                 pool: ResourcePool | None = None, repair: RepairEngine | None = None, sink=None,
                 advisor: Advisor | None = None):
        self.client, self.graph, self.sink, self.advisor = client, graph, sink, advisor
        self.t0 = time.perf_counter()
        self.pool = pool or ResourcePool()
        self.repair = repair or RepairEngine()
        self.step = 0

    def build_request(self, op_id: str, user: str) -> dict[str, Any]:
        op = self.graph.ops[op_id]
        pp = {p: "0" for p in op.path_params}
        pp.update(self.pool.resolve_refs(op))
        body = generate(self.repair.schema_for(op)) if op.request_schema else None
        if isinstance(body, dict):
            for k in body:
                if k.lower().endswith("id") and (v := self.pool.lookup(k)) is not None:
                    body[k] = v
        if op.method in ("PUT", "PATCH") and isinstance(body, dict):  # distinct value so persistence is observable
            props = (op.request_schema or {}).get("properties", {})
            for k, v in body.items():
                ps = props.get(k, {})
                if (isinstance(v, str) and not k.lower().endswith("id") and not {"enum", "format"} & set(ps)
                        and len(v) + 4 <= ps.get("maxLength", 10**9)):
                    body[k] = v + "-upd"
        return {"path_params": pp, "query": {}, "body": body, "headers": self.pool.headers_for(user, op)}

    async def _call(self, op_id: str, req: dict, user: str, mutation: str | None = None,
                    repair: bool = True) -> list[TraceRecord]:
        op = self.graph.ops[op_id]
        recs: list[TraceRecord] = []
        repaired = False
        for _ in range(MAX_REPAIRS + 1):
            url = op.path
            for k, v in req["path_params"].items():
                url = url.replace("{" + k + "}", quote(str(v), safe=""))
            t0, status, resp, err, ctype, loc = time.perf_counter(), None, None, None, None, None
            try:
                r = await self.client.request(op.method, url, params=req["query"] or None,
                                              json=req["body"] if req["body"] is not None else None,
                                              headers=req["headers"])
                status = r.status_code
                ctype = r.headers.get("content-type")
                loc = r.headers.get("location")
                try:
                    resp = r.json()
                except ValueError:
                    resp = r.text
            except httpx.HTTPError as e:
                err = f"{type(e).__name__}: {e}"
            adopted_step = self.pool.adopted_step_for(user, req["headers"]) if self.pool.adopt_auth else None
            if status is not None and 200 <= status < 300:  # before the trace copy, so echoed credentials are scrubbed
                self.pool.adopt(op, status, req["body"], user, self.step + 1)
            self.step += 1
            recs.append(TraceRecord(step=self.step, user=user, op_id=op_id, method=op.method, url=url,
                                    request={**req, "body": self.pool.mask_request_body(req["body"]),
                                             "headers": self.pool.redact(req["headers"])},
                                    status=status, response=self.pool.scrub_response(resp), error=err, repaired=repaired,
                                    adopted_step=adopted_step,
                                    mutation=mutation, elapsed_ms=(time.perf_counter() - t0) * 1000,
                                    resp_content_type=ctype, t_s=time.perf_counter() - self.t0,
                                    location=loc))
            if self.sink:
                self.sink(recs[-1])
            if self.advisor:
                self.advisor.observe(recs[-1])
            if status is None:
                break
            if 200 <= status < 300:
                self.pool.record_response(op, status, resp, user, location=loc, request_body=req["body"])
                if isinstance(resp, (dict, list)):
                    self.graph.add_runtime_edges_from_response(op_id, resp)
                break
            if not repair or status not in (400, 422, 403):
                break
            new = self._next_request(op, req, user, status, resp)
            if new is None:
                break
            req, repaired = new, True
        return recs

    def _next_request(self, op, req: dict, user: str, status: int, resp: Any) -> dict | None:
        """Deterministic repair first; only if it has nothing, the optional advisor (validated, bounded)."""
        fixed = self.repair.repair(op, req["body"], status, resp) if status in (400, 422) else None
        if fixed is not None:
            return {**req, "body": fixed}
        if not self.advisor:
            return None
        adv = self.advisor.advise(op, req["body"], status, resp, self.pool, self.graph.ops)
        if adv is None:
            return None
        body = {**req["body"], **adv.body_patch} if isinstance(req["body"], dict) and adv.body_patch else req["body"]
        if adv.adopt_map:
            self.pool.adopt_map.update(adv.adopt_map)
        headers = self.pool.headers_for(user, op) if adv.adopt_map else req["headers"]
        if body == req["body"] and headers == req["headers"]:
            return None
        return {**req, "body": body, "headers": headers}

    async def run_sequence(self, seq: list[str], user: str = "default") -> list[TraceRecord]:
        recs: list[TraceRecord] = []
        for op_id in seq:
            recs += await self._call(op_id, self.build_request(op_id, user), user)
        return recs

    async def run_mutations(self, seq: list[str], user: str = "default") -> list[TraceRecord]:
        """Run seq[:-1] normally, then send mutated variants of the last op (no repair)."""
        recs = await self.run_sequence(seq[:-1], user)
        last = seq[-1]
        op, base = self.graph.ops[last], self.build_request(last, user)
        for name, body in mutate_body(op, base["body"]):
            recs += await self._call(last, {**base, "body": body}, user, mutation=name, repair=False)
        hdrs = cross_user_headers(self.pool, user, op)
        if hdrs:
            recs += await self._call(last, {**base, "headers": hdrs}, user, mutation="cross_user_token", repair=False)
        return recs

    async def run_filters(self, user: str = "default") -> list[TraceRecord]:
        """For collection GETs: send unfiltered, then filtered by a pooled field value."""
        recs: list[TraceRecord] = []
        for op in self.graph.ops.values():
            if op.method != "GET" or op.path_params or not op.query_params:
                continue
            payloads = self.pool.payloads.get(_resource(op.path)) or []
            if not payloads:
                continue
            for p in op.query_params:
                if p in payloads[-1] and isinstance(payloads[-1][p], (str, int)):
                    base = self.build_request(op.op_id, user)
                    recs += await self._call(op.op_id, base, user, repair=False)
                    recs += await self._call(op.op_id, {**base, "query": {p: payloads[-1][p]}}, user, repair=False)
        return recs
