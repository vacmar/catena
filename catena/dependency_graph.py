"""Producer -> consumer dependency graph between operations."""
from __future__ import annotations

from typing import Any

import networkx as nx

from .spec_parser import Operation

MODEL_NAME = "all-MiniLM-L6-v2"
THRESHOLD = 0.65


def _singular(s: str) -> str:
    return s[:-1] if s.endswith("s") and len(s) > 1 else s


def _static_segments(path: str) -> list[str]:
    return [s for s in path.split("/") if s and not s.startswith("{")]


def _resource(path: str) -> str:
    segs = _static_segments(path)
    return _singular(segs[-1].lower()) if segs else ""


def _param_resource(path: str, param: str) -> str:
    """Static segment directly preceding {param} in path."""
    segs = [s for s in path.split("/") if s]
    token = "{" + param + "}"
    if token in segs:
        i = segs.index(token)
        if i > 0 and not segs[i - 1].startswith("{"):
            return _singular(segs[i - 1].lower())
    return ""


def schema_fields(schema: Any) -> set[str]:
    """Top-level property names of an object schema (arrays unwrapped)."""
    if not isinstance(schema, dict):
        return set()
    if schema.get("type") == "array" or "items" in schema:
        return schema_fields(schema.get("items"))
    fields = set(schema.get("properties", {}))
    for sub in schema.get("allOf", []):
        fields |= schema_fields(sub)
    return fields


def response_fields(op: Operation) -> set[str]:
    out: set[str] = set()
    for code, schema in op.response_schemas.items():
        if code.startswith("2"):
            out |= schema_fields(schema)
    return out


def consumed_params(op: Operation) -> list[str]:
    return list(op.path_params) + list(op.query_params) + sorted(schema_fields(op.request_schema))


def structural_match(consumer: Operation, param: str, producer_path: str, field: str) -> bool:
    p, f = param.lower(), field.lower()
    if p == f and p.endswith("id"):
        return True
    if f == "id" and p.endswith("id"):
        res = _param_resource(consumer.path, param)
        if res and res == _resource(producer_path):
            return True
        stem = p[:-2].rstrip("_")
        return bool(stem) and _singular(stem) == _resource(producer_path)
    return p == f and param in consumer.path_params


def _is_producer(op: Operation) -> bool:
    return op.method == "POST" or (op.method == "GET" and not op.path_params)


class _Embedder:
    _model = None

    @classmethod
    def sim(cls, a: str, b: str) -> float:
        if cls._model is None:
            from sentence_transformers import SentenceTransformer

            cls._model = SentenceTransformer(MODEL_NAME)
        from sentence_transformers import util

        ea, eb = cls._model.encode([a, b], convert_to_tensor=True)
        return float(util.cos_sim(ea, eb))


class DependencyGraph:
    def __init__(self, ops: list[Operation], use_semantic: bool = True, threshold: float = THRESHOLD):
        self.ops = {o.op_id: o for o in ops}
        self.use_semantic = use_semantic
        self.threshold = threshold
        self.graph = nx.DiGraph()
        self.graph.add_nodes_from(self.ops)
        self._build()

    def _add(self, src: str, dst: str, **attrs: Any) -> None:
        if src == dst:
            return
        if self.graph.has_edge(src, dst):
            # structural wins over semantic/runtime labels
            if self.graph[src][dst].get("kind") == "structural":
                self.graph[src][dst].setdefault("params", set()).add(attrs["param"])
                return
        self.graph.add_edge(src, dst, **{**attrs, "params": {attrs["param"]}})

    def _build(self) -> None:
        for cons in self.ops.values():
            for param in consumed_params(cons):
                matched = False
                for prod in self.ops.values():
                    if prod.op_id == cons.op_id or not _is_producer(prod):
                        continue
                    for field in response_fields(prod):
                        if structural_match(cons, param, prod.path, field):
                            self._add(prod.op_id, cons.op_id, kind="structural", param=param, field=field, score=1.0)
                            matched = True
                if matched or not self.use_semantic or param not in cons.path_params:
                    continue
                for prod in self.ops.values():
                    if prod.op_id == cons.op_id or not _is_producer(prod):
                        continue
                    for field in response_fields(prod):
                        s = _Embedder.sim(param, field)
                        if s >= self.threshold:
                            self._add(prod.op_id, cons.op_id, kind="semantic", param=param, field=field, score=s)

    def add_runtime_edges_from_response(self, op_id: str, body: Any) -> list[tuple[str, str]]:
        """Add edges op_id -> consumers for fields observed in a live response."""
        keys: set[str] = set()

        def walk(x: Any) -> None:
            if isinstance(x, dict):
                for k, v in x.items():
                    keys.add(k)
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)

        walk(body)
        prod = self.ops[op_id]
        added = []
        for cons in self.ops.values():
            if cons.op_id == op_id:
                continue
            for param in consumed_params(cons):
                for field in keys:
                    if structural_match(cons, param, prod.path, field) and not self.graph.has_edge(op_id, cons.op_id):
                        self._add(op_id, cons.op_id, kind="runtime", param=param, field=field, score=1.0)
                        added.append((op_id, cons.op_id))
        return added

    def edges(self) -> set[tuple[str, str]]:
        return set(self.graph.edges)

    def order(self) -> list[str]:
        try:
            return list(nx.topological_sort(self.graph))
        except nx.NetworkXUnfeasible:
            return list(self.graph.nodes)
