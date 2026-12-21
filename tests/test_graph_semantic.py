import pytest

from catena.dependency_graph import DependencyGraph, _Embedder, THRESHOLD
from catena.spec_parser import parse_spec

OBJ = {"type": "object", "properties": {"customer_reference": {"type": "string"}, "name": {"type": "string"}}}
SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/customers": {"post": {
            "operationId": "create_customer",
            "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}},
            "responses": {"201": {"description": "ok", "content": {"application/json": {"schema": OBJ}}}}}},
        # path param name shares no id suffix or exact name with any response field: only semantics can link it
        "/customers/{customer_ref}": {"get": {
            "operationId": "get_customer",
            "parameters": [{"name": "customer_ref", "in": "path", "required": True, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": OBJ}}}}}},
    },
}


@pytest.fixture(scope="module")
def model():
    try:
        return _Embedder.sim("a", "b")  # loads all-MiniLM-L6-v2
    except Exception as e:  # offline without a cached model, or sentence-transformers unusable
        pytest.skip(f"MiniLM model unavailable: {type(e).__name__}")


def test_semantic_edge_only_with_semantic(model):
    ops = parse_spec(SPEC)
    assert DependencyGraph(ops, use_semantic=False).edges() == set()  # structural rules do not match

    g = DependencyGraph(ops, use_semantic=True)
    assert g.edges() == {("create_customer", "get_customer")}
    d = g.graph["create_customer"]["get_customer"]
    assert d["kind"] == "semantic" and d["field"] == "customer_reference"
    assert d["score"] >= THRESHOLD and d["params"] == {"customer_ref"}
    assert g.order() == ["create_customer", "get_customer"]


def test_semantic_below_threshold_adds_no_edge(model):
    spec = {**SPEC, "paths": {**SPEC["paths"]}}
    spec["paths"]["/customers/{color_code}"] = {"get": {
        "operationId": "get_by_color",
        "parameters": [{"name": "color_code", "in": "path", "required": True, "schema": {"type": "string"}}],
        "responses": {"200": {"description": "ok"}}}}
    g = DependencyGraph(parse_spec(spec), use_semantic=True)
    assert not g.graph.has_edge("create_customer", "get_by_color")
