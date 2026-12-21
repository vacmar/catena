from catena.dependency_graph import DependencyGraph
from catena.spec_parser import parse_spec

ITEM = {
    "type": "object",
    "properties": {"id": {"type": "integer"}, "name": {"type": "string"}},
}
ID = {"name": "item_id", "in": "path", "required": True, "schema": {"type": "integer"}}
SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "paths": {
        "/items": {
            "post": {
                "operationId": "create_item",
                "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}},
                "responses": {"201": {"description": "ok", "content": {"application/json": {"schema": ITEM}}}},
            }
        },
        "/items/{item_id}": {
            "get": {"operationId": "get_item", "parameters": [ID],
                    "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": ITEM}}}}},
            "put": {"operationId": "update_item", "parameters": [ID],
                    "requestBody": {"content": {"application/json": {"schema": ITEM}}},
                    "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": ITEM}}}}},
            "delete": {"operationId": "delete_item", "parameters": [ID],
                       "responses": {"204": {"description": "gone"}}},
        },
    },
}


def test_parse():
    ops = {o.op_id: o for o in parse_spec(SPEC)}
    assert set(ops) == {"create_item", "get_item", "update_item", "delete_item"}
    assert ops["get_item"].path_params == ["item_id"]


def test_producer_consumer_edges():
    g = DependencyGraph(parse_spec(SPEC), use_semantic=False)
    assert {("create_item", "get_item"), ("create_item", "update_item"),
            ("create_item", "delete_item")} <= g.edges()
    assert g.order()[0] == "create_item"


def test_runtime_edge():
    g = DependencyGraph(parse_spec(SPEC), use_semantic=False)
    g.graph.remove_edge("create_item", "get_item")
    g.add_runtime_edges_from_response("create_item", {"id": 1, "name": "x"})
    assert g.graph.has_edge("create_item", "get_item")
    assert g.graph["create_item"]["get_item"]["kind"] == "runtime"
