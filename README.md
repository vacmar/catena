# CATENA

Dependency-Aware Stateful Sequence Generation & Semantic Defect Localization

- Author: Vaaheesan S (113223031221)
- Guide: Mrs. Jayanthi A

## Quickstart

```bash
pip install -e .
catena --help
catena serve --spec openapi.yaml    # API server
catena bench --spec openapi.yaml --target http://localhost:8000
catena hook --spec openapi.yaml     # hook entry point
```

Other commands: `catena fuzz`, `catena replay`.

## Test

```bash
pytest tests/test_graph.py
```
