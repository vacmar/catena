"""Generate a string that satisfies a regex (JSON-schema `pattern`) and length bounds.

Supports the subset used by real API specs: literals, classes, ranges, escapes (\\d \\w \\s), `.`, groups,
alternation, quantifiers, anchors. Returns None (never a wrong value) for anything else, e.g. lookarounds
and backreferences. The result is always checked with `re.search` before it is returned.
"""
from __future__ import annotations

import re
import re._parser as sre  # stdlib regex parser (Python >= 3.11)
from typing import Any

PREFERRED = "aAbBzZ09_-.x"
MAX_EXTRA = 64
_CAT = {"CATEGORY_DIGIT": "0", "CATEGORY_NOT_DIGIT": "a", "CATEGORY_WORD": "a", "CATEGORY_NOT_WORD": "-",
        "CATEGORY_SPACE": " ", "CATEGORY_NOT_SPACE": "a"}


class _Unsupported(Exception):
    pass


def _member(items: list, ch: str) -> bool:
    for op, av in items:
        name = str(op)
        if name == "LITERAL" and ord(ch) == av:
            return True
        if name == "RANGE" and av[0] <= ord(ch) <= av[1]:
            return True
        if name == "CATEGORY":
            cat = str(av)
            probe = {"CATEGORY_DIGIT": ch.isdigit(), "CATEGORY_NOT_DIGIT": not ch.isdigit(),
                     "CATEGORY_WORD": ch.isalnum() or ch == "_", "CATEGORY_NOT_WORD": not (ch.isalnum() or ch == "_"),
                     "CATEGORY_SPACE": ch.isspace(), "CATEGORY_NOT_SPACE": not ch.isspace()}
            if probe.get(cat):
                return True
    return False


def _pick_class(items: list) -> str:
    negate = bool(items) and str(items[0][0]) == "NEGATE"
    body = items[1:] if negate else items
    pool = PREFERRED + "".join(chr(c) for c in range(33, 127))
    for ch in pool:
        if _member(body, ch) != negate:
            return ch
    raise _Unsupported("empty class")


def _gen(nodes: Any, extra: int) -> str:
    out: list[str] = []
    for op, av in nodes:
        name = str(op)
        if name == "LITERAL":
            out.append(chr(av))
        elif name == "NOT_LITERAL":
            out.append(next(c for c in PREFERRED if ord(c) != av))
        elif name == "ANY":
            out.append("a")
        elif name == "IN":
            out.append(_pick_class(list(av)))
        elif name == "CATEGORY":
            out.append(_CAT[str(av)])
        elif name == "AT":
            continue
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            lo, hi, sub = av
            n = lo + extra
            if hi != sre.MAXREPEAT:
                n = min(n, hi)
            out.append(_gen(sub, extra) * n)
        elif name == "SUBPATTERN":
            out.append(_gen(av[-1], extra))
        elif name == "BRANCH":
            out.append(_gen(av[1][0], extra))
        else:  # GROUPREF, ASSERT, ASSERT_NOT, ATOMIC_GROUP, ...
            raise _Unsupported(name)
    return "".join(out)


def from_pattern(pattern: str, min_len: int = 0, max_len: int | None = None) -> str | None:
    """Shortest generated match that also meets min_len/max_len, or None if none could be built."""
    try:
        rx = re.compile(pattern)
        tree = sre.parse(pattern)
    except (re.error, RecursionError, OverflowError):
        return None
    for extra in range(MAX_EXTRA + 1):
        try:
            cand = _gen(tree, extra)
        except (_Unsupported, StopIteration, KeyError, TypeError, ValueError):
            return None
        if max_len is not None and len(cand) > max_len:
            return None
        if len(cand) >= min_len:
            return cand if rx.search(cand) else None
    return None
