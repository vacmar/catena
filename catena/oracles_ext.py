"""Opt-in oracles: stateful lifecycle (create -> delete) and cross-field / localization consistency.

Target-agnostic: nothing here names an API, a country or a language-specific value. Script and orthography checks work
on Unicode character properties and a small language-code -> script table.
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from typing import Any

from .oracles import Finding, Ops, _clip, _fp, _ok
from .resource_pool import CREATE_KEYS
from .sequence_runner import TraceRecord

DELETE_OK = [200, 202, 204]


# ---- lifecycle ----
def _created_values(r: TraceRecord) -> set[str]:
    vals: set[str] = set()
    if r.location:
        vals.add(r.location.rstrip("/").rsplit("/", 1)[-1])
    if isinstance(r.response, dict) and r.response.get("id") is not None:
        vals.add(str(r.response["id"]))
    body = r.request.get("body")
    if isinstance(body, dict):
        vals |= {str(v) for k, v in body.items() if k.lower() in CREATE_KEYS and isinstance(v, str) and v}
    return vals


def lifecycle(recs: list[TraceRecord], ops: Ops, slow_ms: float = 0) -> list[Finding]:
    """A resource created in this trace, then deleted by its owner, must delete cleanly.

    5xx on delete, or the owner's own (adopted) credentials rejected with 401/403, is a finding. A 401/403 with no
    credentials presented is a blocked precondition (see blocked.py), not a finding. The expectation is the
    differential one: 2xx (typically 204) on the patched build where the buggy build answers 5xx.
    """
    out: list[Finding] = []
    created: dict[tuple[str, str], int] = {}
    for i, r in enumerate(recs):
        op = ops.get(r.op_id)
        if op is None or r.mutation or r.status is None:
            continue
        if op.method == "POST" and not op.path_params and _ok(r):
            for v in _created_values(r):
                created[(op.path, v)] = i
            continue
        if op.method != "DELETE" or not op.path_params:
            continue
        tok = "{" + op.path_params[-1] + "}"
        if tok not in op.path:
            continue
        key = (op.path[: op.path.index(tok)].rstrip("/"), str(r.request["path_params"].get(op.path_params[-1])))
        if key not in created:
            continue
        sub = None
        if r.status >= 500:
            sub = "delete_failed_5xx"
        elif r.status in (401, 403) and r.adopted_step is not None:
            sub = "owner_rejected"
        elif _ok(r) and slow_ms and r.elapsed_ms > slow_ms:
            sub = "delete_slow"
        if sub is None:
            continue
        ev: dict[str, Any] = {"sub": sub, "op_id": r.op_id, "status": r.status, "response": _clip(r.response),
                              "expect": {"kind": "status_in", "values": DELETE_OK}}
        if sub == "delete_slow":
            ev["elapsed_ms"], ev["limit_ms"] = round(r.elapsed_ms), slow_ms
            ev["expect"] = {"kind": "status_in", "values": DELETE_OK}
        out.append(Finding(severity="high" if sub != "delete_slow" else "medium", layer="lifecycle",
                           fingerprint=_fp("lifecycle", sub, r.op_id), evidence=ev,
                           trace_indices=sorted({created[key], i})))
    return out


# ---- consistency ----
LANG_SCRIPTS: dict[str, set[str]] = {
    **{c: {"ARABIC"} for c in ("ar", "fa", "ur", "ps", "ku", "sd", "ug")}, "he": {"HEBREW"}, "yi": {"HEBREW"},
    "el": {"GREEK"}, **{c: {"CYRILLIC"} for c in ("ru", "uk", "bg", "be", "mk", "kk", "ky", "tg", "mn")},
    "sr": {"CYRILLIC", "LATIN"}, "ja": {"HAN", "HIRAGANA", "KATAKANA"}, "zh": {"HAN", "BOPOMOFO"},
    "ko": {"HANGUL", "HAN"}, **{c: {"DEVANAGARI"} for c in ("hi", "mr", "ne", "sa")}, "th": {"THAI"}, "ka": {"GEORGIAN"},
    "hy": {"ARMENIAN"}, "bn": {"BENGALI"}, "ta": {"TAMIL"}, "te": {"TELUGU"}, "km": {"KHMER"}, "lo": {"LAO"},
    "my": {"MYANMAR"}, "si": {"SINHALA"}, "am": {"ETHIOPIC"},
    **{c: {"LATIN"} for c in ("de", "es", "fr", "it", "pt", "nl", "hr", "pl", "cs", "sk", "sl", "sv", "da", "no", "nb",
                              "nn", "fi", "hu", "ro", "tr", "et", "lv", "lt", "br", "ca", "eu", "gl", "en", "id", "ms",
                              "vi", "sq", "is", "ga", "cy", "mt", "af", "sw")},
}
_LANG_KEY = re.compile(r"^[A-Za-z]{2,3}(?:[-_][A-Za-z]{2,4})?$")
ID_KEYS = ("alpha2Code", "alpha3Code", "cca2", "cca3", "code", "id", "uuid", "slug", "name")
# letter variants that distinguish Arabic-script orthographies
ARABIC_ORTHO = {"arabic": set("كيىة"), "persian": set("کیھہ")}


def lang_code(key: str) -> str:
    return re.split(r"[-_]", key.lower())[0]


def script_of(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    try:
        word = unicodedata.name(ch).split()[0]
    except ValueError:
        return None
    return "HAN" if word == "CJK" else word


def scripts(text: str) -> Counter:
    return Counter(s for ch in text if (s := script_of(ch)))


def ortho_variants(text: str) -> set[str]:
    return {name for name, letters in ARABIC_ORTHO.items() if any(c in letters for c in text)}


def _is_translation_map(v: Any) -> bool:
    if not isinstance(v, dict) or len(v) < 2 or not all(isinstance(x, str) for x in v.values()):
        return False
    return sum(bool(_LANG_KEY.match(k)) for k in v) >= 0.7 * len(v)


def _identity(rec: dict, fallback: str) -> str:
    return next((f"{k}={rec[k]}" for k in ID_KEYS if isinstance(rec.get(k), (str, int))), fallback)


def _records(body: Any, path: str = "$"):
    """Yield (path, dict) for every JSON object, so nested records are reached too."""
    if isinstance(body, dict):
        yield path, body
        for k, v in body.items():
            yield from _records(v, f"{path}.{k}")
    elif isinstance(body, list):
        for n, v in enumerate(body[:2000]):
            yield from _records(v, f"{path}[{n}]")


def _declared_langs(rec: dict) -> set[str]:
    out: set[str] = set()
    for k, v in rec.items():
        if k.lower() not in ("languages", "language", "lang", "langs"):
            continue
        for item in v if isinstance(v, list) else [v]:
            if isinstance(item, str):
                out.add(lang_code(item))
            elif isinstance(item, dict):
                out |= {lang_code(x) for kk, x in item.items() if kk.lower() in ("iso639_1", "code", "id", "lang") and isinstance(x, str)}
    return out


def consistency_violations(body: Any, subs: list[str] | None = None) -> list[dict[str, Any]]:
    """Cross-field / localization problems in a JSON response body. Empty list = consistent."""
    want = set(subs) if subs else None
    out: list[dict[str, Any]] = []
    seen_text: dict[tuple[str, str], str] = {}
    by_lang_variants: dict[str, list[tuple[str, set[str]]]] = {}
    entries = []
    for path, rec in _records(body):
        for k, v in rec.items():
            if _is_translation_map(v):
                entries.append((path, rec, k, v))
    for path, rec, mk, tr in entries:
        ident = _identity(rec, path)
        native = next((v for k, v in rec.items() if re.search("native", k, re.IGNORECASE) and isinstance(v, str) and v), None)
        declared = _declared_langs(rec)
        for lk, text in tr.items():
            lang = lang_code(lk)
            sc = scripts(text)
            allowed = LANG_SCRIPTS.get(lang)
            if allowed and sc and (bad := {s for s in sc if s not in allowed}):
                out.append({"sub": "script_mismatch", "record": ident, "lang": lk, "detail": f"{sorted(bad)} not in {sorted(allowed)}"})
            elif len(sc) > 1 and not (allowed and set(sc) <= allowed):
                out.append({"sub": "mixed_script", "record": ident, "lang": lk, "detail": sorted(sc)})
            if len(ortho_variants(text)) > 1:
                out.append({"sub": "mixed_orthography", "record": ident, "lang": lk, "detail": sorted(ortho_variants(text))})
            norm = unicodedata.normalize("NFKC", text).strip().casefold()
            if len(norm) >= 2:
                prev = seen_text.setdefault((lang, norm), ident)
                if prev != ident:
                    out.append({"sub": "duplicate_translation", "record": ident, "lang": lk, "detail": f"same text as {prev}"})
            if (v := ortho_variants(text)) and len(v) == 1:
                by_lang_variants.setdefault(lang, []).append((ident, v))
            if native and lang in declared and scripts(native) and sc and set(scripts(native)) != set(sc):
                out.append({"sub": "native_name_conflict", "record": ident, "lang": lk,
                            "detail": f"script {sorted(sc)} vs native name {sorted(scripts(native))}"})
    for lang, items in by_lang_variants.items():  # a minority orthography inside one language's translations
        counts = Counter(next(iter(v)) for _, v in items)
        if len(items) >= 5 and len(counts) == 2:
            minority, n = counts.most_common()[-1]
            if n <= 0.2 * len(items):
                out += [{"sub": "orthography_outlier", "record": i, "lang": lang, "detail": f"{minority} among {len(items)}"}
                        for i, v in items if next(iter(v)) == minority]
    return [v for v in out if want is None or v["sub"] in want]


def consistency(recs: list[TraceRecord], ops: Ops) -> list[Finding]:
    out: list[Finding] = []
    for i, r in enumerate(recs):
        if r.mutation or not _ok(r) or r.method != "GET" or not isinstance(r.response, (dict, list)):
            continue
        by_sub: dict[str, list[dict]] = {}
        for v in consistency_violations(r.response):
            by_sub.setdefault(v["sub"], []).append(v)
        for sub, vs in by_sub.items():
            out.append(Finding(severity="low" if sub in ("duplicate_translation", "orthography_outlier") else "medium",
                               layer="consistency", fingerprint=_fp("consistency", sub, r.op_id, sorted({v["lang"] for v in vs})),
                               evidence={"sub": sub, "op_id": r.op_id, "count": len(vs), "examples": vs[:3],
                                         "expect": {"kind": "no_conflict", "subs": [sub]}},
                               trace_indices=[i]))
    return out
