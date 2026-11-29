"""Generic multilingual and phonetic fuzzy matcher for desktop applications."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from difflib import SequenceMatcher
from pathlib import PurePath
from typing import Literal

from kyros_mcp.backends.base import DesktopApp

MatchStatus = Literal["resolved", "ambiguous", "not_found"]

_SPECIAL_CHAR_FOLD: dict[str, str] = {
    "\u0130": "i",
    "I": "i",
    "\u0131": "i",
    "Ğ": "g",
    "ğ": "g",
    "Ü": "u",
    "ü": "u",
    "Ş": "s",
    "ş": "s",
    "Ö": "o",
    "ö": "o",
    "Ç": "c",
    "ç": "c",
    "ß": "ss",
    "Æ": "ae",
    "æ": "ae",
    "Œ": "oe",
    "œ": "oe",
    "Ø": "o",
    "ø": "o",
    "Ł": "l",
    "ł": "l",
    "Đ": "d",
    "đ": "d",
}

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

_TECHNICAL_SUFFIXES: frozenset[str] = frozenset(
    {
        "desktop",
        "exe",
        "app",
        "lnk",
        "sh",
        "bin",
        "appimage",
    }
)

_GENERIC_DESCRIPTOR_SUFFIXES: frozenset[str] = frozenset(
    {
        "app",
        "application",
        "client",
        "program",
        "programi",
        "uygulama",
        "uygulamasi",
    }
)

_VOWELS: frozenset[str] = frozenset({"a", "e", "i", "o", "u"})


@dataclass(frozen=True, slots=True)
class MatchCandidate:
    """Scored candidate application produced by `match_app`."""

    app: DesktopApp
    score: float
    matched_text: str
    reason: str


@dataclass(frozen=True, slots=True)
class MatchResult:
    """Deterministic resolution result (`resolved`, `ambiguous`, or `not_found`)."""

    status: MatchStatus
    query: str
    selected: DesktopApp | None = None
    candidates: tuple[MatchCandidate, ...] = ()
    score: float = 0.0


def fold_text(text: str) -> str:
    """Fold Turkish/Unicode letters and diacritics into normalized lowercase ASCII tokens."""
    if not text:
        return ""
    mapped = "".join(_SPECIAL_CHAR_FOLD.get(ch, ch) for ch in text)
    decomposed = unicodedata.normalize("NFD", mapped)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    lowered = stripped.lower()
    return _NON_ALNUM_RE.sub(" ", lowered).strip()


def strip_suffixes(normalized: str) -> str:
    """Strip technical file extensions and trailing generic application suffixes."""
    tokens = normalized.split()
    if not tokens:
        return ""
    while len(tokens) > 1 and tokens[-1] in _TECHNICAL_SUFFIXES:
        tokens.pop()
    while len(tokens) > 1 and tokens[-1] in _GENERIC_DESCRIPTOR_SUFFIXES:
        tokens.pop()
    if len(tokens) == 1 and tokens[0] in _TECHNICAL_SUFFIXES:
        return tokens[0]
    return " ".join(tokens)


def phonetic_skeleton(text: str) -> str:
    """Build a language-agnostic consonant skeleton for phonetic comparison."""
    folded = fold_text(text).replace(" ", "")
    if not folded:
        return ""

    # Normalize multi-letter phonetic digraphs and cross-alphabet equivalents.
    normalized = (
        folded.replace("ph", "f")
        .replace("ck", "k")
        .replace("qu", "kv")
        .replace("sh", "s")
        .replace("ch", "c")
        .replace("th", "t")
        .replace("zh", "j")
        .replace("gh", "g")
    )
    char_map = str.maketrans({"w": "v", "x": "ks", "y": "i", "q": "k"})
    normalized = normalized.translate(char_map)

    deduped: list[str] = []
    for ch in normalized:
        if not deduped or deduped[-1] != ch:
            deduped.append(ch)
    compact = "".join(deduped)
    if len(compact) <= 2:
        return compact

    head = compact[0]
    tail = "".join(ch for ch in compact[1:] if ch not in _VOWELS)
    skeleton = head + tail
    return skeleton if len(skeleton) >= 2 else compact


def _score_pair(query: str, target: str) -> tuple[float, str]:
    q = fold_text(query)
    t = fold_text(target)
    if not q or not t:
        return 0.0, "empty"

    if q == t:
        return 1.0, "exact_folded"

    qs = strip_suffixes(q)
    ts = strip_suffixes(t)
    if qs and ts and qs == ts:
        return 0.97, "suffix_stripped_exact"

    q_compact = q.replace(" ", "")
    t_compact = t.replace(" ", "")
    if q_compact == t_compact:
        return 0.96, "compact_exact"

    qs_compact = qs.replace(" ", "")
    ts_compact = ts.replace(" ", "")
    if qs_compact and qs_compact == ts_compact:
        return 0.95, "suffix_compact_exact"

    q_tokens = q.split()
    t_tokens = t.split()

    best_score = 0.0
    best_reason = "fuzzy"

    # Whole-token or prefix-of-target match (avoid spurious 1-char prefix inflation).
    if len(q_compact) >= 2:
        if t.startswith(q + " ") or t.endswith(" " + q) or f" {q} " in f" {t} ":
            coverage = len(q) / max(len(t), 1)
            candidate_score = 0.80 + 0.12 * coverage
            if candidate_score > best_score:
                best_score = candidate_score
                best_reason = "token_subset"
        elif t.startswith(q) and len(q) >= 3:
            coverage = len(q) / max(len(t), 1)
            candidate_score = 0.78 + 0.14 * coverage
            if candidate_score > best_score:
                best_score = candidate_score
                best_reason = "prefix"

    # Multi-token partial overlap when all query tokens appear in target tokens.
    if len(q_tokens) >= 1 and len(t_tokens) >= len(q_tokens) and all(
        any(tt == qt or (len(qt) >= 3 and tt.startswith(qt)) for tt in t_tokens)
        for qt in q_tokens
    ):
        coverage = sum(len(qt) for qt in q_tokens) / max(sum(len(tt) for tt in t_tokens), 1)
        token_score = 0.78 + 0.14 * min(coverage, 1.0)
        if token_score > best_score:
            best_score = token_score
            best_reason = "token_prefix"

    # Phonetic skeleton scoring.
    pq = phonetic_skeleton(qs or q)
    pt = phonetic_skeleton(ts or t)
    if len(pq) >= 3 and len(pt) >= 3:
        if pq == pt:
            if best_score < 0.91:
                best_score = 0.91
                best_reason = "phonetic_exact"
        else:
            phonetic_ratio = SequenceMatcher(None, pq, pt).ratio()
            # Guard against short string over-matching when lengths diverge widely.
            len_ratio = min(len(pq), len(pt)) / max(len(pq), len(pt))
            phonetic_score = phonetic_ratio * (0.72 + 0.16 * len_ratio)
            if phonetic_score > best_score:
                best_score = phonetic_score
                best_reason = "phonetic_fuzzy"

    # Guarded SequenceMatcher scoring on folded strings and compact forms.
    seq_full = SequenceMatcher(None, q, t).ratio()
    seq_compact = SequenceMatcher(None, q_compact, t_compact).ratio()
    seq_stripped = SequenceMatcher(None, qs, ts).ratio() if qs and ts else 0.0
    seq_best = max(seq_full, seq_compact, seq_stripped)

    if len(q_compact) < 3 and seq_best < 0.9:
        seq_best *= 0.75

    if seq_best > best_score:
        best_score = seq_best
        best_reason = "sequence_fuzzy"

    return min(best_score, 1.0), best_reason


def _candidate_targets(app: DesktopApp) -> list[tuple[str, float]]:
    targets: list[tuple[str, float]] = [(app.name, 1.0)]
    if app.app_id:
        targets.append((app.app_id, 0.98))
    for alias in app.aliases:
        if alias:
            targets.append((alias, 0.99))
    if app.executable:
        stem = PurePath(app.executable).stem
        if stem:
            targets.append((stem, 0.96))
    return targets


def match_app(
    query: str,
    apps: Sequence[DesktopApp],
    *,
    min_score: float = 0.62,
    margin: float = 0.08,
    max_candidates: int = 5,
) -> MatchResult:
    """Resolve *query* against *apps* returning `resolved`, `ambiguous`, or `not_found`."""
    cleaned = query.strip()
    if not cleaned or not apps:
        return MatchResult(status="not_found", query=query)

    scored: list[MatchCandidate] = []
    for app in apps:
        best_app_score = 0.0
        best_text = app.name
        best_reason = "none"
        for target_text, weight in _candidate_targets(app):
            raw_score, reason = _score_pair(cleaned, target_text)
            if raw_score == 1.0 and target_text == app.name:
                weighted = raw_score
            else:
                weighted = raw_score * weight
            if weighted > best_app_score:
                best_app_score = weighted
                best_text = target_text
                best_reason = reason
        if best_app_score >= min_score:
            scored.append(
                MatchCandidate(
                    app=app,
                    score=round(best_app_score, 6),
                    matched_text=best_text,
                    reason=best_reason,
                )
            )

    if not scored:
        return MatchResult(status="not_found", query=query)

    scored.sort(key=lambda item: (-item.score, item.app.name.lower(), item.app.app_id))
    bounded = tuple(scored[:max_candidates])
    best = scored[0]

    if len(scored) == 1:
        return MatchResult(
            status="resolved",
            query=query,
            selected=best.app,
            candidates=bounded,
            score=best.score,
        )

    runner_up = scored[1]
    if best.score == 1.0 and runner_up.score < 1.0:
        return MatchResult(
            status="resolved",
            query=query,
            selected=best.app,
            candidates=bounded,
            score=best.score,
        )

    if (best.score - runner_up.score) >= margin:
        return MatchResult(
            status="resolved",
            query=query,
            selected=best.app,
            candidates=bounded,
            score=best.score,
        )

    return MatchResult(
        status="ambiguous",
        query=query,
        selected=None,
        candidates=bounded,
        score=best.score,
    )


__all__ = [
    "MatchCandidate",
    "MatchResult",
    "MatchStatus",
    "fold_text",
    "match_app",
    "phonetic_skeleton",
    "strip_suffixes",
]
