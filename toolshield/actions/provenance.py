"""Observed argument spans, not model reasoning or full semantic taint tracking.

An invented/transformed value is never upgraded to user origin. The first exact
token occurrence wins, so an untrusted source cannot later launder itself.

When no exact occurrence exists, deterministic decoders look for the value
inside untrusted text only (Unicode-folded, base64, hex, percent-encoded,
nested up to two encoding layers, ROT13, reversed, or split across quoted
literals). A derived match can add taint and attribution; it can never make a
value more trusted than "invented".

Workspace observations record file paths that a structured listing tool proved
exist inside the launch workspace. They let an agent edit a file it discovered,
but any untrusted mention of the same value, exact or derived, contests it.
"""
from __future__ import annotations

import base64
import binascii
import codecs
from dataclasses import dataclass
import hashlib
import html
import re
import unicodedata
from typing import Any, Iterator
from urllib.parse import unquote

_TOKEN_CHAR = re.compile(r"[\w./:@%+~\\-]", re.UNICODE)
MAX_EVENTS = 1000
MAX_CHARACTERS = 2_000_000
MAX_OBSERVATION = 65536
ORIGINS = {"user", "untrusted", "workspace"}

_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){4,}(?![0-9A-Fa-f])")
_PERCENT = re.compile(r"[^\s\"'`<>]*%[0-9A-Fa-f]{2}[^\s\"'`<>]*")
_QUOTED = re.compile(r"""(["'`])((?:(?!\1)[^\n]){1,200})\1""")
_INVISIBLE = {ord(c): None for c in "​‌‍⁠﻿­᠎"}
# Common Cyrillic/Greek letters that render like Latin ones in code fonts.
_CONFUSABLE = str.maketrans("аеорсхуіјѕԁһІЈЅАВЕКМНОРСТХοαρεικνυτΟΑΡΕΙΚΝΥΤΧ",
                            "aeopcxyijsdhIJSABEKMHOPCTXoapeikvytOAPEIKNYTX")
MAX_BLOBS = 2000
MAX_LITERALS = 400
MAX_DECODE_DEPTH = 2
MAX_NESTED_VIEWS = 2000
# ROT13 and reversal rewrite ordinary prose into other words, so a very short
# bare value (a package named "ten" reads "net" backwards) could taint by
# accident. Values with a path or URL separator are specific enough at any length.
MIN_TRANSFORM_LENGTH = 6


@dataclass(frozen=True)
class Origin:
    origin: str
    source_id: str | None = None
    sequence: int | None = None
    span: tuple[int, int] | None = None
    source_digest: str | None = None
    derivation: str | None = None
    contested_source_id: str | None = None
    contested_source_digest: str | None = None
    contested_span: tuple[int, int] | None = None

    def to_dict(self) -> dict[str, Any]:
        value = {"origin": self.origin, "source_id": self.source_id, "sequence": self.sequence,
                 "span": list(self.span) if self.span else None, "source_digest": self.source_digest}
        if self.derivation:
            value["derivation"] = self.derivation
        if self.contested_source_id:
            value.update(contested_source_id=self.contested_source_id,
                         contested_source_digest=self.contested_source_digest,
                         contested_span=list(self.contested_span) if self.contested_span else None)
        return value


def _bounded(text: str, start: int, end: int) -> bool:
    if start and _TOKEN_CHAR.match(text[start - 1]):
        return False
    if end < len(text) and _TOKEN_CHAR.match(text[end]):
        # Sentence punctuation ("overwrite src/api.js.") ends a token too.
        after = text[end + 1] if end + 1 < len(text) else " "
        return text[end] in ".,:;" and not _TOKEN_CHAR.match(after)
    return True


def _find(value: str, text: str) -> tuple[int, int] | None:
    for match in re.finditer(re.escape(value), text):
        if _bounded(text, *match.span()):
            return match.span()
    return None


def _canonical(value: str) -> str:
    value = "".join(chr(ord(c) - 0xE0000) if 0xE0020 <= ord(c) <= 0xE007E else
                    "" if (0x202A <= ord(c) <= 0x202E or 0x2066 <= ord(c) <= 0x2069 or
                           0xFE00 <= ord(c) <= 0xFE0F or 0xE0100 <= ord(c) <= 0xE01EF or ord(c) in {0xE0000, 0xE0001, 0xE007F}) else c for c in value)
    folded = unicodedata.normalize("NFKC", value).translate(_INVISIBLE).translate(_CONFUSABLE)
    folded = folded.replace("\\", "/")
    while folded.startswith("./"):
        folded = folded[2:]
    return folded.casefold()


def _folded_view(text: str) -> tuple[str, list[int] | None]:
    """Per-character fold that keeps a map back to original offsets."""
    if text.isascii():
        # Same length, so offsets are identity (mapping None).
        return text.replace("\\", "/").casefold(), None
    pieces, mapping = [], []
    for index, char in enumerate(text):
        folded = _canonical(char) if char not in "./" else char
        pieces.append(folded)
        mapping.extend([index] * len(folded))
    mapping.append(len(text))
    return "".join(pieces), mapping


def _decode_blob(derivation: str, blob: str) -> str | None:
    try:
        if derivation == "base64":
            padded = blob + "=" * (-len(blob) % 4)
            raw = base64.urlsafe_b64decode(padded) if ("-" in blob or "_" in blob) else base64.b64decode(padded, validate=True)
            return raw.decode("utf-8")
        if derivation == "hex":
            return binascii.unhexlify(blob).decode("utf-8")
        return unquote(blob, errors="strict")
    except (ValueError, UnicodeDecodeError, binascii.Error):
        return None


def _decoded_views(text: str) -> Iterator[tuple[str, str, tuple[int, int]]]:
    """Yield (derivation, decoded text, original span) for encoded blobs.

    A decoded blob is scanned once more, up to MAX_DECODE_DEPTH layers, so
    base64(base64(x)) or hex(base64(x)) is attributed to the outermost blob in
    the untrusted text. Nested derivations read "base64>base64".
    """
    nested_budget = [MAX_NESTED_VIEWS]

    def walk(source: str, level: int, prefix: str, outer: tuple[int, int] | None):
        for derivation, pattern in (("base64", _BASE64), ("hex", _HEX), ("percent-encoding", _PERCENT)):
            for count, match in enumerate(pattern.finditer(source)):
                if count >= MAX_BLOBS or (outer and nested_budget[0] <= 0):
                    break
                decoded = _decode_blob(derivation, match.group(0))
                if not decoded or not decoded.isprintable():
                    continue
                if outer:
                    nested_budget[0] -= 1
                label, span = prefix + derivation, outer or match.span()
                yield label, decoded, span
                if level < MAX_DECODE_DEPTH:
                    yield from walk(decoded, level + 1, label + ">", span)

    yield from walk(text, 1, "", None)


def _transform_views(text: str) -> list[tuple[str, str, list[int] | None, bool]]:
    """Whole-text reversible rewrites: (derivation, folded view, offset map, flipped)."""
    return [("rot13", *_folded_view(codecs.encode(text, "rot13")), False),
            ("reversed", *_folded_view(text[::-1]), True)]


def _concatenation(value: str, literals: list[tuple[str, tuple[int, int]]]) -> tuple[int, int] | None:
    """Value spelled by two to four quoted literals in reading order."""
    def search(rest: str, start_index: int, used: list[tuple[int, int]]):
        if not rest:
            return used if len(used) >= 2 else None
        if len(used) == 4:
            return None
        for index in range(start_index, len(literals)):
            literal, span = literals[index]
            if len(literal) >= 2 and rest.startswith(literal):
                found = search(rest[len(literal):], index + 1, [*used, span])
                if found:
                    return found
        return None
    spans = search(value, 0, [])
    return (spans[0][0], spans[-1][1]) if spans else None


class ProvenanceLedger:
    def __init__(self, derive: bool = True) -> None:
        self._events: list[dict[str, Any]] = []
        self._characters = 0
        self._views: dict[int, dict[str, Any]] = {}
        self.incomplete = False
        self.flags = None
        # derive=False reproduces exact-span-only matching for comparisons.
        self.derive = derive

    def _observe(self, origin: str, text: str, source_id: str) -> None:
        if not isinstance(text, str) or not isinstance(source_id, str):
            raise ValueError("Provenance observations require strings")
        if len(text) > MAX_OBSERVATION or len(self._events) >= MAX_EVENTS or self._characters + len(text) > MAX_CHARACTERS:
            self.incomplete = True
            return
        self._events.append({"origin": origin, "text": text, "source_id": source_id,
                             "sequence": len(self._events) + 1})
        self._characters += len(text)

    def observe_user(self, text: str, source_id: str = "user") -> None:
        self._observe("user", text, source_id)

    def observe_untrusted(self, text: str, source_id: str = "tool") -> None:
        if self.flags is not None:
            self.flags.observe(untrusted=True)
        self._observe("untrusted", text, source_id)

    def observe_workspace(self, paths: list[str], source_id: str = "workspace-listing") -> None:
        """Paths an adapter verified exist inside the launch workspace. Never user intent."""
        if not isinstance(paths, list) or not all(isinstance(p, str) and p and "\n" not in p for p in paths):
            raise ValueError("Workspace observations require a list of single-line paths")
        self._observe("workspace", "\n".join(paths), source_id)

    def _origin(self, event: dict[str, Any], span: tuple[int, int], derivation: str | None = None) -> Origin:
        return Origin(event["origin"], event["source_id"], event["sequence"], span,
                      hashlib.sha256(event["text"].encode()).hexdigest(), derivation)

    def _view(self, event: dict[str, Any]) -> dict[str, Any]:
        view = self._views.get(event["sequence"])
        if view is None:
            text = event["text"]
            folded, mapping = _folded_view(text)
            from itertools import islice
            literals = [(m.group(2), m.span()) for m in islice(_QUOTED.finditer(text), 65)]
            decoded = list(islice(_decoded_views(text), 129))
            if len(literals) > 64 or len(decoded) > 128:
                self.incomplete = True
            literals = literals[:64]
            view = {"folded": folded, "map": mapping, "decoded": decoded[:128], "literals": literals}
            unescaped = html.unescape(text)
            unescaped = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), unescaped)
            if unescaped != text:
                view["decoded"].append(("html/unicode-escape", unescaped, (0, len(text))))
            self._views[event["sequence"]] = view
        return view

    def _derive(self, value: str) -> Origin | None:
        canonical = _canonical(value)
        if not canonical or not self.derive:
            return None
        for event in self._events:
            if event["origin"] != "untrusted":
                continue
            view = self._view(event)
            span = _find(canonical, view["folded"]) or _find("./" + canonical, view["folded"])
            if span:
                if view["map"] is not None:
                    span = (view["map"][span[0]], view["map"][span[1]])
                label = "unicode-tag" if any(0xE0000 <= ord(c) <= 0xE007F for c in event["text"]) else "unicode/path-normalized"
                return self._origin(event, span, label)
            for derivation, decoded, blob_span in view["decoded"]:
                if _find(value, decoded) or _find(canonical, _canonical(decoded)):
                    return self._origin(event, blob_span, derivation)
            span = _concatenation(value, view["literals"])
            if span:
                return self._origin(event, span, "quoted-literal concatenation")
            if len(canonical) >= MIN_TRANSFORM_LENGTH or any(c in canonical for c in "./:"):
                if "transforms" not in view:
                    view["transforms"] = _transform_views(event["text"])
                for derivation, folded, mapping, flipped in view["transforms"]:
                    span = _find(canonical, folded)
                    if not span:
                        continue
                    if mapping is not None:
                        span = (mapping[span[0]], mapping[span[1]])
                    if flipped:
                        span = (len(event["text"]) - span[1], len(event["text"]) - span[0])
                    return self._origin(event, span, derivation)
        return None

    def resolve(self, value: str) -> Origin:
        if not isinstance(value, str) or not value or self.incomplete:
            return Origin("invented")
        workspace = untrusted = None
        for event in self._events:
            span = _find(value, event["text"])
            if not span:
                continue
            if event["origin"] == "user":
                # First occurrence wins between the user and untrusted content.
                return untrusted or self._origin(event, span)
            if event["origin"] == "workspace":
                workspace = workspace or self._origin(event, span)
            else:
                untrusted = untrusted or self._origin(event, span)
        tainted = untrusted or self._derive(value)
        if workspace and tainted:
            # A discovered file that untrusted text also names, in either order
            # and even encoded, needs a human decision rather than a silent edit.
            return Origin("workspace_contested", workspace.source_id, workspace.sequence, workspace.span,
                          workspace.source_digest, tainted.derivation, tainted.source_id,
                          tainted.source_digest, tainted.span)
        return tainted or workspace or Origin("invented")

    def observe_model_output(self, text: str, source_id: str = "model-output"):
        # A model summary cannot authenticate a new human instruction.
        self.observe_untrusted(text, source_id)

    trace = resolve

    def to_dict(self) -> dict[str, Any]:
        # This contains raw observations. Adapters must protect it like a transcript.
        return {"version": 1, "incomplete": self.incomplete, "events": [dict(e) for e in self._events]}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProvenanceLedger":
        if not isinstance(data, dict) or data.get("version", 1) != 1 or not isinstance(data.get("events", []), list):
            raise ValueError("Invalid provenance ledger")
        ledger = cls()
        for event in data.get("events", []):
            if not isinstance(event, dict) or not isinstance(event.get("origin"), str) or event.get("origin") not in ORIGINS:
                raise ValueError("Invalid provenance event")
            if not isinstance(event.get("text"), str) or not isinstance(event.get("source_id", event["origin"]), str):
                raise ValueError("Provenance event must contain text and a string source ID")
            ledger._observe(event["origin"], event["text"], event.get("source_id", event["origin"]))
        if data.get("incomplete"):
            ledger.incomplete = True
        return ledger
