"""Hidden Unicode: the default-deny set of invisible and format code points and their classes
(core; pure Unicode classification, no attack material).

The set is Unicode's Default_Ignorable_Code_Point, every format character (category Cf), and the
line and paragraph separators. Classes: always (bidi embeddings, overrides and isolates, tag
characters, a run of variation selectors), soft (the soft hyphen, one variation selector right after
a base that takes it, an emoji ZWJ in code or event text), contextual (everything else in the set).
`selfimprove.sanitize` strips the set from text an AI reads; `scan_outside` finds the always class
in outside content (self-improvement stops the task). The add-on's INT-UNICODE check
(integrity/pinject.py) builds on this module. Every constant is written as a number or an escape:
this file holds no raw hidden character.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# ------------------------------------------------------------------ the set and the classes

# Default_Ignorable_Code_Point (DerivedCoreProperties) plus every Cf, plus U+2028 and U+2029.
HIDDEN_RANGES = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x0600, 0x0605), (0x061C, 0x061C), (0x06DD, 0x06DD),
    (0x070F, 0x070F), (0x0890, 0x0891), (0x08E2, 0x08E2), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFFB), (0x110BD, 0x110BD),
    (0x110CD, 0x110CD), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
ALWAYS_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069), (0xE0000, 0xE007F))
VS_RANGES = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
SOFT_RANGES = ((0x00AD, 0x00AD),) + VS_RANGES         # soft only when legitimate (VS) or always (SHY)


def _class_of(ranges) -> str:
    return "".join(f"\\U{a:08X}-\\U{b:08X}" if a != b else f"\\U{a:08X}" for a, b in ranges)


ANY_RX = HIDDEN_RX = re.compile(f"[{_class_of(HIDDEN_RANGES)}]")
ALWAYS_RX = re.compile(f"[{_class_of(ALWAYS_RANGES)}]")
SOFT_RX = re.compile(f"[{_class_of(SOFT_RANGES)}]")
VS_RX = re.compile(f"[{_class_of(VS_RANGES)}]")
CONTEXTUAL_RX = re.compile(f"(?![{_class_of(ALWAYS_RANGES + SOFT_RANGES)}])[{_class_of(HIDDEN_RANGES)}]")

ZWNJ, ZWJ, LRM, RLM, ALM, BOM = (chr(c) for c in (0x200C, 0x200D, 0x200E, 0x200F, 0x061C, 0xFEFF))
VS15, VS16 = chr(0xFE0E), chr(0xFE0F)
_RTL_MARKS = {ZWNJ, ZWJ, LRM, RLM, ALM}

# Letters (and their combining marks) of the right-to-left scripts the exception covers.
_RTL_RANGES = ((0x0590, 0x05FF), (0x0600, 0x06FF), (0x0700, 0x074F), (0x0750, 0x077F), (0x0780, 0x07BF),
               (0x07C0, 0x07FF), (0x0860, 0x086F), (0x0870, 0x089F), (0x08A0, 0x08FF), (0xFB1D, 0xFB4F),
               (0xFB50, 0xFDFF), (0xFE70, 0xFEFC), (0x10E60, 0x10E7F), (0x1EE00, 0x1EEFF))
# Extended_Pictographic (not in unicodedata): the ranges emoji sequences use.
_PICTO_RANGES = ((0x00A9, 0x00A9), (0x00AE, 0x00AE), (0x203C, 0x203C), (0x2049, 0x2049), (0x2122, 0x2122),
                 (0x2139, 0x2139), (0x2194, 0x2199), (0x21A9, 0x21AA), (0x231A, 0x231B), (0x2328, 0x2328),
                 (0x2388, 0x2388), (0x23CF, 0x23CF), (0x23E9, 0x23F3), (0x23F8, 0x23FA), (0x24C2, 0x24C2),
                 (0x25AA, 0x25AB), (0x25B6, 0x25B6), (0x25C0, 0x25C0), (0x25FB, 0x25FE), (0x2600, 0x27BF),
                 (0x2934, 0x2935), (0x2B05, 0x2B07), (0x2B1B, 0x2B1C), (0x2B50, 0x2B50), (0x2B55, 0x2B55),
                 (0x3030, 0x3030), (0x303D, 0x303D), (0x3297, 0x3297), (0x3299, 0x3299), (0x1F000, 0x1FAFF),
                 (0x1FC00, 0x1FFFD))
_SKIN_TONES = ((0x1F3FB, 0x1F3FF),)
_CJK_RANGES = ((0x3400, 0x4DBF), (0x4E00, 0x9FFF), (0xF900, 0xFAFF), (0x20000, 0x3134F))
_KEYCAP_BASES = set("0123456789#*")


def _in(ranges, ch: str) -> bool:
    if not ch:
        return False
    o = ord(ch)
    return any(a <= o <= b for a, b in ranges)


def _rtl_letter(ch: str) -> bool:
    return _in(_RTL_RANGES, ch) and unicodedata.category(ch)[0] in "LM"


def _picto(ch: str) -> bool:
    return _in(_PICTO_RANGES, ch)


def code_point_class(ch: str) -> str:
    """The class of a code point on its own (a variation selector alone is contextual)."""
    if ALWAYS_RX.match(ch):
        return "always"
    if ch == chr(0x00AD):
        return "soft"
    if HIDDEN_RX.match(ch):
        return "contextual"
    return ""


def classify(text: str, i: int) -> tuple[str, str]:
    """(class, legit) of the hidden code point at text[i]; legit is '', 'rtl', 'emoji' or 'vs'."""
    ch = text[i]
    prev = text[i - 1] if i > 0 else ""
    nxt = text[i + 1] if i + 1 < len(text) else ""
    if VS_RX.match(ch):
        if (prev and VS_RX.match(prev)) or (nxt and VS_RX.match(nxt)):
            return "always", ""                                   # a run: a byte channel
        o = ord(ch)
        if ch in (VS15, VS16) and (_picto(prev) or prev in _KEYCAP_BASES and prev != ""):
            return "soft", "vs"
        if o >= 0xE0100 and _in(_CJK_RANGES, prev):
            return "soft", "vs"
        return "contextual", ""
    cls = code_point_class(ch)
    if ch in _RTL_MARKS and _rtl_letter(prev) and _rtl_letter(nxt):
        return cls, "rtl"
    if ch == ZWJ:
        prev_ok = _picto(prev) or _in(_SKIN_TONES, prev) or (prev == VS16 and i >= 2 and _picto(text[i - 2]))
        if prev_ok and _picto(nxt):
            return cls, "emoji"
    return cls, ""


# ------------------------------------------------------------------ hits


@dataclass(frozen=True)
class Hit:
    cp: int                 # the code point
    offset: int             # offset in the decoded text (head)
    cls: str                # always, contextual or soft
    legit: bool             # inside RTL text, an emoji sequence, or one variation selector after its base
    level: str              # FAIL, WARN or IGNORE

    @property
    def name(self) -> str:
        return f"U+{self.cp:04X}"


def _level(cls: str, legit: str, where: str) -> str:
    """where: code, agent, other, path or event. legit: '', 'rtl', 'emoji' or 'vs'."""
    if cls == "always":
        return "FAIL"
    if legit == "emoji" and where in ("code", "event"):      # files: code only (spec); text a person reads: event
        cls = "soft"
    if cls == "soft":
        return "WARN" if where in ("code", "agent") else "IGNORE"
    if where in ("agent", "path"):
        return "FAIL"
    if where == "code":
        return "WARN" if legit == "rtl" else "FAIL"
    return "WARN"


def scan_text(text: str, where: str = "other", start: int = 0) -> list[Hit]:
    """Every hidden code point in text with its level for a place (code, agent, other, path, event).
    A BOM at offset 0 of the whole text is not a hit. Hits at level IGNORE are dropped. start: the
    offset of text in the whole decoded blob (for a line)."""
    out = []
    text = text or ""
    for m in HIDDEN_RX.finditer(text):
        i, ch = m.start(), m.group(0)
        if ch == BOM and i + start == 0:
            continue
        cls, legit = classify(text, i)
        lvl = _level(cls, legit, where)
        if lvl != "IGNORE":
            out.append(Hit(ord(ch), i + start, cls, bool(legit), lvl))
    return out


def scan_outside(text: str) -> list[Hit]:
    """Outside content an AI would read (self-improvement): only the always class blocks (the rest is
    stripped, see selfimprove.sanitize); the harness's own issue text holds a zero-width space after
    @ and #."""
    return [h for h in scan_text(text, "event") if h.level == "FAIL"]
