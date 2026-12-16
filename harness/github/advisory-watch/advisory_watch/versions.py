"""Small version and version-range handling (no third-party dependency).

Every version or range is turned into an Interval. An exact version is a point,
a range is a span and "unknown" is unbounded. Two things "overlap" when their
intervals intersect. This covers the formats seen in the feeds:

- GitHub advisories:   ">= 10.0.0, <= 10.0.15", "< 9.4.0", "= 11.0.0"
- Fortinet CSAF:       ">=8.0.2|<=8.0.5", "7.2.12"
- Manifest:            "10.5.2", ">=10.0.0, <11.0.0", "unknown"

Build suffixes (+abc) are ignored. A pre-release part (10.0.0-rc.1) is NOT
compared: a version or range bound that carries one is "not evaluated"
(VersionError), and callers then still report the match. Dropping it would read
10.0.0-rc.1 as 10.0.0 and miss "< 10.0.0" (3.3.0 review M16). So is a range
that reduces to nothing (an empty interval). A list of bare versions
("7.2.4, 7.2.5") is a union of those points.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

UNKNOWN = "unknown"

_NUM = re.compile(r"\d+")
_OP = re.compile(r"^\s*(>=|<=|==|=|>|<|!=)?\s*v?([0-9][0-9A-Za-z.\-+]*)\s*$")


class VersionError(ValueError):
    pass


def parse_version(text: str) -> tuple[int, ...]:
    """Parse "10.0.15", "v10.5.2", "7.2.12", "10.0.0-rc.1" into an int tuple.

    Trailing zeros are stripped so 10.0 == 10.0.0 == 10.0.0.0.
    """
    core = re.split(r"[-+]", text.strip().lstrip("vV"), maxsplit=1)[0]
    parts = [p for p in core.split(".") if p != ""]
    if not parts:
        raise VersionError(f"not a version: {text!r}")
    out = []
    for p in parts:
        m = _NUM.match(p)
        if not m:
            raise VersionError(f"not a version: {text!r}")
        out.append(int(m.group(0)))
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    return tuple(out)


@dataclass(frozen=True)
class Interval:
    low: tuple[int, ...] | None = None
    low_inclusive: bool = True
    high: tuple[int, ...] | None = None
    high_inclusive: bool = True

    @property
    def unbounded(self) -> bool:
        return self.low is None and self.high is None

    def is_empty(self) -> bool:
        if self.low is None or self.high is None:
            return False
        if self.low > self.high:
            return True
        if self.low == self.high and not (self.low_inclusive and self.high_inclusive):
            return True
        return False

    def intersect(self, other: "Interval") -> "Interval":
        low, low_inc = self.low, self.low_inclusive
        if other.low is not None:
            if low is None or other.low > low:
                low, low_inc = other.low, other.low_inclusive
            elif other.low == low:
                low_inc = low_inc and other.low_inclusive
        high, high_inc = self.high, self.high_inclusive
        if other.high is not None:
            if high is None or other.high < high:
                high, high_inc = other.high, other.high_inclusive
            elif other.high == high:
                high_inc = high_inc and other.high_inclusive
        return Interval(low, low_inc, high, high_inc)

    def overlaps(self, other: "Interval") -> bool:
        return not self.intersect(other).is_empty()


def parse_range(text: str | None) -> list[Interval]:
    """Parse a range expression into a list of intervals (a union).

    "||" separates alternatives. Within one alternative, "," or "|" or
    whitespace between operators means AND. A bare version is an exact point.
    None, "", "*" and "unknown" give one unbounded interval.
    """
    if text is None:
        return [Interval()]
    text = str(text).strip()
    if text == "" or text == "*" or text.lower() == UNKNOWN:
        return [Interval()]
    alternatives = [a for a in text.split("||") if a.strip()]
    result = []
    for alt in alternatives:
        # Split "a, b", "a|b" and ">=1.0 <2.0" into separate constraints.
        tok_re = r"(?:>=|<=|==|!=|=|>|<)?\s*v?[0-9][0-9A-Za-z.\-+]*"
        body = alt.replace("|", ",")
        tokens = re.findall(tok_re, body)
        leftover = re.sub(tok_re, "", body).replace(",", "").strip()
        if not tokens or leftover:
            # Unknown words ("all versions", "and later") are refused rather than
            # guessed; callers treat that as "version not evaluated".
            raise VersionError(f"cannot parse range: {text!r}")
        parsed = []
        for tok in tokens:
            m = _OP.match(tok)
            if not m:
                raise VersionError(f"cannot parse range part {tok!r} in {text!r}")
            if "-" in m.group(2).split("+", 1)[0]:
                raise VersionError(f"pre-release or dashed version {m.group(2)!r} in {text!r} is not compared")
            parsed.append((m.group(1), m.group(2)))
        if len(parsed) > 1 and all(op is None for op, _ in parsed):
            # "7.2.4, 7.2.5, 7.2.6": a list of affected versions, not an AND of points.
            for _, v in parsed:
                pv = parse_version(v)
                result.append(Interval(pv, True, pv, True))
            continue
        iv = Interval()
        for op, raw in parsed:
            op, ver = op or "=", parse_version(raw)
            if op in ("=", "=="):
                iv = iv.intersect(Interval(ver, True, ver, True))
            elif op == ">=":
                iv = iv.intersect(Interval(low=ver, low_inclusive=True))
            elif op == ">":
                iv = iv.intersect(Interval(low=ver, low_inclusive=False))
            elif op == "<=":
                iv = iv.intersect(Interval(high=ver, high_inclusive=True))
            elif op == "<":
                iv = iv.intersect(Interval(high=ver, high_inclusive=False))
            elif op == "!=":
                # Not expressible as one interval; ignoring it widens the range (safe side).
                continue
        if iv.is_empty():
            raise VersionError(f"range {alt.strip()!r} in {text!r} is empty as read; not compared")
        result.append(iv)
    return result


def ranges_overlap(a: str | None, b: str | None) -> bool | None:
    """True or False when both sides are known, None when either is unknown."""
    if is_unknown(a) or is_unknown(b):
        return None
    ia, ib = parse_range(a), parse_range(b)
    return any(x.overlaps(y) for x in ia for y in ib)


def is_unknown(text: str | None) -> bool:
    return text is None or str(text).strip() == "" or str(text).strip().lower() in (UNKNOWN, "*")
