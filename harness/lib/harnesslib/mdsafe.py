"""One place that makes untrusted text safe for GitHub-flavoured markdown (3.3.0, review I4).

Finding data (messages, file paths, rule ids, test names, advisory values, package names, build
output) can come from a pull request's own code, so it must never turn into markup in the sticky
pull request comment or a job summary: no links, images, HTML, comments, mentions, emphasis or
table breaks. `text` and `code` are for table cells and list items (always one line). Links in
the output exist only where the harness builds them itself: `advisory_link` from a validated id
(GHSA or CVE) to a fixed host, and `safe_url` for URLs the harness got from GitHub.
"""
from __future__ import annotations

import re

ZWSP = "\u200b"
GHSA_RE = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}(?![0-9A-Za-z])")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}(?!\d)")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]")
_LONE_UNDERSCORE = re.compile(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])")
_SAFE_PATH = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_./-]*(?:#[A-Za-z0-9_-]+)?")
_SAFE_URL = re.compile(r"https://[A-Za-z0-9._~:/?#@$&+,;=%-]+")


def _line(value, limit: int | None) -> str:
    s = _CONTROL.sub(" ", str(value if value is not None else ""))
    s = " ".join(s.split())
    if limit and len(s) > limit:
        s = s[:max(limit - 3, 0)] + "..."
    return s


def text(value, limit: int | None = 300) -> str:
    """Plain text for a table cell or list item: one line, every markdown and HTML character
    escaped, no autolinks, no mentions."""
    s = _line(value, limit).replace("\\", "\\\\").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # "(" and ")" stay: without an unescaped "]" in front they cannot start a link.
    for ch in "|[]*~`$":
        s = s.replace(ch, "\\" + ch)
    s = _LONE_UNDERSCORE.sub(lambda m: "\\_", s)
    if s.startswith("#") or s.startswith("+") or s.startswith("-") or s.startswith("="):
        s = "\\" + s
    s = s.replace("://", ":" + ZWSP + "//").replace("www.", "www" + ZWSP + ".").replace("@", "@" + ZWSP)
    return re.sub(r"(?i)\b(mailto|xmpp):", lambda m: m.group(1) + ":" + ZWSP, s)


def code(value, limit: int | None = 300) -> str:
    """A one-line code span. Backticks cannot occur inside, pipes cannot break the table, and a
    '<' is followed by a zero-width space so no raw tag or HTML comment opener is ever written."""
    s = _line(value, limit).replace("`", "'").replace("|", "\\|").replace("<", "<" + ZWSP)
    return f"`{s}`" if s else ""


def advisory_link(value) -> str:
    """A link built from a validated GHSA or CVE id found in `value` (never from the value's URL),
    else escaped text (or '' when there is none)."""
    s = str(value or "")
    m = GHSA_RE.search(s)
    if m:
        return f"[{m.group(0)}](https://github.com/advisories/{m.group(0)})"
    m = CVE_RE.search(s)
    if m:
        return f"[{m.group(0)}](https://nvd.nist.gov/vuln/detail/{m.group(0)})"
    return text(s, 120)


def safe_url(url) -> str:
    """The URL when it is an https URL of plain URL characters (no space, bracket, quote, angle
    bracket or parenthesis, so it cannot end a markdown link), else ''."""
    u = str(url or "")
    return u if _SAFE_URL.fullmatch(u) else ""


def safe_link(target) -> str:
    """Like safe_url, and also a plain repo-relative path (the docs link when the repo is unknown)."""
    t = str(target or "")
    return safe_url(t) or (t if _SAFE_PATH.fullmatch(t) and ".." not in t else "")
