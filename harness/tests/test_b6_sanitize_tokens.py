"""4.0.0-beta.6: the self-improvement secrets rules (sanitize.SECRET_RULES) find every current token shape.

A current GitHub token shape (a longer token with "_", "." and "-" after the prefix) and a signed token
written after a prefix went through no rule; Azure keys in JSON or YAML form, Shared Access keys, Entra ID
client secrets and Microsoft's identifiable keys had no rule or only one form. Each rule now finds its token
after "_", "=" or a quote, has no upper length cap on a prefixed token, matches the whole token (a
redaction built on it leaves no tail) and stays linear on a 10 MB adversarial input. Every token here is
built from pieces at run time, so this file holds no match; a failure names the rule and a length, never
the token."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from pathlib import Path

import pytest

from harnesslib.selfimprove import sanitize

RULES = {}
for _rid, _rx in sanitize.SECRET_RULES:
    RULES.setdefault(_rid, []).append(_rx)
SANITIZE = Path(sanitize.__file__)
SELF = Path(__file__)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(payload_bytes: int = 200) -> str:
    head = _b64url(json.dumps({"alg": "RS" + "256", "typ": "J" + "WT", "kid": "k1"}).encode())
    body = _b64url(json.dumps({"iss": "app", "pad": "p" * payload_bytes}).encode())
    sig = _b64url(b"".join(hashlib.sha256(bytes([i])).digest() for i in range(8)))   # has "-" and "_"
    return ".".join((head, body, sig))


def _stateless() -> str:
    """The stateless installation token shape: prefix, an app id, a signed token (about 520 characters)."""
    tok = "gh" + "s_" + "1234567" + "_" + _jwt(60)
    shape = (len(tok), "." in tok, "-" in tok, "_" in tok[12:])
    assert 480 <= shape[0] <= 560 and all(shape[1:]), shape
    return tok


def _base62(n: int) -> str:
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(alpha[(i * 7 + 3) % 62] for i in range(n))


_ID88 = "A" * 76 + "{sig}" + "B" * 5 + "A=="
_ID44 = "A" * 33 + "{sig}" + "B" * 5 + "A="


def _tokens() -> dict[str, list[str]]:
    """Per rule: whole tokens it must find, built here."""
    return {
        "github-token": [_stateless()] + ["gh" + p + "_" + _base62(36) for p in "pousr"]
                        + ["gh" + "p_" + _base62(255), "gh" + "u_" + _base62(400)],
        "github-fine-grained-token": ["github" + "_pat_" + "A1" * 11 + "_" + "b2" * 29 + "c"],
        "jwt": [_jwt()],
        "aws-access-key-id": ["AK" + "IA" + "Q" * 16, "AS" + "IA" + "Q" * 16],
        "anthropic-api-key": ["sk-" + "ant-" + "api03-" + "x1_-" * 10],
        "openai-api-key": ["sk-" + "proj-" + "a1" * 12 + "T3Blbk" + "FJ" + "b2_-" * 6],
        "slack-token": ["xo" + "xb-" + "1234567890-abcdef"],
        "google-api-key": ["AI" + "za" + "Sy" + "Q1" * 16 + "x"],
        "npm-token": ["npm" + "_" + "a1" * 18],
        "nuget-api-key": ["oy" + "2" + "a1" * 21 + "b"],
        "azure-ad-client-secret": ["abc" + "8" + "Q" + "~" + "Zz-_" * 8, "a.b" + "1" + "Q" + "~" + "a" * 34],
        "azure-identifiable-key": [_ID88.format(sig="+A" + "St"), _ID88.format(sig="AC" + "Db"),
                                   _ID88.format(sig="AP" + "IM")],
        "azure-identifiable-sas-key": [_ID44.format(sig="+A" + "Sb"), _ID44.format(sig="+A" + "Eh"),
                                       _ID44.format(sig="+A" + "Rm")],
        "azure-function-key": ["a_" * 22 + "Az" + "Fu" + "b-" * 2 + "bQ=="],
    }


# Left and right context a token is written in: a word boundary fails after "_" (NAME_<token>).
LEFT = [" ", "_", "=", '"', "'", ": ", "(", "`", "\n"]
RIGHT = [" ", '"', "'", ",", ";", ")", "`", "@github.com", "\n"]
RUN_START_RULES = {"jwt", "openai-api-key", "azure-identifiable-key", "azure-identifiable-sas-key",
                   "azure-function-key", "azure-ad-client-secret"}   # start where the token's run starts


def _span(rid: str, text: str):
    spans = [m.span() for rx in RULES[rid] for m in [rx.search(text)] if m]
    return min(spans) if spans else None


def test_every_rule_finds_its_whole_token_in_every_context():
    tokens = _tokens()
    assert set(tokens) <= set(RULES)
    for rid, toks in tokens.items():
        for tok in toks:
            for left in LEFT:
                if rid in RUN_START_RULES and left == "_":
                    continue                                  # "_" joins the run: checked below
                for right in RIGHT:
                    text = "before" + left + tok + right + "after"
                    want = (len("before" + left), len("before" + left) + len(tok))
                    assert _span(rid, text) == want, (rid, len(tok), repr(left), repr(right))
                    assert rid in sanitize.secrets_in(text), (rid, len(tok))


def test_a_token_after_a_prefix_is_still_found_and_covered_to_its_end():
    for rid in ("jwt", "openai-api-key"):
        tok = _tokens()[rid][0]
        for prefix in ("x_", "NAME_", "v1-", "1234567_"):
            text = "k=" + prefix + tok + " end"
            got = _span(rid, text)
            assert got and got[0] <= len("k=") and got[1] == len("k=" + prefix + tok), (rid, prefix)


def test_the_stateless_token_is_caught_whole_by_the_github_rule_and_the_jwt_rule():
    tok = _stateless()
    for text in ("GH_TOKEN=" + tok, '{"token": "' + tok + '"}', "x-access-token:" + tok + "@github.com/o/r",
                 "Authorization: Bearer " + tok, "token: " + tok + "\n"):
        hits = sanitize.secrets_in(text)
        assert "github-token" in hits and "jwt" in hits, len(text)
        start = text.index(tok)
        assert _span("github-token", text) == (start, start + len(tok))
        assert _span("jwt", text) == (start, start + len(tok))


def test_a_signed_token_written_straight_after_a_word_is_found():
    tok = _jwt()
    for text in ("id_token=" + tok, "abc_" + tok, "Bearer_" + tok, "x" + tok):
        assert "jwt" in sanitize.secrets_in(text), len(text)


def test_azure_keys_in_every_written_form():
    v88 = "A1b+" * 21 + "AB=="
    v44 = "A1b+" * 10 + "ABC="
    sas = "A1/+" * 10 + "abc" + "%2B" + "x%3D"
    forms = {
        "azure-storage-key": [("DefaultEndpointsProtocol=https;AccountName=x;Account" + "Key=", v88, ";Endpoint"),
                              ('{"Account' + 'Key": "', v88, '"}'), ("Account" + "Key: ", v88, "\n"),
                              ('{\\"Account' + 'Key\\":\\"', v88, '\\"}'), ("account_" + "key = ", v88, "\n"),
                              ("storage-account-" + "key='", v88, "'")],
        "azure-shared-access-key": [("Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=r;SharedAccess" + "Key=",
                                     v44, ";"), ('{"SharedAccess' + 'Key": "', v44, '"}'),
                                    ("shared_access_" + "key: ", v44, "\n")],
        "azure-sas-signature": [("https://x.blob.core.windows.net/c/f?sv=2022-11-02&sr=b&s" + "ig=", sas, " "),
                                ("<a href=\"https://x/f?sv=1&amp;s" + "ig=", sas, "\">"), ('{"s' + 'ig": "', sas, '"}'),
                                ("s" + "ig=", sas, "&se=2026")],
    }
    for rid, items in forms.items():
        for left, value, right in items:
            text = left + value + right
            got = _span(rid, text)
            assert got and got[0] < len(left) and got[1] == len(left + value), (rid, len(left))


def _near_misses() -> list[str]:
    jwt = _jwt()
    head, body, sig = jwt.split(".")
    return [
        "gh" + "p_" + "a1" * 17 + "a",                     # 35 characters after the prefix
        "gh" + "x_" + "a1" * 18,                           # not a GitHub prefix
        "xgh" + "p_" + "a1" * 18,                          # inside a longer word
        "gh" + "s_" + "token = os.environ['GH_TOKEN']",
        "github" + "_pat_" + "A1" * 11,                    # too short
        head + "." + body,                                 # two parts only
        head + "." + "abc" + body + "." + sig,             # the second part is not a token part
        "ey" + "J" + "short.ey" + "J" + "short.sig",       # parts too short
        "xAK" + "IA" + "Q" * 16,
        "abc" + "8" + "Q" + "-" + "a" * 34,                # Q- is not the Entra marker
        '"' + "abc" + "8" + "Q" + "~" + "a" * 30 + '"',    # too short
        '"' + "abc" + "8" + "Q" + "~" + "a" * 36 + '"',    # too long
        _ID88.format(sig="+A" + "Bc"),                     # no Microsoft signature
        "x" + _ID88.format(sig="+A" + "St"),               # inside a longer base64 run
        _ID44.format(sig="+A" + "Xb"),
        "a_" * 21 + "Az" + "Fu" + "b-" * 2 + "bQ==",       # one character short
        "SharedAccessKeyName=RootManageSharedAccess" + "Key;",
        "Account" + "Key=<key>;", "Account" + "Key=" + "A" * 30,
        "s" + "ig=abc", "x_s" + "ig=" + "A" * 40, "signature=" + "A" * 40,
        "sk-" + "a1" * 30,                                 # no OpenAI marker
        "Password = input.Password; token count 12; a Go module was added",
        "Bearer ${{ secrets.GITHUB_TOKEN }}", "env GH_TOKEN and ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "the header starts with ey" + "J, the base64 of an opening brace and quote",
    ]


def test_near_misses_hit_no_rule():
    for s in _near_misses():
        assert sanitize.secrets_in(s) == [], (len(s), sanitize.secrets_in(s))


def test_neither_file_holds_a_match():
    for f in (SANITIZE, SELF):
        text = f.read_text(encoding="utf-8")
        assert [rid for rid, rx in sanitize.SECRET_RULES if rx.search(text)] == [], f.name


# ------------------------------------------------------------------ linear time
_PIECES = ["gh" + "s_", "gh" + "p_", "github" + "_pat_", "AK" + "IA", "sk-", "sk-" + "ant-", "xo" + "xb-", "AI" + "za",
           "npm_", "oy2", "ey" + "J", "Account" + "Key=", "SharedAccess" + "Key=", "s" + "ig=", '"s' + 'ig":"',
           "+A" + "St", "+A" + "Sb", "Az" + "Fu", "Q~", "server=;", "host=a;", "pwd=", "T3Blbk" + "FJ", "-----BEGIN "]
_SEPS = ["", "_", "-", "=", ".", "'", '"', " ", "/", "+", "%2B"]


def _adversarial() -> dict[str, str]:
    """Repeating units, each a near miss that makes a backtracking rule restart or rescan."""
    return {
        "prefix+separator": "".join(p + s for p in _PIECES for s in _SEPS),
        "prefix+35": "".join(p + "a1" * 17 + "b " for p in _PIECES),
        "prefix-in-run": "".join("a" + p + "a" * 12 + "." for p in _PIECES),
        "token-start-run": "_ey" + "J",
        "openai-start-run": "-sk-",
        "connection-run": "server=;",
        "one-long-run": "a1_-",
    }


def _fill(unit: str, n: int) -> str:
    return (unit * (n // len(unit) + 1))[:n]


def _seconds(rx: re.Pattern, s: str) -> float:
    t = time.perf_counter()
    for _ in rx.finditer(s):                                   # every match, as a redaction would walk them
        pass
    return time.perf_counter() - t


@pytest.mark.parametrize("name", sorted(_adversarial()))
def test_every_rule_is_linear_on_a_10_mb_adversarial_input(name):
    unit = _adversarial()[name]
    small, large = _fill(unit, 1_000_000), _fill(unit, 10_000_000)
    for rid, rx in sanitize.SECRET_RULES:
        t1 = _seconds(rx, small)
        t10 = _seconds(rx, large)
        # Linear: about 10 times the 1 MB time. A quadratic rule takes about 100 times (hours at 10 MB).
        assert t10 <= 30 * t1 + 0.5, (rid, name, round(t1, 3), round(t10, 3))
        assert t10 < 10, (rid, name, round(t10, 3))
