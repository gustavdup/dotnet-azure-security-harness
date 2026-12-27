"""4.0.0-beta.6: the self-improvement secrets rules (sanitize.SECRET_RULES) find every current token shape.

A current GitHub token shape (a longer token with "_", "." and "-" after the prefix) and a signed token
written after a prefix went through no rule; Azure keys in JSON, YAML or CLI form, Shared Access keys,
Entra ID client secrets and Microsoft's identifiable keys had no rule or only one form. Each rule now finds
its token after "_", "=" or a quote, has no upper length cap on a prefixed token, matches the whole token
(a redaction built on it leaves no tail) and stays linear on a 10 MB adversarial input. Normal content
(long names that start with a token prefix, public signatures, key names with a name or a path as the
value) is not a hit. Every token here is built from pieces at run time, so this file holds no match; a
failure names the rule and a length, never the token (results are kept in locals before each assert)."""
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
STJ_PLUS = "\\u00" + "2B"                                   # "+" as System.Text.Json writes it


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
_ID52 = "A" * 42 + "{sig}" + "C" + "B" * 5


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
        "azure-ad-client-secret": ["abc" + "8" + "Q" + "~" + "Zz-_" * 8, "a.b" + "1" + "Q" + "~" + "a" * 34,
                                   "a-b" + "2" + "Q" + "~" + "x1" * 17],
        "azure-identifiable-key": [_ID88.format(sig=s) for s in ("+A" + "St", "AC" + "Db", "AP" + "IM", "+A" + "Ba",
                                                                 "+A" + "MC")],
        "azure-identifiable-sas-key": [_ID44.format(sig=s) for s in ("+A" + "Sb", "+A" + "Eh", "+A" + "Rm", "AI" + "oT",
                                                                     "AZ" + "EG", "Az" + "Ca")],
        "azure-identifiable-52-key": [_ID52.format(sig="+A" + "CR"), _ID52.format(sig="Az" + "Se")],
        "azure-annotated-key": ["a1B2" * 13 + "JQ" + "QJ9" + "c3D" * 9],
        "azure-function-key": ["a_" * 22 + "Az" + "Fu" + "b-" * 2 + "bQ==", "a_" * 22 + "Az" + "Fu" + "b-" * 2 + "bQ%3D%3D"],
    }


# Left and right context a token is written in: a word boundary fails after "_" (NAME_<token>).
LEFT = [" ", "_", "=", '"', "'", ": ", "(", "`", "\n"]
RIGHT = [" ", '"', "'", ",", ";", ")", "`", "@github.com", "\n"]
RUN_START_RULES = {"jwt", "openai-api-key"}                    # start where the token's run starts


def _span(rid: str, text: str):
    spans = [m.span() for rx in RULES[rid] for m in [rx.search(text)] if m]
    return min(spans) if spans else None


def test_every_rule_finds_its_whole_token_in_every_context():
    tokens = _tokens()
    missing = set(tokens) - set(RULES)
    assert not missing, missing
    for rid, toks in tokens.items():
        for tok in toks:
            for left in LEFT:
                if rid in RUN_START_RULES and left == "_":
                    continue                                  # "_" joins the run: checked below
                for right in RIGHT:
                    text = "before" + left + tok + right + "after"
                    want = (len("before" + left), len("before" + left) + len(tok))
                    got = _span(rid, text)
                    hit = rid in sanitize.secrets_in(text)
                    assert got == want and hit, (rid, len(tok), repr(left), repr(right), got)


def test_a_token_after_a_prefix_is_still_found_and_covered_to_its_end():
    for rid in ("jwt", "openai-api-key"):
        tok = _tokens()[rid][0]
        for prefix in ("x_", "NAME_", "v1-", "1234567_"):
            text = "k=" + prefix + tok + " end"
            got = _span(rid, text)
            ok = bool(got) and got[0] <= len("k=") and got[1] == len("k=" + prefix + tok)
            assert ok, (rid, prefix, got)


def test_entra_secrets_and_function_keys_after_a_name_and_before_punctuation():
    for rid in ("azure-ad-client-secret", "azure-function-key"):
        for tok in _tokens()[rid]:
            for left in ("SECRET_", "x-", "a.", "="):
                for right in (".", "-", "_", ". Next", ""):
                    text = left + tok + right
                    got = _span(rid, text)
                    ok = bool(got) and got[0] == len(left) and got[1] >= len(left + tok)
                    assert ok, (rid, len(tok), left, right, got)


def test_the_stateless_token_is_caught_whole_by_the_github_rule_and_the_jwt_rule():
    tok = _stateless()
    for text in ("GH_TOKEN=" + tok, '{"token": "' + tok + '"}', "x-access-token:" + tok + "@github.com/o/r",
                 "Authorization: Bearer " + tok, "token: " + tok + "\n"):
        hits = sanitize.secrets_in(text)
        start = text.index(tok)
        spans = (_span("github-token", text), _span("jwt", text))
        assert "github-token" in hits and "jwt" in hits, (len(text), hits)
        assert spans == ((start, start + len(tok)),) * 2, spans


def test_a_signed_token_written_straight_after_a_word_is_found():
    tok = _jwt()
    for text in ("id_token=" + tok, "abc_" + tok, "Bearer_" + tok, "x" + tok):
        hits = sanitize.secrets_in(text)
        assert "jwt" in hits, (len(text), hits)


def test_azure_keys_in_every_written_form():
    v88 = "A1b+" * 21 + "AB=="
    v44 = "A1b+" * 10 + "ABC="
    sas = "A1/+" * 10 + "abc="                                  # 43, then =
    sas_pct = "A1" * 20 + "%2B" + "xy" + "%3D"                  # 43 units, then %3D
    stj88 = v88.replace("+", STJ_PLUS)
    forms = {
        "azure-storage-key": [("DefaultEndpointsProtocol=https;AccountName=x;Account" + "Key=", v88, ";Endpoint"),
                              ("Account" + "Key=", "A1b2" * 10, ";"),
                              ('{"Account' + 'Key": "', v88, '"}'), ("Account" + "Key: ", v88, "\n"),
                              ('{\\"Account' + 'Key\\":\\"', v88, '\\"}'), ("account_" + "key = ", v88, "\n"),
                              ("storage-account-" + "key='", v88, "'"), ("AZURE_STORAGE_" + "KEY=", v88, "\n"),
                              ("Storage" + "Key=", v88, ";"), ("az storage blob list --account-" + "key ", v88, " -o json"),
                              ('{"cs": "AccountName=x;Account' + 'Key=', stj88, ';"}')],
        "azure-shared-access-key": [("Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=r;SharedAccess" + "Key=",
                                     v44, ";"), ('{"SharedAccess' + 'Key": "', v44, '"}'),
                                    ("shared_access_" + "key: ", v44, "\n"),
                                    ("Endpoint=https://x.service.signalr.net;Access" + "Key=", v44, ";Version=1.0;"),
                                    ("Access" + "Key=", v88, ";")],
        "azure-sas-signature": [("https://x.blob.core.windows.net/c/f?sv=2022-11-02&sr=b&s" + "ig=", sas, " "),
                                ("https://x/f?s" + "ig=", "A1/+" * 8, "&se=1"),
                                ("<a href=\"https://x/f?sv=1&amp;s" + "ig=", sas_pct, "\">"),
                                ('{"url": "https://x/f?sv=1\\u0026s' + 'ig=', sas_pct, '"}'),
                                ('{"s' + 'ig": "', sas, '"}'), ("SharedAccessSignature s" + "ig=", sas_pct, "&se=2026")],
        "azure-identifiable-key": [('{"k": "', _ID88.format(sig=STJ_PLUS + "AS" + "t"), '"}')],
    }
    for rid, items in forms.items():
        for left, value, right in items:
            text = left + value + right
            got = _span(rid, text)
            ok = bool(got) and got[0] <= len(left) and got[1] == len(left + value)
            assert ok, (rid, len(left), len(value), got)


def _near_misses() -> list[str]:
    jwt = _jwt()
    head, body, sig = jwt.split(".")
    der = base64.b64encode(hashlib.sha512(b"public signature").digest() + b"\x01\x02\x03\x04\x05\x06").decode()
    hexsig = hashlib.sha256(b"public").hexdigest() + hashlib.sha256(b"sig").hexdigest()
    return [
        "gh" + "p_" + "a1" * 17 + "a",                     # 35 characters after the prefix
        "gh" + "x_" + "a1" * 18,                           # not a GitHub prefix
        "xgh" + "p_" + "a1" * 18,                          # inside a longer word
        "gh" + "s_" + "token = os.environ['GH_TOKEN']",
        "def test_" + "gh" + "s_stateless_token_is_redacted_in_every_output_format():",   # long names
        "gh" + "s_installation_token_expiry_seconds_default = 3600",
        "gh" + "u_client.session.headers.update.called_once_with_token()",
        "token: " + "gh" + "p_" + "." * 40,
        "github" + "_pat_" + "A1" * 11,                    # too short
        head + "." + body,                                 # two parts only
        head + "." + "abc" + body + "." + sig,             # the second part is not a token part
        "ey" + "J" + "short.ey" + "J" + "short.sig",       # parts too short
        "xAK" + "IA" + "Q" * 16,
        "abc" + "8" + "Q" + "-" + "a" * 34,                # Q- is not the Entra marker
        '"' + "abc" + "8" + "Q" + "~" + "a" * 30 + '"',    # too short
        _ID88.format(sig="+A" + "Bc"),                     # no Microsoft signature
        "x" + _ID88.format(sig="+A" + "St"),               # inside a longer base64 run
        _ID44.format(sig="+A" + "Xb"),
        "a_" * 21 + "Az" + "Fu" + "b-" * 2 + "bQ==",       # one character short
        "SharedAccessKeyName=RootManageSharedAccess" + "Key;",
        "Account" + "Key=<key>;", "Account" + "Key=" + "A" * 30,
        "account_" + "key: storageAccountKeyFromTheSharedConfigurationValueForTheHarness",   # a name
        "account_" + "key = /run/secrets/storage/account/key/for/the/harness/test/app/value",  # a path
        "s" + "ig=abc", "x_s" + "ig=" + "A" * 40, "signature=" + "A" * 40,
        '{"keyid": "", "s' + 'ig": "' + der + '"}',         # a public signature in a signed envelope
        "verified commit s" + "ig=" + hexsig,               # a hex signature in a log
        "verify(s" + "ig=detachedSignatureFromTheReleaseManifestFile, key=k)",
        "sk-" + "a1" * 30,                                 # no OpenAI marker
        "Password = input.Password; token count 12; a Go module was added",
        "Bearer ${{ secrets.GITHUB_TOKEN }}", "env GH_TOKEN and ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "the header starts with ey" + "J, the base64 of an opening brace and quote",
    ]


def test_near_misses_hit_no_rule():
    for s in _near_misses():
        hits = sanitize.secrets_in(s)
        assert hits == [], (len(s), hits)


def test_neither_file_holds_a_match():
    for f in (SANITIZE, SELF):
        text = f.read_text(encoding="utf-8")
        hits = [rid for rid, rx in sanitize.SECRET_RULES if rx.search(text)]
        assert hits == [], (f.name, hits)


# ------------------------------------------------------------------ linear time
_PIECES = ["gh" + "s_", "gh" + "p_", "github" + "_pat_", "AK" + "IA", "sk-", "sk-" + "ant-", "xo" + "xb-", "AI" + "za",
           "npm_", "oy2", "ey" + "J", "Account" + "Key=", "SharedAccess" + "Key=", "s" + "ig=", '"s' + 'ig":"',
           "+A" + "St", "+A" + "Sb", "+A" + "CR", "JQ" + "QJ9", "Az" + "Fu", "Q~", "server=;", "host=a;", "pwd=",
           "T3Blbk" + "FJ", "-----BEGIN ", STJ_PLUS, "storage_key ", "&amp;s" + "ig="]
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
        # A key word and = with no ";" (each key word's value runs to the end of the stretch).
        "connection-no-semicolon": "uid =",
        "connection-server": "server=",
        "connection-host": "host=a ",
        "connection-data-source": "data source=x ",
        "one-long-run": "a1_-",
        "stj-run": "A" + STJ_PLUS,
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
    for rid, rx in sanitize.SECRET_RULES:
        # Fail fast: a quadratic rule takes about 4 times as long for twice the input.
        t50, t100 = _seconds(rx, _fill(unit, 50_000)), _seconds(rx, _fill(unit, 100_000))
        assert t100 <= 3 * t50 + 0.05, (rid, name, round(t50, 3), round(t100, 3))
        t1, t10 = _seconds(rx, _fill(unit, 1_000_000)), _seconds(rx, _fill(unit, 10_000_000))
        # Linear: about 10 times the 1 MB time. A quadratic rule takes about 100 times (hours at 10 MB).
        assert t10 <= 30 * t1 + 0.5, (rid, name, round(t1, 3), round(t10, 3))
        assert t10 < 10, (rid, name, round(t10, 3))
