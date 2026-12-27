"""4.0.0-beta.6: result.redact masks provider tokens whole, wherever they stand.

result.redact masks secret-looking values in text the harness shows: a failing test's assertion message
(the findings sidecar and the pull request comment), a finding's message and a check's detail in the pull
request comment, and the tail of the build or app log in the app-start check's detail. A long token with
"." or "~" inside (a signed token, GitHub's stateless installation token, an Entra ID client secret), or one
followed by a full stop, went through unmasked, as did a prefixed token after "_" in some cases. Every token
here is built from pieces at run time; a failure names the shape and a length, never the value."""
from __future__ import annotations

import base64
import hashlib
import json
import time

import pytest

from harnesslib import result as R

MASK = R.REDACTED


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(pad: int = 200) -> str:
    head = _b64url(json.dumps({"alg": "RS" + "256", "typ": "J" + "WT"}).encode())
    body = _b64url(json.dumps({"iss": "app", "pad": "p" * pad}).encode())
    sig = _b64url(b"".join(hashlib.sha256(bytes([i])).digest() for i in range(8)))   # has "-" and "_"
    return ".".join((head, body, sig))


def _base62(n: int) -> str:
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(alpha[(i * 7 + 3) % 62] for i in range(n))


_ID88 = "A" * 76 + "{sig}" + "B" * 5 + "A=="
_ID44 = "A" * 33 + "{sig}" + "B" * 5 + "A="
_ID52 = "A" * 42 + "{sig}" + "C" + "B" * 5
STJ_PLUS = "\\u00" + "2B"                                  # "+" as System.Text.Json writes it


def _tokens() -> dict[str, list[str]]:
    stateless = "gh" + "s_" + "1234567" + "_" + _jwt(60)
    assert 480 <= len(stateless) <= 560 and "." in stateless, len(stateless)
    return {
        "github": [stateless] + ["gh" + p + "_" + _base62(36) for p in "pousr"] + ["gh" + "u_" + _base62(400)],
        "github-fine-grained": ["github" + "_pat_" + "A1" * 11 + "_" + "b2" * 29 + "c"],
        "jwt": [_jwt()],
        "aws": ["AK" + "IA" + "Q" * 16, "AS" + "IA" + "Q" * 16],
        "anthropic": ["sk-" + "ant-" + "api03-" + "x1_-" * 10],
        "openai": ["sk-" + "proj-" + "a1" * 12 + "T3Blbk" + "FJ" + "b2_-" * 6],
        "slack": ["xo" + "xb-" + "1234567890-abcdef"],
        "google": ["AI" + "za" + "Sy" + "Q1" * 16 + "x"],
        "npm": ["npm" + "_" + "a1" * 18],
        "nuget": ["oy" + "2" + "a1" * 21 + "b"],
        "entra": ["abc" + "8" + "Q" + "~" + "Zz-_" * 8, "a.b" + "1" + "Q" + "~" + "a" * 34,
                  "a-b" + "2" + "Q" + "~" + "x1" * 17],
        "azure-identifiable": [_ID88.format(sig=s) for s in ("+A" + "St", "AC" + "Db", "AP" + "IM", "+A" + "Ba", "+A" + "MC")]
                              + [_ID44.format(sig=s) for s in ("+A" + "Sb", "+A" + "Rm", "AI" + "oT", "AZ" + "EG", "Az" + "Ca")]
                              + [_ID52.format(sig="+A" + "CR"), _ID52.format(sig="Az" + "Se"),
                                 _ID88.format(sig=STJ_PLUS + "AS" + "t")],
        "azure-annotated": ["a1B2" * 13 + "JQ" + "QJ9" + "c3D" * 9],
        "azure-function": ["a_" * 22 + "Az" + "Fu" + "b-" * 2 + "bQ==", "a_" * 22 + "Az" + "Fu" + "b-" * 2 + "bQ%3D%3D"],
    }


CONTEXTS = [("msg ", " end"), ("Expected ", "."), ("Expected ", ". Next"), ("x=", ""), ("NAME_", " "),
            ('"', '"'), ("'", "',"), ("(", ")"), ("Bearer ", ","), ("token: ", "\n"), ("`", "`"),
            ("x-access-token:", "@github.com/o/r")]


def _leaked(tok: str, out: str) -> bool:
    """Any 8-character piece of the token still in the output."""
    return any(tok[i:i + 8] in out for i in range(0, len(tok) - 7))


def test_every_token_shape_is_masked_whole_in_every_context():
    for shape, toks in _tokens().items():
        for tok in toks:
            for left, right in CONTEXTS:
                out = R.redact(left + tok + right)
                ok = MASK in out and not _leaked(tok, out)            # a bool, so a failure never shows the text
                assert ok, (shape, len(tok), repr(left), repr(right))


def test_the_text_around_a_token_stays_readable():
    tok = _tokens()["github"][0]
    for left, right in (("Expected ", ". Next step"), ('{"token": "', '"}'), ("see https://example.test/", "/x for it")):
        ok = R.redact(left + tok + right) == left + MASK + right
        assert ok, (left, right)


def test_azure_key_values_are_masked_and_the_key_name_stays():
    v88 = "A1b+" * 21 + "AB=="
    v44 = "A1b+" * 10 + "ABC="
    sas = "A1/+" * 10 + "abc="
    sas_pct = "A1" * 20 + "%2B" + "xy" + "%3D"
    forms = [("AccountName=x;Account" + "Key=", v88, ";Endpoint"), ('{"Account' + 'Key": "', v88, '"}'),
             ("AZURE_STORAGE_" + "KEY=", v88, "\n"), ("az storage blob list --account-" + "key ", v88, " -o json"),
             ('{"cs": "AccountName=x;Account' + 'Key=', v88.replace("+", STJ_PLUS), ';"}'),
             ("SharedAccessKeyName=r;SharedAccess" + "Key=", v44, ";"), ("Endpoint=https://x;Access" + "Key=", v44, ";"),
             ("https://x/f?sv=1&s" + "ig=", sas, " "), ("<a href=\"https://x/f?sv=1&amp;s" + "ig=", sas_pct, "\">"),
             ('{"url": "https://x/f?sv=1\\u0026s' + 'ig=', sas_pct, '"}'), ('{"s' + 'ig": "', sas, '"}')]
    for left, value, right in forms:
        out = R.redact(left + value + right)
        ok = MASK in out and not _leaked(value, out)
        assert ok, (len(left), len(value))


def test_a_finding_assertion_is_masked_when_the_sidecar_keeps_it():
    tok = _jwt()
    f = R.clean_finding({"file": "a.cs", "line": 3, "message": "test failed",
                         "assertion": "should be " + tok + "."})
    ok = MASK in f["assertion"] and not _leaked(tok[:300], f["assertion"])
    assert ok, len(f["assertion"])


@pytest.mark.parametrize("text", [
    '"/swagger" answered in Production; ExternalLoginCallback',
    "System.Text.Json.JsonSerializer.Deserialize failed.",
    "Expected 3 but was 4.",
    "see GHSA-abcd-efgh-ijkl for details",
    "Bearer ${{ secrets.GITHUB_TOKEN }} and env GH_TOKEN",
    "the header starts with ey" + "J, the base64 of an opening brace",
    "gh" + "p_" + "short.token",
    "gh" + "s_" + "token = os.environ['GH_TOKEN']",
    "Microsoft.AspNetCore.Mvc.Infrastructure.ObjectResultExecutor.",
    "def test_" + "gh" + "s_stateless_token_is_redacted_in_every_output_format():",
    "gh" + "u_client.session.headers.update.called_once_with_token()",
])
def test_near_misses_stay_readable(text):
    assert R.redact(text) == text, len(text)


# ------------------------------------------------------------------ linear time
_PIECES = ["gh" + "s_", "gh" + "p_", "github" + "_pat_", "AK" + "IA", "sk-", "sk-" + "ant-", "xo" + "xb-", "AI" + "za",
           "npm_", "oy2", "ey" + "J", "+A" + "St", "+A" + "Sb", "Az" + "Fu", "8Q~", "T3Blbk" + "FJ", "key=", "'", '"']
_SEPS = ["", "_", "-", "=", ".", "'", '"', " ", "/", "+", "~"]


def _adversarial() -> dict[str, str]:
    return {
        "prefix+separator": "".join(p + s for p in _PIECES for s in _SEPS),
        "prefix+35": "".join(p + "a1" * 17 + "b " for p in _PIECES),
        "prefix-in-run": "".join("a" + p + "a" * 12 + "." for p in _PIECES),
        "token-start-run": "_ey" + "J",
        "openai-start-run": "-sk-",
        "entra-run": "1Q~.",
        "plus-run": "a+",
        "one-long-run": "a1_-",
        "stj-run": "A" + STJ_PLUS,
        "storage-key-run": "storage_key ",
        "sas-run": "&amp;s" + "ig=",
    }


def _fill(unit: str, n: int) -> str:
    return (unit * (n // len(unit) + 1))[:n] + "."


def _seconds(s: str) -> float:
    t = time.perf_counter()
    R.redact(s)
    return time.perf_counter() - t


@pytest.mark.parametrize("name", sorted(_adversarial()))
def test_redact_is_linear_on_a_10_mb_adversarial_input(name):
    unit = _adversarial()[name]
    # Fail fast: a quadratic pass takes about 4 times as long for twice the input.
    t50, t100 = _seconds(_fill(unit, 50_000)), _seconds(_fill(unit, 100_000))
    assert t100 <= 3 * t50 + 0.05, (name, round(t50, 3), round(t100, 3))
    t1, t10 = _seconds(_fill(unit, 1_000_000)), _seconds(_fill(unit, 10_000_000))
    # Linear: about 10 times the 1 MB time. A quadratic pass takes about 100 times (hours at 10 MB).
    assert t10 <= 30 * t1 + 0.5, (name, round(t1, 3), round(t10, 3))
    assert t10 < 30, (name, round(t10, 3))


def test_the_app_log_tail_is_masked_before_it_is_cut():
    from harnesslib import startup
    head, body, sig = _jwt(400).split(".")
    tok = ".".join((head, body, sig[:64]))                  # the cut lands in the middle part
    assert len(tok) > startup.LOG_TAIL
    out = startup._tail("starting\n" + tok + "\nstopped")
    ok = len(out) <= startup.LOG_TAIL and not _leaked(tok, out)
    assert ok, len(out)
