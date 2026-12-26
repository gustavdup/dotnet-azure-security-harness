"""4.0.0-beta.6: no file the harness ships or installs holds a string in a provider's key format.

The vendored Gitleaks defaults held upstream's literal test keys (the gcp-api-key rule's allowlist).
GitHub secret scanning opened an alert for each one in the harness repo and, through the hook's merged
`.githooks/gitleaks.toml`, in every product repo that ran install-hooks.sh; EST-07 then failed there.
This test scans every tracked file of the harness repo and every file install-hooks.sh writes for the
formats GitHub secret scanning reports, Azure's included. The patterns are built from pieces so this file
holds no match. Nothing is left out but this file: harness/validate/plants/fixtures/ holds no test keys."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from harnesslib import estate as E

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_400_gitleaks_paths as G  # noqa: E402  (the pinned Gitleaks helpers)

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "harness"
INSTALL = HARNESS / "bin" / "install-hooks.sh"
SELF = Path(__file__).resolve()
EXCLUDED_DIRS: tuple[str, ...] = ()
SKIP_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}

_B = "[A-Za-z0-9+/]"
_EDGE_L, _EDGE_R = "(?<![A-Za-z0-9+/])", "(?![A-Za-z0-9+/=])"   # not inside a longer base64 run (SRI, sha512-)
_AAD = "[A-Za-z0-9_~.-]"
# A PEM body, as is or JSON-escaped (a literal \n, \r or \/ between the lines, as in a service account file).
_PEM = "(?:[A-Za-z0-9+/=\\s]|\\\\[rn/])"
PATTERNS = {
    "google_api_key": "AI" + "za" + "[0-9A-Za-z_-]{35}",
    # Classic, OAuth, user-to-server, server-to-server and refresh tokens: 36 characters today, longer allowed.
    "github_token": "\\bgh" + "[pousr]_" + "[0-9A-Za-z]{36,255}\\b",
    "github_fine_grained_pat": "\\bgithub" + "_pat_" + "[0-9A-Za-z_]{82,}",
    "aws_access_key_id": "\\b(?:AK|AS)" + "IA" + "[0-9A-Z]{16}\\b",
    "slack_token": "\\bxox" + "[abposr]-" + "[0-9A-Za-z-]{10,}",
    "slack_webhook": "hooks" + "\\.slack\\.com/services/" + "T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{20,}",
    "stripe_live_key": "\\b[sr]k_" + "live_" + "[0-9A-Za-z]{20,}",
    "stripe_test_key": "\\b[sr]k_" + "test_" + "[0-9A-Za-z]{20,}",
    # A header alone is not what GitHub reports (a test checks a bare header in a diff); a key body is.
    "private_key": "-----BEGIN " + "(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----" + _PEM + "{64,}" + "-----END ",
    # Azure. A 64-byte key (storage, Cosmos DB) is 88 base64 characters, a 32-byte key (Service Bus, Event Hubs,
    # Relay, SAS signatures) 44: too generic alone, so these anchor on the connection string's key name.
    "azure_storage_account_key": "(?i:account" + "key)\\s*=\\s*" + _B + "{86}==",
    "azure_shared_access_key": "(?i:shared" + "access" + "key)\\s*=\\s*" + _B + "{43}=",
    "azure_sas_signature": "[?&]sig" + "=" + "(?:[A-Za-z0-9+/]|%2[BbFf]){42,}(?:%3[Dd]|=)",
    # Entra ID (Azure AD) client secrets in the recognizable format: a digit, then Q~, at a fixed offset.
    "azure_ad_client_secret": "(?<!" + _AAD + ")" + "[A-Za-z0-9_~.]{3}[0-9]" + "Q~" + _AAD + "{31,34}" + "(?!" + _AAD + ")",
    # Microsoft's identifiable keys carry a signature at a fixed offset: storage, Cosmos DB, API Management (88);
    # Service Bus, Event Hubs, Relay (44); Azure Functions.
    "azure_identifiable_key": _EDGE_L + _B + "{76}(?:\\+AS" + "t|AC" + "Db|AP" + "IM)" + _B + "{5}[AQgw]==" + _EDGE_R,
    "azure_identifiable_sas_key": _EDGE_L + _B + "{33}\\+A(?:S" + "b|E" + "h|R" + "m)" + _B + "{5}[AEIMQUYcgkosw048]=" + _EDGE_R,
    "azure_function_key": "(?<![A-Za-z0-9_-])" + "[A-Za-z0-9_-]{44}" + "Az" + "Fu" + "[A-Za-z0-9_-]{5}[AQgw]==" + "(?![A-Za-z0-9_=-])",
}
COMPILED = {k: re.compile(v.encode()) for k, v in PATTERNS.items()}


def _tracked() -> list[Path]:
    p = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True)
    if p.returncode == 0 and p.stdout:
        return [ROOT / n for n in p.stdout.decode("utf-8", "surrogateescape").split("\0") if n]
    return [f for f in ROOT.rglob("*") if f.is_file() and not SKIP_PARTS & set(f.relative_to(ROOT).parts)]


def _hits(files, base: Path) -> list[str]:
    out = []
    for f in files:
        rel = f.relative_to(base).as_posix()
        if f.resolve() == SELF or rel.startswith(EXCLUDED_DIRS) or not f.is_file() or f.is_symlink():
            continue
        data = f.read_bytes()
        for name, rx in COMPILED.items():
            for m in rx.finditer(data):
                line = data.count(b"\n", 0, m.start()) + 1
                out.append(f"{rel}:{line}: {name}")      # the match itself is never printed
    return out


def _samples() -> dict[str, tuple[list[str], list[str]]]:
    """Per pattern: values it must find and near misses it must not, all built here at run time."""
    b = "QUJD"                                              # base64 filler
    pem = "\n".join([b * 16, b * 4])
    esc = "\\n".join([b * 16, b * 4])                       # a literal backslash-n, as in JSON
    hdr, end = "-----BEGIN " + "RSA PRIVATE KEY-----", "-----END " + "RSA PRIVATE KEY-----"
    ehdr = "-----BEGIN " + "PRIVATE KEY-----"
    conn = "DefaultEndpointsProtocol=https;AccountName=x;"
    sb = "Endpoint=sb://x.servicebus.windows.net/;SharedAccessKeyName=r;"
    blob = "https://x.blob.core.windows.net/c/f?sv=2022-11-02&sr=b&sp=r&s"
    id88 = "A" * 76 + "{sig}" + "B" * 5 + "A=="
    id44 = "A" * 33 + "{sig}" + "B" * 5 + "A="
    return {
        "google_api_key": (["AI" + "za" + "Sy" + "Q" * 33], ["AI" + "za" + "Sy" + "Q" * 32]),
        "github_token": (["gh" + "p_" + "a1" * 18, "gh" + "s_" + "a1" * 26, "gh" + "u_" + "Z9" * 18],
                         ["gh" + "p_" + "a" * 35, "gh" + "x_" + "a1" * 18]),
        "github_fine_grained_pat": (["github" + "_pat_" + "A1" * 11 + "_" + "b2" * 29 + "c"],
                                    ["github" + "_pat_" + "XXXXXXXXXXXX", "github" + "_pat_" + "A1" * 11]),
        "aws_access_key_id": (["AK" + "IA" + "Q" * 16, "AS" + "IA" + "Q" * 16], ["AK" + "IA" + "Q" * 15]),
        "slack_token": (["xo" + "xb-" + "1234567890-abc"], ["xo" + "xb-" + "123"]),
        "slack_webhook": (["https://hooks" + ".slack.com/services/" + "T" + "0" * 8 + "/B" + "0" * 8 + "/" + "x" * 24],
                          ["https://hooks" + ".slack.com/services/" + "T000/B000/xxxx"]),
        "stripe_live_key": (["sk" + "_live_" + "a1" * 12, "rk" + "_live_" + "a1" * 12], ["sk" + "_live_" + "abc"]),
        "stripe_test_key": (["sk" + "_test_" + "a1" * 12, "rk" + "_test_" + "a1" * 12],
                            ["sk" + "_test_" + "abc", "pk" + "_test_" + "a1" * 12]),
        "private_key": ([hdr + "\n" + pem + "\n" + end, '"' + ehdr + "\\n" + esc + "\\n" + "-----END " + 'PRIVATE KEY-----\\n"'],
                        [ehdr + "\n", '"' + ehdr + "\\n" + '"', hdr + "\n" + b + "\n" + end]),
        "azure_storage_account_key": ([conn + "Account" + "Key=" + "A1b+" * 21 + "AB==;", conn + "account" + "key = " + "A" * 86 + "=="],
                                      [conn + "Account" + "Key=" + "A" * 85 + "==", conn + "Account" + "Key=<key>"]),
        "azure_shared_access_key": ([sb + "SharedAccess" + "Key=" + "A1b+" * 10 + "ABC="],
                                    [sb + "SharedAccess" + "Key=" + "A" * 42 + "=", sb + "SharedAccess" + "Key=<key>"]),
        "azure_sas_signature": ([blob + "ig=" + "A" * 40 + "%2B" + "bc" + "%3D", blob + "ig=" + "A1/+" * 10 + "abc="],
                                [blob + "ig=" + "TEST", blob + "ig=" + "abc"]),
        "azure_ad_client_secret": (['"' + "abc" + "8" + "Q" + "~" + "a" * 34 + '"', "x=" + "a.b" + "1" + "Q" + "~" + "Zz-_" * 8],
                                   ['"' + "abc" + "8" + "Q" + "-" + "a" * 34 + '"', '"' + "abc" + "8" + "Q" + "~" + "a" * 30 + '"',
                                    '"' + "abc" + "8" + "Q" + "~" + "a" * 36 + '"']),
        "azure_identifiable_key": ([id88.format(sig="+A" + "St"), id88.format(sig="AC" + "Db"), id88.format(sig="AP" + "IM")],
                                   [id88.format(sig="+A" + "Bc"), "x" + id88.format(sig="+A" + "St"),
                                    id88.format(sig="AC" + "Db") + "x"]),
        "azure_identifiable_sas_key": ([id44.format(sig="+A" + "Sb"), id44.format(sig="+A" + "Eh"), id44.format(sig="+A" + "Rm")],
                                       [id44.format(sig="+A" + "Xb"), "x" + id44.format(sig="+A" + "Sb")]),
        "azure_function_key": (["a_" * 22 + "Az" + "Fu" + "b-" * 2 + "bQ=="],
                               ["a_" * 22 + "Az" + "Fx" + "b-" * 2 + "bQ==", "a_" * 21 + "Az" + "Fu" + "b-" * 2 + "bQ=="]),
    }


def test_every_pattern_has_samples_it_finds_and_near_misses_it_does_not():
    samples = _samples()
    assert set(samples) == set(PATTERNS)
    for name, (hits, misses) in samples.items():
        assert hits and misses, name
        for s in hits:
            assert COMPILED[name].search(s.encode()), (name, "should find", len(s))
        for s in misses:
            assert not COMPILED[name].search(s.encode()), (name, "should not find", len(s))


def test_this_file_holds_no_match():
    assert not any(rx.search(SELF.read_bytes()) for rx in COMPILED.values())


def test_no_tracked_file_holds_a_provider_key_format():
    files = _tracked()
    assert any(f.name == "gitleaks.toml" for f in files)
    hits = _hits(files, ROOT)
    assert not hits, "strings GitHub secret scanning reports as keys (each one opens an alert):\n" + "\n".join(hits)


def test_no_file_install_hooks_writes_holds_a_provider_key_format(tmp_path):
    r = tmp_path / "app"
    r.mkdir()
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    p = subprocess.run(["sh", str(INSTALL), "--target", str(r), "--no-enable", "--msbuild"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    written = [f for f in r.rglob("*") if f.is_file() and ".git" not in f.relative_to(r).parts[:1]]
    assert {f.name for f in written} >= {"gitleaks.toml", "pre-commit", "githooks.targets", "Directory.Build.targets"}
    hits = _hits(written, r)
    assert not hits, "install-hooks.sh writes strings GitHub secret scanning reports as keys:\n" + "\n".join(hits)


# ---------------------------------------------------------------- the escaped allowlist, with the pinned Gitleaks

def _upstream_test_keys() -> list[str]:
    rule = next(r for r in tomllib.loads(G.DEFAULTS.read_text())["rules"] if r["id"] == "gcp-api-key")
    return [k for a in rule["allowlists"] for k in a.get("regexes", [])]


def test_the_escaped_keys_read_as_upstreams_sixteen_values():
    keys = _upstream_test_keys()
    assert len(keys) == len(set(keys)) == 16 and all(COMPILED["google_api_key"].fullmatch(k.encode()) for k in keys)


@G.docker
@pytest.mark.parametrize("which", ["gate", "hook"])
def test_gitleaks_still_allows_upstreams_test_keys_and_finds_a_new_one(tmp_path, which):
    keys = _upstream_test_keys()
    others = [k[:12] + k[12:][::-1] for k in keys]                # same shape and entropy, not on the list
    assert not set(others) & set(keys) and len(set(others)) == 16
    scan = tmp_path / "scan"
    scan.mkdir()
    for i, (allowed, other) in enumerate(zip(keys, others)):
        (scan / f"allowed{i}.cs").write_text(f'const string K = "{allowed}";\n')
        (scan / f"other{i}.cs").write_text(f'const string K = "{other}";\n')
    out = tmp_path / "out"
    out.mkdir()
    if which == "gate":
        cfg, mounts = "/harness/github/pr-gate/PR-04-gitleaks/gitleaks.toml", ((HARNESS, "/harness:ro"),)
    else:
        merged = G._install(tmp_path)
        cfg, mounts = "/cfg/gitleaks.toml", ((merged.parent, "/cfg:ro"),)
    G._gitleaks("dir", "/repo", "--config", cfg, "--report-format", "json", "--report-path", "/out/r.json", "--redact",
                "--exit-code", "0", "--no-banner", mounts=((scan, "/repo:ro"), (out, "/out")) + mounts)
    found = {(f["File"].removeprefix("/repo/"), f["RuleID"]) for f in json.loads((out / "r.json").read_text())}
    assert found == {(f"other{i}.cs", "gcp-api-key") for i in range(16)}


def test_a_rerun_over_a_beta5_hook_file_leaves_no_literal_key(tmp_path):
    # install-hooks.sh rewrites .githooks/gitleaks.toml whole (the file says "Do not edit here"), so the
    # literal keys a 4.0.0-beta.5 install wrote are gone after the re-run; nothing is merged forward.
    r = tmp_path / "app"
    (r / ".githooks").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    old = "".join(f"    '''{k}''',\n" for k in _upstream_test_keys())
    (r / ".githooks" / "gitleaks.toml").write_text("# Written by the security harness 4.0.0-beta.5\nregexes = [\n" + old + "]\n")
    assert _hits([r / ".githooks" / "gitleaks.toml"], r)
    p = subprocess.run(["sh", str(INSTALL), "--target", str(r), "--no-enable"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert _hits([r / ".githooks" / "gitleaks.toml"], r) == []
    assert tomllib.loads((r / ".githooks" / "gitleaks.toml").read_text())["rules"]


# ---------------------------------------------------------------- EST-07: closing the harness-shipped alerts

NOW = datetime(2026, 12, 27, 3, 0, tzinfo=timezone.utc)


def _sec(n, value, resolution="used_in_tests", path=".githooks/gitleaks.toml", secret_type="google_api_key", **kw):
    a = {"number": n, "state": "resolved", "resolution": resolution,
         "resolved_at": (NOW - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ"), "resolved_by": {"login": "owner1"},
         "secret_type": secret_type, "secret_type_display_name": "Google API Key", "secret": value,
         "first_location_detected": {"path": path, "start_line": 640}}
    a.update(kw)
    return a


def _est07(resolved, open_=()):
    def get(path):
        if "secret-scanning/alerts?state=resolved" in path:
            return 200, list(resolved)
        if "secret-scanning/alerts?state=open" in path:
            return 200, list(open_)
        return 200, []
    return E.github_alerts(get, "o/r", {"secret_protection": True}, NOW, {}, set(), kev_json={"vulnerabilities": []},
                           kev_min_entries=0)


def test_the_stored_hashes_are_exactly_the_sixteen_upstream_test_keys():
    assert E.HARNESS_SHIPPED_KEY_SHA256 == {hashlib.sha256(k.encode()).hexdigest() for k in _upstream_test_keys()}
    assert G.DEFAULTS.relative_to(ROOT).as_posix() in E.HARNESS_SHIPPED_KEY_PATHS
    assert not any(k in Path(E.__file__).read_text() for k in _upstream_test_keys())


def test_closing_the_harness_shipped_alerts_passes_est07_and_names_each_one():
    keys = _upstream_test_keys()
    resolved = [_sec(i + 1, k, "false_positive" if i % 2 else "used_in_tests",
                     path=".githooks/gitleaks.toml" if i < 8 else G.DEFAULTS.relative_to(ROOT).as_posix())
                for i, k in enumerate(keys)]
    o = _est07(resolved)
    assert o.status == "PASS", o.detail
    assert len(o.notice) == 1 and o.notice[0].startswith(E.HARNESS_SHIPPED_NOTE) and o.notice[0] in o.detail
    assert "secret scanning " + ", ".join(f"#{n}" for n in range(1, 17)) + " (google_api_key on .githooks/gitleaks.toml, " \
        + G.DEFAULTS.relative_to(ROOT).as_posix() + "; closed as false_positive by owner1, used_in_tests by owner1)" in o.notice[0]
    assert not any(k in o.detail or any(k in n for n in o.notice) for k in keys)


def test_anything_else_closed_still_fails_est07():
    k = _upstream_test_keys()[0]
    other = k[:12] + k[12:][::-1]
    cases = {
        "a value not on the list": _sec(1, other),
        "another path": _sec(2, k, path="src/appsettings.json"),
        "no location": _sec(3, k, first_location_detected=None),
        "another type": _sec(4, k, secret_type="google_oauth_client_id"),
        "won't fix": _sec(5, k, resolution="wont_fix"),
        "no value (hidden)": _sec(6, None),
    }
    for why, a in cases.items():
        o = _est07([a])
        assert (o.status, o.reason) == ("FAIL", "alert_dismissed_without_suppression"), why
        assert not o.notice, why
    # One excused next to one that is not: the other still fails, the notice names only the excused one.
    o = _est07([_sec(7, k), cases["another path"]])
    assert o.status == "FAIL" and "secret scanning #2 google_api_key closed" in o.detail
    assert o.notice == [n for n in o.notice if "#7 " in n] and len(o.notice) == 1


def test_an_open_harness_shipped_alert_still_fails_est07():
    k = _upstream_test_keys()[0]
    o = _est07([], open_=[dict(_sec(1, k), state="open", resolution=None, resolved_at=None)])
    assert o.status == "FAIL" and "secret scanning #1" in o.detail
