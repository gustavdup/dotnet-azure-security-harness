"""4.0.0-beta.6: no file the harness ships or installs holds a string in a provider's key format.

The vendored Gitleaks defaults held upstream's literal test keys (the gcp-api-key rule's allowlist).
GitHub secret scanning opened an alert for each one in the harness repo and, through the hook's merged
`.githooks/gitleaks.toml`, in every product repo that ran install-hooks.sh; EST-07 then failed there.
This test scans every tracked file of the harness repo and every file install-hooks.sh writes for the
formats GitHub secret scanning reports. The patterns are built from pieces so this file holds no match.
Only the deliberate plant fixtures directory is left out (harness/validate/plants/fixtures/)."""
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
EXCLUDED_DIRS = ("harness/validate/plants/fixtures/",)
SKIP_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"}

_B64 = "[A-Za-z0-9+/=\\s]"
PATTERNS = {
    "google_api_key": "AI" + "za" + "[0-9A-Za-z_-]{35}",
    "github_token": "\\bgh" + "[pousr]_" + "[0-9A-Za-z]{36}\\b",
    "github_fine_grained_pat": "github" + "_pat_" + "[0-9A-Za-z]{22}_[0-9A-Za-z]{59}",
    "aws_access_key_id": "\\b(?:AK|AS)" + "IA" + "[0-9A-Z]{16}\\b",
    "slack_token": "\\bxox" + "[abposr]-" + "[0-9A-Za-z-]{10,}",
    "slack_webhook": "hooks" + "\\.slack\\.com/services/" + "T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{20,}",
    "stripe_live_key": "\\b[sr]k_" + "live_" + "[0-9A-Za-z]{20,}",
    # A header alone is not what GitHub reports (a test checks a bare header in a diff); a key body is.
    "private_key": "-----BEGIN " + "(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----" + _B64 + "{64,}" + "-----END ",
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


def test_the_patterns_find_what_they_should_and_this_file_holds_none():
    samples = {
        "google_api_key": "AI" + "za" + "Sy" + "Q" * 33,
        "github_token": "gh" + "p_" + "a1" * 18,
        "aws_access_key_id": "AK" + "IA" + "Q" * 16,
        "slack_token": "xo" + "xb-" + "1234567890-abc",
        "private_key": "-----BEGIN " + "RSA PRIVATE KEY-----\n" + "QUJD" * 20 + "\n-----END " + "RSA PRIVATE KEY-----",
    }
    for name, s in samples.items():
        assert COMPILED[name].search(s.encode()), name
    assert not COMPILED["private_key"].search(("-----BEGIN " + "PRIVATE KEY-----\n").encode())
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
    allowed = keys[1]
    other = allowed[:12] + allowed[12:][::-1]                     # same shape and entropy, not on the list
    assert other not in keys
    scan = tmp_path / "scan"
    scan.mkdir()
    (scan / "allowed.cs").write_text(f'const string K = "{allowed}";\n')
    (scan / "other.cs").write_text(f'const string K = "{other}";\n')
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
    assert found == {("other.cs", "gcp-api-key")}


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
