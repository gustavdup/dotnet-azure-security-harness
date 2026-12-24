"""Review r13 I1: `printf | grep -q` (or any writer piped into an early-exiting grep) under `set -o pipefail`
turns a match into exit 141 once the writer is still writing when grep exits. The harness's shell code tests
lists with here-strings instead. Each case here feeds a list far past the pipe buffer with the match on its
first line, which made the old form fail every time."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[1]
BIG = 60000         # names: about 800 KB, far past a 64 KB pipe buffer (the old form cannot finish in time)


def _bash(script: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd=cwd, timeout=60)


def test_the_old_form_fails_on_a_large_list_so_the_cases_below_mean_something():
    p = _bash(f"""set -euo pipefail
have="$(printf 'alert-x-%s\\n' first $(seq 1 {BIG}))"
printf '%s\\n' "$have" | grep -qixF alert-x-first && echo found || echo missing""")
    assert p.stdout.strip() == "missing", p


def test_github_alerts_check_finds_every_rule_in_a_large_list():
    """setup.sh github-alerts: the rule check after a deployment (the likely P-U1 flake)."""
    script = f"""set -euo pipefail
HERE={HARNESS / 'azure'}
say() {{ printf '%s\n' "$*"; }}
die() {{ printf 'error: %s\n' "$*" >&2; exit 1; }}
. "$HERE/steps/github-alerts.sh"
RG=rg GA_W4=no
S() {{ :; }}
github_alerts_names() {{ printf 'alert-x-%s\\n' a b c; }}
az() {{ printf 'alert-x-%s\\n' a b c $(seq 1 {BIG}); }}
step_github_alerts_check
echo ok"""
    p = _bash(script)
    assert p.returncode == 0 and "3 harness rules in rg" in p.stdout and p.stdout.strip().endswith("ok"), p


def test_status_role_check_and_core_reader_read_a_large_list():
    script = f"""set -euo pipefail
HERE={HARNESS / 'azure'}
. "$HERE/steps/core-reader.sh"
S() {{ :; }}
ER_AADIAM=/providers/Microsoft.aadiam
az() {{ case "$1 $2" in "ad signed-in-user") echo me ;; *) printf 'Owner\\n'; printf 'Role %s\\n' $(seq 1 {BIG}) ;; esac; }}
core_reader_can_assign_entra && echo can || echo cannot"""
    p = _bash(script)
    assert p.stdout.strip().endswith("can") and "cannot" not in p.stdout, p
    status = (HARNESS / "azure" / "steps" / "status.sh").read_text()
    assert 'elif grep -Fxq -- "$role" <<< "$have"; then' in status


def test_no_list_is_piped_into_grep_q_in_the_fixed_places():
    fixed = {
        "azure/steps/github-alerts.sh": 'grep -qixF -- "$n" <<< "$have"',
        "azure/steps/core-reader.sh": "grep -Eqx 'Owner|User Access Administrator' <<< \"$roles\"",
        "azure/steps/status.sh": 'grep -Fxq -- "$role" <<< "$have"',
        "azure/steps/estate-vpn.sh": "grep -Eqx '[A-Za-z]{2}' <<< ",
        "bin/si-dependabot.sh": "grep -q '^rerun=yes$' <<< \"$ro\"",
        "validate/run-local.sh": 'grep -qxF -- "$APP_GLOBAL_JSON" <<< ',
        "validate/live/release.sh": 'grep -q "^## .*$VERSION" <<< ',
    }
    for rel, want in fixed.items():
        assert want in (HARNESS / rel).read_text(), rel


@pytest.mark.parametrize("payload,code", [
    ("# " + "\u00e9" * 40000 + "\nrequests==1.0\n", 3),     # many non-ASCII bytes: passed before (SIGPIPE)
    ("\ufeffrequests==1.0\n", 3),                            # a BOM
    ("requests==1.0 --hash=sha256:" + "0" * 64 + "\n", 0),
])
def test_req_check_refuses_a_file_with_many_non_ascii_bytes(tmp_path, payload, code):
    f = tmp_path / "requirements.txt"
    f.write_bytes(payload.encode("utf-8"))
    for _ in range(3):
        p = subprocess.run(["bash", str(HARNESS / "bin" / "req-check.sh"), str(f)], capture_output=True, text=True, timeout=60)
        assert p.returncode == code, p
        if code:
            assert "not plain ASCII text" in p.stdout, p
