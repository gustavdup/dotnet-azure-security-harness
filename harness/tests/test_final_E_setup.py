"""3.3.0 final, bucket E: harness/azure/setup.sh against stub az and gh (the sandbox of
test_fix330_F_setup.py).

E-02 (R3-6, 4.0.0): the harness's variables are read before anything is written; since 4.0.0 they are
HARNESS_AZURE_CLIENT_ID, HARNESS_AZURE_TENANT_ID and HARNESS_AZURE_SUBSCRIPTION_ID, so a repo's own
AZURE_* (its deploys) is never touched; teardown deletes a variable only when it holds this install's value.
E-10 (R3-17): an export name in setup.env that is another team's setting is never written; B2
sends back every property of the existing Entra setting.
E-11 (R3-18): federated credential names do not collide; a credential with the subject keeps its
name; teardown stops when the resource listing fails; --only missed-run-rules says what it deploys.
E-01: the results deployment gets the expected-repo and daily-watch lists.
E-13: the plan names schema 3."""
from __future__ import annotations

import json
import subprocess

from test_fix330_F_setup import REPO, SELECTED, SUB, TENANT, _run
from test_fix330_F_setup_exports import WS_ID, install_vars

FOREIGN_CLIENT = "99999999-8888-7777-6666-555555555555"


def _writes(calls):
    """Every call that changes something in Azure or GitHub."""
    out = []
    for c in calls:
        a = c["argv"]
        if c["tool"] == "az" and ("create" in a or "delete" in a or "put" in a):
            out.append(c)
        if c["tool"] == "gh" and a[:1] == ["variable"] and a[1:2] in (["set"], ["delete"]):
            out.append(c)
        if c["tool"] == "gh" and ("PUT" in a or "POST" in a):
            out.append(c)
    return out


def _gh_var(calls, verb):
    return {(c["argv"][2], c["argv"][c["argv"].index("--repo") + 1]) for c in calls
            if c["tool"] == "gh" and c["argv"][:2] == ["variable", verb]}


# ------------------------------------------------------------------------------------------- E-02

def _fic_name(repo, env="harness-main"):
    script = 'S(){ :; }; lc(){ printf "%s" "$1" | tr "[:upper:]" "[:lower:]"; }\n' + \
        "\n".join(l for l in _function("fic_name").splitlines()) + f'\nfic_name "{repo}" "{env}"'
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout


def _function(name):
    from test_fix330_F_setup import setup_text
    text = setup_text()
    start = text.index(f"{name}() {{")
    return text[start:text.index("\n}\n", start) + 2]


def test_credential_names_of_two_repos_never_collide():
    a, b = _fic_name("a-b/c"), _fic_name("a/b-c")
    assert a != b and a.startswith("github-a-b-c-harness-main-") and b.startswith("github-a-b-c-harness-main-")
    assert _fic_name("A-b/C")[-8:] == a[-8:]                     # GitHub ignores case: the same hash
    assert len(_fic_name("o" * 39 + "/" + "r" * 100)) <= 120


def test_help_shows_the_whole_header():
    from test_fix330_F_setup import SETUP
    p = subprocess.run(["bash", str(SETUP), "--help"], capture_output=True, text=True)
    assert p.returncode == 0 and "Administrator or Global Administrator in Entra ID" in p.stdout
    assert "never a repo's own AZURE_CLIENT_ID, AZURE_TENANT_ID or AZURE_SUBSCRIPTION_ID" in p.stdout and "set -euo" not in p.stdout
    assert "HARNESS_AZURE_CLIENT_ID" in p.stdout


def test_repo_baseline_prints_the_same_collision_free_names():
    import sys
    from test_fix330_F_setup import ROOT
    sys.path.insert(0, str(ROOT / "harness" / "github" / "repo-baseline"))
    from repobaseline import payloads as P
    assert P.fic_name("a-b", "c", "harness-main") != P.fic_name("a", "b-c", "harness-main")
    for owner, repo in (("a-b", "c"), ("a", "b-c"), ("My.Org", "x_y")):
        assert P.fic_name(owner, repo, "harness-main") == _fic_name(f"{owner}/{repo}")
