"""GH-ACCESS (harnesslib.access): access drift detection from recorded and synthetic fixtures.

The recorded fixture comes from read-only GETs on a real personal-account repo (owner token and no
token). Nothing here calls GitHub; nothing anywhere in this check writes to GitHub.
"""
from __future__ import annotations

import copy
import json
from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from harnesslib import access as AC

FIX = Path(__file__).resolve().parent / "fixtures" / "access" / "recorded-personal-repo.json"
REPO = "owner-login/sample"
TODAY = date(2026, 12, 15)
NOW = datetime(2026, 12, 15, 1, 0, tzinfo=timezone.utc)


class Gh:
    """gh_pages(path) -> (status, body, next) from a {path: (status, body)} dict. Records every path;
    it has no way to write, and the check is only ever given this one function."""

    def __init__(self, routes: dict, default=(404, None)):
        self.routes, self.default, self.calls = routes, default, []

    def __call__(self, path):
        self.calls.append(path)
        st, body = self.routes.get(path, self.default)
        return st, copy.deepcopy(body), None


def recorded(which: str) -> Gh:
    data = json.loads(FIX.read_text(encoding="utf-8"))[which]
    routes = {}
    for p, v in data.items():
        full = f"/repos/{REPO}" if p == "repo" else f"/repos/{REPO}/{p}"
        routes[full] = (v["status"], v["body"])
    return Gh(routes, default=(401, {"message": "Requires authentication"}))


def org_routes(**over) -> dict:
    b = "/repos/acme/app"
    r = {
        b: (200, {"owner": {"type": "Organization", "login": "acme"}, "visibility": "private"}),
        f"{b}/collaborators?affiliation=all&per_page=100": (200, [
            {"login": "lead", "role_name": "admin"}, {"login": "dev", "role_name": "write"},
            {"login": "auditor", "role_name": "read"}]),
        f"{b}/collaborators?affiliation=outside&per_page=100": (200, [{"login": "auditor"}]),
        f"{b}/invitations?per_page=100": (200, []),
        f"{b}/teams?per_page=100": (200, [{"slug": "devs", "permission": "push"}]),
        f"{b}/keys?per_page=100": (200, [{"id": 7, "title": "deploy", "read_only": True, "key": "ssh-ed25519 AAAA"}]),
        f"{b}/hooks?per_page=100": (200, [{"id": 3, "name": "web", "active": True,
                                           "config": {"url": "https://ci.example.net/hook", "secret": "********"}}]),
        "/orgs/acme/installations?per_page=100": (200, {"total_count": 1, "installations": [
            {"app_slug": "renovate", "repository_selection": "selected", "permissions": {"contents": "write", "metadata": "read"}}]}),
        f"{b}/actions/runners?per_page=100": (200, {"total_count": 0, "runners": []}),
    }
    r.update(over)
    return r


# A set-up repo: the owner committed the marker after the first night (from the second night on it
# is required: FAIL baseline_marker_missing without it, test_final_C_access.py).
MARKED = {"accepted": [], "baseline_recorded_at": "2026-12-01"}
NO_MARKER = object()


WORKFLOW = "harness-nightly.yml"


def runs_path(repo="acme/app"):
    return f"/repos/{repo}/actions/workflows/{WORKFLOW}/runs?status=completed&per_page=20"


def go(gh, prev=None, accepted=None, repo="acme/app", today=TODAY, history=None):
    """history: the nightly's earlier completed runs (default: none when there is no state, one when
    there is). A route the test set itself wins."""
    if accepted is NO_MARKER:
        accepted = None
    elif accepted is None and prev is not None:
        accepted = MARKED
    if isinstance(gh, Gh) and runs_path(repo) not in gh.routes:
        if history is None:
            history = [] if prev is None else [{"id": 1, "conclusion": "success"}]
        gh.routes[runs_path(repo)] = (200, {"total_count": len(history), "workflow_runs": history})
    return AC.run(gh, repo, prev, accepted, today, NOW, workflow=WORKFLOW, run_id="999")


def baseline(routes, repo="acme/app"):
    o, st, rep = go(Gh(routes), repo=repo)
    assert (o.status, o.reason) == ("BASELINE", "baseline_recorded")
    return st


# --------------------------------------------------------------------------- recorded fixtures


def test_recorded_personal_repo_first_run_records_baseline_not_pass():
    o, st, rep = go(recorded("admin"), repo=REPO)
    assert (o.status, o.reason) == ("BASELINE", "baseline_recorded")
    assert "app: personal account" in o.detail  # apps NOT_CONFIGURED with the reason
    assert set(st["categories"]) == {"collaborator", "invitation", "deploy_key", "webhook", "runner"}
    owner = [e for e in rep["entries"] if e["kind"] == "collaborator"]
    assert owner == [{"kind": "collaborator", "key": "collaborator:owner-login:admin", "name": "owner-login",
                      "permission": "admin", "severity": "high", "state": "Accepted"}]


def test_recorded_personal_repo_second_run_unchanged_passes_with_apps_named():
    _, st, _ = go(recorded("admin"), repo=REPO)
    o, st2, _ = go(recorded("admin"), prev=st, repo=REPO)
    assert o.status == "PASS" and o.passed == o.total == 5
    assert o.reason == "ok_app_not_configured"  # a green run still says what it could not check
    assert st2["categories"] == st["categories"]


def test_recorded_without_token_is_error_never_pass():
    o, st, _ = go(recorded("anonymous"), repo=REPO)
    assert (o.status, o.reason) == ("ERROR", "token_cannot_read")
    assert "Administration: read" in o.detail and "Webhooks: read" in o.detail


# --------------------------------------------------------------------------- new entry detection


def test_org_first_run_baseline_lists_absorbed_high_entries():
    o, _, _ = go(Gh(org_routes()))
    assert o.reason == "baseline_recorded"
    for k in ("collaborator:lead:admin", "collaborator:dev:write", "team:devs:write", "webhook:3:ci.example.net", "app:renovate:"):
        assert k in o.detail
    assert "collaborator:auditor:read" not in o.detail.split("absorbed")[1]  # warn entries are not "absorbed high"
    assert any(f["rule"] == "collaborator:lead:admin" for f in o.findings)


def test_unchanged_org_passes():
    st = baseline(org_routes())
    o, _, _ = go(Gh(org_routes()), prev=st)
    assert o.status == "PASS" and o.passed == o.total == 7


@pytest.mark.parametrize("path,item,key,sev", [
    ("collaborators?affiliation=all&per_page=100", {"login": "mallory", "role_name": "admin"}, "collaborator:mallory:admin", "high"),
    ("collaborators?affiliation=all&per_page=100", {"login": "intern", "role_name": "read"}, "collaborator:intern:read", "warn"),
    ("collaborators?affiliation=all&per_page=100", {"login": "c", "role_name": "custom-releaser"}, "collaborator:c:custom-releaser", "high"),
    ("invitations?per_page=100", {"invitee": {"login": "x"}, "permissions": "admin"}, "invitation:x:admin", "high"),
    ("teams?per_page=100", {"slug": "ops", "permission": "pull"}, "team:ops:read", "warn"),
    ("keys?per_page=100", {"id": 9, "title": "ci", "read_only": False}, "deploy_key:9:write", "high"),
    ("keys?per_page=100", {"id": 10, "title": "mirror", "read_only": True}, "deploy_key:10:read", "warn"),
    ("keys?per_page=100", {"id": 11, "title": "odd"}, "deploy_key:11:write", "high"),
    ("hooks?per_page=100", {"id": 4, "active": True, "config": {"url": "https://evil.example.org/x"}}, "webhook:4:evil.example.org", "high"),
])
def test_new_entry_detected_with_severity(path, item, key, sev):
    st = baseline(org_routes())
    routes = org_routes()
    full = f"/repos/acme/app/{path}"
    routes[full] = (200, routes[full][1] + [item])
    o, st2, rep = go(Gh(routes), prev=st)
    assert o.status == "FAIL"
    assert (o.new_findings, o.backlog_findings) == ((1, 0) if sev == "high" else (0, 1))
    assert o.reason == ("access_drift" if sev == "high" else "access_drift_warn")
    assert key in o.detail and "new since last run" in o.detail
    assert [e["state"] for e in rep["entries"] if e["key"] == key] == ["New"]


def test_new_runner_and_new_app_are_high():
    st = baseline(org_routes())
    routes = org_routes(**{
        "/repos/acme/app/actions/runners?per_page=100": (200, {"total_count": 1, "runners": [
            {"id": 1, "name": "build-box", "labels": [{"name": "self-hosted"}]}]}),
        "/orgs/acme/installations?per_page=100": (200, {"installations": [
            {"app_slug": "renovate", "repository_selection": "selected", "permissions": {"contents": "write", "metadata": "read"}},
            {"app_slug": "shady", "repository_selection": "all", "permissions": {"administration": "write"}}]})})
    o, _, _ = go(Gh(routes), prev=st)
    assert o.new_findings == 2 and "runner:build-box" in o.detail and "app:shady:administration=write" in o.detail


def test_permission_change_is_a_new_entry():
    st = baseline(org_routes())
    routes = org_routes()
    routes["/repos/acme/app/collaborators?affiliation=all&per_page=100"] = (200, [
        {"login": "lead", "role_name": "admin"}, {"login": "dev", "role_name": "write"},
        {"login": "auditor", "role_name": "admin"}])
    o, _, _ = go(Gh(routes), prev=st)
    assert o.new_findings == 1 and "collaborator:auditor:admin (outside collaborator)" in o.detail


def test_app_permission_change_is_a_new_entry():
    st = baseline(org_routes())
    routes = org_routes(**{"/orgs/acme/installations?per_page=100": (200, {"installations": [
        {"app_slug": "renovate", "repository_selection": "selected", "permissions": {"contents": "write", "metadata": "read",
                                                                                     "workflows": "write"}}]})})
    o, _, _ = go(Gh(routes), prev=st)
    assert o.new_findings == 1 and "workflows=write" in o.detail


def test_pending_entry_repeats_until_accepted_or_removed():
    st = baseline(org_routes())
    routes = org_routes()
    routes["/repos/acme/app/keys?per_page=100"] = (200, routes["/repos/acme/app/keys?per_page=100"][1] + [
        {"id": 9, "title": "ci", "read_only": False}])
    o1, st1, _ = go(Gh(routes), prev=st)
    o2, st2, rep2 = go(Gh(routes), prev=st1, today=date(2026, 12, 16))
    assert o1.new_findings == o2.new_findings == 1          # still blocks the next night
    assert "pending since 2026-12-15" in o2.detail
    assert [e["state"] for e in rep2["entries"] if e["kind"] == "deploy_key"] == ["Baseline", "Pending"]
    acc = {"baseline_recorded_at": "2026-12-01", "accepted": [{"id": "AA-1", "key": "deploy_key:9:write", "reason": "release job pushes tags", "owner": "[Dev lead]",
                         "approved_by": "[Security owner]", "created": "2026-12-15", "expires": "2027-06-01"}]}
    o3, st3, rep3 = go(Gh(routes), prev=st2, accepted=acc)
    assert o3.status == "PASS"
    assert [e["state"] for e in rep3["entries"] if e["kind"] == "deploy_key"] == ["Baseline", "Accepted"]
    o4, _, _ = go(Gh(org_routes()), prev=st2)                # removed instead
    assert o4.status == "PASS" and "deploy_key: 1 removed" in o4.detail


def test_expired_acceptance_brings_the_finding_back():
    st = baseline(org_routes())
    routes = org_routes()
    routes["/repos/acme/app/keys?per_page=100"] = (200, [{"id": 9, "title": "ci", "read_only": False}])
    acc = {"baseline_recorded_at": "2026-12-01", "accepted": [{"id": "AA-1", "key": "deploy_key:9:write", "reason": "r", "owner": "a", "approved_by": "b",
                         "created": "2026-01-01", "expires": "2026-12-01"}]}
    o, _, _ = go(Gh(routes), prev=st, accepted=acc)
    assert o.status == "FAIL" and "AA-1" in o.detail and "expired" in o.detail


@pytest.mark.parametrize("entry,msg", [
    ({"id": "A", "key": "deploy_key:9:write", "reason": "r", "owner": "a", "approved_by": "a", "created": "2026-12-01", "expires": "2027-01-01"}, "approver"),
    ({"id": "A", "key": "deploy_key:9:write", "reason": "r", "owner": "a", "approved_by": "b", "created": "2026-01-01", "expires": "2027-06-01"}, "at most 365"),
    ({"id": "A", "key": "deploy_key:9:write", "reason": "r", "owner": "a", "approved_by": "b", "created": "2027-01-01", "expires": "2027-02-01"}, "future"),
    ({"id": "A", "key": "user:x", "reason": "r", "owner": "a", "approved_by": "b", "created": "2026-12-01", "expires": "2027-01-01"}, "key must start"),
    ({"id": "A", "key": "deploy_key:9:write", "owner": "a", "approved_by": "b", "created": "2026-12-01", "expires": "2027-01-01"}, "missing reason"),
    ({"id": "A", "key": "deploy_key:9:write", "reason": "r", "owner": "a", "approved_by": "b", "created": "2026-12-01", "expires": "soon"}, "YYYY-MM-DD"),
])
def test_invalid_accepted_entry_is_error_never_pass(entry, msg):
    st = baseline(org_routes())
    o, st2, _ = go(Gh(org_routes()), prev=st, accepted={"accepted": [entry]})
    assert (o.status, o.reason) == ("ERROR", "configuration_error") and msg in o.detail
    assert st2["categories"] == st["categories"]


def test_accepted_list_not_a_list_is_error():
    o, _, _ = go(Gh(org_routes()), accepted={"accepted": "all"})
    assert o.status == "ERROR"


# --------------------------------------------------------------------------- state


def test_corrupt_or_foreign_state_records_baseline_never_pass():
    good = baseline(org_routes())
    bad_states = [
        {"version": 2, "categories": {}},
        {"version": 1, "categories": []},
        {"version": 1, "categories": {"collaborator": {"baseline": ["not-a-hash"], "pending": {}}}},
        {"version": 1, "categories": {"collaborator": {"baseline": [], "pending": {"0" * 32: "tomorrow"}}}},
        {"version": 1, "categories": {"evil": {"baseline": [], "pending": {}}}},
        {"unreadable": True},
        "[]",
    ]
    for bad in bad_states:
        o, st, _ = go(Gh(org_routes()), prev=bad, accepted=NO_MARKER, history=[])
        assert (o.status, o.reason) == ("BASELINE", "baseline_recorded"), bad
        assert "not in the expected shape" in o.detail
        assert st["categories"].keys() == good["categories"].keys()


def test_state_holds_hashes_only():
    routes = org_routes()
    st = baseline(routes)
    routes["/repos/acme/app/keys?per_page=100"] = (200, [{"id": 9, "title": "ci", "read_only": False}])
    _, st2, _ = go(Gh(routes), prev=st)
    text = json.dumps(st2)
    for clear in ("lead", "auditor", "ci.example.net", "renovate", "deploy_key", "acme"):
        assert clear not in text.replace('"deploy_key":', "").replace('"collaborator":', ""), clear


def test_unreadable_category_keeps_previous_state_and_later_detects():
    """A night where webhooks cannot be read must not make the next readable night's webhooks 'baseline'."""
    st = baseline(org_routes())
    routes = org_routes()
    routes["/repos/acme/app/hooks?per_page=100"] = (403, {"message": "Resource not accessible by personal access token"})
    o, st2, _ = go(Gh(routes), prev=st)
    assert (o.status, o.reason) == ("ERROR", "token_cannot_read") and "Webhooks: read" in o.detail
    assert st2["categories"]["webhook"] == st["categories"]["webhook"]
    routes = org_routes()
    routes["/repos/acme/app/hooks?per_page=100"] = (200, routes["/repos/acme/app/hooks?per_page=100"][1] + [
        {"id": 5, "config": {"url": "https://new.example.org/"}}])
    o, _, _ = go(Gh(routes), prev=st2)
    assert o.new_findings == 1 and "webhook:5:new.example.org" in o.detail


def test_category_first_readable_later_is_its_baseline_not_pass():
    routes = org_routes()
    routes["/repos/acme/app/hooks?per_page=100"] = (403, {"message": "Resource not accessible by integration"})
    o, st, _ = go(Gh(routes))
    assert o.status == "ERROR" and "webhook" not in st["categories"]
    o, _, _ = go(Gh(org_routes()), prev=st, accepted=NO_MARKER)
    # The other categories have a saved state, so without the marker the night is FAIL (3.3.0 final
    # round); the newly readable category is still recorded as its baseline, never a pass.
    assert (o.status, o.reason) == ("FAIL", "baseline_marker_missing") and "baseline recorded for webhook" in o.detail


def test_truncated_category_is_never_pass_and_drops_nothing():
    st = baseline(org_routes())
    pages = {"n": 0}

    def gh(path):
        if path.startswith("/repos/acme/app/collaborators?affiliation=all"):
            pages["n"] += 1
            return 200, [{"login": f"u{pages['n']}-{i}", "role_name": "read"} for i in range(100)], path + "&x"
        return Gh(org_routes())(path)
    o, st2, _ = AC.run(gh, "acme/app", st, None, TODAY, NOW)
    assert o.status == "FAIL" and "only the first 1000" in o.detail
    assert set(st["categories"]["collaborator"]["baseline"]) <= set(st2["categories"]["collaborator"]["baseline"])
    assert o.passed < o.total or o.total == 0 or "collaborator" in o.detail


# --------------------------------------------------------------------------- webhook secrets


def test_webhook_url_host_only_everywhere():
    st = baseline(org_routes())
    routes = org_routes()
    routes["/repos/acme/app/hooks?per_page=100"] = (200, [{"id": 8, "config": {
        "url": "https://u:p4ss@hooks.example.com:8443/path/x?token=y", "secret": "s3cret", "insecure_ssl": "0"}}])
    o, st2, rep = go(Gh(routes), prev=st)
    assert "webhook:8:hooks.example.com" in o.detail
    blob = json.dumps([o.detail, o.findings, rep, st2, AC.azure_rows(rep)[0]])
    for leak in ("p4ss", "u:p", "8443", "/path", "token=y", "s3cret", "example.com/"):
        assert leak not in blob, leak


def test_webhook_host_parser():
    assert AC.webhook_host("https://U:P@Host.Example.com:1/a?b=c") == "host.example.com"
    assert AC.webhook_host(None) == "unknown-host"
    assert AC.webhook_host("not a url") == "unknown-host"
    assert AC.webhook_host("http://[::1") == "unknown-host"


# --------------------------------------------------------------------------- Azure rows


def test_azure_rows_baseline_and_accepted_never_alert():
    st = baseline(org_routes())
    routes = org_routes()
    routes["/repos/acme/app/keys?per_page=100"] = (200, [{"id": 9, "title": "ci", "read_only": False}])
    _, _, rep = go(Gh(routes), prev=st)
    rows, note = AC.azure_rows(rep)
    assert note == ""
    by_state = {}
    for r in rows:
        by_state.setdefault(r["state"], []).append(r)
        assert r["RecordType"] == "access_entry" and r["check_id"] == "GH-ACCESS"
        assert r["dedup_key"].startswith("GH-ACCESS:") and "acme" not in r["dedup_key"]
        assert "status" not in r and "page" not in r and "due" not in r  # what the alert rules key on
    assert {r["severity"] for r in by_state["Baseline"]} == {"info"}
    assert [r["severity"] for r in by_state["New"]] == ["high"]


# --------------------------------------------------------------------------- reproducer: a token that cannot read never passes


DENIALS = [
    (401, {"message": "Requires authentication"}),
    (403, {"message": "Resource not accessible by integration"}),           # the job token
    (403, {"message": "Resource not accessible by personal access token"}),  # fine-grained without the permission
    (404, {"message": "Not Found"}),                                         # hidden, never "none"
    (200, {"message": "not a list"}),                                        # wrong shape
    (0, None),                                                               # network
]
CATEGORY_PATHS = ["collaborators?affiliation=all&per_page=100", "invitations?per_page=100", "teams?per_page=100",
                  "keys?per_page=100", "hooks?per_page=100", "actions/runners?per_page=100", "/orgs/acme/installations?per_page=100"]


@pytest.mark.parametrize("denial", DENIALS, ids=lambda d: f"{d[0]}")
@pytest.mark.parametrize("which", ["all"] + CATEGORY_PATHS)
def test_reproducer_token_cannot_read_never_passes(denial, which):
    full_state = baseline(org_routes())
    everything = {"accepted": [
        {"id": f"A{i}", "key": k, "reason": "r", "owner": "a", "approved_by": "b", "created": "2026-12-01", "expires": "2027-06-01"}
        for i, k in enumerate(["collaborator:lead:admin", "collaborator:dev:write", "collaborator:auditor:read",
                               "team:devs:write", "deploy_key:7:read", "webhook:3:ci.example.net",
                               "app:renovate:contents=write,metadata=read"])]}
    routes = org_routes()
    targets = CATEGORY_PATHS if which == "all" else [which]
    for p in targets:
        full = p if p.startswith("/") else f"/repos/acme/app/{p}"
        if denial[0] == 200 and p.startswith(("actions/", "/orgs/")):
            routes[full] = (200, [])     # object endpoints: a bare list is the wrong shape
        else:
            routes[full] = denial
    for prev in (None, full_state):
        for acc in (None, everything):
            o, _, _ = go(Gh(routes), prev=prev, accepted=acc)
            assert o.status != "PASS", (which, denial, prev is None, acc is None, o)
            # A saved state without the marker is FAIL baseline_marker_missing (also never a pass).
            assert o.status in ("ERROR", "NOT_RUN") or o.reason == "baseline_marker_missing", o


@pytest.mark.parametrize("denial", DENIALS, ids=lambda d: f"{d[0]}")
def test_reproducer_repo_unreadable_never_passes_and_saves_nothing(denial):
    o, st, _ = go(Gh({"/repos/acme/app": denial}))
    assert o.status == "ERROR"
    assert st is None or st["categories"] == {}   # nothing read, so nothing can become a baseline


def test_only_get_paths_are_requested():
    gh = Gh(org_routes())
    go(gh)
    assert all(p.startswith(("/repos/acme/app", "/orgs/acme/installations")) for p in gh.calls)
    import inspect
    src = inspect.getsource(AC)
    for verb in ("POST", "PUT", "PATCH", "DELETE", "method="):
        assert verb not in src


# --------------------------------------------------------------------------- gate (policy.Rollout default)


def _rollout(tmp_path, gates, default="block"):
    import yaml

    from harnesslib import policy as P
    f = tmp_path / "rollout.yml"
    f.write_text(yaml.safe_dump({"version": 1, "timezone_offset_hours": 2, "default": default, "gates": gates}), encoding="utf-8")
    return P.load_rollout(f)


def test_gate_unlisted_is_block_new_high_blocks_warn_warns(tmp_path):
    g = _rollout(tmp_path, {}).gate("GH-ACCESS")
    assert g.kind == "block-new"
    assert g.decide("FAIL", 1, 0, TODAY) == "block"     # a new admin, write key, webhook, app or runner
    assert g.decide("FAIL", 0, 3, TODAY) == "warn"      # read collaborators only
    assert g.decide("FAIL", 1, 3, TODAY) == "block"


def test_gate_rollout_entry_still_applies_with_the_usual_limits(tmp_path):
    """A rollout.yml entry overrides the default; the lock table's limits apply to it like any check:
    a value it does not allow is refused (configuration error), never quietly accepted."""
    from harnesslib import policy as P
    assert _rollout(tmp_path, {"GH-ACCESS": "block"}).gate("GH-ACCESS").decide("FAIL", 0, 1, TODAY) == "block"
    from datetime import timedelta
    soon = (date.today() + timedelta(days=30)).isoformat()
    with pytest.raises(P.PolicyError, match="new findings always block for GH-ACCESS"):
        _rollout(tmp_path, {"GH-ACCESS": f"warn-until:{soon}"})              # decision 6: never warns
    with pytest.raises(P.PolicyError):
        _rollout(tmp_path, {"GH-ACCESS": "warn-until:2099-01-01"})           # beyond the warn cap
    with pytest.raises(P.PolicyError):
        _rollout(tmp_path, {"GH-ACCESS": {"mode": "warn", "note": "x"}})    # no permanent warn
    with pytest.raises(P.PolicyError):
        _rollout(tmp_path, {}, default="warn-until:2099-12-31")             # the default cannot be relaxed


# --------------------------------------------------------------------------- command line (offline)


def test_cli_writes_result_state_and_archive(tmp_path, monkeypatch):
    from harnesslib import __main__ as M
    from harnesslib import result as RS
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/app")
    monkeypatch.setenv("GITHUB_WORKFLOW_REF", f"acme/app/.github/workflows/{WORKFLOW}@refs/heads/main")
    monkeypatch.setattr(M, "RESULTS", tmp_path / "results")
    monkeypatch.setattr(M, "FINDINGS", tmp_path / "findings")
    real_s = M.S
    monkeypatch.setattr(M, "S", lambda name: tmp_path / name if name == "accepted-access.yml" else real_s(name))
    gh = Gh(org_routes(**{runs_path(): (200, {"workflow_runs": []})}))
    monkeypatch.setattr(M, "gh_get_page", lambda p, reader=None: gh(p))
    state, arch = tmp_path / "state" / "GH-ACCESS.json", tmp_path / "archive" / "access.json"
    assert AC.main(["--state", str(state), "--archive-out", str(arch)]) == 0
    r = RS.read(RS.path_for(tmp_path / "results", "GH-ACCESS"))
    assert (r.status, r.reason) == ("BASELINE", "baseline_recorded")
    assert AC.valid_state(json.loads(state.read_text())) is not None
    assert json.loads(arch.read_text())["baseline_recorded"]
    AC.main(["--state", str(state), "--archive-out", str(arch)])
    assert RS.read(RS.path_for(tmp_path / "results", "GH-ACCESS")).reason == "baseline_marker_missing"
    (tmp_path / "accepted-access.yml").write_text("baseline_recorded_at: 2026-12-01\naccepted: []\n")
    assert AC.main(["--state", str(state), "--archive-out", str(arch)]) == 0
    assert RS.read(RS.path_for(tmp_path / "results", "GH-ACCESS")).status == "PASS"
    (tmp_path / "accepted-access.yml").unlink()
    state.write_text("{not json")
    AC.main(["--state", str(state)])
    assert RS.read(RS.path_for(tmp_path / "results", "GH-ACCESS")).reason == "baseline_recorded"


# --------------------------------------------------------------------------- Azure alert rules ignore access_entry rows


def _access_rows():
    st = baseline(org_routes())
    routes = org_routes()
    routes["/repos/acme/app/keys?per_page=100"] = (200, routes["/repos/acme/app/keys?per_page=100"][1] + [
        {"id": 9, "title": "ci", "read_only": False}])
    acc = {"accepted": [{"id": "A1", "key": "collaborator:lead:admin", "reason": "r", "owner": "a", "approved_by": "b",
                         "created": "2026-12-01", "expires": "2027-06-01"}]}
    _, _, rep = go(Gh(routes), prev=st, accepted=acc)
    rows, _ = AC.azure_rows(rep)
    assert {r["state"] for r in rows} == {"Baseline", "Accepted", "New"}
    return rows


def test_alert_rules_do_not_fire_on_access_entry_rows():
    """Every harness-row query in harness/azure/github/alerts.bicep (3.4.0) either filters on another RecordType
    (check, alert) or is the overdue base, which needs a due date and state Open. access_entry rows
    carry neither, so harness-verdict-failed-main, the overdue rules and the paging rule cannot fire
    on them (Baseline and Accepted rows included)."""
    import re
    bicep = (Path(__file__).resolve().parents[1] / "azure" / "github" / "alerts.bicep").read_text(encoding="utf-8")
    overdue = re.search(r"var overdueBase = '(.*)'", bicep).group(1)
    assert "isnotnull(due)" in overdue and 'state == "Open"' in overdue
    queries = re.findall(r"^\s*query: '(.*)'$", bicep, flags=re.M)
    assert queries
    for q in queries:
        if q.startswith("${overdueBase}"):
            continue
        types = set(re.findall(r'RecordType == "([a-z_]+)"', q))
        assert types and "access_entry" not in types, q
    for r in _access_rows():
        assert "due" not in r and r["state"] != "Open" and "status" not in r and "page" not in r


def test_notify_sends_access_rows_from_the_archive(tmp_path, monkeypatch):
    from harnesslib import __main__ as M
    from harnesslib import notify as N
    rep_dir = tmp_path / "archive"
    rep_dir.mkdir()
    st = baseline(org_routes())
    _, _, rep = go(Gh(org_routes()), prev=st)
    (rep_dir / "access.json").write_text(json.dumps(rep), encoding="utf-8")
    seen = {}

    def fake_notify(payloads, routes, workflow, event, archive, state, extra_rows=None):
        seen["rows"] = extra_rows

        class R:
            exit_code = 0

            def summary(self, n):
                return "ok"
        return R()
    monkeypatch.setattr(N, "notify", fake_notify)
    import argparse
    a = argparse.Namespace(verdict=None, payloads=None, state=None, rows_verdict=None, archive=str(rep_dir),
                           workflow="nightly-estate", event="schedule")
    assert M.cmd_notify(a) == 0
    acc_rows = [r for r in seen["rows"] if r["RecordType"] == "access_entry"]
    assert len(acc_rows) == len(rep["entries"]) and acc_rows


def test_access_rows_capped_findings_first_and_batch_under_ingestion_limit():
    """Worst case: 7 categories x 1000 entries with long names, plus the vuln_alert cap and the
    allowance the vuln test uses for the other rows: one Logs Ingestion call stays under 900 KB."""
    from datetime import timedelta

    from harnesslib import __main__ as cli
    from harnesslib import notify
    long = "x" * 300
    entries = [{"kind": "collaborator", "key": f"collaborator:{long}{i}:admin", "name": long, "permission": long,
                "severity": "high", "note": long, "state": "Baseline", "owner": long, "expires": "2027-01-01"}
               for i in range(7000)]
    entries[6999]["state"] = "New"
    entries[3]["state"] = "Pending"
    repo = "o" * 39 + "/" + "r" * 100
    rows, note = AC.azure_rows({"repository": repo, "entries": entries})
    assert len(rows) == AC.MAX_ACCESS_ROWS and "100 of 7000" in note
    assert [r["state"] for r in rows[:2]] == ["New", "Pending"]
    worst = {"number": 1, "ghsa": "GHSA-xxxx-xxxx-xxxx", "cves": ["CVE-2026-1234567"], "package": "@scope/" + "p" * 200,
             "ecosystem": "npm", "scope": "development", "severity": "critical", "kev": True, "due": "2027-01-01",
             "first_detected": "2026-01-01T00:00:00Z", "fixed_version": "1" * 40, "suppressed": False,
             "url": "https://github.com/" + "o" * 39 + "/" + "r" * 100 + "/security/dependabot/123456",
             "update_error": "security_update_not_possible_" + "x" * 31, "pr_number": 123456}
    vrows, _ = cli._vuln_alert_rows({"repository": repo, "dependabot_alerts": [dict(worst, number=i) for i in range(cli.MAX_VULN_ROWS)]},
                                    datetime(2026, 2, 10, tzinfo=timezone.utc) + timedelta(days=1))
    envelope = {"workflow": "nightly-estate", "run_id": "12345678901", "repo": repo, "commit": "f" * 40}
    body = [notify.azure_row({"TimeGenerated": "2027-01-01T00:00:00Z", **envelope, **r}) for r in vrows + rows]
    size = len(json.dumps(body).encode()) + 150_000
    assert size < 900_000, size
