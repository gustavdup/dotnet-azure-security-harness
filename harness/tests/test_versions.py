"""Inventory coverage, scanner image pins and HX-VERSIONS (all offline: every lookup is faked)."""
import shutil
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from harnesslib import updates as U
from harnesslib import versions as V
from harnesslib.policy import PolicyError

REPO = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 14, 1, 0, tzinfo=timezone.utc)


def _iso(days_ago: float) -> str:
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- the shipped repo


def test_every_action_runner_and_image_in_the_workflows_is_listed():
    """Fails when a workflow uses an action, a runner or a scanner image that versions.yml does not list."""
    comps = V.load_inventory(REPO / "harness" / "versions.yml")
    assert V.coverage(REPO, comps) == []


def test_every_listed_action_is_used_and_has_a_version_comment():
    comps = V.load_inventory(REPO / "harness" / "versions.yml")
    usage = V.scan_usage(REPO)
    for c in comps:
        for pin in V.resolve_pins(REPO, c, usage):
            assert not pin.problem, f"{pin.key}: {pin.problem}"


def test_shipped_image_pins_have_digests():
    pins = V.image_pins(REPO / "harness" / "images")
    assert {"GITLEAKS_IMAGE", "SEMGREP_IMAGE", "CHECKOV_IMAGE"} <= set(pins)
    assert all("@sha256:" in v for v in pins.values())


def test_workflows_do_not_pin_images_themselves():
    text = (REPO / ".github" / "workflows" / "pr-gate.yml").read_text()
    # The one exception: the harness image itself, pinned on the release branch (pin-image.sh).
    text = "\n".join(line for line in text.splitlines() if not line.rstrip().endswith("# harness-image"))
    assert "@sha256:" not in text


# ---------------------------------------------------------------- coverage on a copy


@pytest.fixture
def repo_copy(tmp_path):
    dst = tmp_path / "repo"
    shutil.copytree(REPO / ".github", dst / ".github")
    shutil.copytree(REPO / "harness" / "images", dst / "harness" / "images")
    shutil.copy(REPO / "harness" / "versions.yml", tmp_path / "versions.yml")
    return dst


def test_coverage_flags_unlisted_action_runner_and_image(repo_copy, tmp_path):
    wf = repo_copy / ".github" / "workflows" / "extra.yml"
    wf.write_text("""name: x
on: push
permissions: {}
jobs:
  a:
    runs-on: windows-2025
    timeout-minutes: 5
    env:
      TRIVY_IMAGE: aquasec/trivy:0.60.0@sha256:%s
    steps:
      - uses: someone/thing@%s # v1.2.3
      - run: docker run --rm "$TRIVY_IMAGE"
""" % ("a" * 64, "b" * 40))
    (repo_copy / "harness" / "images" / "newtool").mkdir()
    (repo_copy / "harness" / "images" / "newtool" / "Dockerfile").write_text("FROM x/y:1@sha256:" + "c" * 64 + "\n")
    probs = "\n".join(V.coverage(repo_copy, V.load_inventory(tmp_path / "versions.yml")))
    assert "action someone/thing is not listed" in probs
    assert "runner windows-2025 is not listed" in probs
    assert "TRIVY_IMAGE is pinned in the workflow" in probs
    assert "$TRIVY_IMAGE has no harness/images" in probs
    assert "harness/images/newtool/Dockerfile is not listed" in probs


def test_image_pin_without_digest_is_a_config_error(tmp_path):
    (tmp_path / "gitleaks").mkdir()
    (tmp_path / "gitleaks" / "Dockerfile").write_text("FROM zricethezav/gitleaks:v8.30.1\n")
    with pytest.raises(PolicyError):
        V.image_pins(tmp_path)
    (tmp_path / "gitleaks" / "Dockerfile").write_text("FROM a/b:1@sha256:" + "d" * 64 + "\nRUN echo hi\n")
    with pytest.raises(PolicyError):
        V.image_pins(tmp_path)


def test_inventory_needs_a_reason_for_manual_items(tmp_path):
    p = tmp_path / "v.yml"
    p.write_text("version: 1\ncomponents:\n  - { id: x, type: tool, pinned: '1', updated_by: manual, latest_from: none }\n")
    with pytest.raises(PolicyError):
        V.load_inventory(p)


# ---------------------------------------------------------------- versions and titles


def test_vtuple_and_newer():
    assert V.vtuple("v8.30.1") == (8, 30, 1)
    assert V.vtuple("2.0.0rc1") is None and V.vtuple("1.2.0-beta.1") is None
    assert V.newer((7, 0, 1), (7,)) and not V.newer((7, 0, 0), (7,))


@pytest.mark.parametrize("title,expected", [
    ("github_actions in /., /.github/actions/* - Update #1789537327", ("github-actions", ["/", "/.github/actions/*"])),
    ("pip in /harness - Update #1789537331", ("pip", ["/harness"])),
    ("nuget in / for Microsoft.AspNetCore.Authentication.JwtBearer, Microsoft.Bcl.Cryptography - Update #17", ("nuget", ["/"])),
    ("docker in /harness/images/gitleaks, /harness/images/semgrep - Update #9", ("docker", ["/harness/images/gitleaks", "/harness/images/semgrep"])),
])
def test_parse_run_title(title, expected):
    assert V.parse_run_title(title) == expected


def test_unreadable_title():
    assert V.parse_run_title("Dependabot Updates") is None


# ---------------------------------------------------------------- the whole check with fakes


class Fake:
    """gh_get and http_json for one scenario. Unknown URLs fail loudly as a lookup error."""

    def __init__(self, runs=None, prs=None, releases=None, advisories=None, pypi=None, fail=()):
        self.runs = runs if runs is not None else []
        self.prs = prs or []
        self.releases = releases or {}
        self.advisories = advisories or {}
        self.pypi = pypi or {}
        self.fail = set(fail)
        self.calls = []

    def gh_get(self, path):
        self.calls.append(path)
        for f in self.fail:
            if f in path:
                return 500, None
        if "/actions/runs?event=dynamic" in path:
            return 200, {"workflow_runs": self.runs}
        if "/pulls?state=open" in path:
            return 200, self.prs
        if "/releases?" in path:
            repo = path.split("/repos/")[1].split("/releases")[0]
            return 200, self.releases.get(repo, [{"tag_name": "v1.0.0", "published_at": _iso(400)}])
        if path.startswith("/advisories?"):
            for key, advs in self.advisories.items():
                if key in path:
                    return 200, advs
            return 200, []
        return 404, None

    def http_json(self, url):
        if urllib.parse.urlsplit(url).hostname == "pypi.org":
            name = url.split("/pypi/")[1].split("/")[0]
            if name in self.fail:
                raise OSError("down")
            return self.pypi.get(name) or {"releases": {}}
        raise OSError("no fake for " + url)


def _pypi_current():
    """Every pinned package is the newest release (read from the shipped requirements)."""
    import re
    out = {}
    for req in ("harness/requirements.txt", "harness/github/advisory-watch/requirements.txt"):
        for m in re.finditer(r"^([A-Za-z0-9._-]+)==(\S+)", (REPO / req).read_text(), re.M):
            out[m.group(1).lower()] = {"releases": {m.group(2): [{"upload_time_iso_8601": _iso(30)}]}}
    return out


def _current_releases():
    """Releases equal to every pin, so nothing is behind."""
    usage = V.scan_usage(REPO)
    rel = {}
    for c in V.load_inventory(REPO / "harness" / "versions.yml"):
        lf = c.latest_from
        if isinstance(lf, dict) and lf.get("github_release"):
            pin = V.resolve_pins(REPO, c, usage)[0]
            tag = (lf.get("tag_prefix") or "") + pin.version
            rel[lf["github_release"]] = [{"tag_name": tag, "published_at": _iso(100)}]
    return rel


def _ok_runs():
    """A successful run for every job of the shipped updates.yml: the titles Dependabot writes, plus one
    for any job added since (so an added Dependabot entry and its job need no change here, #272). A job
    with nothing to update (FROM scratch only) gets none."""
    titles = ["nuget in /. - Update #1", "github_actions in /., /.github/actions/* - Update #2", "pip in /harness - Update #3",
              "pip in /harness/github/advisory-watch - Update #4", "docker in /harness/images/* - Update #5",
              "npm_and_yarn in /src/HarnessSample.Web.Mvc - Update #6"]
    jobs = U.load_updates(REPO / "harness" / "config" / "updates.yml").jobs
    parsed = [V.parse_run_title(t) for t in titles]
    for j in jobs:
        if U.nothing_to_update(REPO, j):
            continue          # no run is expected (and none is invented): HX-VERSIONS must pass without one
        if not any(j.matches(eco, dirs) for eco, dirs in parsed):
            titles.append(f"{j.ecosystem.replace('-', '_')} in {', '.join(j.directories)} - Update #{len(titles) + 1}")
    return [{"path": "dynamic/dependabot/dependabot-updates", "conclusion": "success", "created_at": _iso(1), "updated_at": _iso(1),
             "display_title": t} for t in titles]


def _pinned(cid: str) -> str:
    """The version the shipped repo pins for a component (a scanner Dockerfile's FROM tag, global.json),
    so these tests follow every bump (Dependabot's semgrep 1.189.0 PR failed on a hard-coded 1.188.0)."""
    c = next(c for c in V.load_inventory(REPO / "harness" / "versions.yml") if c.id == cid)
    return V.resolve_pins(REPO, c, V.scan_usage(REPO))[0].version.lstrip("v")


def _newer(version: str, minor: int = 0, patch: int = 0) -> str:
    """A release after version: minor steps up the minor number (patch 0), else patch steps up the patch."""
    major, mi, pa = V.vtuple(version)
    return f"{major}.{mi + minor}.0" if minor else f"{major}.{mi}.{pa + patch}"


def _tag(cid: str, version: str) -> str:
    lf = next(c for c in V.load_inventory(REPO / "harness" / "versions.yml") if c.id == cid).latest_from
    return (lf.get("tag_prefix") or "") + version


def _dotnet(monkeypatch, newer_security=False):
    def fake(http_json, pinned):
        rels = [V.Release(pinned, V.vtuple(pinned), NOW - timedelta(days=20))]
        if newer_security:
            nxt = _newer(pinned, patch=1)
            rels.append(V.Release(nxt, V.vtuple(nxt), NOW - timedelta(days=3), security=True))
        return rels
    monkeypatch.setattr(V, "dotnet_releases", fake)


def _run(fake, tokens=None, probe=None):
    return V.hx_versions(REPO, "o/r", V.Lookups(fake.gh_get, fake.http_json, probe), NOW, {}, tokens=tokens)


def test_all_current_passes(monkeypatch):
    _dotnet(monkeypatch)
    o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current()))
    assert o.status == "PASS", o.detail
    assert o.passed == o.total > 0
    assert rep.harness_version and rep.summary["security_waiting"] == 0
    assert any(c["state"] == "NOT_TRACKED" for c in rep.components)  # runner, rule packs: shown, not counted


def test_missed_update_job_fails(monkeypatch):
    _dotnet(monkeypatch)
    runs = [r for r in _ok_runs() if not r["display_title"].startswith("docker")]
    o, rep = _run(Fake(runs=runs, releases=_current_releases(), pypi=_pypi_current()))
    assert o.status == "FAIL" and "update_job_missed" in o.reason and o.new_findings >= 1
    assert next(j for j in rep.jobs if j["id"] == "docker-scanners")["state"] == "FAIL"


def test_failed_run_does_not_count(monkeypatch):
    _dotnet(monkeypatch)
    runs = _ok_runs()
    runs[1]["conclusion"] = "failure"
    o, rep = _run(Fake(runs=runs, releases=_current_releases(), pypi=_pypi_current()))
    assert next(j for j in rep.jobs if j["id"] == "github-actions")["state"] == "FAIL"


def test_unreadable_titles_are_error_not_fail(monkeypatch):
    _dotnet(monkeypatch)
    runs = [{"path": "dynamic/dependabot/dependabot-updates", "conclusion": "success", "created_at": _iso(1),
             "display_title": "Something new"}]
    o, rep = _run(Fake(runs=runs, releases=_current_releases(), pypi=_pypi_current()))
    assert o.status == "ERROR" and all(j["state"] == "ERROR" for j in rep.jobs if j["kind"] == "harness")


def test_security_fix_waiting_fails(monkeypatch):
    _dotnet(monkeypatch)
    rel = _current_releases()
    cur = _pinned("gitleaks")
    fixed = _newer(cur, patch=1)
    rel["gitleaks/gitleaks"] = [{"tag_name": _tag("gitleaks", cur), "published_at": _iso(100)},
                                {"tag_name": _tag("gitleaks", fixed), "published_at": _iso(3)}]
    pkg = f"github.com/zricethezav/gitleaks/v{V.vtuple(cur)[0]}"
    adv = {f"{pkg}@{cur}": [{"ghsa_id": "GHSA-xxxx", "severity": "high", "vulnerabilities": [
        {"package": {"name": pkg}, "first_patched_version": fixed}]}]}
    o, rep = _run(Fake(runs=_ok_runs(), releases=rel, pypi=_pypi_current(), advisories=adv))
    row = next(c for c in rep.components if c["id"] == "gitleaks")
    assert row["state"] == "FAIL" and "GHSA-xxxx" in row["note"]
    assert o.status == "FAIL" and "security_fix_waiting" in o.reason


def test_dotnet_security_release_fails(monkeypatch):
    _dotnet(monkeypatch, newer_security=True)
    o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current()))
    assert next(c for c in rep.components if c["id"] == "dotnet-sdk")["state"] == "FAIL"


def test_far_behind_warns_only(monkeypatch):
    _dotnet(monkeypatch)
    rel = _current_releases()
    cur = _pinned("semgrep")
    latest = _tag("semgrep", _newer(cur, minor=12))
    rel["semgrep/semgrep"] = [{"tag_name": _tag("semgrep", cur), "published_at": _iso(200)},
                              {"tag_name": _tag("semgrep", _newer(cur, minor=2)), "published_at": _iso(75)},
                              {"tag_name": latest, "published_at": _iso(10)}]
    o, rep = _run(Fake(runs=_ok_runs(), releases=rel, pypi=_pypi_current()))
    row = next(c for c in rep.components if c["id"] == "semgrep")
    assert row["state"] == "WARN" and row["days_behind"] == 75 and row["latest"] == latest
    # FAIL with backlog only: rollout mode block-new turns it into a warning
    assert o.status == "FAIL" and o.new_findings == 0 and o.backlog_findings == 1


def test_recently_behind_is_not_a_finding(monkeypatch):
    _dotnet(monkeypatch)
    rel = _current_releases()
    cur = _pinned("semgrep")
    rel["semgrep/semgrep"] = [{"tag_name": _tag("semgrep", cur), "published_at": _iso(200)},
                              {"tag_name": _tag("semgrep", _newer(cur, minor=1)), "published_at": _iso(4)}]
    o, rep = _run(Fake(runs=_ok_runs(), releases=rel, pypi=_pypi_current()))
    assert next(c for c in rep.components if c["id"] == "semgrep")["state"] == "BEHIND"
    assert o.status == "PASS" and rep.summary["behind"] == 1


def test_old_update_pr_warns(monkeypatch):
    _dotnet(monkeypatch)
    prs = [{"number": 3, "user": {"login": "dependabot[bot]"}, "created_at": _iso(20), "title": "Bump Castle.Windsor",
            "head": {"ref": "dependabot/nuget/src/HarnessSample.Core/Castle.Windsor-6.0.0"}}]
    o, rep = _run(Fake(runs=_ok_runs(), prs=prs, releases=_current_releases(), pypi=_pypi_current()))
    job = next(j for j in rep.jobs if j["id"] == "nuget")
    assert job["state"] == "WARN" and job["open_prs"] == 1 and job["oldest_pr_days"] == 20
    assert o.status == "FAIL" and o.new_findings == 0 and o.backlog_findings >= 1


def test_lookup_failure_is_error_never_pass(monkeypatch):
    _dotnet(monkeypatch)
    o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current(), fail={"/repos/gitleaks/gitleaks/releases"}))
    assert next(c for c in rep.components if c["id"] == "gitleaks")["state"] == "ERROR"
    assert o.status == "ERROR"
    o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current(), fail={"actions/runs"}))
    assert o.status == "ERROR" and all(j["state"] == "ERROR" for j in rep.jobs if j["kind"] == "harness")
    o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current(), fail={"/advisories?"}))
    assert o.status == "ERROR"


def test_token_expiry(monkeypatch):
    _dotnet(monkeypatch)

    def probe(tok):
        return {"soon": (200, {"github-authentication-token-expiration": "2026-12-20 10:00:00 UTC"}),
                "later": (200, {"github-authentication-token-expiration": "2027-06-01 10:00:00 +0000"}),
                "app": (200, {}), "dead": (401, {})}[tok]
    rows = V.token_rows(probe, {"A": "soon", "B": "later", "C": "app", "D": "dead", "E": ""}, NOW, 14)
    by = {r["name"]: r for r in rows}
    assert by["A"]["state"] == "WARN" and by["A"]["days_left"] == 6
    assert by["B"]["state"] == "PASS" and by["C"]["state"] == "NOT_TRACKED" and by["D"]["state"] == "ERROR"
    assert "copy it again" in by["D"]["note"] and "gh secret set D" in by["D"]["note"]
    assert "E" not in by  # a secret that is not set is not probed
    o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current()), tokens={"ESTATE_READER_TOKEN": "soon"},
                  probe=probe)
    assert o.status == "FAIL" and o.new_findings == 0 and o.backlog_findings == 1


def test_report_json_round_trip(monkeypatch):
    import json
    _dotnet(monkeypatch)
    _o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current()))
    d = json.loads(rep.to_json())
    assert {"components", "jobs", "tokens", "summary", "harness_version"} <= set(d)


def test_token_with_trailing_newline_is_cleaned_and_errors_are_plain(monkeypatch):
    seen = []

    def probe(tok):
        seen.append(tok)
        if tok == "bad":
            raise ValueError("Invalid header value b'Bearer bad'")  # must never reach the report
        return 200, {"github-authentication-token-expiration": "2027-06-01 10:00:00 +0000"}
    rows = V.token_rows(probe, {"BASELINE_TOKEN": "good\n", "ESTATE_READER_TOKEN": " bad \r\n"}, NOW, 14)
    by = {r["name"]: r for r in rows}
    assert seen == ["good", "bad"]
    assert by["BASELINE_TOKEN"]["state"] == "PASS"
    bad = by["ESTATE_READER_TOKEN"]
    assert bad["state"] == "ERROR" and "ValueError" not in bad["note"] and "Bearer" not in bad["note"]
    assert "gh secret set ESTATE_READER_TOKEN" in bad["note"]


def test_rejected_token_makes_the_check_error_not_pass(monkeypatch):
    _dotnet(monkeypatch)
    o, rep = _run(Fake(runs=_ok_runs(), releases=_current_releases(), pypi=_pypi_current()),
                  tokens={"BASELINE_TOKEN": "dead"}, probe=lambda t: (401, {}))
    assert o.status == "ERROR" and "BASELINE_TOKEN is set but GitHub rejects it" in o.detail


# ---------------------------------------------------------------- grouped pull requests

def _pr(n, ref, age):
    return {"number": n, "title": "Bump the group", "body": "", "user": {"login": "dependabot[bot]"},
            "head": {"ref": ref}, "created_at": _iso(age)}


def test_group_branches_map_to_their_job():
    from harnesslib import updates as U
    jobs = U.load_updates(REPO / "harness" / "config" / "updates.yml").jobs
    cases = {
        "dependabot/npm_and_yarn/src/HarnessSample.Web.Mvc/npm-security-1a2b3c4d5e": "npm",
        "dependabot/nuget/src/HarnessSample.EntityFrameworkCore/nuget-minor-patch-93c0522545": "nuget",
        "dependabot/pip/harness/github/advisory-watch/pip-tools-major-0123456789": "pip-tools",
        "dependabot/pip/harness/pip-harness-minor-patch-0123456789": "pip-harness",
        "dependabot/github_actions/github-actions-minor-patch-abcdef0123": "github-actions",
        "dependabot/docker/harness/images/docker-scanners-major-abcdef0123": "docker-scanners",
        # single-package branches still map by directory (today's open pull requests)
        "dependabot/npm_and_yarn/src/HarnessSample.Web.Mvc/cross-spawn-7.1.2": "npm",
        "dependabot/nuget/src/HarnessSample.Core/Castle.Windsor.MsDependencyInjection-6.0.0": "nuget",
    }
    for ref, job in cases.items():
        assert V.pr_job({"head": {"ref": ref}}, jobs).id == job, ref
    assert V.pr_group({"head": {"ref": "dependabot/npm_and_yarn/src/HarnessSample.Web.Mvc/npm-major-1a2b3c4d5e"}}) == "npm-major"
    assert V.pr_group({"head": {"ref": "dependabot/npm_and_yarn/src/HarnessSample.Web.Mvc/qs-6.17.2"}}) == ""


def test_old_group_pr_warns_with_its_group(monkeypatch):
    _dotnet(monkeypatch)
    prs = [_pr(40, "dependabot/npm_and_yarn/src/HarnessSample.Web.Mvc/npm-minor-patch-1a2b3c4d5e", 20),
           _pr(41, "dependabot/npm_and_yarn/src/HarnessSample.Web.Mvc/npm-security-1a2b3c4d5e", 1)]
    o, rep = _run(Fake(runs=_ok_runs(), prs=prs, releases=_current_releases(), pypi=_pypi_current()))
    row = next(r for r in rep.jobs if r["id"] == "npm")
    assert row["open_prs"] == 2 and row["open_pr_kinds"] == "1 minor-patch, 1 security"
    assert row["state"] == "WARN" and "#40 (npm-minor-patch) open 20 days" in row["note"]


def test_run_limit_follows_the_schedule(tmp_path):
    from harnesslib import updates as U
    upd = U.load_updates(REPO / "harness" / "config" / "updates.yml")
    assert upd.schedule.interval == "daily" and V._run_limit({}, upd) == 4 and V._pr_warn({}, upd) == 7
    upd.schedule.interval = "weekly"
    assert V._run_limit({}, upd) == 8 and V._pr_warn({}, upd) == 14
    upd.schedule.interval = "monthly"
    assert V._run_limit({}, upd) == 32 and V._pr_warn({}, upd) == 35
    assert V._run_limit({"max_days_since_update_run": 3}, upd) == 3


def test_app_jobs_with_version_updates_off_never_miss(monkeypatch):
    _dotnet(monkeypatch)
    runs = [r for r in _ok_runs() if not r["display_title"].startswith(("nuget", "npm"))]
    o, rep = _run(Fake(runs=runs, releases=_current_releases(), pypi=_pypi_current()))
    for jid in ("nuget", "npm"):
        row = next(j for j in rep.jobs if j["id"] == jid)
        assert row["state"] == "NOT_TRACKED" and "app version updates off" in row["note"] and row["kind"] == "app"
    assert "update_job_missed" not in o.reason


def test_app_job_with_version_updates_on_is_checked(tmp_path, monkeypatch):
    from harnesslib import updates as U
    import yaml
    _dotnet(monkeypatch)
    data = yaml.safe_load((REPO / "harness/config/updates.yml").read_text())
    data["jobs"]["nuget"]["app_version_updates"] = "monthly"
    p = tmp_path / "u.yml"
    p.write_text(yaml.safe_dump(data))
    upd = U.load_updates(p)
    rows = V._job_rows(upd, [], "", [], "", NOW, {}, {})
    nuget = next(r for r in rows if r["id"] == "nuget")
    assert nuget["state"] == "FAIL" and "32 days" in nuget["note"]   # monthly: 32-day limit
    assert next(r for r in rows if r["id"] == "npm")["state"] == "NOT_TRACKED"


def test_an_app_job_for_an_ecosystem_the_repo_does_not_use_is_not_a_finding(tmp_path, monkeypatch):
    """npm version updates on, but no package.json: Dependabot has nothing to run, not a missed job."""
    from harnesslib import updates as U
    import yaml
    _dotnet(monkeypatch)
    data = yaml.safe_load((REPO / "harness/config/updates.yml").read_text())
    data["jobs"]["npm"]["app_version_updates"] = "weekly"
    p = tmp_path / "u.yml"
    p.write_text(yaml.safe_dump(data))
    upd = U.load_updates(p)
    npm = next(r for r in V._job_rows(upd, [], "", [], "", NOW, {}, {}, {"nuget"}) if r["id"] == "npm")
    assert npm["state"] == "NOT_TRACKED" and "no npm manifest" in npm["note"]
    npm = next(r for r in V._job_rows(upd, [], "", [], "", NOW, {}, {}, {"nuget", "npm"}) if r["id"] == "npm")
    assert npm["state"] == "FAIL"


def test_replaced_group_pr_keeps_its_age(monkeypatch):
    # Dependabot closes a group pull request and opens a new one when the set of updates changes
    # (seen on this repo: #3 microsoft-b764464ffa closed 6 s after #21 microsoft-93c0522545 opened).
    _dotnet(monkeypatch)
    base = "dependabot/github_actions/github-actions-minor-patch-"
    old1 = {**_pr(50, base + "aaaaaaaaaa", 30), "closed_at": _iso(23), "merged_at": None}
    old2 = {**_pr(51, base + "bbbbbbbbbb", 23), "closed_at": _iso(9), "merged_at": None}
    other = {**_pr(52, "dependabot/github_actions/github-actions-major-cccccccccc", 40), "closed_at": _iso(9), "merged_at": None}
    new = _pr(53, base + "dddddddddd", 9)
    assert V.waiting_since(new, [old1, old2, other]) == V._ts(old1["created_at"])
    assert V.waiting_since(new, [{**old2, "merged_at": _iso(9)}]) == V._ts(new["created_at"])  # merged: a new wait

    class F(Fake):
        def gh_get(self, path):
            if "/pulls?state=closed" in path:
                return 200, [old1, old2, other]
            return super().gh_get(path)
    o, rep = _run(F(runs=_ok_runs(), prs=[new], releases=_current_releases(), pypi=_pypi_current()))
    row = next(j for j in rep.jobs if j["id"] == "github-actions")
    assert row["state"] == "WARN" and "open 30 days" in row["note"]


def test_manifest_coverage(tmp_path):
    from harnesslib import updates as U
    shipped = (REPO / ".github" / "dependabot.yml").read_text()
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github" / "dependabot.yml").write_text(shipped)
    files = ["src/Acme.Web.Mvc/package.json", "src/Acme.Web.Mvc/yarn.lock", "angular/package-lock.json",
             "src/Acme.Core/Acme.Core.csproj", "Directory.Packages.props", "harness/requirements.txt",
             "harness/github/advisory-watch/requirements.txt", "harness/images/gitleaks/Dockerfile",
             "src/Acme.Web.Mvc/node_modules/x/package.json", "src/Acme.Web.Mvc/wwwroot/lib/y/package.json",
             "src/Acme.Web.Mvc/bin/Debug/z.csproj"]
    for f in files:
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("x")
    found = dict((f, e) for e, f in U.find_manifests(tmp_path))
    assert "src/Acme.Web.Mvc/node_modules/x/package.json" not in found and "src/Acme.Web.Mvc/bin/Debug/z.csproj" not in found
    assert found["angular/package-lock.json"] == "npm" and found["Directory.Packages.props"] == "nuget"
    # another repo's paths: the shipped file covers them all, with no edit
    assert U.manifest_coverage(tmp_path, tmp_path / ".github" / "dependabot.yml") == []
    # a pip project the harness entries do not know about, and an npm entry pinned to one path
    (tmp_path / "tools" / "x").mkdir(parents=True)
    (tmp_path / "tools" / "x" / "requirements.txt").write_text("x")
    narrowed = shipped.replace('      - "**/*"\n', '      - "/src/Acme.Web.Mvc"\n')
    (tmp_path / ".github" / "dependabot.yml").write_text(narrowed)
    problems = U.manifest_coverage(tmp_path, tmp_path / ".github" / "dependabot.yml")
    assert any(p.startswith("tools/x/requirements.txt (pip) is not covered") and 'add "/tools/x"' in p for p in problems)
    assert any(p.startswith("angular/package-lock.json (npm) is not covered") for p in problems)
    assert not any("src/Acme.Web.Mvc/package.json" in p for p in problems)


def test_shipped_repo_manifests_are_all_covered():
    from harnesslib import updates as U
    assert U.manifest_coverage(REPO, REPO / ".github" / "dependabot.yml") == []


def test_new_group_branches_map_to_their_job():
    from harnesslib import updates as U
    upd = U.load_updates(REPO / "harness" / "config" / "updates.yml")
    for branch, job in (("dependabot/npm_and_yarn/npm-security-prod-1a2b3c4d5e", "npm"),
                        ("dependabot/npm_and_yarn/npm-security-dev-1a2b3c4d5e", "npm"),
                        ("dependabot/nuget/nuget-abp-1a2b3c4d5e", "nuget"),
                        ("dependabot/nuget/nuget-microsoft-1a2b3c4d5e", "nuget"),
                        ("dependabot/nuget/nuget-test-tools-1a2b3c4d5e", "nuget")):
        pr = {"head": {"ref": branch}}
        assert V.pr_group(pr) == branch.rsplit("/", 1)[1].rsplit("-", 1)[0]
        assert V.pr_job(pr, upd.jobs).id == job, branch


def test_daily_jobs_do_not_miss_over_a_weekend():
    """Daily Dependabot jobs run Monday to Friday only: Friday's run must still count on Monday night."""
    from harnesslib import updates as U
    upd = U.load_updates(REPO / "harness" / "config" / "updates.yml")
    monday = datetime(2026, 12, 14, 23, 0, tzinfo=timezone.utc)
    friday = "2026-12-11T04:05:00Z"
    runs = [{"display_title": "pip in /harness - Update #1", "conclusion": "success", "created_at": friday, "updated_at": friday}]
    assert monday - timedelta(days=V._run_limit({}, upd)) <= datetime(2026, 12, 11, tzinfo=timezone.utc)
    row = next(r for r in V._job_rows(upd, runs, "", [], "", monday, {}, {}) if r["id"] == "pip-harness")
    assert row["state"] == "PASS", row


def test_failed_security_update_run_warns_instead_of_not_tracked():
    """The test app on 15 Dec 2026: app version updates off, the grouped npm security update run
    failed (security_update_not_possible) and HX-VERSIONS showed NOT_TRACKED. Now a WARN that
    points to EST-07 (which fails on the alerts with the GHSA and the error type)."""
    from harnesslib import updates as U
    upd = U.load_updates(REPO / "harness" / "config" / "updates.yml")
    title = ("npm_and_yarn in /src/Sample.Web.Mvc for braces, glob, minimatch, minimatch, picomatch, summernote "
             "- Update #1791994397")
    assert V.security_run_deps(title) == ["braces", "glob", "minimatch", "minimatch", "picomatch", "summernote"]
    assert V.security_run_deps("github_actions in /. - Update #1791993958") is None
    failed = {"display_title": title, "conclusion": "failure", "created_at": "2026-12-14T00:48:24Z"}
    rows = V._job_rows(upd, [failed], "", [], "", NOW, {}, {})
    npm = next(r for r in rows if r["id"] == "npm")
    assert npm["state"] == "WARN" and "last security update run failed" in npm["note"]
    assert "braces, glob, minimatch, picomatch, summernote" in npm["note"] and "EST-07" in npm["note"]
    # a later successful security run clears it
    ok = {**failed, "conclusion": "success", "created_at": "2026-12-14T00:58:00Z"}
    assert next(r for r in V._job_rows(upd, [failed, ok], "", [], "", NOW, {}, {}) if r["id"] == "npm")["state"] == "PASS"
