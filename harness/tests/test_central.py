"""The central harness: reusable workflows, the product templates and what WF-01 asks of a product repo."""
from pathlib import Path

import yaml

from harnesslib import guards as G
from harnesslib import policy as P
from harnesslib import updates as U
from harnesslib import versions as V

ROOT = Path(__file__).resolve().parents[2]
TPL = ROOT / "harness" / "templates"
SRC = "example-owner/dotnet-azure-security-harness"
SHA = "0123456789abcdef0123456789abcdef01234567"
REUSABLE = ("pr-gate", "repo-nightly", "repo-watch", "codeql", "dependabot-auto-merge")


def _callers(sha=SHA, owner="example-owner"):
    out = {}
    for f in sorted((TPL / "caller").glob("*.yml")):
        text = f.read_text().replace("OWNER/HARNESS", f"{owner}/dotnet-azure-security-harness").replace("CHANGE-ME-40-char-commit-sha", sha)
        out[f".github/workflows/{f.name}"] = text
    return out


def _on(doc):
    return doc.get("on", doc.get(True))


def test_every_reusable_workflow_is_callable_and_inputs_match_the_callers():
    for name in REUSABLE:
        doc = yaml.safe_load((ROOT / ".github" / "workflows" / f"{name}.yml").read_text())
        call = _on(doc)["workflow_call"] or {}
        caller = yaml.safe_load((TPL / "caller" / f"{name}.yml").read_text())
        job = caller["jobs"]["harness"]
        assert job["uses"].startswith(f"OWNER/HARNESS/.github/workflows/{name}.yml@")
        assert set(job.get("with") or {}) <= set(call.get("inputs") or {}), name
        assert set(job.get("secrets") or {}) <= set(call.get("secrets") or {}), name


def test_reusable_workflows_need_no_local_action_and_pin_the_image_on_one_marked_line():
    for name in REUSABLE:
        text = (ROOT / ".github" / "workflows" / f"{name}.yml").read_text()
        assert "./.github/actions/" not in text, name
        if name != "codeql":
            assert text.count("# harness-image\n") == 1 and "HARNESS_HOME" in text, name


def _verdict_template():
    return yaml.safe_load((TPL / "caller" / "pr-gate.yml").read_text())["jobs"]["verdict"]


def _wf01(files):
    return G.workflow_hardening(files, harness_source=SRC, verdict_template=_verdict_template())


def test_the_callers_pass_wf01_as_a_product_repo():
    o = _wf01(_callers())
    assert o.status == "PASS", o.detail


def test_wf01_holds_the_callers_verdict_job_to_the_template():
    gate = ".github/workflows/pr-gate.yml"
    for old, new, why in (
        ('pass) echo "harness verdict: pass"; exit 0 ;;', 'fail) exit 0 ;;', "steps"),
        ("    if: always()\n    needs: [harness]", "    needs: [harness]", "if: always()"),
        ("    needs: [harness]\n", "    needs: [harness]\n    continue-on-error: true\n", "continue-on-error"),
        ("    needs: [harness]\n", "    needs: []\n", "need the harness call"),
    ):
        files = _callers()
        assert old in files[gate], old
        files[gate] = files[gate].replace(old, new, 1)
        o = _wf01(files)
        assert o.status == "FAIL" and why in o.detail, (why, o.detail)


def test_wf01_refuses_a_second_job_named_verdict():
    files = _callers()
    files[".github/workflows/fake.yml"] = ("name: fake\non: { pull_request: {} }\npermissions: {}\njobs:\n  check:\n"
                                           "    name: verdict\n    runs-on: ubuntu-24.04\n    timeout-minutes: 1\n"
                                           "    steps:\n      - run: \"true\"\n")
    o = _wf01(files)
    assert o.status == "FAIL" and "2 jobs are named verdict" in o.detail
    # 3.3: a second job named "Final verdict" (the required check), in any spelling GitHub could
    # show the same, is a duplicate too.
    for name in ("Final verdict", "final verdict", "\"  Final   verdict \"", "FINAL VERDICT"):
        fv = dict(files)
        fv[".github/workflows/fake.yml"] = files[".github/workflows/fake.yml"].replace("name: verdict\n", f"name: {name}\n")
        o = _wf01(fv)
        assert o.status == "FAIL" and "2 jobs are named verdict or Final verdict" in o.detail, (name, o.detail)
    # 4.0.0-beta.5: "Draft verdict" is a reserved check name too (wf-reserved-name): no other job may use it.
    dv = dict(files)
    dv[".github/workflows/fake.yml"] = files[".github/workflows/fake.yml"].replace("name: verdict\n", "name: Draft verdict\n")
    assert _wf01(dv).status == "FAIL" and "reserved check name" in _wf01(dv).detail, _wf01(dv).detail
    # The harness repo itself: only gate.yml may hold it.
    central = {f".github/workflows/{n}.yml": (ROOT / ".github" / "workflows" / f"{n}.yml").read_text() for n in REUSABLE + ("gate",)}
    assert G.workflow_hardening(central).status == "PASS"
    central[".github/workflows/fake.yml"] = files[".github/workflows/fake.yml"]
    assert "only the gate's may be" in G.workflow_hardening(central).detail



def test_wf01_refuses_a_job_name_expression_that_could_render_as_verdict():
    """3.1.1: `name: ${{ format('ver{0}','dict') }}` or a matrix value in the name is a second
    `verdict` check that a literal compare misses."""
    def fake(name, extra=""):
        return ("name: fake\non: { pull_request: {} }\npermissions: {}\njobs:\n  check:\n"
                f"    name: {name}\n{extra}    runs-on: ubuntu-24.04\n    timeout-minutes: 1\n"
                "    steps:\n      - run: \"true\"\n")
    central = {f".github/workflows/{n}.yml": (ROOT / ".github" / "workflows" / f"{n}.yml").read_text() for n in REUSABLE + ("gate",)}
    for name, extra in (
        ("\"${{ format('ver{0}','dict') }}\"", ""),
        ("\"${{ matrix.n }}\"", "    strategy:\n      matrix:\n        n: [verdict]\n"),
        ("\"ver${{ matrix.n }}\"", "    strategy:\n      matrix:\n        n: [dict]\n"),
        # 3.3: the required check is "Final verdict"; any expression that can render it is refused.
        ("\"${{ format('Final {0}','verdict') }}\"", ""),
        ("\"Final ${{ matrix.n }}\"", "    strategy:\n      matrix:\n        n: [verdict]\n"),
        ("\"${{ matrix.n }} verdict\"", "    strategy:\n      matrix:\n        n: [Final]\n"),
        ("\"Final  ${{ matrix.n }}\"", "    strategy:\n      matrix:\n        n: [verdict]\n"),
        ("\"fInAl ver${{ matrix.n }}\"", "    strategy:\n      matrix:\n        n: [dict]\n"),
    ):
        files = _callers()
        files[".github/workflows/fake.yml"] = fake(name, extra)
        o = _wf01(files)
        assert o.status == "FAIL" and "could render as 'Final verdict'" in o.detail, (name, o.detail)
        both = dict(central)
        both[".github/workflows/fake.yml"] = fake(name, extra)
        assert "could render as 'Final verdict'" in G.workflow_hardening(both).detail, name
    # A name whose literal text cannot become "Final verdict" or "verdict" is fine.
    files = _callers()
    files[".github/workflows/fake.yml"] = fake("\"Build ${{ matrix.os }}\"", "    strategy:\n      matrix:\n        os: [a, b]\n")
    assert _wf01(files).status == "PASS", _wf01(files).detail


def test_wf01_lets_a_product_call_its_own_reusable_workflows():
    files = _callers()
    files[".github/workflows/lib.yml"] = ("name: lib\non: { workflow_call: {} }\npermissions: {}\njobs:\n  b:\n"
                                          "    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - run: \"true\"\n")
    files[".github/workflows/ci.yml"] = ("name: ci\non: { push: {} }\npermissions: {}\njobs:\n  lib:\n"
                                         "    uses: ./.github/workflows/lib.yml\n  ext:\n"
                                         f"    uses: other-org/tools/.github/workflows/build.yml@{SHA}\n")
    assert _wf01(files).status == "PASS", _wf01(files).detail
    # ...but not the harness under another name, or a harness workflow from another repo.
    files[".github/workflows/ci.yml"] += "  gate2:\n    uses: ./.github/workflows/lib.yml\n    with:\n      settings-dir: .harness\n"
    assert "with harness inputs" in _wf01(files).detail
    files = _callers()
    files[".github/workflows/x.yml"] = f"on: push\npermissions: {{}}\njobs:\n  g:\n    uses: fork-owner/dotnet-azure-security-harness/.github/workflows/pr-gate.yml@{SHA}\n"
    assert "not the approved harness source" in _wf01(files).detail


def test_workspace_mode_and_the_test_image_input_only_in_the_harness_repo():
    """A product repo pinning a main commit (empty image pin) must not run its own harness/ folder,
    and a product repo may not pass its own image (the harness step, before any harness code)."""
    for name in ("pr-gate", "repo-nightly", "repo-watch", "dependabot-auto-merge"):
        text = (ROOT / ".github" / "workflows" / f"{name}.yml").read_text()
        assert "SAME_REPO: ${{ job.workflow_repository == github.repository }}" in text, name
        assert 'elif [ "$central" = 1 ]; then\n            home="$GITHUB_WORKSPACE/harness"' in text, name
        assert 'if [ -n "$IMAGE_INPUT" ] && [ "$central" != 1 ]' in text, name
    wf = (ROOT / ".github" / "workflows" / "pr-gate.yml").read_text()
    assert "hashFiles('harness/config/checks.yml')" not in wf and "env.HARNESS_CENTRAL == '1'" in wf


def test_verdict_takes_each_check_only_from_its_own_job_and_reruns_find_the_archive():
    wf = (ROOT / ".github" / "workflows" / "pr-gate.yml").read_text()
    doc = yaml.safe_load(wf)
    assert "merge-multiple" not in wf
    reg = P.load_registry(ROOT / "harness" / "config" / "checks.yml")
    owners = reg.owners("pr-gate")
    for c in reg.workflows["pr-gate"]:
        if c.planned:   # 4.0.0: its job lands with the wiring (group W2)
            continue
        assert c.job in doc["jobs"], c.id
        assert f"harness-results-{c.job}" in wf
        if c.job == "build-test":
            # Sealed in stages (restore, build, tests; 4.0.0 licences): the job output is the seals, joined by the runner.
            assert doc["jobs"][c.job]["outputs"]["results-digest"] == (
                "${{ steps.seal-restore.outputs.seal }};${{ steps.seal-build.outputs.seal }};${{ steps.seal-tests.outputs.seal }};"
                "${{ steps.seal-licences.outputs.seal }}")
        else:
            assert doc["jobs"][c.job]["outputs"]["results-digest"] == "${{ steps.digest.outputs.sha }}"
        var = "D_" + c.job.upper().replace("-", "_")
        assert f"{var}: ${{{{ needs.{c.job}.outputs.results-digest }}}}" in wf and f'--digest "{c.job}=${var}"' in wf
    assert owners["PR-04"] == "secrets" and owners["PR-06-SEC"] == "security-tests"
    # The run archive has no attempt number: "Re-run failed jobs" keeps comment and notify working.
    assert "harness-run-pr-gate-${{ github.run_id }}-" not in wf and wf.count("name: harness-run-pr-gate-${{ github.run_id }}\n") == 3
    # Steps after the app's own code ran take nothing from $GITHUB_ENV, BASH_ENV or PATH.
    for job in ("build-test", "security-tests"):
        for st in doc["jobs"][job]["steps"]:
            if st.get("name", "").startswith(("Record", "Job status", "Results digest")):
                assert st["shell"].startswith("/usr/bin/env -u BASH_ENV"), st["name"]
                assert "steps.harness.outputs.home" in st["run"] and "steps.python.outputs.python-path" in st["run"], st["name"]


def test_wf01_refuses_a_branch_another_source_a_local_gate_and_the_test_image_input():
    files = _callers(sha="main")
    o = G.workflow_hardening(files, harness_source=SRC)
    assert o.status == "FAIL" and "a branch or tag" in o.detail
    o = G.workflow_hardening(_callers(owner="someone-else"), harness_source=SRC)
    assert "not the approved harness source" in str(o.findings) and "no workflow calls" in str(o.findings)
    files = _callers()
    files[".github/workflows/pr-gate.yml"] = files[".github/workflows/pr-gate.yml"].replace(
        f"{SRC}/.github/workflows/pr-gate.yml@{SHA}", "./.github/workflows/my-gate.yml")
    assert "calls a local workflow" in G.workflow_hardening(files, harness_source=SRC).detail
    files = _callers()
    files[".github/workflows/pr-gate.yml"] = files[".github/workflows/pr-gate.yml"].replace(
        "      settings-dir: .harness", "      settings-dir: .harness\n      harness-image: ghcr.io/x/y:1@sha256:" + "a" * 64)
    assert "sets harness-image" in G.workflow_hardening(files, harness_source=SRC).detail


def test_the_harness_repo_itself_is_not_held_to_the_product_rules():
    files = {f".github/workflows/{n}.yml": (ROOT / ".github" / "workflows" / f"{n}.yml").read_text() for n in REUSABLE}
    assert G.workflow_hardening(files).status == "PASS"


def test_settings_templates_load_and_dependabot_follows_updates():
    s = TPL / "settings"
    P.load_rollout(s / "rollout.yml")
    P.load_suppressions(s / "suppressions.yml", P.load_rollout(s / "rollout.yml").today())
    assert U.sync_problems(s / "updates.yml", TPL / "dependabot" / "dependabot.yml") == []
    rollout = yaml.safe_load((s / "rollout.yml").read_text())
    for b in rollout["baselines"].values():
        assert b["file"].startswith(".harness/baselines/") and (s / "baselines" / Path(b["file"]).name).is_file()
    assert "HX-SELFTEST" not in rollout["gates"]
    guard = yaml.safe_load((s / "guard.yml").read_text())
    assert set(guard) <= {"version", "harness_anonymous_allowlist", "key_file_allowlist"}


def test_product_inventory_tracks_the_harness_release(tmp_path):
    comps = V.load_inventory(ROOT / "harness" / "config" / "versions.product.yml")
    # 3.2.0: no dotnet-sdk row; EST-02 (nightly) and PR-09 (pull requests) report the SDK once each.
    assert {c.id for c in comps} == {"@harness"}
    harness = next(c for c in comps if c.id == "@harness")
    harness.id = SRC
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    for name, text in _callers().items():
        (tmp_path / name).write_text(text.replace("# vX.Y.Z", "# v3.0.0"))
    pins = V.resolve_pins(tmp_path, harness, V.scan_usage(tmp_path))
    assert [(p.version, p.problem) for p in pins] == [("3.0.0", "")] or [(p.version, p.problem) for p in pins] == [("v3.0.0", "")]


def test_the_caller_verdict_reads_the_harness_verdict_output():
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "pr-gate.yml").read_text())
    assert set(_on(doc)) == {"workflow_call"}       # one run per pull request: through a caller only
    assert "jobs.verdict.outputs.result" in _on(doc)["workflow_call"]["outputs"]["verdict"]["value"]
    for f in (TPL / "caller" / "pr-gate.yml", ROOT / ".github" / "workflows" / "gate.yml"):
        v = yaml.safe_load(f.read_text())["jobs"]["verdict"]
        # 3.3: "Final verdict" on a full run, "Draft verdict" on a draft (test_draft_check_name.py).
        # 3.4.0: "Branch verdict" on a full run into a base that is not the default branch.
        assert v["name"] == ("${{ startsWith(needs.harness.outputs.verdict, 'draft-') && 'Draft verdict' || "
                             "github.event_name == 'pull_request' && github.event.pull_request.base.ref != "
                             "github.event.repository.default_branch && 'Branch verdict' || 'Final verdict' }}")
        assert v["needs"] == ["harness"] and v["if"] == "always()"
        assert "needs.harness.outputs.verdict" in str(v["steps"])
        assert "needs.harness.outputs.fixit-summary" in str(v["steps"]) and "GITHUB_STEP_SUMMARY" in str(v["steps"])
        assert "continue-on-error" not in v
    outs = _on(doc)["workflow_call"]["outputs"]
    assert "jobs.verdict.outputs.summary" in outs["fixit-summary"]["value"]
    assert "jobs.verdict.outputs.notes" in outs["fixit-notes"]["value"]


def test_job_links_match_jobs_run_through_a_caller():
    from harnesslib import prcomment as PC
    api = lambda m, path: (200, {"jobs": [{"name": "Security checks / Harness self-test (this repo only)", "html_url": "u"}]})  # noqa: E731
    assert PC.job_urls(api, "o/r", "1", "1")["Harness self-test (this repo only)"] == "u"


def test_pin_image_sets_the_marked_line_in_each_reusable_workflow(tmp_path):
    import shutil
    import subprocess
    shutil.copytree(ROOT / ".github" / "workflows", tmp_path / ".github" / "workflows")
    ref = "ghcr.io/o/dotnet-azure-security-harness:3.0.0@sha256:" + "a" * 64
    pin = ROOT / "harness" / "bin" / "pin-image.sh"
    bad = subprocess.run(["bash", str(pin), "ghcr.io/o/x:3.0.0"], cwd=tmp_path, capture_output=True, text=True)
    assert bad.returncode != 0                      # a tag without a digest is refused
    done = subprocess.run(["bash", str(pin), ref], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    for name in ("pr-gate", "repo-nightly", "repo-watch", "dependabot-auto-merge"):
        doc = yaml.safe_load((tmp_path / ".github" / "workflows" / f"{name}.yml").read_text())
        # A release pins the image itself: no harness-image input can replace it.
        assert doc["env"]["HARNESS_IMAGE"] == ref and "inputs.harness-image" not in str(doc["env"])



def test_hx_versions_warns_when_the_callers_miss_the_default_branch(tmp_path):
    """3.1.1: `branches: [main]` on a repo whose default branch is master: the gate would never run."""
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    for name, text in _callers().items():
        (tmp_path / name).write_text(text)
    assert V.caller_branch_problems(tmp_path, "main") == []
    probs = V.caller_branch_problems(tmp_path, "master")
    assert {f for f, _ in probs} == {".github/workflows/pr-gate.yml", ".github/workflows/codeql.yml",
                                     ".github/workflows/dependabot-auto-merge.yml"}
    assert any("pull_request runs on ['main'], not the default branch master" in m for _, m in probs)
    lk = V.Lookups(lambda path: (200, {"default_branch": "master"}) if path == "/repos/o/app" else (404, None), None, None)
    rows = V.caller_branch_rows(lk, tmp_path, "o/app")
    assert rows and all(r["state"] == "WARN" for r in rows)
    assert V.caller_branch_rows(V.Lookups(lambda path: (0, None), None, None), tmp_path, "o/app") == []
    # A glob that covers the default branch, or no branch filter at all, is fine.
    gate = tmp_path / ".github/workflows/pr-gate.yml"
    gate.write_text(gate.read_text().replace("branches: [main]", "branches: [main, 'mas*']"))
    assert ".github/workflows/pr-gate.yml" not in {f for f, _ in V.caller_branch_problems(tmp_path, "master")}


def test_hx_versions_fails_when_the_harness_pin_is_not_a_release_commit(tmp_path):
    """3.2.0: WF-01 accepts any 40-hex commit of the approved source; the nightly fails when the
    pinned commit is not the commit of the release named in its version comment."""
    src, rel, other = "o/dotnet-azure-security-harness", "a" * 40, "b" * 40
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    call = "jobs:\n  harness:\n    uses: {src}/.github/workflows/{f}.yml@{sha} # {c}\n"
    (wf / "pr-gate.yml").write_text(call.format(src=src, f="pr-gate", sha=rel, c="v3.2.0"))
    (wf / "repo-nightly.yml").write_text(call.format(src=src, f="repo-nightly", sha=other, c="v3.2.0"))
    (wf / "repo-watch.yml").write_text(call.format(src=src, f="repo-watch", sha=rel, c="v9.9.9"))
    (wf / "codeql.yml").write_text(call.format(src=src, f="codeql", sha=rel, c="latest"))
    calls = []

    def gh(path):
        calls.append(path)
        if path == f"/repos/{src}/git/ref/tags/v3.2.0":   # an annotated tag
            return 200, {"object": {"type": "tag", "sha": "t" * 40}}
        if path == f"/repos/{src}/git/tags/{'t' * 40}":
            return 200, {"object": {"type": "commit", "sha": rel}}
        return 404, None
    rows = {r["name"]: r for r in V.caller_pin_rows(V.Lookups(gh, None, None), tmp_path, src)}
    assert ".github/workflows/pr-gate.yml" not in rows                       # the release commit
    assert rows[".github/workflows/repo-nightly.yml"]["state"] == "FAIL"
    assert rows[".github/workflows/repo-watch.yml"]["state"] == "FAIL"
    assert rows[".github/workflows/codeql.yml"]["state"] == "FAIL"
    assert "not the v3.2.0 release commit" in rows[".github/workflows/repo-nightly.yml"]["note"]
    assert "has no tag v9.9.9" in rows[".github/workflows/repo-watch.yml"]["note"]
    assert "without a '# vX.Y.Z' comment" in rows[".github/workflows/codeql.yml"]["note"]
    assert calls.count(f"/repos/{src}/git/ref/tags/v3.2.0") == 1             # one lookup per tag
    err = V.caller_pin_rows(V.Lookups(lambda p: (500, None), None, None), tmp_path, src)
    assert any(r["state"] == "ERROR" for r in err)
