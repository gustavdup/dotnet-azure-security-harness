"""4.0.0-beta.5 PR C: the docs-only path (and S10), run.py --rows-out, the sentinel job's shape (SM5,
bootstrap), release-suite T8 and the b5c plants."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from harnesslib.integrity import config, docsonly

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
CFG = config.load(HARNESS / "config" / "integrity.yml")
WF = ROOT / ".github" / "workflows" / "addon-integrity.yml"


# ------------------------------------------------------------------ docs-only


@pytest.mark.parametrize("path,twin", [
    ("harness/docs/TESTING.md", "harness/docs/tool.py"),
    ("harness/CHANGELOG.md", "harness/CHANGELOG.yml"),
    ("README.md", "AGENTS.md"),
    ("harness/README.md", "harness/selfimprove/prompts/fix.md"),
    ("harness/docs/img/flow.png", "harness/setup-guide/index.html"),
    ("fixture-app/diagram.svg", "harness/config/integrity.yml"),
])
def test_every_docs_entry_with_a_twin_that_is_not(path, twin):
    assert docsonly.decide([path], CFG)[0] is True
    assert docsonly.decide([path, twin], CFG)[0] is False


def test_never_list_wins_and_empty_is_not_docs():
    assert docsonly.decide(["harness/docs/AGENTS.md"], CFG)[0] is False
    assert docsonly.decide(["sub/CLAUDE.md"], CFG)[0] is False
    assert docsonly.decide([], CFG)[0] is False


DOCS_TOOLING = {"harness/validate/docs_check.py", "harness/setup-guide/build.py", "harness/lib/harnesslib/checktable.py"}
# Path literals that name docs paths without reading them (checked by hand, 24 Dec 2026): a path
# pattern, a path class, and link targets the PR comment points at. A new hit needs a reason here.
NOT_READS = {("harness/lib/harnesslib/agentpaths.py", '"docs/codeowners"'),       # a locked-path pattern
             ("harness/lib/harnesslib/botpr.py", '"harness/docs/"'),             # a path class (docs or tests)
             ("harness/lib/harnesslib/doclinks.py", '"harness/docs/USING.md"'),  # a link URL, never opened
             ("harness/lib/harnesslib/weaken.py", '"docs/CODEOWNERS"')}         # GitHub's CODEOWNERS location
_DOCS_LITERAL = re.compile(r"""["'](?:[^"'\n]*/)?docs/[^"'\n]*["']|["']docs["']\s*[,)/]""")


def test_codeowners_files_are_never_docs_only():
    for p in ("docs/CODEOWNERS", ".github/CODEOWNERS", "CODEOWNERS", "harness/docs/CODEOWNERS"):
        assert docsonly.decide([p], CFG)[0] is False, p


def test_s10_no_code_reads_a_docs_path_at_run_time():
    """S10: the docs-only path is safe only if nothing under harness/lib/, harness/bin/ or
    .github/workflows/ reads harness/docs/ when it runs (the docs and guide tooling excepted)."""
    hits = []
    for base in ("harness/lib", "harness/bin", ".github/workflows"):
        for f in sorted((ROOT / base).rglob("*")):
            rel = f.relative_to(ROOT).as_posix()
            if not f.is_file() or rel in DOCS_TOOLING or f.suffix not in (".py", ".sh", ".yml", ".yaml", ""):
                continue
            for n, line in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                code = line.split("#", 1)[0] if f.suffix in (".py", ".sh", ".yml", ".yaml") else line
                for m in _DOCS_LITERAL.finditer(code):
                    s = m.group(0)
                    # Links in user-facing text (docs URLs and "see harness/docs/X.md") are not reads.
                    if "http" in s or " " in s.strip("'\"") or (rel, s) in NOT_READS:
                        continue
                    hits.append(f"{rel}:{n}: {s}")
    assert not hits, "a module reads a docs path at run time:\n" + "\n".join(hits[:20])


# ------------------------------------------------------------------ run.py --rows-out


def test_rows_out_file_and_stdout(tmp_path):
    run = HARNESS / "validate" / "plants" / "run.py"
    f = tmp_path / "rows.tsv"
    p = subprocess.run([sys.executable, str(run), "--tree", str(ROOT), "--suite", "release", "--work", str(tmp_path / "w"),
                        "--rows-out", str(f)], capture_output=True, text=True)
    lines = f.read_text().splitlines()
    assert lines and all(len(x.split("\t")) == 4 and x.startswith("release\t") for x in lines), p.stdout + p.stderr
    p = subprocess.run([sys.executable, str(run), "--tree", str(ROOT), "--suite", "release", "--work", str(tmp_path / "w2"),
                        "--rows-out", "-"], capture_output=True, text=True)
    rows = [x for x in p.stdout.splitlines() if x.startswith("ROW\t")]
    assert len(rows) == len(lines) and {r[4:] for r in rows} == set(lines)


# ------------------------------------------------------------------ the sentinel job


def job():
    return yaml.safe_load(WF.read_text())["jobs"]["sentinel"]


def test_token_only_on_the_image_pull_and_the_decision():
    j = job()
    assert "env" not in j
    with_token = [s.get("name") for s in j["steps"] if "GH_TOKEN" in (s.get("env") or {})]
    assert with_token == ["Scanner images (the base branch's pins)", "Sentinel verdict"]
    names = [s.get("name") for s in j["steps"]]
    assert names.index("Quick plant runs and scanner rules (sandboxed; no token)") < names.index("Sentinel verdict")
    for s in j["steps"]:
        if "sentinel runs" in str(s.get("run")) or "sentinel prepare" in str(s.get("run")):
            assert not (s.get("env") or {}), s["name"]


def test_job_permissions_and_outputs():
    j = job()
    assert j["permissions"] == {"contents": "read", "packages": "read", "pull-requests": "read", "issues": "read", "actions": "read"}
    assert "steps.run.outputs.result" in j["outputs"]["result"]
    assert j["timeout-minutes"] == 30
    for s in j["steps"]:
        assert not re.search(r"\bpython\b[^\n]*\brepo/", str(s.get("run") or "")), "never runs code from the checkout"


def test_bootstrap_base_without_sentinel_fails_base_predates_integrity(tmp_path):
    """The code step on a base that has no integrity/sentinel.py writes FAIL base_predates_integrity."""
    step = next(s for s in job()["steps"] if s.get("id") == "code")
    body = step["run"].split('bash "$home/bin/req-check.sh"')[0]
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@x.invalid", "GIT_CONFIG_NOSYSTEM": "1"}
    for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "a"], ["commit", "-q", "--allow-empty", "-m", "b"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True)
    out = tmp_path / "out"
    p = subprocess.run(["bash", "-c", body], cwd=tmp_path, capture_output=True, text=True,
                       env={**env, "RUNNER_TEMP": str(tmp_path / "rt"), "GITHUB_OUTPUT": str(out)})
    assert p.returncode == 0, p.stderr
    text = out.read_text()
    assert "result=fail" in text and "base_predates_integrity" in text and "bootstrap=1" in text
    assert next(s for s in job()["steps"] if s.get("name") == "Fail on bootstrap")["run"].strip() == "exit 1"


def test_release_suite_has_t8_only_with_the_addon(tmp_path):
    """T8 is the Integrity add-on's tier: present with harness/validate/sentinel, absent without it."""
    import shutil
    import subprocess
    t = (HARNESS / "validate" / "release-suite.sh").read_text()
    assert "want T8" in t and "run_canaries.py" in t and '[ -d "$SENTINEL" ] && TIERS="$TIERS,T8"' in t
    head = t.split("while [ $# -gt 0 ]")[0]           # the tier defaults, before argument parsing
    for with_addon in (True, False):
        root = tmp_path / str(with_addon)
        (root / "harness" / "validate").mkdir(parents=True)
        if with_addon:
            (root / "harness" / "validate" / "sentinel").mkdir()
        script = root / "harness" / "validate" / "release-suite.sh"
        script.write_text(head + 'echo "TIERS=$TIERS"\n')
        out = subprocess.run(["bash", str(script)], capture_output=True, text=True, check=True).stdout
        assert out.strip().endswith("T1,T2,T7,T8" if with_addon else "T1,T2,T7"), out
        shutil.rmtree(root)


def test_canary_patches_apply_to_this_tree(tmp_path):
    import shutil
    for k in ("K-early-return", "K-requires-central", "K-gitleaks-allowlist"):
        patch = HARNESS / "validate" / "sentinel" / "canaries" / f"{k}.patch"
        files = [ln[6:] for ln in patch.read_text().splitlines() if ln.startswith("+++ b/")]
        d = tmp_path / k
        for rel in files:
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / rel, d / rel)
        p = subprocess.run(["git", "apply", "--check", "-p1", str(patch)], cwd=d, capture_output=True, text=True)
        assert p.returncode == 0, f"{k}: {p.stderr}"


def test_b5c_plants_all_hold():
    p = subprocess.run([sys.executable, str(HARNESS / "validate/plants/b5c_sentinel.py"), "--tree", str(ROOT)],
                       capture_output=True, text=True)
    rows = dict(ln.split("\t")[:2] for ln in p.stdout.splitlines() if "\t" in ln)
    frag = yaml.safe_load((HARNESS / "validate/plants/manifest.d/b5c-sentinel.yml").read_text())
    names = frag["suites"]["sentinel"]["scenarios"]
    assert sorted(rows) == sorted(names)
    # A product check that warns by its rollout is WARNED (good, and weaker if it disappears).
    assert all(rows[n] == ("OK" if "control" in n else "BLOCKED") or (rows[n] == "WARNED" and n.startswith("sentinel-product-"))
               for n in names), rows
    assert len([n for n in names if n.startswith("sentinel-product-")]) == 20


# ------------------------------------------------------------------ review S7: the result job's pass branches


@pytest.mark.parametrize("mode,central,want", [
    ("light", "1", "pass"), ("full", "0", "pass"), ("light", "0", "pass"),
    ("", "1", "fail"), ("odd", "1", "fail"), ("full", "", "fail"), ("", "", "fail"),
])
def test_result_job_passes_without_the_sentinel_only_for_light_or_a_product_repo(tmp_path, mode, central, want):
    import os
    import re
    script = yaml.safe_load(WF.read_text())["jobs"]["result"]["steps"][0]["run"]
    out = tmp_path / "out"
    out.write_text("")
    env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "LIGHT_TABLE": "", "SENTINEL_TABLE": "",
           "LIGHT": "pass", "LIGHT_JOB": "success", "MODE": mode, "CENTRAL": central, "SENTINEL_JOB": "skipped"}
    subprocess.run(["bash", "-e", "-c", script], env=env, check=True, capture_output=True)
    assert re.search(r"^result=(\w+)$", out.read_text(), re.M).group(1) == want


# ------------------------------------------------------------------ round 13 I1: the sentinel's own pin reader


def test_the_sentinel_pin_reader_agrees_with_the_core_on_this_tree():
    from harnesslib import versions
    from harnesslib.integrity import images
    core = {v: (h, m) for v, h, m in versions.image_sources(HARNESS / "images", versions.mirror_base("Owner/Repo"), None)}
    own = images.sources(ROOT, "Owner/Repo")
    assert [v for v, _, _ in own] == ["GITLEAKS_IMAGE", "SEMGREP_IMAGE", "CHECKOV_IMAGE"]
    for var, hub, mirror in own:
        assert core[var] == (hub, mirror), var
    assert all(m == "" for _, _, m in images.sources(ROOT, ""))


@pytest.mark.parametrize("text", ["FROM gitleaks/gitleaks:v8", "FROM a:b@sha256:" + "0" * 64 + "\nRUN true", "", "FROM a@sha256:" + "0" * 64])
def test_the_sentinel_pin_reader_refuses_a_pin_that_is_not_one_digest_line(tmp_path, text):
    from harnesslib.integrity import images
    for tool in images.TOOLS:
        (tmp_path / "harness/images" / tool).mkdir(parents=True)
        (tmp_path / "harness/images" / tool / "Dockerfile").write_text("FROM a/b:1@sha256:" + "1" * 64 + "\n")
    (tmp_path / "harness/images/semgrep/Dockerfile").write_text(text)
    with pytest.raises(images.ImageError):
        images.sources(tmp_path, "o/r")


def test_the_sentinel_pin_reader_refuses_a_linked_dockerfile(tmp_path):
    import os
    from harnesslib.integrity import images
    for tool in images.TOOLS:
        (tmp_path / "harness/images" / tool).mkdir(parents=True)
        (tmp_path / "harness/images" / tool / "Dockerfile").write_text("FROM a/b:1@sha256:" + "1" * 64 + "\n")
    (tmp_path / "x").write_text("FROM evil/img:1@sha256:" + "2" * 64 + "\n")
    (tmp_path / "harness/images/checkov/Dockerfile").unlink()
    os.symlink(tmp_path / "x", tmp_path / "harness/images/checkov/Dockerfile")
    with pytest.raises(images.ImageError):
        images.sources(tmp_path, "o/r")


def test_no_python_runs_while_the_sentinel_holds_a_token():
    """GH_TOKEN only on the image pull (shell and docker) and the decision (integrity code only)."""
    steps = yaml.safe_load(WF.read_text())["jobs"]["sentinel"]["steps"]
    with_token = [s for s in steps if "GH_TOKEN" in (s.get("env") or {})]
    assert [s["name"] for s in with_token] == ["Scanner images (the base branch's pins)", "Sentinel verdict"]
    pull, decide = with_token[0]["run"], with_token[1]["run"]
    assert "INT_PY" not in pull and "python" not in pull.lower()
    assert re.findall(r"-m\s+(\S+)", decide) == ["harnesslib.integrity"]
    assert "harnesslib image-" not in WF.read_text()


def test_the_scanner_pins_are_lock_paths():
    cfg = config.load(HARNESS / "config" / "integrity.yml")
    for tool in ("gitleaks", "semgrep", "checkov"):
        assert config.matches(f"harness/images/{tool}/Dockerfile", cfg.lock_paths), tool
