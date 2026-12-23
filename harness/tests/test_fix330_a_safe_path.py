"""3.3.0 fix B1: Python never imports from the working folder in a harness job.

`python -m harnesslib` puts the working folder first on sys.path, ahead of PYTHONPATH and the
standard library. Every harness job runs with the checkout (a pull request's files) as its working
folder, so a root harnesslib/, json.py or pip/ would run in place of the harness, the verdict
included. The workflows set PYTHONSAFEPATH and PYTHONNOUSERSITE at the top, the harness scripts
pass -P (or -I), and the verdict and comment jobs run their Python steps outside the checkout.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

HARNESS = Path(__file__).resolve().parent.parent
ROOT = HARNESS.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
CALLERS = sorted((HARNESS / "templates" / "caller").glob("*.yml"))
SAFE = {"PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1"}

# A Python start in a run: script: python, python3, "$py" (setup-python's path), a venv's python.
PY_CMD = re.compile(r'(?:"\$py"|"\$RUNNER_TEMP/venv/bin/python"|(?<![\w/.-])python3?)((?:\s+-[A-Za-z]+)*)\s+-m\s+([A-Za-z_][\w.]*)')
PY_ANY = re.compile(r'(?:"\$py"|bin/python|(?<![\w/.-])python3?)(?:\s|$)')


def _load(p: Path) -> dict:
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def _steps(wf: dict):
    for jname, job in (wf.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            yield jname, job, step


def _runs_python(step: dict) -> bool:
    return "run" in step and bool(PY_ANY.search(str(step["run"])))


def _python_workflows():
    return [p for p in WORKFLOWS + CALLERS if any(_runs_python(s) for _, _, s in _steps(_load(p)))]


def test_the_workflows_with_python_are_the_expected_ones():
    names = {p.name for p in _python_workflows()}
    # Any new workflow with Python falls under the checks below; this list only guards the parser.
    assert {"pr-gate.yml", "repo-nightly.yml", "full-scan.yml", "repo-watch.yml",
            "dependabot-auto-merge.yml", "release.yml", "ghcr-cleanup.yml"} <= names


@pytest.mark.parametrize("wf_path", _python_workflows(), ids=lambda p: p.name)
def test_every_python_step_runs_under_safe_path(wf_path):
    wf = _load(wf_path)
    top = {k: str(v) for k, v in (wf.get("env") or {}).items()}
    for k, v in SAFE.items():
        assert top.get(k) == v, f"{wf_path.name}: top-level env must set {k}: \"{v}\" (before the first Python call)"
    for jname, job, step in _steps(wf):
        for scope, env in (("job", job.get("env") or {}), ("step", step.get("env") or {})):
            for k in SAFE:
                assert k not in env, f"{wf_path.name} {jname}: {scope} env must not override {k}"
        text = str(step.get("run", ""))
        for k, v in SAFE.items():
            # Setting it to anything but 1 (an empty value switches it off), or removing it.
            for m in re.finditer(rf"\b{k}=(\S*)", text):
                assert m.group(1).strip("\"'") == v, f"{wf_path.name} {jname}: run: sets {k}={m.group(1)}"
            assert not re.search(rf"(-u\s+|unset\s+[^\n]*){k}\b", text), f"{wf_path.name} {jname}: run: removes {k}"
            assert not re.search(r"\bpython3?\s+(-\w+\s+)*-E\b", text), f"{wf_path.name} {jname}: python -E ignores PYTHONSAFEPATH"


def test_harness_scripts_pass_safe_path_flag():
    """The scripts do not depend on the env file: every Python start passes -P (or -I)."""
    bad = []
    for f in sorted((HARNESS / "bin").glob("*.sh")) + [HARNESS / "azure" / "setup.sh"]:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0] if not line.lstrip().startswith("#") else ""
            for m in re.finditer(r"(?<![\w/.-])python3?(\s+[^\s;|)]+)?", code):
                if "command -v" in code or re.search(r"for \w+ in [^;]*python3", code):
                    continue
                if (m.group(1) or "").strip() not in ("-P", "-I"):
                    bad.append(f"{f.relative_to(ROOT)}:{n}: {line.strip()[:100]}")
    assert not bad, "Python started without -P/-I:\n" + "\n".join(bad)


def test_setup_job_writes_safe_path_to_github_env(tmp_path):
    text = (HARNESS / "bin" / "setup-job.sh").read_text(encoding="utf-8")
    first_py = text.index("python ")
    assert text.index("export PYTHONSAFEPATH=1 PYTHONNOUSERSITE=1") < first_py
    assert re.search(r'echo "PYTHONSAFEPATH=1".*echo "PYTHONNOUSERSITE=1".*>> "\$GITHUB_ENV"', text)


def test_verdict_and_comment_jobs_run_python_outside_the_checkout():
    wf = _load(ROOT / ".github" / "workflows" / "pr-gate.yml")
    for jname in ("verdict", "comment"):
        for step in wf["jobs"][jname]["steps"]:
            if "run" in step and PY_CMD.search(str(step["run"])):
                assert step.get("working-directory") == "${{ runner.temp }}", f"{jname}: {step.get('name')}"
                # Paths into harness-out are absolute there (the working folder is not the workspace).
                assert not re.search(r"(?<![/\w])harness-out/", str(step["run"])), f"{jname}: {step.get('name')} uses a relative harness-out path"
    checkout = next(s for s in wf["jobs"]["comment"]["steps"] if "actions/checkout" in str(s.get("uses", "")))
    # SEC10-5: only the harness repo checks out, and only the base commit's harness/ (never the pull request).
    assert checkout.get("if") == ("job.workflow_repository == github.repository && github.event.pull_request.base.ref"
                                  " == github.event.repository.default_branch"), "comment: no checkout in a product repo"
    assert checkout["with"]["ref"] == "${{ github.event.pull_request.base.sha }}"


# ---- behaviour: the workflows' own command lines, with a planted harnesslib/, json.py, pip/ in cwd

def _plant(d: Path) -> Path:
    mark = d / "MARK"
    code = f"import pathlib; pathlib.Path({str(mark)!r}).write_text('ran')\nraise SystemExit(0)\n"
    for pkg in ("harnesslib", "advisory_watch", "pip"):
        (d / pkg).mkdir()
        (d / pkg / "__init__.py").write_text(code)
        (d / pkg / "__main__.py").write_text(code)
    (d / "json.py").write_text(code)
    return mark


def _command_forms():
    """(file, flags, module, top-level env) for every distinct `python ... -m <module>` the workflows run."""
    seen, out = set(), []
    for p in _python_workflows():
        wf = _load(p)
        top = {k: str(v) for k, v in (wf.get("env") or {}).items() if k.startswith("PYTHON")}
        for _, _, step in _steps(wf):
            for m in PY_CMD.finditer(str(step.get("run", ""))):
                key = (p.name, m.group(1).split(), m.group(2))
                if str(key) not in seen:
                    seen.add(str(key))
                    out.append((p.name, m.group(1).split(), m.group(2), top))
    for f in sorted((HARNESS / "bin").glob("*.sh")):
        for m in PY_CMD.finditer(f.read_text(encoding="utf-8")):
            out.append((f.name, m.group(1).split(), m.group(2), {}))   # scripts: no env from the workflow
    return out


def _run(cwd: Path, flags, module, pyenv: dict):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env.update(pyenv)
    env["PYTHONPATH"] = os.pathsep.join([str(HARNESS / "lib"), str(HARNESS / "github" / "advisory-watch")])
    return subprocess.run([sys.executable, *flags, "-m", module, "--help"], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=60)


FORMS = _command_forms()


def test_the_command_forms_cover_the_known_entry_points():
    mods = {m for _, _, m, _ in FORMS}
    assert {"harnesslib", "harnesslib.draftstatus", "harnesslib.fullscan", "advisory_watch", "pip"} <= mods


@pytest.mark.parametrize("src,flags,module,pyenv", FORMS, ids=[f"{s}:{' '.join(f)}:{m}" for s, f, m, _ in FORMS])
def test_planted_code_in_cwd_never_runs(tmp_path, src, flags, module, pyenv):
    mark = _plant(tmp_path)
    _run(tmp_path, flags, module, pyenv)
    assert not mark.exists(), f"{src}: python {' '.join(flags)} -m {module} ran the planted code from the working folder"


def test_the_plant_does_run_without_the_safe_path():
    """The control: the same plant runs when nothing protects the interpreter (the test can fail)."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        mark = _plant(Path(d))
        _run(Path(d), [], "harnesslib", {})
        assert mark.exists()
