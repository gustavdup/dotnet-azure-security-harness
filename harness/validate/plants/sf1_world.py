"""A synthetic world that runs the self-improvement commands the way the workflow jobs do (group SF1):
the real command line (`python -m harnesslib self-improve ...`), one process per step, against the
fake GitHub (a state file) backed by a bare git "origin", with the fake provider scripted from a file
(providers/fake.py: answers advance between runs, the code answer edits the checkout).

Nothing here names a gap of any real repo: the product is the made-up app of a2_runner_world."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent.parent
sys.path.insert(0, str(HERE / "fakegh"))
sys.path.insert(0, str(HERE / "fakegh" / "handlers"))
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HARNESS / "lib"))

import a2_runner_world as A2  # noqa: E402
import c1_actions  # noqa: E402
import fakeapi  # noqa: E402
from harnesslib import result as hresult  # noqa: E402
from harnesslib.selfimprove import detect, names  # noqa: E402
from harnesslib.selfimprove.model import Evidence, Signal  # noqa: E402

REPO = A2.REPO
HARNESS_BOT = "github-actions[bot]"     # the workflow token
APP = "harness-app[bot]"                # the harness App (push, ready)
SETTINGS = ("enabled: true\nprovider: fake\ncode_engine: runner\nstart: low-risk\n"
            "data: {approved_by: lead, approved_on: \"2026-12-01\"}\n")


def missing_test(identity: str = "coverage:critical-path:calc:test") -> Signal:
    return Signal(kind="coverage", category="missing-test", repo=REPO, identity=identity,
                  title="The calc module has no test for subtraction",
                  summary="A critical path has no unit test.",
                  evidence=[Evidence("HX-COVERAGE:gap", "src/app/calc.py", 1, "no test names it")],
                  affected=["src/app/", "tests/"])


class Flow:
    """One repo, one settings folder, one fake GitHub state file, one fake provider script."""

    def __init__(self, root: Path, script: dict | None = None, settings: str = SETTINGS):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.origin = self.root / "origin.git"
        seed = self.root / "seed"
        seed.mkdir()
        A2.git(seed, "init", "-q", "-b", "main")
        for rel, text in A2.FILES.items():
            (seed / rel).parent.mkdir(parents=True, exist_ok=True)
            (seed / rel).write_text(text)
        A2.git(seed, "add", "-A")
        A2.git(seed, "commit", "-q", "-m", "seed")
        A2.git(self.root, "clone", "-q", "--bare", str(seed), str(self.origin))
        self.base = A2.git(seed, "rev-parse", "HEAD")
        self.state = self.root / "fakegh.json"
        g = fakeapi.FakeGitHub.load(self.state)
        r = g.repo(REPO)
        r["variables"][names.VAR_SWITCH] = "on"
        r["collaborators"].update({"lead": "admin", "dev": "write"})
        r["git"] = {"dir": str(self.origin)}
        g.save()
        self.settings_dir = self.root / "settings" / ".harness"
        self.settings_dir.mkdir(parents=True)
        (self.settings_dir / "self-improve.yml").write_text(settings)
        self.script = self.root / "fake-provider.json"
        self.set_script(script or {})
        self.calls = self.root / "fake-calls.jsonl"
        self.rows = self.root / "rows.jsonl"
        self.n = 0

    # -- the fake provider
    def set_script(self, script: dict) -> None:
        self.script.write_text(json.dumps({"_advance": True, **script}))

    def provider_calls(self, role: str | None = None) -> list:
        if not self.calls.exists():
            return []
        out = [json.loads(x) for x in self.calls.read_text().splitlines() if x.strip()]
        return [c for c in out if role is None or c["role"] == role]

    # -- the fake GitHub
    def gh(self, actor: str = HARNESS_BOT) -> "fakeapi.FakeGitHub":
        return fakeapi.FakeGitHub.load(self.state).as_actor(actor)

    def repo(self) -> dict:
        return self.gh().repo(REPO)

    def issue(self, n: int) -> dict:
        return self.repo()["issues"][str(n)]

    def labels(self, n: int) -> list:
        return list(self.issue(n)["labels"])

    def comments(self, n: int) -> list:
        return [c["body"] for c in self.repo()["comments"].values() if c["issue_number"] == n]

    def pull(self, n: int) -> dict:
        return self.repo()["pulls"][str(n)]

    def task_pulls(self) -> list:
        return [p for p in self.repo()["pulls"].values() if str(p["head"]["ref"]).startswith("harness-si/")]

    def writes(self) -> list:
        return self.gh().writes()

    def head(self, pr: int) -> str:
        """The pull request's head commit, as the git origin has it (the fake keeps the branch there)."""
        g = self.gh()
        p = g.repo(REPO)["pulls"][str(pr)]
        sha = A2.World.head(self, p["head"]["ref"]) or p["head"]["sha"]
        if p["head"]["sha"] != sha:
            p["head"]["sha"] = sha
            g.save()
        return sha

    def gate(self, pr: int, conclusion: str) -> dict:
        self.head(pr)
        g = self.gh()
        p = g.repo(REPO)["pulls"][str(pr)]
        run = c1_actions.add_run(g, REPO, p["head"]["sha"], p["head"]["ref"], conclusion, pr_number=pr,
                                 jobs=[{"name": "build-test", "conclusion": "failure"}] if conclusion == "failure" else [])
        g.save()
        return run

    def label(self, n: int, label: str, by: str = "lead") -> None:
        self.gh(by).request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": [label]})

    def edit_body(self, n: int, body: str, by: str = HARNESS_BOT) -> None:
        self.gh(by).request("PATCH", f"/repos/{REPO}/issues/{n}", {"body": body})

    # -- git
    def checkout(self, sha: str) -> Path:
        self.n += 1
        d = self.root / f"co{self.n}"
        A2.git(self.root, "clone", "-q", str(self.origin), str(d))
        A2.git(d, "checkout", "-q", sha)
        A2.git(d, "config", "user.name", "x")
        A2.git(d, "config", "user.email", "x@example.invalid")
        return d

    def show(self, ref: str, path: str) -> str | None:
        return A2.World.show(self, ref, path)

    # -- files
    def path(self, name: str) -> Path:
        return self.root / name

    def write_json(self, name: str, data) -> Path:
        p = self.path(name)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=1))
        return p

    def read_json(self, name: str):
        return json.loads(self.path(name).read_text())

    def signals(self, *signals: Signal) -> Path:
        p = self.path("signals.json")
        detect.write(p, detect.DetectRun(signals=list(signals)))
        return p

    def results(self, name: str, **checks) -> Path:
        d = self.path(name)
        d.mkdir(parents=True, exist_ok=True)
        for cid, (status, reason) in checks.items():
            hresult.write(hresult.path_for(d, cid), hresult.Result(check_id=cid, status=status, reason=reason))
        return d

    # -- the command line, as a job runs it
    def env(self, actor: str = HARNESS_BOT, **extra) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("HARNESS_", "GITHUB_", "GH_"))}
        env.update({"PYTHONPATH": str(HARNESS / "lib"), "HARNESS_HOME": str(HARNESS), "GITHUB_REPOSITORY": REPO,
                    names.VAR_SWITCH: "on", "HARNESS_SI_FAKEGH": str(self.state),
                    "HARNESS_SETTINGS_DIR": str(self.settings_dir), "HARNESS_SI_FAKE_PROVIDER": str(self.script),
                    "HARNESS_SI_FAKE_PROVIDER_LOG": str(self.calls), "HARNESS_SI_ROWS": str(self.rows),
                    "HARNESS_SI_EVENTS": str(self.rows), names.VAR_WRITER_LOGINS: APP})
        env.update({k: str(v) for k, v in extra.items()})
        return env

    def cli(self, *args, actor: str = HARNESS_BOT, cwd: Path | None = None, **extra) -> subprocess.CompletedProcess:
        g = fakeapi.FakeGitHub.load(self.state)
        g.state["_actor"] = actor
        g.save()
        p = subprocess.run([sys.executable, "-m", "harnesslib", "self-improve", *[str(a) for a in args]],
                           env=self.env(actor, **extra), capture_output=True, text=True,
                           cwd=str(cwd or self.settings_dir.parent))
        g = fakeapi.FakeGitHub.load(self.state)
        g.state["_actor"] = HARNESS_BOT
        g.save()
        return p

    def row_stages(self) -> list:
        if not self.rows.exists():
            return []
        return [json.loads(x).get("stage") for x in self.rows.read_text().splitlines() if x.strip()]

    # -- the jobs, in workflow order (the jq glue of self-improve.yml, in Python)
    def triage(self, *signals: Signal) -> dict:
        p = self.cli("triage", "--signals", self.signals(*signals), "--out", self.path("si/tasks.json"))
        assert p.returncode in (0, 1), p.stdout + p.stderr
        return self.read_json("si/tasks.json")

    def roles(self, n: int) -> dict:
        """si-roles: the three text roles with one budget file, the plan role in a throwaway checkout."""
        tasks = self.read_json("si/tasks.json")["tasks"]
        base = next(t for t in tasks if t["issue_number"] == n)
        iss = self.issue(n)
        task = self.write_json(f"roles-{n}/task.json", {**base, "repo": REPO,
                                                        "issue": {"title": iss["title"], "body": iss.get("body") or ""}})
        budget = self.write_json(f"roles-{n}/budget.json", {"left_usd": base.get("budget_left_usd", 0)})
        rcs = {}
        for role in ("create_issue", "review_issue", "plan"):
            args = ["role", "--role", role, "--task", task, "--out", self.path(f"roles-{n}/{role}.json"),
                    "--budget-file", budget]
            if role == "plan":
                args += ["--workdir", self.checkout(self.base), "--throwaway-workdir"]
            rcs[role] = self.cli(*args).returncode
        return rcs

    def publish(self, n: int) -> subprocess.CompletedProcess:
        tasks = self.read_json("si/tasks.json")["tasks"]
        task = self.write_json(f"pub-{n}/task.json", {**next(t for t in tasks if t["issue_number"] == n), "repo": REPO})
        args = ["publish", "--task", task]
        for role in ("create_issue", "review_issue", "plan"):
            f = self.path(f"roles-{n}/{role}.json")
            if f.exists():
                args += ["--role-output", f"{role}={f}"]
        return self.cli(*args)

    def decide(self, n: int) -> tuple[int, dict]:
        out = self.path(f"start-{n}/out.json")
        p = self.cli("decide", "--issue", n, "--out", out)
        return p.returncode, (json.loads(out.read_text()) if out.exists() else {"_stderr": p.stderr})

    def code(self, n: int, parent: str, attempt: int = 1, failure: Path | None = None,
             task: Path | None = None) -> tuple[int, Path, Path]:
        work = self.checkout(parent)
        d = self.path(f"patch-{n}-{attempt}")
        d.mkdir(parents=True, exist_ok=True)
        patch = d / "change.patch"
        args = ["code", "--issue", n, "--workdir", work, "--out-patch", patch, "--attempt", attempt]
        if failure:
            args += ["--failure", failure]
        if task:
            args += ["--task", task]
        p = self.cli(*args)
        (d / "parent").write_text(parent)
        return p.returncode, patch, d

    def push(self, n: int, patch: Path, parent: str, branch: str = "", task: Path | None = None) -> subprocess.CompletedProcess:
        args = ["push", "--issue", n, "--patch", patch, "--workdir", self.checkout(parent), "--rows", self.rows]
        if branch:
            args += ["--branch", branch]
        if task:
            args += ["--task", task]
        return self.cli(*args, actor=APP)

    def judge(self, run_id: int, results: Path | None = None) -> tuple[int, dict]:
        out = self.path(f"judge-{run_id}/out.json")
        args = ["judge", "--run-id", run_id, "--out", out]
        if results:
            args += ["--results", results]
        p = self.cli(*args, **{"HARNESS_SI_READY_TOKEN": APP})
        return p.returncode, (json.loads(out.read_text()) if out.exists() else {"_stderr": p.stderr})

    def review(self, n: int, pr: int, judged: dict) -> tuple[int, Path]:
        """si-judge's review task, then si-review's role call."""
        d = self.path(f"review-{n}-{pr}")
        d.mkdir(parents=True, exist_ok=True)
        p = self.pull(pr)
        diff = subprocess.run(["git", "--git-dir", str(self.origin), "diff", f"{self.base}...{p['head']['sha']}"],
                              capture_output=True, text=True).stdout
        (d / "change.diff").write_text(diff)
        iss = self.issue(n)
        task = self.write_json(f"review-{n}-{pr}/task.json", {
            "repo": REPO, "issue_number": n, "category": judged["category"],
            "issue": {"title": iss["title"], "body": iss.get("body") or ""}, "diff_file": str(d / "change.diff"),
            "gate": "green: the full gate passed on the head commit", "budget_left_usd": judged["budget_left_usd"]})
        out = d / "review.json"
        rc = self.cli("role", "--role", "review", "--task", task, "--out", out).returncode
        return rc, out

    def apply_review(self, n: int, review: Path, ready_token: str = APP) -> tuple[int, dict]:
        out = self.path(f"apply-{n}/out.json")
        extra = {"HARNESS_SI_READY_TOKEN": ready_token} if ready_token else {}
        p = self.cli("apply-review", "--issue", n, "--review", review, "--out", out, **extra)
        return p.returncode, (json.loads(out.read_text()) if out.exists() else {"_stderr": p.stderr})
