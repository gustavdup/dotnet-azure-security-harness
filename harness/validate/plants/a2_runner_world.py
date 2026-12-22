"""A synthetic world for the engine runner's tests and plants (group A2): a small product repo in a
bare git "origin", the fake GitHub backed by it, a task issue written by the harness, and a scripted
coder that edits the working tree the way a real AI would (any edit, wanted or not).

Nothing here names a gap of any real repo: the product is a made-up app with one source file,
one test, one workflow and a harness settings folder."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "fakegh"))
sys.path.insert(0, str(HERE.parent.parent / "lib"))

import fakeapi  # noqa: E402
from harnesslib.selfimprove import config, gh, names  # noqa: E402
from harnesslib.selfimprove.model import RoleSpec, Usage  # noqa: E402
from harnesslib.selfimprove.providers.base import Provider, RoleCall, RoleOutput  # noqa: E402

REPO = "acme/app"
FP = "0123456789abcdef01234567"
FILES = {
    "src/app/calc.py": "def add(a, b):\n    return a + b\n",
    "tests/test_calc.py": "from app.calc import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    ".github/workflows/ci.yml": "name: ci\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    ".harness/suppressions.yml": "version: 1\nsuppressions: []\n",
    "config/appsettings.Production.json": "{\"Db\": \"server=prod\"}\n",
    "README.md": "# app\n",
}
GIT_ENV = {"GIT_AUTHOR_NAME": "dev", "GIT_AUTHOR_EMAIL": "dev@example.invalid", "GIT_COMMITTER_NAME": "dev",
           "GIT_COMMITTER_EMAIL": "dev@example.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


def git(cwd, *args, check=True):
    p = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True,
                       env={**os.environ, **GIT_ENV}, check=False)
    if check and p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {p.stderr}")
    return p.stdout.strip()


class World:
    def __init__(self, root: Path, files: dict | None = None, category: str = "missing-test", switch: str = "on"):
        self.root = Path(root)
        self.origin = self.root / "origin.git"
        seed = self.root / "seed"
        seed.mkdir(parents=True)
        git(seed, "init", "-q", "-b", "main")
        for rel, text in (files or FILES).items():
            (seed / rel).parent.mkdir(parents=True, exist_ok=True)
            (seed / rel).write_text(text)
        git(seed, "add", "-A")
        git(seed, "commit", "-q", "-m", "seed")
        git(self.root, "clone", "-q", "--bare", str(seed), str(self.origin))
        self.base = git(seed, "rev-parse", "HEAD")
        self.state = self.root / "fakegh.json"
        self.fake = fakeapi.FakeGitHub.load(self.state)
        self.fake.repo(REPO)
        self.fake.repo(REPO)["variables"][names.VAR_SWITCH] = switch
        self.fake.repo(REPO)["git"] = {"dir": str(self.origin)}     # handlers/a2_git.py serves it
        self.fake.save()
        self.issue = self.open_issue(category)
        self.n = 0

    def open_issue(self, category: str, author: str = "github-actions[bot]", working: bool = True) -> int:
        labels = [names.LABEL_TASK] + ([names.category_label(category)] if category else [])
        if working:
            labels.append(names.LABEL_WORKING)
        issue = self.fake.as_actor(author).request("POST", f"/repos/{REPO}/issues", {
            "title": "Add a test for calc", "body": names.issue_marker(FP) + "\n## What failed or is missing\nA test.",
            "labels": labels})
        if working:     # the controller started it: the push job pushes only for a task being worked on
            from harnesslib.selfimprove import ghfacts  # noqa: PLC0415
            self.fake.as_actor(author).request("POST", f"/repos/{REPO}/issues/{issue['number']}/comments",
                                               {"body": ghfacts.marker("start", by="policy")})
        return int(issue["number"])

    def checkout(self, sha: str) -> Path:
        self.n += 1
        d = self.root / f"co{self.n}"
        git(self.root, "clone", "-q", str(self.origin), str(d))
        git(d, "checkout", "-q", sha)
        git(d, "config", "user.name", "x")
        git(d, "config", "user.email", "x@example.invalid")
        return d

    def show(self, ref: str, path: str) -> str | None:
        p = subprocess.run(["git", "--git-dir", str(self.origin), "show", f"{ref}:{path}"], capture_output=True, text=True)
        return p.stdout if p.returncode == 0 else None

    def head(self, branch: str) -> str | None:
        p = subprocess.run(["git", "--git-dir", str(self.origin), "rev-parse", "--verify", "-q", f"refs/heads/{branch}"],
                           capture_output=True, text=True)
        return p.stdout.strip() or None

    def guarded(self, settings, env=None):
        env = {names.VAR_SWITCH: "on"} if env is None else env

        def check():
            config.require_on(env, settings, live_value=gh.read_variable(self.fake, REPO, names.VAR_SWITCH) or "")
        return gh.GuardedGitHub(self.fake.as_actor("harness-app[bot]"), check)


def settings(tmp: Path, extra: str = "", approved: bool = True):
    data = "data: {approved_by: owner, approved_on: \"2026-12-01\"}\n" if approved else ""
    (tmp / "si.yml").write_text("enabled: true\nprovider: fake\ncode_engine: runner\n" + data + extra)
    return config.load(tmp / "si.yml", allow_fake=True)


class Coder(Provider):
    """A scripted code role: edit(workdir) changes the tree like an AI would."""
    name = "fake"

    def __init__(self, edit=None, usd: float = 0.02):
        self.edit, self.usd, self.calls = edit, usd, []

    def run(self, spec: RoleSpec, call: RoleCall) -> RoleOutput:
        self.calls.append(call)
        if self.edit:
            self.edit(Path(call.workdir))
        return RoleOutput(text="done", usage=Usage(usd=self.usd, estimated=False, tokens_in=10, tokens_out=5))


def write(rel: str, text: str):
    def edit(wd: Path):
        (wd / rel).parent.mkdir(parents=True, exist_ok=True)
        (wd / rel).write_text(text)
    return edit


def both(*edits):
    def edit(wd: Path):
        for e in edits:
            e(wd)
    return edit
