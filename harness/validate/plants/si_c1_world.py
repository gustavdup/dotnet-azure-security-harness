"""A small synthetic GitHub world for the controller's tests and plants (group C1): a repo on the fake
GitHub, task issues the harness opened, agent pull requests, gate runs, and people with permissions.
Nothing here names a real repo or a real gap; the repo is acme/app."""
from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for p in (HERE / "fakegh", HERE / "fakegh" / "handlers"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import c1_actions  # noqa: E402
import fakeapi  # noqa: E402
from harnesslib.selfimprove import config, controller, model, names  # noqa: E402

REPO = "acme/app"
HARNESS = "github-actions[bot]"
APP = "harness-app[bot]"
PLAN = ("## Suspected cause and proposed approach\n"
        "**Proposal (AI, `plan` role; not yet reviewed by a person):**\n\n1. Fix it. 2. Test it.\n")
APPROVED = {"approved_by": "lead", "approved_on": "2026-12-01", "never_send": []}


def settings(**over) -> config.Settings:
    s = config.load(allow_fake=True)
    base = dict(enabled=True, provider="fake", data=dict(APPROVED))
    limits_over = over.pop("limits", None)
    per_issue_over = over.pop("per_issue", None)
    base.update(over)
    s = dataclasses.replace(s, **base)
    if limits_over:
        s = dataclasses.replace(s, limits={**s.limits, **limits_over})
    if per_issue_over:
        s = dataclasses.replace(s, per_issue={**s.per_issue, **per_issue_over})
    return s


class World:
    def __init__(self, people: dict | None = None):
        self.fake = fakeapi.FakeGitHub.empty(REPO)
        self.r = self.fake.repo(REPO)
        self.r["variables"][names.VAR_SWITCH] = "on"
        self.r["collaborators"].update({"lead": "admin", "dev": "write", "reader": "read"})
        self.r["collaborators"].update(people or {})
        # The harness App marks pull requests ready (controller.ready_client): offline, its login.
        # The App's login is in HARNESS_SI_WRITER_LOGINS, as TO-CONFIGURE says (it opens the pull requests).
        self.env = {names.VAR_SWITCH: "on", "GITHUB_REPOSITORY": REPO, controller.READY_TOKEN_ENV: APP,
                    names.VAR_WRITER_LOGINS: APP}
        self._sha = 0

    # -- clients and steps
    def as_(self, login: str):
        return self.fake.as_actor(login)

    def step(self, s: config.Settings | None = None) -> "controller.Step":
        return controller.Step.from_env(env=self.env, settings=s or settings(), client=self.fake)

    def switch(self, value: str) -> None:
        self.r["variables"][names.VAR_SWITCH] = value

    # -- issues and labels
    def task_issue(self, category: str = "dependency-fix", identity: str = "", title: str = "", plan: bool = True) -> int:
        """A task issue the harness opened; with the plan role's proposal unless plan=False."""
        identity = identity or f"test:{category}:{self.r['next_number']}"
        fp = model.fingerprint(category, REPO, identity)
        h = self.as_(HARNESS)
        i = h.request("POST", f"/repos/{REPO}/issues", {"title": title or f"Planted {category} task",
                                                        "body": names.issue_marker(fp) + "\nbody\n" + (PLAN if plan else "")})
        h.request("POST", f"/repos/{REPO}/issues/{i['number']}/labels",
                  {"labels": [names.LABEL_TASK, names.category_label(category)]})
        return int(i["number"])

    def label(self, n: int, label: str, by: str = "lead") -> None:
        self.as_(by).request("POST", f"/repos/{REPO}/issues/{n}/labels", {"labels": [label]})

    def labels(self, n: int) -> list:
        return list(self.r["issues"][str(n)]["labels"])

    def comments(self, n: int) -> list:
        return [c["body"] for c in self.r["comments"].values() if c["issue_number"] == n]

    def edit_body(self, n: int, by: str, text: str = "edited") -> None:
        self.as_(by).request("PATCH", f"/repos/{REPO}/issues/{n}", {"body": self.r["issues"][str(n)]["body"] + text})

    # -- pull requests and runs
    def sha(self) -> str:
        self._sha += 1
        return f"{self._sha:040x}"

    def agent_pr(self, issue: int, draft: bool = True) -> int:
        sha = self.sha()
        pr = self.as_("harness-app[bot]").request("POST", f"/repos/{REPO}/pulls", {
            "title": f"Fix for #{issue}", "head": names.task_branch(issue, "fix"), "base": "main", "draft": draft,
            "body": names.MARK_PR.format(issue=issue) + f"\nFixes #{issue}", "_head_sha": sha})
        return int(pr["number"])

    def head(self, pr: int) -> str:
        return self.r["pulls"][str(pr)]["head"]["sha"]

    def push(self, pr: int) -> str:
        sha = self.sha()
        self.r["pulls"][str(pr)]["head"]["sha"] = sha
        return sha

    def gate(self, pr: int, conclusion: str = "failure", minutes: int = 10, jobs: list | None = None,
             run_attempt: int = 1) -> dict:
        p = self.r["pulls"][str(pr)]
        return c1_actions.add_run(self.fake, REPO, p["head"]["sha"], p["head"]["ref"], conclusion, minutes=minutes,
                                  pr_number=pr, jobs=jobs if jobs is not None else
                                  ([{"name": "build-test", "conclusion": "failure"}] if conclusion == "failure" else []),
                                  run_attempt=run_attempt)

    def finish_rerun(self, run: dict, conclusion: str) -> None:
        r = self.r["actions"]["runs"][str(run["id"])]
        r.update(status="completed", conclusion=conclusion)

    def draft(self, pr: int) -> bool:
        return bool(self.r["pulls"][str(pr)]["draft"])

    def record_spend(self, issue: int, usd: float) -> None:
        from harnesslib.selfimprove import ghfacts
        ghfacts.record_usage(self.as_(HARNESS), REPO, issue, model.Usage(usd=usd, estimated=False), "code", 1)
