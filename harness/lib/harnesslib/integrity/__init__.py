"""Group 2, the integrity checks (4.0.0-beta.5): "Integrity verdict" after the gate, and the harness
repo's Integrity lock. Base code judges the pull request's merge commit (head) against its first
parent (base); Group 2 never reads Group 1's artifacts or findings. Docs: harness/docs/INTEGRITY.md.

Modules:
  config   harness/config/integrity.yml (checks, lock paths, docs-only lists, labels)
  result   the result file and its table (Row, Result)
  trees    the commit pair and raw tree export (MF5)
  agentpr  classify(event, gh): agent | person | dependabot (P10, MF3)
  accept   accepted(label, head_sha, gh, event): the one acceptance rule (MF4, SM1)
  light    the light job: runs the configured checks, writes the result
  lock     the Integrity lock (pull_request_target, base code, API only)
  locks    INT-LOCKS        workflow  INT-WORKFLOW
  (B) pinject INT-UNICODE, phrases INT-PHRASES, unicode_report
  (C) sentinel INT-SENTINEL and its helpers   (D) settings INT-SETTINGS, basetests INT-BASETESTS

The check module contract (B, C, D):

    # harnesslib/integrity/<module>.py
    from harnesslib.integrity import Context
    from harnesslib.integrity.result import Row, PASS, WARN, FAIL, ERROR
    def run(ctx: Context) -> list[Row]: ...

- run() returns FINAL statuses for this pull request's class (ctx.cls): the module decides what a
  person's or Dependabot's finding is. The runner (light.run_check) never lowers a status. It only
  raises one: for an agent pull request, a WARN of a check whose binds is not `everyone` becomes FAIL.
- An exception out of run() is an ERROR row for that check. A missing module is a NOT_BUILT row.
- Row ids start with the check id ("INT-LOCKS" or "INT-LOCKS: <detail>").
- An exception out of run() is an ERROR row for that check. A missing module is a NOT_BUILT row.
- Trees are read only. Nothing under ctx.head_tree is ever executed or imported.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .config import Config


class ApiError(Exception):
    """A GitHub read failed or was not complete: every caller treats it as fail closed."""


@dataclass
class Context:
    repo: Path                  # the merge-commit checkout (git database: HEAD = head, HEAD^1 = base)
    base_tree: Path             # trees.export of HEAD^1 (read only)
    head_tree: Path             # trees.export of HEAD (read only; never executed)
    changed: list               # trees.changed_paths(repo): every changed path, no renames
    event: dict                 # the pull_request event payload
    cls: str                    # agentpr.classify: agent | person | dependabot
    cls_reasons: list = field(default_factory=list)
    central: bool = False       # the harness repo itself (job.workflow_repository == github.repository)
    mode: str = "light"         # light | full
    settings_dir: str = ".harness"
    config: Config | None = None
    gh: object = None           # a read-only selfimprove.gh client (None offline: checks needing it ERROR)
    tree_findings: list = field(default_factory=list)   # trees.Finding from both exports
    base_tests: object = None   # optional, for INT-BASETESTS (no collector in v1)

    @property
    def repo_name(self) -> str:
        return str((self.event.get("repository") or {}).get("full_name") or "")

    @property
    def pr(self) -> dict:
        return self.event.get("pull_request") or {}

    @property
    def number(self) -> int:
        return int(self.pr.get("number") or 0)

    @property
    def head_sha(self) -> str:
        """The pull request's head commit (not the merge commit)."""
        return str((self.pr.get("head") or {}).get("sha") or "")


def get(gh, path: str, params: dict | None = None):
    """One GET; any failure is ApiError."""
    from ..selfimprove import gh as ghmod
    if gh is None:
        raise ApiError(f"GET {path}: no GitHub client")
    try:
        return gh.request("GET", path, params=params)
    except ghmod.GitHubError as exc:
        raise ApiError(f"GET {path.split('?')[0]}: HTTP {exc.status}") from None
    except Exception as exc:  # noqa: BLE001 - any client failure fails closed
        raise ApiError(f"GET {path.split('?')[0]}: {type(exc).__name__}") from None


def pages(gh, path: str, max_pages: int, key: str | None = None, per_page: int = 100, params: dict | None = None) -> list:
    """Every item of a list, page by page. More than max_pages pages is ApiError (the rest was not
    read, and it may be what matters: PR324-S3)."""
    items: list = []
    for page in range(1, max_pages + 2):
        if page > max_pages:
            raise ApiError(f"GET {path}: more than {max_pages} pages; the rest of the list was not read")
        data = get(gh, path, {**(params or {}), "per_page": per_page, "page": page})
        batch = data.get(key) if key and isinstance(data, dict) else data
        if not isinstance(batch, list):
            raise ApiError(f"GET {path}: not a list")
        items += [i for i in batch if isinstance(i, dict)]
        if len(batch) < per_page:
            return items
    return items


def parse_time(value):
    """A GitHub timestamp as an aware datetime, or None."""
    from datetime import datetime, timezone
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
