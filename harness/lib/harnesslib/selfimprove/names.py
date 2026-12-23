"""Every name self-improvement uses on GitHub and in Azure, in one place (4.0.0, group F0).

Labels, repo variables, secrets, the environment, branch spaces, the hidden markers the harness
writes into issues and comments, and the Azure RecordTypes. Code never spells one of these as a
literal elsewhere: import it from here. repo-baseline (group B1) creates the labels, the
environment and the variables from LABELS, ENVIRONMENT and VARIABLES.

Binding contract: scratchpad naming-400.md section 5. A rename is a breaking change.
"""
from __future__ import annotations

import re

# ------------------------------------------------------------------ labels
LABEL_TASK = "harness-si"                    # every task issue and every agent pull request
CATEGORY_LABEL_PREFIX = "si:"                # si:<category>, one per task (model.Category values)
LABEL_WAITING = "harness-waiting"            # needs a person's go-ahead; the status comment says why
LABEL_GO_AHEAD = "harness-go-ahead"          # a person's permission to start work on this issue
LABEL_WORKING = "harness-working"            # an engine is working on it
LABEL_NEEDS_HUMAN = "harness-needs-human"    # the loop stopped; handed to a person with the reason
LABEL_RAISE_ATTEMPTS = "harness-raise:attempts"   # a person adds 2 attempts (ceiling 6), this issue only
LABEL_RAISE_BUDGET = "harness-raise:budget"       # a person doubles budget and minutes once, this issue only
LABEL_IMPROVE = "harness-improve"            # a person's manual request on an existing issue
REJECT_LABEL_PREFIX = "si-reject:"           # si-reject:<reason> on a closed, unmerged agent pull request
REJECT_REASONS = ("wrong-fix", "not-needed", "too-big", "unsafe", "style", "other")
LABEL_ROLLBACK = "si-rollback"               # on a merged agent pull request: open the revert pull request
LABEL_SNOOZE = "si:snooze"                   # Addendum A1: snooze a suggestion until a date
LABEL_WONTFIX = "si:wontfix"                 # Addendum A1: dismiss (acknowledged, will not fix)
LABEL_FINDING = "harness-finding"           # a finding issue (row 16) or the backlog report (row 20): a filter

CATEGORIES = ("dependency-fix", "missing-test", "repo-config", "new-gate", "harness-fix")   # = model.Category


def category_label(category: str) -> str:
    if category not in CATEGORIES:
        raise ValueError(f"unknown category {category!r}")
    return CATEGORY_LABEL_PREFIX + category


def reject_label(reason: str) -> str:
    if reason not in REJECT_REASONS:
        raise ValueError(f"unknown reject reason {reason!r}")
    return REJECT_LABEL_PREFIX + reason


# name -> (colour without #, description). repo-baseline creates exactly these (group B1).
LABELS: dict[str, tuple[str, str]] = {
    LABEL_TASK: ("5319e7", "Self-improvement task opened by the harness"),
    **{category_label(c): ("d4c5f9", f"Self-improvement category {c}") for c in CATEGORIES},
    LABEL_WAITING: ("fbca04", "Waiting for a person's go-ahead (the status comment says why)"),
    LABEL_GO_AHEAD: ("0e8a16", "A person's permission to start work on this issue"),
    LABEL_WORKING: ("1d76db", "The harness is working on this issue"),
    LABEL_NEEDS_HUMAN: ("b60205", "The harness stopped; a person takes over"),
    LABEL_RAISE_ATTEMPTS: ("c5def5", "A person raises this issue's attempts by 2 (ceiling 6)"),
    LABEL_RAISE_BUDGET: ("c5def5", "A person doubles this issue's budget and minutes, once"),
    LABEL_IMPROVE: ("5319e7", "Ask the harness to work on this issue"),
    **{reject_label(r): ("e99695", f"Agent pull request rejected: {r}") for r in REJECT_REASONS},
    LABEL_ROLLBACK: ("b60205", "Revert this merged agent pull request"),
    LABEL_SNOOZE: ("ededed", "Suggestion snoozed until a date"),
    LABEL_WONTFIX: ("ededed", "Suggestion dismissed: acknowledged, will not fix"),
    LABEL_FINDING: ("d93f0b", "A harness finding that needs a person"),   # as in repo-baseline baseline.toml
}

# ------------------------------------------------------------------ repo variables (names only)
VAR_SWITCH = "HARNESS_SELF_IMPROVE"                  # master switch: exactly "on" is on; anything else is off
VAR_FULL_DRAFT_AUTHORS = "HARNESS_FULL_DRAFT_AUTHORS"   # logins whose draft pull requests run the full gate
VAR_AGENT_LOGINS = "HARNESS_AGENT_LOGINS"            # agent identities (HX-BOTPR, PR-10 selection)
VAR_APP_ID = "HARNESS_SI_APP_ID"                     # engine runner: the harness GitHub App's id
VAR_AZURE_CLIENT_ID = "HARNESS_SI_AZURE_CLIENT_ID"   # provider foundry: OIDC identity
VAR_AZURE_TENANT_ID = "HARNESS_SI_AZURE_TENANT_ID"
VAR_AZURE_SUBSCRIPTION_ID = "HARNESS_SI_AZURE_SUBSCRIPTION_ID"
VAR_FOUNDRY_RESOURCE = "HARNESS_SI_FOUNDRY_RESOURCE"
VAR_ANTHROPIC_FEDERATION_RULE_ID = "HARNESS_SI_ANTHROPIC_FEDERATION_RULE_ID"   # provider claude, key-less
VAR_ANTHROPIC_ORGANIZATION_ID = "HARNESS_SI_ANTHROPIC_ORGANIZATION_ID"
# provider claude-subscription: the day (YYYY-MM-DD) the token was made with `claude setup-token`; the
# token lasts one year, health warns 30 days before that. Not a credential: never a FAIL when missing.
VAR_CLAUDE_OAUTH_TOKEN_CREATED = "HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED"
# Finding issues (row 16) and the weekly backlog report (row 20) are not AI: their own switch, off
# unless exactly `on`, independent of the self-improvement master switch.
VAR_FINDING_ISSUES = "HARNESS_FINDING_ISSUES"
VAR_WRITER_LOGINS = "HARNESS_SI_WRITER_LOGINS"      # the harness App's bot login(s): whose records and issues count
VARIABLES = (VAR_SWITCH, VAR_FULL_DRAFT_AUTHORS, VAR_AGENT_LOGINS, VAR_APP_ID, VAR_AZURE_CLIENT_ID,
             VAR_AZURE_TENANT_ID, VAR_AZURE_SUBSCRIPTION_ID, VAR_FOUNDRY_RESOURCE,
             VAR_ANTHROPIC_FEDERATION_RULE_ID, VAR_ANTHROPIC_ORGANIZATION_ID, VAR_WRITER_LOGINS, VAR_FINDING_ISSUES,
             VAR_CLAUDE_OAUTH_TOKEN_CREATED)

# ------------------------------------------------------------------ secrets (names only; environment secrets)
SECRET_COPILOT_TOKEN = "HARNESS_SI_COPILOT_TOKEN"        # fine-grained PAT, "Copilot Requests" (user-owned repos)
SECRET_AGENT_TOKEN = "HARNESS_SI_AGENT_TOKEN"            # engine cloud-agent: a person's or machine user's PAT
SECRET_ANTHROPIC_API_KEY = "HARNESS_SI_ANTHROPIC_API_KEY"   # provider claude with a key
SECRET_APP_PRIVATE_KEY = "HARNESS_SI_APP_PRIVATE_KEY"    # engine runner: the harness GitHub App's key
# provider claude-subscription: a Claude subscription token from `claude setup-token` (one person's plan)
SECRET_CLAUDE_OAUTH_TOKEN = "HARNESS_SI_CLAUDE_OAUTH_TOKEN"
# Optional reader token (SI-5): a fine-grained token with Variables: read only, so the jobs read the
# switch now rather than as the run started (gh.VARS_TOKEN_ENV).
SECRET_VARS_TOKEN = "HARNESS_SI_VARS_TOKEN"
SECRETS = (SECRET_COPILOT_TOKEN, SECRET_AGENT_TOKEN, SECRET_ANTHROPIC_API_KEY, SECRET_APP_PRIVATE_KEY,
           SECRET_CLAUDE_OAUTH_TOKEN, SECRET_VARS_TOKEN)

# Every self-improvement secret lives here (deployment branch: the default branch only), never at repo level.
ENVIRONMENT = "harness-self-improve"

# ------------------------------------------------------------------ branches
BRANCH_PREFIX = "harness-si/"         # every branch the harness creates
COPILOT_BRANCH_PREFIX = "copilot/"    # the cloud agent's own branches
RESERVED_BRANCH_PREFIXES = (BRANCH_PREFIX, COPILOT_BRANCH_PREFIX)   # HX-BOTPR judges any pull request from these
_SLUG = re.compile(r"[^a-z0-9]+")


def task_branch(issue_number: int, title: str = "") -> str:
    """harness-si/<issue>-<slug> (slug: at most 40 characters of the title, a-z0-9 and dashes)."""
    slug = _SLUG.sub("-", (title or "").lower()).strip("-")[:40].strip("-")
    return f"{BRANCH_PREFIX}{int(issue_number)}" + (f"-{slug}" if slug else "")


def dependency_fix_branch(dependabot_pr: int) -> str:
    """harness-si/dep-<number>: starts at the Dependabot pull request's head commit (plan 3.7)."""
    return f"{BRANCH_PREFIX}dep-{int(dependabot_pr)}"


# ------------------------------------------------------------------ hidden markers (HTML comments)
# Never shown to the cloud agent (C10) and never meant for one: only the harness reads them, and only
# from text the harness itself wrote (author checked by the reader).
MARK_ISSUE = "<!-- harness-si:issue fingerprint={fingerprint} -->"     # first line of every task issue body
MARK_STATUS = "<!-- harness-si:status -->"                              # first line of the one status comment
MARK_PR = "<!-- harness-si:pr issue={issue} -->"                        # first line of every agent pull request body
MARK_FINDING = "<!-- harness-si:finding check={check} key={key} -->"    # nightly finding issues (row 16)
MARK_BACKLOG = "<!-- harness-si:backlog-report -->"                     # the weekly backlog report issue (row 20)
MARK_LESSONS = "<!-- harness-si:lessons -->"                            # the monthly lessons issue
# First line of a task issue's "Category and risk" section (FX-R1a, SI-3): only a section that starts
# with it is the harness's scope (`May change:`). AI text can never write it (its HTML is defused).
MARK_SCOPE = "<!-- harness-si:scope -->"
_MARK_ISSUE_RE = re.compile(r"<!-- harness-si:issue fingerprint=([0-9a-f]{24}) -->")


def issue_marker(fingerprint: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{24}", fingerprint or ""):
        raise ValueError("a fingerprint is 24 lower-case hex characters")
    return MARK_ISSUE.format(fingerprint=fingerprint)


def fingerprint_from_body(body: str) -> str | None:
    """The fingerprint in a task issue's first line (None when the first line is not the marker)."""
    first = (body or "").split("\n", 1)[0].strip()
    m = _MARK_ISSUE_RE.fullmatch(first)
    return m.group(1) if m else None


# ------------------------------------------------------------------ Azure rows (collect.py SI_COLUMNS)
RECORD_EVENT = "self_improve_event"     # one row per step (plan 4.7)
RECORD_STATUS = "self_improve_status"   # one nightly row per repo, sent when the switch is off too
RECORD_ISSUE = "self_improve_issue"     # one nightly row per task issue, plus a marker row per listing (beta.4)

# ------------------------------------------------------------------ files
SETTINGS_FILE = "self-improve.yml"           # .harness/self-improve.yml (harness/config/ holds the defaults)
IGNORES_FILE = "self-improve-ignores.yml"    # .harness/self-improve-ignores.yml (Addendum A1 dismissals)
