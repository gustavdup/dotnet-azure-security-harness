# Self-improvement: keeping the harness effective over time

How the harness stays current today, what it cannot do yet, and the planned additions in build order. This file owns these items; the release roadmaps link here instead of repeating them.

## Where it stands (3.2.0)

The harness keeps itself current and notices when it breaks. It does not yet improve itself.

| Area | What already runs | Detects | Repairs |
|---|---|---|---|
| Its own tools | Dependabot on the harness repo (daily), scanner images pinned by digest per release, HX-VERSIONS nightly | yes | yes, by PR |
| New advisories | Advisory watch every 4 hours in product repos, EST-07 deadlines, overdue alerts | yes | no (a person fixes the app) |
| Settings drift | GH-BASELINE nightly (49 checks on settings and rulesets) | yes | no (a person reruns `repo-baseline plan --apply`) |
| Still running | Heartbeats and missed-run alert rules in Azure | yes | no |
| Still correct | HX-SELFTEST on every harness PR, bypass reproducers on each release | yes, at release time | no |
| Exceptions | Suppressions expire, warn windows capped at 90 days, "blocks soon" notices | yes | no |

Repair is mostly manual on purpose: automatic repair of settings or rulesets would need an admin token in a workflow, which is a larger risk than the drift it fixes.

## Start now (process only, no code)

| Item | What | Owner |
|---|---|---|
| Monthly review | 30 minutes a month on the dashboards: open and overdue items, expiring exceptions, noisy rules, failed drills, coverage gaps. Record decisions as issues. | Named harness owner in the team |
| Escape rule | When a security bug reaches `main` or production, or a pentest or review finds one the harness missed, open an issue with label `harness-escape` and do not close it until a security test or rule that would have caught it is merged. | Whoever finds it; reviewed in the monthly review |

## Build order

### 1. Scheduled drills on real GitHub

**Why first:** releases prove the harness blocks attacks on the day they ship. Between releases, a ruleset edited in the UI, a GitHub behaviour change or a scanner update can quietly stop a block, and nothing notices.

- Monthly workflow (and manual) in the harness repo and, optionally, a product repo.
- Opens short-lived PRs from a drill branch with planted problems: fake secret, private key file, SQL injection, unsafe workflow, failing security test, suppression bypass.
- Expects each to be blocked by the right check and the merge to be refused; records the result per drill as an Azure row; closes the PRs without merging and deletes the branches.
- A drill that is not blocked is an alert to the harness owner and a red tile on "Harness health".
- Needs a token that can open PRs (GitHub App preferred) but never merge or change settings.
- Effort: M.

### 2. Coverage drift check

**Why:** new code (endpoints, projects, infra, workflows, languages) can land outside every check. Full design in [GAPS.md](GAPS.md) section F (moves here when built).

- Own workflow "Harness coverage check": on pushes to `main` that touch structural files, weekly, and manual. Not on PRs.
- Deterministic detection, no AI in detection; one issue per new uncovered item (label `harness-coverage`), one Azure row; "accepted gaps" list with owner and expiry.
- Optional AI analysis per item (GitHub Models, no Copilot seat) for the plan in the issue body.
- Effort: S/M, endpoint detection M.

### 3. Escape tracking

**Why:** the rule set should grow from real misses, not guesses. Automates the escape rule above.

- Issue template and label `harness-escape`.
- Nightly check: an open `harness-escape` issue older than 30 days with no linked merged PR that adds a test or rule is a warning; on "Action needed".
- Count of escapes per quarter on the dashboard.
- Effort: S.

### 4. Effectiveness numbers

**Why:** without numbers nobody can tell whether a rule helps or only adds noise.

- Per check: blocks, warnings, suppressions and dismissals (false positive signal), time to fix by severity, warn-to-block conversions, drill pass rate (item 1), escapes (item 3).
- Panels on the 3.3 dashboards; a quarterly summary issue.
- A rule with many dismissals is a candidate to tune; a check that never fires is a candidate for a drill.
- Effort: M (after the 3.3 collectors).

### 5. Accepted risks with review dates

**Why:** an advisory with no fix (example: an editor component with an open XSS advisory and no patched version) needs a recorded decision, not a permanent open alert, and that decision must come back for review.

- Time-limited acceptance records in the same model as `suppressions.yml`: owner, approver, reason, compensating control, expiry.
- Shown on "Action needed"; expiry turns it back into an open item; HX-POLICY caps the expiry.
- Effort: M. (Moved here from the 3.4 roadmap.)

### 6. Upgrade helper

**Why:** some releases need hand edits beyond the version bump, so product repos lag behind.

- Manual workflow in a product repo: reads the CHANGELOG upgrade steps for the target version and opens one PR with the mechanical edits (caller pins, template comments, new config keys), listing the manual steps that remain (Azure deploy, baseline apply).
- HX-VERSIONS already warns when the pin is behind; this makes acting on it cheap.
- Effort: M.

### 7. AI-drafted improvement PRs (Copilot coding agent)

**Why last:** it turns the signals from items 1 to 6 into draft fixes, so it needs those signals first.

Sources it can work from, each as an issue it is assigned to:

| Signal | Example draft |
|---|---|
| Failed drill (1) | Fix the check or ruleset that let the drill through |
| Coverage gap (2) | Dependabot entry, `app.yml` / `test_globs` fix, a missing security test for a new endpoint |
| Escape (3) | Security test or Semgrep rule that would have caught it |
| Noisy rule (4) | Narrower rule or better fix hint |
| Upgrade friction (6) | Template or doc fix for the step that needed hand edits |
| Nightly or 4-hourly findings | Package upgrade or code fix for an open alert |
| New scanner rule packs | Trial a new rule in warn mode with a rollout entry |

Guardrails:
- Drafts PRs only. Every PR runs the full gate and needs code-owner review; never auto-merged.
- Changes to locked policy files (`policy.py`, rollout and suppression files, workflows) always need the harness owner's review; drills (item 1) must pass on its branch.
- At most about 3 assigned issues a night.
- Needs a paid Copilot plan with the coding agent (Business: about USD 19 per user per month) and uses Actions minutes. GitHub Models can do analysis-only parts without a seat.
- Effort: S to wire up once items 1 to 4 produce issues.

## Deliberately not built

| Item | Why not |
|---|---|
| Automatic repair of settings and ruleset drift | Needs an admin token in a workflow; a stolen or misused token could switch the gate off. Drift is detected nightly and repaired by a person with `repo-baseline plan --apply`. |
| Auto-merge of any harness or security PR | A person reviews every change to what blocks. |
