# repo-baseline

Applies and verifies the security baseline for one private GitHub repo: security
features, rulesets, environments, Actions settings, and the generated
`dependabot.yml` and `CODEOWNERS`. The desired state lives in
[`baseline.toml`](baseline.toml), which is version controlled and protected by
CODEOWNERS.

Built for a three-developer team moving from Azure DevOps to GitHub, on .NET 10 and
ASP.NET Zero (`Abp.*`), deploying to Azure App Service and Function Apps from GitHub
Actions with OIDC.

## Safety

- **Dry run is the default.** `plan` prints every API call as an exact `gh api`
  command and changes nothing. With no network flag it makes no calls at all.
- **Applying needs both** `--apply` and an explicit `--repo owner/name`. There is no
  default repo. `--apply` then asks you to type the repo name (or pass `--yes`, for
  scripted use only).
- **`--apply` refuses** while any `CHANGE-ME` placeholder is left in the config, when
  the token is not repo admin, and when the repo's visibility differs from
  `expected_visibility`.
- **`verify` is read-only.** Its runner sends REST `GET` requests and one read-only
  GraphQL query (a repository flag): any other REST method, and any GraphQL
  `mutation`, raises an error before `gh` is called (unit tested). REST calls always
  pass `--method GET` and never field flags, because `gh api` switches to POST when
  fields are given.
- **No secrets in files.** The config holds logins, team slugs and action names only.
  The tool uses your existing `gh auth` session and never reads or prints a token.
- **Nothing is deleted.** Extra deployment branch policies are reported, not removed.
- **The floor cannot be configured away** (3.3.0). `baseline.toml` is refused, so neither `plan`
  nor `--apply` runs, unless the default-branch ruleset requires "Final verdict" from GitHub Actions
  (`status_checks_integration_id = 15368`; 0 = "any source" is refused), at least one approval,
  code owner review and approval of the last push (3.3.0 fix A2), dismisses stale approvals, blocks force pushes and deletion, and the
  release-tag ruleset blocks update, deletion and force push of every `v*` tag with no bypass
  actor (`ruleset.tag.floor`). The ruleset is always active, applies to the
  default branch with nothing excluded, and has no bypass actor. Rulesets are found by name, so
  each one's `target` is checked too (`ruleset.<kind>.target`, and in both floor rows): a ruleset
  re-created under the same name for other refs (a tag ruleset turned into a branch ruleset) FAILs,
  and `plan` shows a target change as WEAKER (3.3.1). `verify` checks the live ruleset
  against the same floor without reading those config values (`ruleset.branch.floor`,
  `ruleset.branch.floor.approvals`), so a weakened config that matches a weakened ruleset still
  FAILs.
- **Code owners for `/.github/`** (3.3.0 fix A2). A workflow job's own token can post a check run or
  commit status named "Final verdict" that the ruleset counts (tested live), and a pull request can
  switch its gate off. Only switching the gate off needs a change under `/.github/`: a workflow on
  another branch can post the fake without touching it (3.3.1; the nightly GH-GATEPROOF finds such
  merges, see `harness/README.md#required-check-trust`). `generate` always lists `/.github/` in
  CODEOWNERS, and `verify` reads the default branch's CODEOWNERS (`.github/`, root or `docs/`;
  the last matching line wins) and FAILs `codeowners.floor` unless `/.github/`, the baseline
  config and each settings file that grants an exception or routes alerts (`rollout.yml`,
  `suppressions.yml`, `alert-routes.yml`, `accepted-access.yml`, `advisory-decisions.yml`) or decides
  what the gate scans and how (`app.yml`, `guard.yml`, `owners.yml`, `updates.yml`, `estate.yml`,
  `stack-manifest.yml`, the Checkov and Semgrep baselines; 3.3.1), each checked on its own, have an
  owner that is not a CHANGE-ME placeholder. The settings folder is
  `settings_path_in_repo` in baseline.toml (empty: the folder holding the baseline config, `.harness`
  in a product repo); `generate` lists it in CODEOWNERS. The token needs Contents: read.
- **The floor also covers** the Actions settings (read-only default token that cannot approve pull
  requests, `allowed_actions` selected or local_only, no fork pull request runs, approval for fork
  runs), Dependabot alerts and security updates, secret scanning and push protection (where the
  tier or visibility makes them available), and `[environments.harness-main]` (default branch only).
  `verify` checks the live `harness-main` environment whatever the config lists
  (`env.harness-main.floor`), and fails when `HARNESS_AZURE_CLIENT_ID` is set but the environment does not
  exist (the first workflow that names it would create it with no branch limit). An environment
  with required reviewers is sent `can_admins_bypass: false`, so a repo admin cannot deploy past
  the reviewers, and `verify` FAILs `env.<name>.admin_bypass` when the live value is true (3.3.1;
  NOT_CONFIGURED where the plan has no environment reviewers). When the plan
  cannot have rulesets (a private repo on the Free plan), the ruleset rows are ERROR ("no required
  check can exist"), or NOT_CONFIGURED with `branch_ruleset.rulesets_unavailable_reason` set.
- **The only escape is for a single-maintainer repo** (a test repo; GitHub never lets an author
  approve their own pull request): `single_maintainer = true` with a non-empty
  `single_maintainer_reason` in `[branch_ruleset]` allows 0 approvals, no code owner review and no
  last push approval. `plan` and `--apply` print a WARNING, and `verify` reports
  `ruleset.branch.floor.approvals` (and `codeowners.floor` when it would fail) as NOT_CONFIGURED
  with the reason, never PASS. **A team repo must not use it**; the shipped
  `baseline.toml` does not have the key.
- **`--apply` shows the diff against the live rulesets before writing**, and refuses (exit 3,
  nothing changed) when a ruleset would get weaker (a lower approval count, a boolean protection
  turned off, a required check or rule removed, a bypass actor added) unless `--allow-weaker`, or
  when the live ruleset has a rule of a type this tool does not manage, which the `PUT` would drop,
  unless `--drop-unknown-rules`. `--yes` skips only the typed confirmation, never these refusals.
  Live parameters the tool does not manage inside a rule it does manage (for example
  `require_extra_approval_for_unattributed_changes`) are sent back unchanged. `plan --resolve`
  prints the same diff (`diff:`, `WEAKER:`, `UNKNOWN RULE:` lines).
- **Self-improvement (4.0.0)** is covered by the same floor; see "Self-improvement" below. In short:
  `harness-self-improve` deploys from the default branch only, no self-improvement secret sits at
  repo or organisation level (`secrets.self_improve`), the agent-locked paths have code owners
  (`codeowners.floor`), and repo-baseline never sets `HARNESS_SELF_IMPROVE`.
- `generate` writes to `out/`. Only `init` writes into a repo checkout (the files in the table
  under `init` below); `plan`, `verify` and `oidc` write no files there.

## Requirements

- Python 3.11 or later; 3.12 is the target. Standard library only (`tomllib`,
  `subprocess`, `argparse`, `unittest`). macOS ships 3.9 as `python3`, so the
  launcher uses `python3.12`.
- `gh` CLI, logged in. Repo admin to apply. For verify, see "Permissions" below.

## Setting up owners and reviewers: `init`

Nobody's name is hard-coded in the harness. `init` asks who owns what in this repo and writes it:

```sh
# Interactive: run from the product repo checkout
path/to/repo-baseline init --repo owner/name

# Scripted: the same answers from a file, no questions
path/to/repo-baseline init --repo owner/name --config answers.toml --yes
# ...and apply the settings straight after (still a typed confirmation unless --yes)
path/to/repo-baseline init --repo owner/name --config answers.toml --yes --apply
```

It asks for the dev lead and the security owner (a user `@login` or an org team `@org/team`), the
network owner (default: the security owner), the number of required approvals, code owner review,
approval of the most recent push, the prod deploy reviewers (on a private repo GitHub honours them
only on Enterprise), prevent self-review, tier and plan. An answers file uses the same names:

```toml
dev_lead = "@octo-org/dev-leads"
security_owner = "@octo-org/security"
required_approvals = 1
require_code_owner_review = true
require_last_push_approval = true
prod_reviewers = ["@octo-org/release-approvers"]
prevent_self_review = true
tier = "free"
plan = "team"
# test_repo = true   # a one-person test repo: allows 0 approvals, marks the values "# TEST REPO"
```

Before writing anything it checks, read only, that every user and team exists and has write
access to the repo (a review without write access does not count), and warns about a one-person
owner with code owner review on, a team with fewer than two members, and prod reviewers on a
private repo without Enterprise. It refuses 0 approvals outside a test repo and prevent
self-review with a single prod reviewer (that person could never deploy their own change).

It writes, in the product repo (`--repo-root`, default the current folder; `--settings-dir`,
default `.harness`):

| File | What |
|---|---|
| `.harness/baseline.toml` | the shipped baseline with these values (comments kept) |
| `.harness/owners.yml` | role to owner: `[Dev lead]`, `[Security owner]`, `[Network owner]`; the harness shows these in the owner column of every check. Re-running keeps every other top-level block of an existing file (for example `routes:`) as it was |
| `.github/CODEOWNERS` | one marked block for `.github/`, the build files (`Directory.Build.*`, `Directory.Packages.props`, `global.json`, `NuGet.Config` in three casings, `**/*.props`, `**/*.targets`; `**/*.csproj` commented out), the solution (`*.sln`, `*.slnx`), the security test projects (folder and `.csproj` for each `security_test_projects` pattern in `.harness/app.yml`, default `*.SecurityTests` and `*.ProductionExposureTests`; the security owner alone), `.harness/` and the agent-locked paths (4.0.0: `AGENTS.md`, `CLAUDE.md`, `**/.claude/`, `.gitattributes`, `.gitmodules`, `action.yml`, `action.yaml`; the scanner ignore files `.gitleaksignore`, `.semgrepignore`, `.trivyignore` to the security owner alone) (re-running replaces the block; other lines are kept). See `harness/README.md#trust-boundaries` |
| `.harness/rollout.yml`, `.harness/alert-routes.yml` | the role placeholders replaced, when the files exist |

In the block the security owner alone owns the files that decide what the gate accepts (`rollout.yml`,
`suppressions.yml`, `alert-routes.yml`, `owners.yml`, `baseline.toml`, `baselines/`, the
self-improvement settings `self-improve.yml`, `self-improve-ignores.yml` and `flaky-tests.yml`, and the
`anonymous_allowlist_file` that `app.yml` names, since PR-05 drops every method listed there), so their review is
required; make the security owner a team of two or more, or they cannot merge their own change to
them. `init` warns when owner lines follow the block (later lines win in CODEOWNERS).

Then it prints the plan (a dry run with read-only lookups), or applies it with `--apply`.
Review and commit the files in a pull request.

## Usage

```sh
cd harness/github/repo-baseline

# Dry run, offline. Visibility and default branch come from the config.
./repo-baseline plan --repo owner/name

# Dry run with read-only lookups: real default branch, existing ruleset ids,
# reviewer ids. Still changes nothing.
./repo-baseline plan --repo owner/name --resolve

# What would change on a different tier or plan
./repo-baseline plan --repo owner/name --tier ghas --plan enterprise

# Apply (shows the ruleset diff, then asks you to type the repo name)
./repo-baseline plan --repo owner/name --apply
# ...when the diff weakens a ruleset on purpose, or drops a rule this tool does not manage
./repo-baseline plan --repo owner/name --apply --allow-weaker --drop-unknown-rules

# Read-only drift report and harness result file
./repo-baseline verify --repo owner/name
./repo-baseline verify --repo owner/name --result-file .harness-output/results/GH-BASELINE.result

# Write out/dependabot.yml (a copy of harness/templates/dependabot/dependabot.yml) and out/CODEOWNERS
./repo-baseline generate

# Print the Entra federated-credential subjects (exact prefix read from GitHub)
./repo-baseline oidc --repo owner/name
./repo-baseline oidc --repo owner/name --environment harness-main --subject-only   # for scripts
# (exit 2 when the prefix cannot be read from GitHub; --allow-assumed prints the classic form anyway)

# Unit tests (no network)
python3.12 -m unittest discover -s tests -v
```

Use `--config path/to/other.toml` (before the subcommand) to point at another config.

Samples: [`DRY-RUN-SAMPLE.md`](DRY-RUN-SAMPLE.md) and
[`VERIFY-SAMPLE.md`](VERIFY-SAMPLE.md).

### Idempotency

Re-running `--apply` is safe and converges on the same state:

| Setting | How |
|---|---|
| Allow auto-merge, delete head branches on merge, Dependabot, private vulnerability reporting, environments, Actions settings | `PUT` or `PATCH`, which set the value whatever it was |
| Rulesets | Listed first and matched by name. Existing: read, diffed, then `PUT /rulesets/{id}`. Missing: `POST` |
| Deployment branch policies | Listed first. Only missing ones are created |
| Secret scanning, push protection, CodeQL default setup | `PATCH` with the desired state |

If a step fails, `--apply` stops. Steps before it stay applied; fix the cause and re-run.

### verify and the harness result format

`verify` makes one row per setting: `PASS`, `FAIL`, `ERROR`, `SKIPPED` or `NOT_CONFIGURED`.

- **ERROR** means "could not read it", never "fine". A 401 or 403 is ERROR. A 404 is
  FAIL only when the token is repo admin, because GitHub also answers 404 for
  settings it hides from non-admins. A missing `security_and_analysis` block (only
  shown to admins) is ERROR.
- **SKIPPED** rows are features the config says do not apply (tier or plan, below), or that
  the config turns off.
  They are listed with the reason and left out of `TOTAL`. These are
  not-applicable by design, decided in the reviewed config, so they do not stop a
  PASS; the result file's `REASON` records how many there were (`skipped=N`). They
  are not the "skip" that the harness `skip-allowlist.yml` governs.
- **NOT_CONFIGURED** rows are settings that cannot exist for this owner. Today that is
  `access.two_factor_required` on a personal-account repo: GitHub has no setting that
  makes collaborators use two-factor authentication there, and no token can read another
  user's two-factor status. The row says so and is never a pass. It is left out of `TOTAL` and
  named in the result file's `REASON` (`not_configured=N`). On an organisation repo the row
  is PASS when the organisation requires two-factor authentication and FAIL when it does not. It is
  ERROR when the token cannot read the setting, because only organisation owners see it (an owner's
  token, or the fine-grained organisation permission "Administration: read"). Turn the row
  off with `[access] require_two_factor = false`. Who has access to the repo is the nightly
  GH-ACCESS check (harness/README.md). Also NOT_CONFIGURED: `ruleset.branch.floor.approvals`
  under `single_maintainer` (above), and an environment's reviewer rows when it lists required
  reviewers but the plan cannot enforce them (a private repo without Enterprise).
- **CodeQL** (`security.code_scanning`, advanced): `.github/workflows/codeql.yml` must exist and be
  active (not disabled in the Actions UI), and `security.code_scanning_recent` needs a CodeQL
  analysis of the default branch from the last 8 days.
- **Rulesets** are compared in full: enforcement, the whole `conditions` object (include and
  exclude; a ruleset that excludes the default branch, or has any other condition, is FAIL), the
  exact bypass list, and every rule the config sends, with required checks compared by name and
  source app.
- A `403` that says the feature needs a plan upgrade ("Upgrade to GitHub Pro") is
  **FAIL**, with a hint to check `plan` in the config: the state is known and the
  baseline cannot hold.
- The result file follows the harness result-file contract (harness/lib/harnesslib/result.py). `STATUS=ERROR REASON=check_started` is
  written before the first API call and overwritten only at the end. `PASS` is
  refused unless `PASSED == TOTAL` and `TOTAL > 0`. `NEW_FINDINGS` is the FAIL count.
  `RUN_ID` and `COMMIT` come from `GITHUB_RUN_ID`, `GITHUB_RUN_ATTEMPT` and
  `GITHUB_SHA` when set.
- Exit codes: `0` pass, `1` any FAIL, `2` ERROR and no FAIL, `3` configuration error.

The nightly estate workflow runs it as the GH-BASELINE check:
`./repo-baseline verify --repo <repo> --result-file <results dir>/GH-BASELINE.result`.

## Free vs GHAS tier

`tier` in the config says what has been bought. `plan` says the GitHub plan of the
repo owner. Both can be overridden on the command line with `--tier` and `--plan`.

| Setting | tier = free (private repo) | tier = ghas | Needs |
|---|---|---|---|
| Dependabot alerts and security updates | Applied | Applied | Repo admin. Free on every plan |
| Secret scanning, push protection | **Skipped**, reason printed. Gitleaks in CI covers secrets | Applied | GitHub Secret Protection. Buying it is an org owner or billing manager task |
| CodeQL default or advanced setup | **Skipped**, reason printed. Semgrep CE in CI covers static analysis | Applied | GitHub Code Security. Org code security configurations can override repo settings (org admin) |
| Private vulnerability reporting | Not applicable on a private repo # VERIFY | Same | Public repos only |
| Ruleset `code_scanning` rule (CodeQL, security alerts high or higher, alerts at error level) | **Skipped** (verify row `ruleset.branch.code_scanning`), reason printed: a required CodeQL result would never arrive and would block every merge | Applied when `HARNESS_CODE_SECURITY` is true and `security.code_scanning` is not `off` (`branch_ruleset.require_code_scanning`, default `"auto"`) | GitHub Code Security (free on public repos) |

On a **public** repo, secret scanning, push protection, CodeQL and private
vulnerability reporting are free, so they are applied and checked on either tier.

## Org admin vs repo admin, and plan dependencies

Everything this tool writes is a repo-level API and needs **repo admin**. Some of it
can be overridden or blocked at org level:

| Setting | Repo admin can set it | Org admin involvement | Plan dependency (private repo) |
|---|---|---|---|
| Harness repo variables `HARNESS_SECRET_PROTECTION`, `HARNESS_CODE_SECURITY` (`[harness_variables]`, "auto" follows the tier, and is on for a public repo) | Yes | An org variable of the same name is overridden by the repo variable | Any |
| Allow auto-merge (`[repo] allow_auto_merge`, matches `harness/config/updates.yml`) | Yes | None | Free plan: public repos only (VERIFY) |
| Dependabot alerts, security updates | Yes | Org can enforce through a code security configuration | Any plan |
| Secret Protection, Code Security | Yes, once licensed | Purchase and licence seats: org owner or billing manager. Org security configurations can override | Paid add-ons (GHAS products) |
| Branch and tag rulesets | Yes (repo rulesets) | Org rulesets also apply on top; they need org admin and are not managed here | Pro, Team or Enterprise |
| Environments, deployment branch policies | Yes | None | Pro, Team or Enterprise |
| Environment required reviewers, prevent self-review, wait timer | Yes | None | **Enterprise only** on private repos. On Team, the tool skips them and says so |
| Allowed actions, GitHub-owned and verified | Yes, unless the org policy locks it | Org Actions policy can restrict or lock it | Any |
| Allowlist `patterns_allowed` | Yes | Org policy can override | May only take effect on private repos in an enterprise # VERIFY |
| Default `GITHUB_TOKEN` read-only, Actions cannot approve | Yes, unless the org locks it (`409`) | Org setting can force it | Any |
| Fork pull request workflows (private repos) | Yes | The org must allow fork workflows before a repo can loosen them # VERIFY | Any |
| OIDC subject template | Read only here | Org can customise the template | Any |

**Team plan, private repo: the prod required reviewer gap.** Required reviewers on a
private repo need Enterprise. On Team, prod is protected by its deployment branch
policy (default branch and release tags only), the default-branch ruleset (one
approval from someone other than the last pusher), and the deploy workflow's
green-verdict rule (deploy only a commit whose "Final verdict" is green; the verify
rows name this control in their reason). Decide whether
that is enough before assuming a human approves every prod deploy.

## The three-person trade-offs

These are explained next to each setting in `baseline.toml`. In short:

- **One approval.** Two would need both other people on every pull request; one
  person on leave would block all merges.
- **Last-push approval.** If the reviewer pushes a fix to the author's branch, the
  reviewer can no longer approve and the author cannot approve their own pull
  request, so the third developer must. With one person away, the remaining two
  must not push to each other's branches.
- **Code-owner review.** Each owner team needs at least two people, or its only
  member cannot get their own change merged.
- **Prod reviewers with prevent self-review.** List at least two people, or the
  only listed reviewer can never deploy their own change.
- **No bypass list.** Admins follow the rules too. In an emergency an admin can set a
  ruleset to `evaluate`; verify reports that as FAIL the next night (the floor row too).
- **Signed commits** are optional and off until all three have signing keys set up.
- **Release tags are two rulesets** (3.3.0), because a bypass actor covers every rule of its
  ruleset. `name` (`baseline-release-tags`) blocks update, deletion and force push of every `v*`
  tag and never has a bypass actor: nobody, an admin included, can move or delete a release tag.
  `creation_name` (`baseline-release-tag-creation`) holds only the creation rule. Creation is
  restricted by default (3.3.1): `restrict_creation = true` with `admin_bypass = true` makes the
  Repository admin role the creation ruleset's only bypass actor: only a repo admin can create a
  release tag, and no workflow can push one (the harness repo itself runs this way). A repo whose
  release automation pushes tags with a token sets both to false (`admin_bypass` follows
  `restrict_creation` when it is not set). `--apply` creates the creation
  ruleset first. The default-branch ruleset never gets a bypass actor.

## OIDC and Entra federated credentials

With GitHub's default subject template, a job that names an environment gets
`sub = <prefix>:environment:<env>`. The prefix is `repo:<owner>/<repo>` (classic) or, when GitHub
uses immutable subjects (`use_immutable_subject`), `repo:<owner>@<owner id>/<repo>@<repo id>`, for
example `repo:owner@123/name@456:environment:prod`. `oidc` reads the prefix from
`GET /repos/{owner}/{repo}/actions/oidc/customization/sub` (`sub_claim_prefix`) and falls back to
the classic form, with a warning, only when it cannot read it (or with `--offline`). Create one federated credential per environment
(issuer `https://token.actions.githubusercontent.com`, audience
`api://AzureADTokenExchange`), each on its own identity with the smallest role. The
`plan` and `oidc` commands print the exact subjects and an `az` command for each.

Implications:

- Every deploy job must set `environment:`. Without it the subject is
  `repo:...:ref:refs/heads/main` or `repo:...:pull_request` and Azure refuses it.
- The subject names the environment, not the branch. The environment's deployment
  branch policy is what keeps feature branches away from the prod identity, so it
  must stay in place; verify checks it.
- Renaming the repo, the owner or an environment breaks the login until the
  federated credential is updated.
- A customised subject template (org or repo) changes the subjects. verify checks the
  repo template (`oidc.subject_template`). # VERIFY org-level template handling

## Azure DevOps to GitHub mapping

| Azure DevOps | GitHub | Where in this tool |
|---|---|---|
| Branch policies on `main` (minimum reviewers, reset votes on push, build validation, comment resolution, limit merge types) | Default-branch **ruleset**: pull request rule (approvals, dismiss stale reviews, last-push approval, conversation resolution, merge methods), required status checks, linear history | `[branch_ruleset]` |
| Branch security (deny force push, deny delete) | Ruleset rules `non_fast_forward` and `deletion` | `[branch_ruleset]` |
| Automatically included reviewers by path | `CODEOWNERS` plus `require_code_owner_review` | `[codeowners]`, `out/CODEOWNERS` |
| Tag permissions / locked release tags | Tag **ruleset** on `refs/tags/v*` | `[tag_ruleset]` |
| Service connections (service principal with secret, or workload identity federation) | **OIDC federated credentials** in Entra, one per GitHub environment, used by `azure/login`. No client secret stored in GitHub | `[oidc]`, printed subjects |
| Environments with approvals and checks | GitHub **environments** with required reviewers (Enterprise on private repos), prevent self-review and deployment branch policies | `[environments.*]` |
| Variable groups (plain) | Environment or repository **variables** | Not managed here |
| Variable groups (secret, or linked to Key Vault) | **Key Vault**, read at deploy time through the OIDC identity. Environment secrets only for values that cannot live in Key Vault | Not managed here; keep secrets out of GitHub where possible |
| Pipeline permissions, "limit job authorisation scope" | Default `GITHUB_TOKEN` read-only, `permissions:` per job, Actions cannot approve pull requests | `[actions]` |
| Marketplace extension allowlist | Allowed actions: GitHub-owned, verified creators, plus an allowlist | `[actions]` |
| Dependency scanning / Advanced Security for Azure DevOps | Dependabot alerts and security updates; GHAS Secret Protection and Code Security | `[security]`, `tier` |

## Files

| Path | What |
|---|---|
| `baseline.toml` | Desired state, with the trade-offs in comments |
| `repo-baseline` | Launcher (`python3.12`) |
| `repobaseline/config.py` | Load, defaults, validation, placeholder check |
| `repobaseline/payloads.py` | Pure config-to-payload functions and plan/tier capabilities |
| `repobaseline/planner.py` | Ordered API steps, dry-run and OIDC rendering |
| `repobaseline/verify.py` | Read-only drift check, summary, result file |
| `repobaseline/gh.py` | `gh api` wrapper; read-only unless built for `--apply` |
| `repobaseline/generate.py` | `dependabot.yml` and `CODEOWNERS` templates |
| `tests/` | Unit tests, no network |
| `out/` | Generated templates and the default result file |

## Why Python and not Bash

The core of the tool is turning config into JSON payloads and comparing JSON
responses with the desired state. In Python those are plain functions that the unit
tests call directly with no network. In Bash they would be `jq` filters that are
harder to test and to read. Python 3.12's standard library also reads TOML, so the
config keeps its comments without a third-party YAML parser.

The original design assumes harness glue is PowerShell 7 and adds no Python
toolchain. This tool is the exception the build brief allowed. It needs only the
Python 3.12 that GitHub-hosted Ubuntu runners already provide # VERIFY, and it plugs
into the harness only through the result file. Porting to PowerShell later means
porting `payloads.py` and `verify.py`; the tests describe the behaviour to keep.

## Items marked VERIFY

From `grep -rn "# VERIFY"` across the tool, plus the README:

1. Private vulnerability reporting is public-repo only (`baseline.toml`, `payloads.py`).
2. Standalone Secret Protection is switched on by `secret_scanning`, and standalone
   Code Security by `code_security`, in `security_and_analysis`; the old
   `advanced_security` key is not sent (`payloads.py`).
3. `allowed_merge_methods` (pull request rule) and `do_not_enforce_on_create`
   (status checks rule) are accepted and returned (`payloads.py`, `verify.py`).
4. `patterns_allowed` only takes effect on private repos in an enterprise
   (`baseline.toml`, `payloads.py`).
5. Fork pull request settings on an **org-owned** private repo: whether the org must
   allow fork workflows first (`planner.py`). Confirmed readable on a user-owned
   private repo.
6. A `403` from code scanning default setup, as admin, means Code Security is off
   (`verify.py`).
7. A GitHub App installation token (if the team moves `BASELINE_TOKEN` to an App, SETUP-GUIDE
   1.2) reports `permissions.admin`. If it does
   not, disabled settings show ERROR instead of FAIL and drift goes amber, not red
   (`verify.py` `classify()`). Test with the real App token before relying on the nightly run.
8. Org-level OIDC subject template handling; verify reads only the repo template
   (`planner.py`, README).
9. The ASP.NET Zero solution folder for Dependabot (the nuget entry's `directory` in
   `.github/dependabot.yml` and `directories` in `.harness/updates.yml`, likely `aspnet-core/`).
10. The GitHub App permission names that match the fine-grained token permissions below.
11. Python 3.12 on the runner image used by `repo-nightly` (README).

Confirmed during the build and no longer marked: `sha_pinning_required` is returned
by `GET actions/permissions`; the Actions, environments and repo endpoints and
fields match GitHub's REST docs as read on 14 December 2026; required reviewers and
wait timers on private repos need Enterprise.

## Labels

Every label `.github/dependabot.yml` puts on its pull requests must exist, or Dependabot reports
"The following labels could not be found". The required set is every label used in
`.github/dependabot.yml` (read from the repo checkout) plus `[labels]` in `baseline.toml`, which
sets colours and descriptions. `plan` lists the missing ones, `--apply` creates only those
(idempotent), and `verify` reports FAIL for each missing label.

From 3.2.0 the shipped `[labels]` also lists the labels the harness itself sets:
`security-update` and `routine-update` (added to every grouped Dependabot pull request by the
`labels` job in `dependabot-auto-merge.yml`), `harness-release`, `harness: warnings`,
`harness-finding`, `severity:critical`, `severity:high` and `kev`. A repo installed with 3.1.x adds
these lines to its `.harness/baseline.toml` `[labels]` and runs `plan --apply` once.

## Self-improvement (4.0.0)

Self-improvement is off by default. repo-baseline prepares a repo for it and checks that switching it
on cannot expose anything; it never switches it on. Every name comes from
`harness/lib/harnesslib/selfimprove/names.py` (loaded by path; nothing is copied).

| What | plan / `--apply` | verify |
|---|---|---|
| Labels (`harness-si`, `si:<category>`, `harness-waiting`, `harness-go-ahead`, `harness-working`, `harness-needs-human`, `harness-raise:attempts`, `harness-raise:budget`, `harness-improve`, `si-reject:<reason>`, `si-rollback`, `si:snooze`, `si:wontfix`) | creates the missing ones with the contract's colour and description (`[labels] self_improve = true`, the default) | `labels.<name>` FAIL when missing (more than 100 labels are paged) |
| Environment `harness-self-improve` | in the shipped `baseline.toml`: default branch only, no reviewers. A config that lets it deploy from anything else is refused (floor) | `env.harness-self-improve.floor` whatever the config lists: default branch only; missing is FAIL while `HARNESS_SELF_IMPROVE` is on (the first job naming it would create it open to every branch) |
| `HARNESS_SELF_IMPROVE` (master switch) | never written; a NOTE says so. `setup.sh self-improve on\|off` owns it, and a config that names it is refused | `variables.HARNESS_SELF_IMPROVE` shows on or off, never a failure |
| Other variables (`HARNESS_AGENT_LOGINS`, `HARNESS_FULL_DRAFT_AUTHORS`, `HARNESS_SI_APP_ID`, `HARNESS_SI_AZURE_*`, `HARNESS_SI_FOUNDRY_RESOURCE`, `HARNESS_SI_ANTHROPIC_*`, `HARNESS_SI_CLAUDE_OAUTH_TOKEN_CREATED`) | `[harness_variables] self_improve = { NAME = "value" }` sets the non-empty ones; `""` = not managed here. A secret name or a value that looks like a credential is refused | `variables.<name>` for each managed one |
| Secrets (`HARNESS_SI_COPILOT_TOKEN`, `HARNESS_SI_AGENT_TOKEN`, `HARNESS_SI_ANTHROPIC_API_KEY`, `HARNESS_SI_APP_PRIVATE_KEY`, `HARNESS_SI_CLAUDE_OAUTH_TOKEN`) | never: the owner adds them to environment `harness-self-improve` | `secrets.self_improve`: FAIL when any `HARNESS_SI_*` secret is a repo secret or an organisation secret visible to the repo (a workflow on a pull request branch could read it). Names only. Unreadable: ERROR while self-improvement is on, NOT_CONFIGURED while off |
| Agent-locked paths | `generate` and `init` own them in CODEOWNERS | `codeowners.floor` probes each (`selfimprove.AGENT_LOCKED_PROBES`), nested `AGENTS.md`, `CLAUDE.md` and `.claude/` included |

Any environment can also deploy from more branches with `deploy_branch_patterns` (names or GitHub
globs, on top of the default branch), for example `harness-release` from the `HARNESS_GATE_BRANCHES`
branches so a beta can be released from them. Never on `harness-main` or `harness-self-improve`.

## Token permissions

`verify` reads settings only. With a fine-grained token (the nightly's `BASELINE_TOKEN`) give it
these repository permissions, all **Read**: Administration, Metadata (the collaborators with write
access, for the single-maintainer check), Variables, Environments, Actions, Issues, Contents (the
CODEOWNERS file and `codeowners/errors`, `codeowners.floor`), Code scanning alerts, Secret
scanning alerts, Dependabot alerts (and Webhooks for the nightly GH-ACCESS check, which uses the
same token and also reads the nightly's own run history through Actions). This is the list in
`harnesslib.tokens.READER_PERMISSIONS`. 4.0.0 adds Secrets (read, names only) for
`secrets.self_improve`. On an organisation repo the
`access.two_factor_required` row also needs an organisation owner's token or the organisation
permission Administration: read; without it the row is ERROR.

A 401 or 403 caused by the token ("Resource not accessible by personal access token") is ERROR,
never FAIL, and the row names the permission the endpoint needs (`verify.PERMISSIONS`). FAIL comes
only from an answer that says the feature is off: a 404 as admin, a plan that lacks the feature
("upgrade to GitHub ..."), or the code scanning API saying code scanning is not enabled. # VERIFY
the Environments, Actions and Issues entries against GitHub's per-endpoint permission tables.
