# Decisions in 3.4.0

Every decision the 3.4.0 release was built on, with the owner's answer, and the facts proven on a
throwaway resource group before the design depended on them. Read this before you change how the
Azure setup is split, how the scheduled jobs are split, or who owns which part. Setting it up step
by step: [SETUP-GUIDE.md](SETUP-GUIDE.md) part 2. Day to day: [harness README](../README.md).

3.4.0 is a setup and structure release. Its goal, in the owner's words: the first install and a
harness upgrade are easy, and things are split properly. 3.3.1 was never released: its changes ship
in 3.4.0. There is no migration from 3.3.x: 3.4.0 is installed fresh (a new resource group for the
Azure part), and a product repo moves from 3.3.0 straight to 3.4.0 (CHANGELOG "Upgrading").

## 1. Rules that apply to everything

**The placement rule.** What runs in GitHub Actions and works through pull requests or tracked
findings is the harness: it is upgraded with each release. What runs as an Azure log alert on Azure
or Entra activity is the team-owned part ("Azure and Entra", `estate` in tags and commands): it is
installed once from a starter kit and then belongs to the team. One stated exception: W-4
(monitoring changed) is an Azure log alert but stays harness-owned, because it guards the harness's
own alerting.

**No backward compatibility before the hand-over** (owner, 21 Dec). Nothing is deployed anywhere
yet except one test install. There are no shims, no legacy names, no "keep the old name so callers
do not change" and no migration code for old layouts: the `migrate` step was dropped, and the test install was
replaced by a fresh 3.4.0 install in a new resource group. Every name is chosen on its merits. Where the plan chose a low-churn design only to stay
compatible, the clean design was built instead.

**Three parts.**

| Part | Steps | Who owns it | Touched by `upgrade` |
| --- | --- | --- | --- |
| core | `core`, `notify`, optional `core-reader` | the harness | only when the release raised that step's revision |
| github | `github-alerts`, `github-dashboards` | the harness | always |
| estate ("Azure and Entra") | `estate-logs`, `estate-alerts`, `estate-dashboard`, optional `estate-vpn` | the team, after install | never |

Each resource carries the tag `harness-part` (`core`, `github`, `estate`) and `managed-by`
(`harness-setup` for core and github, `team` for estate).

## 2. The owner's answers (D1 to D24)

| # | Question | Decision in 3.4.0 |
| --- | --- | --- |
| D1 | A dashboard for the Azure and Entra part | **Yes**, a fourth dashboard, "Azure and Entra" (`<DASHBOARD_NAME>-azure-entra`, step `estate-dashboard`). And no generic dashboard names any more: every dashboard is named by what it shows, both its Azure resource and its title: "Action needed" (`-action-needed`), "Harness health" (`-health`), "Pull requests and Actions" (`-prs-actions`), "Azure and Entra" (`-azure-entra`). Titles have no "Security harness:" prefix; the Grafana tag `security-harness` groups them. `DASHBOARD_NAME` is now 2 to 16 characters. The Identity row of Action needed moved to Azure and Entra; Action needed keeps a link and an "Azure alerts still new" tile |
| D2 | Run order of a first install | `all` runs core, notify, estate-logs, github-alerts, github-dashboards, estate-alerts, estate-dashboard (W-4 needs the Activity Log that estate-logs exports). Ownership is by name, not by number |
| D3 | Where the paging-health alerts live | Step `notify` (core part): page-not-acknowledged, teams-run-failed and escalation-run-failed watch the paging path itself and survive `teardown github` |
| D4 | Teardown | Three targets, `teardown github`, `teardown harness`, `teardown all`. A bare `teardown` names the three targets and deletes nothing. `harness` keeps the workspace and the action groups while team rules use them. Every teardown needs the resource group name typed |
| D5 | Installs from before 3.2.0 | Dropped: no `LEGACY_RULES`, no `ruleNameStyle`, no `--adopt`, no old export names. Every rule is `alert-<stem>-<suffix>` |
| D6 | Folders | **Replaced by D8**: the folders were renamed now, as pure moves, not later |
| D7 | The real fix for the W-4b and W-4c false alarm in a quiet tenant | A nightly check in the Azure estate job, **EST-08** (both log exports exist, send to the workspace, and rows arrived within 7 days for Entra and 3 days for the Activity Log), plus a free Activity Log alert, the new **W-4c** `alert-<stem>-w4c-activity-export-changed`, that pages within minutes when the subscription export is changed or deleted. The two 48-hour rules (W-4b, the old W-4c) left the starter kit; `setup.sh estate-alerts --rule w4b-entra-audit-log-silent,w4c-activity-log-silent` still deploys them for a team without the estate jobs. No heartbeat, no Logic App |
| D8 | Where the team's own rules live, and folder names | **Yes**: same resource group, same action groups (referenced by name). The team's templates live in `team-azure-alerts/` at the repo root, a folder the harness never reads, starting from `harness/azure/estate/team-rule.example.bicep`. And every folder is named by what it holds and by owner part: `harness/azure/core/`, `notify/`, `github/`, `estate/`, `dashboards/`, `lib/`, `steps/`. `results/`, `alerts/` and `grafana/` are gone, and no Bicep file is called `main.bicep` |
| D9 | A harness rule or dashboard edited in the portal | **Refused** until `--overwrite-drift`. Visual: the plan prints a table of what changed, field by field, and writes a local HTML report `drift-report-<stem>-<step>.html` next to `setup.env` (no script, no network). Harness health shows "Harness resources: last change" (who changed each harness resource last, from Azure Resource Graph). A resource deleted outside setup is listed and created again, not refused. A deployed step whose drift record is missing (a failed write, or deployed before records existed) is refused the same way until `--overwrite-drift`; on `all` or `upgrade` the flag covers every step of the run |
| D10 | How VPN users sign in, and whether the tenant has Entra ID P1 | **Unknown to the owner.** The VPN log source is a setting, `VPN_LOG_SOURCE`: `none` (the default), `entra-signin` (SigninLogs; needs Entra SAML and P1 or P2), `fortigate-syslog` (a Linux forwarder, table `Syslog`), `fortigate-cef` (table `CommonSecurityLog`, only when Microsoft Sentinel is on the workspace). Running `setup.sh estate-vpn` again switches cleanly. The guide, the skill and `harness/azure/estate/VPN.md` explain how to find out |
| D11 | Does the team run a FortiGate, and which FortiOS version | **Yes, a FortiGate; version unknown.** `FORTIOS_VERSION` is an optional setting ("FortiGate web interface, Dashboard > Status, System Information, Firmware", or `get system status` on the CLI). Until it is set the advisory watch matches every FortiOS advisory. FortiGate is back in the harness repo's stack manifest as an estate component (`managed_by: team`) |
| D12 | How an upgrade knows that core or notify changed | By a **step revision**, an integer per step in `setup-questions.json`; `lib/questions.py --update-revisions` raises it when the step's template hash changes, and a unit test fails when it is stale. Each deployment records it (output `stepRevision`); `upgrade` redeploys core or notify only when the shipped revision is higher, and says so in the plan |
| D13 | Does `setup-questions.json` drive `setup.sh` | **Yes, at run time**: one list of steps, keys, questions, patterns and rule lists, read by `setup.sh`, the local guide and the skill |
| D14 | The test install at the 3.4.0 change | Not migrated: 3.4.0 was installed fresh into a new resource group (the starter kit there has the new W-4c alert and no 48-hour W-4b or W-4c rule); the 3.3 test group is deleted once the fresh install passes its live check |
| D15 | Does the Claude skill apply a step itself | **Yes, after a yes in chat for that step.** Plus what makes setup easy: a preflight (`setup.sh doctor`: tools, sign-in, subscription, providers, rights), resumable progress (`status` and a progress file the local guide shows live), a plain explanation of each step before it runs, a final summary with the dashboard links, and an access check that names the temporary rights to remove. The skill never signs in, never handles a secret, never tears down without the typed group name, never removes a role and adds no permission rules |
| D16 | The word for the team-owned part | `estate` in tags and commands; "Azure and Entra" in every text a person reads |
| D17 | Part B (the jobs split) in 3.4.0 | Same release, on its own branch, merged after Part A |
| D18 | Workflow file names for the per-repo jobs | **Reversed by the owner** (21 Dec): name workflows by what they do. `nightly-estate.yml` is now `repo-nightly.yml` (key `repo-nightly`), `advisory-watch.yml` is `repo-watch.yml` (key `repo-watch`), next to `estate-github.yml`, `estate-azure.yml` and `estate-watch.yml`. Product repos rename their two caller files. The check id `advisory-watch` is unchanged |
| D19 | "Repo token only" for the repo nightly | Not possible today: GH-BASELINE, GH-ACCESS, EST-07 secret scanning and HX-VERSIONS need the per-repo reader token, which stays |
| D20 | One Azure login | Two identities. `id-<stem>-github` stays write-only on the results DCR, in every repo. A new read-only `id-<stem>-estate-reader` (step `core-reader`) exists only for the Azure estate job in the harness repo, in environment `harness-estate`, default branch only |
| D21 | EST-05 deployed runtime | Runs in `estate-azure.yml` with `ESTATE_DEPLOYMENTS_TOKEN` (Deployments: read on the repos in `.harness/estate.yml` `repos:`); each app names its product repo (`apps[].repo`) |
| D22 | The GitHub estate job | Built: HX-RELEASE, EST-01-ESTATE, EST-09 manifest coverage, AW-HEARTBEAT-ESTATE and GH-ORG. GH-ORG reports NOT_CONFIGURED on a personal account and is unproven until an organisation-owned test repo exists |
| D23 | `azure-functions` in the manifest | Estate, unless a repo ships its own Functions app, which then lists it with `scope: repo` |
| D24 | Product repos with no Azure login at all | Not in 3.4.0. It needs a central collector in the harness repo that reads each product repo's run archives and sends the rows with one login. Decide after 3.4.0 with real timings (TODO) |

## 3. Facts proven before the design depended on them (group V)

Proven on a throwaway resource group, or read from the test install's history, on 21 Dec. These
are binding for the code.

| Question | Result | What 3.4.0 does |
| --- | --- | --- |
| Does a tag write through the Tags API page W-4? | **Yes.** It also logs the resource's own `<type>/write`, which W-4 watches | Harness tags are set **inside the Bicep deployments**, never by `az tag update`. `migrate` redeploys with the tags. W-4 ignores `Microsoft.Resources/tags/write` (`| where tostring(parse_json(Authorization).action) !~ "Microsoft.Resources/tags/write"`). The drift baseline is a deployment record (`harness-<step>-drift`), not a tag |
| Does a setup run page? | **Yes**: any run that writes resources W-4 lists (action groups, scheduled query rules, data collection rules, tables, Logic Apps, diagnostic settings, federated credentials) pages the owner once | The plan, the guide and the skill say so before every such step and list which writes page. A documented maintenance window is an open owner decision, not built |
| Do e-mail receivers need a confirmation? | **Yes**: a new e-mail receiver on an action group must enter Azure's one-time code within 30 minutes, or that address gets no alerts | The notify plan lists the new receivers and says so; the guide, the skill and TO-CONFIGURE repeat it |
| Can an Activity Log alert watch exactly the subscription export? | **Yes**: location global, scope the subscription, category Administrative, operationName `Microsoft.Insights/diagnosticSettings/write` or `/delete`, resourceId the named export | The new W-4c, created by `estate-alerts` (needs read on the subscription) |
| Which role reads the Entra diagnostic settings? | A Global Administrator can; for a managed identity **Reader at `/providers/Microsoft.aadiam`** (or a custom role with `microsoft.aadiam/diagnosticSettings/read`), granted once after elevating access. That it works for a service principal is still to be proven live | `core-reader` prints the command for the Global Administrator and never assigns it under `--yes`. Until then EST-08 reports its Entra half as NOT_CONFIGURED with the fix, never FAIL |
| Does `CommonSecurityLog` exist without Microsoft Sentinel? | **No** | The FortiGate forwarder writes to `Syslog` by default; `fortigate-cef` (CommonSecurityLog) is refused unless Sentinel is on the workspace |
| Can Owner on the resource group alone run core, notify, github-alerts, github-dashboards? | Only after two code changes, now made: `Microsoft.Dashboard` is registered only when it is not yet, and github-alerts takes its W-4 decision from `ACTIVITY_LOG_IN_WORKSPACE` (recorded by estate-logs) instead of reading the subscription's diagnostic settings. The group must exist and escalation must be off | As described. Not proven with a group-only account |
| Does an unchanged action group redeploy send "you were added"? | Unknown (not testable without paging the owner) | Still open: 3.4.0 was installed fresh, so no unchanged action group was redeployed |

## 4. Defaults chosen by the builders

No owner decision was needed for these. Say so if you disagree.

- **Core.** A wrong GitHub environment or a repo variable holding another value is a REFUSED line in
  the core plan, so nothing at all is created. The role on the DCR stays an `az role assignment
  create` (a Bicep role assignment fails on an existing assignment). The escalation is deployed in one
  pass (core runs before notify); with `ESCALATION='yes'` it is never deployed off.
  `harness-monitoring` is gone: every template finds the action groups by name.
- **Notify.** With `USE_TEAMS='yes'` and no `TEAMS_WEBHOOK_URL`, a dry run notes it and a real run is
  refused. `FREQUENCY_MINUTES` also sets page-not-acknowledged's frequency (default 15).
- **add-repo** reruns github-alerts in the same run (so the missed-run rules list the new repo) and
  never redeploys core or notify.
- **GitHub part.** `--rule` on github-alerts is refused (the harness rules deploy together). An
  upgrade with no recorded `stepRevision` redeploys that step. The old `-action` and `-activity`
  dashboards are named by the plan and removed by `teardown github` (by exact name); no delete runs
  outside teardown and that override.
- **Azure and Entra part.** `estate-alerts` or `estate-dashboard` run by name once installed is
  refused: use `--rule NAME` or `--replace`. Inside `all`, an installed kit or dashboard is kept and
  skipped. W-4c watches the setting that sends the Activity Log to the workspace, even when it is
  another team's (read only); it is not created when none sends there. W-4c is not a stale rule (it
  does not read the workspace).
- **VPN kit.** The same nine rules are always deployed and only switched on or off, so a source
  change never leaves an old rule behind. V-3b and V-6b page, the rest e-mail; V-4 (out of hours)
  and V-5 (unmanaged device, Entra only) are off by default. V-0 (source silent) waits 2 hours for
  the forwarder (its 5-minute statistics event is the heartbeat) and 48 hours for Entra.
  `VPN_ALLOWED_COUNTRIES` takes country names, as Azure's IP lookup writes them.
- **Read-only identity.** Every role is read only, the storage role at container scope. EST-05 uses
  a GitHub token, not an Azure role. Monitoring Reader on the subscription is broad (`*/read`); a
  tighter custom role is a TODO.
- **Live tests.** `azure.sh` fails a missing Azure and Entra part only with `--expect-estate`, so a
  team's own choices never fail it.
- **Dashboards.** Harness health lists the harness's own Azure alerts (W-4, missed runs, paging
  health); Azure and Entra lists the estate rules; the Action needed tile counts them all. Azure
  Resource Graph returns who last changed a resource (systemData) for scheduled query rules,
  dashboards and the DCR, but **not** for action groups, metric alerts, Logic Apps, the identity or
  the workspace: those rows show blank "Changed by" and "Changed at" on Harness health.

## 5. The jobs split (Part B)

- Five scheduled workflows: `repo-nightly` and `repo-watch` in every repo; `estate-github`,
  `estate-azure` and `estate-watch` in the harness repo only (no `workflow_call`, so a product repo
  cannot call them). The repo nightly runs no check that needs an Azure read.
- **Estate KEV matches page from the harness repo.** Before the fix the harness repo turned every
  page into a Teams post, so after the split an exploited FortiGate or Entra advisory would have
  paged nobody. Now the harness repo's estate workflows (`estate-watch`, `EST-01-ESTATE`) page; its
  repo workflows still do not. `alert-routes.yml` allows `estate-watch` and `EST-01-ESTATE` to page.
- An estate advisory is alerted once, in the harness repo, not in every product repo. A product
  repo's open estate items are sent once as Resolved; the estate watch opens them again under its
  own check id. The first estate-watch run pages once per KEV match on an estate component (with
  the FortiOS version unknown: every FortiOS KEV entry).
- A product repo's `estate.yml` with `fortigate_diff` or `deployed_runtime` enabled is a
  configuration error naming the harness repo's `.harness/estate.yml`.
- Why the estate jobs stay in GitHub Actions and not in Azure Functions: one codebase and one
  upgrade path, approvals stay files in git, the tests and drills run Actions jobs, and each side
  keeps watching the other. A Function is the answer only for a source a GitHub-hosted runner cannot
  reach (for example FortiGate backups in a storage account closed to public networks).

## 6. FortiGate onboarding

The guide and the skill ask "Do you run a FortiGate?" once (`USES_FORTIGATE`, default no). A yes
wires three places, each on its side of the placement rule:

| What | Side | Where the answer goes |
| --- | --- | --- |
| FortiOS advisories | harness (estate watch) | harness repo `.harness/stack-manifest.yml`, component `fortigate-vpn`: `version` (`FORTIOS_VERSION`, empty is `unknown`), owner (`FORTIGATE_OWNER`) |
| EST-04 configuration diff | harness (Azure estate job), configured by the team | harness repo `.harness/estate.yml` `fortigate_diff`: `storage_account`, `container` (default `fortigate-backups`), `prefix`; `enabled` is true only with a storage account. The read-only identity gets Storage Blob Data Reader on that container |
| VPN sign-in alerts | Azure, team-owned | `setup.sh estate-vpn` with `VPN_LOG_SOURCE` |

The first two are files changed by pull request: the guide prints the lines, and the skill opens
the pull request only after a yes. `setup.sh` reads only `setup.env`.

## 6b. Paging levels (owner, 21 Dec)

- Three levels per alert, set in `harness/config/alert-routes.yml` (README "Paging levels"): call
  (voice, SMS, e-mail; W-1, W-2, W-4c, V-6b), text (SMS, e-mail; W-3, W-4, W-5, W-6, V-3b), notify
  (everything not on the wake-up list). The team changes a level by a reviewed pull request.
- Recipients per level, simplest form: `CALL_VOICE`, `CALL_SMS`, `TEXT_SMS`, each optional and
  defaulting to `PAGE_VOICE` / `PAGE_SMS`, so a small team answers once. Backup numbers unchanged.
- Builder defaults: the overdue KEV rule follows W-6's level; `teams-run-failed` stays on the call
  group (paging-path health, not an alert-routes item); GitHub-side pages have W-6's level (they reach
  a phone only through the W-6 rule); no text SMS number means no text group and text pages as call;
  the text group carries the escalation Logic App, so escalation covers call and text.

- Only an item some Azure rule follows can be on the wake-up list, and every default wake-up item must be
  listed (wake-up or not): `paging_levels.py --check` refuses a typo or a removed item instead of letting
  its rule quietly notify (3.4.0 review). The W-5 web tests take a new level with `setup.sh estate-alerts
  --rule web-tests`.

## 6c. The gate, the pre-commit hook and the guide (owner, 21 Dec)

- **Gate branches.** The light gate (draft-mode checks, secrets included) runs on every pull request into
  any branch. `HARNESS_GATE_BRANCHES` (repo variable, comma-separated globs, default `main`; the default
  branch is always included) chooses where the full gate runs. A full run into a listed branch other than
  the default branch reports "Branch verdict", never "Final verdict": it is never the required check
  (GH-GATEPROOF passes over it; the dashboards show it as OTHER BASE, mode `branch`). Doctor and status
  show the setting and secret scanning push protection.
- **CodeQL** still runs on pull requests into the default branch only. The first gate-branches decision
  named CodeQL too; the revision named the gate only. Adding the gate branches to CodeQL is a TODO row.
- **Pre-commit hook.** `install-hooks.sh` is part of repo onboarding. It blocks only a staged secret: without Gitleaks it
  warns and passes, and `--no-verify` still works. Doctor reports it, informational only.
- **One Setup and usage guide** (HTML and the Claude skill), from single sources (`SETUP-GUIDE.md`,
  `setup-questions.json`, `journey.json`, `USING.md`). Kept current by tests: the built page must equal `build.py`'s
  output, and every step, setting, workflow, check with a response card and gate mode must appear in it.
  CLAUDE.md and the pull request template require the update in the same pull request; release suite T7
  runs both tests.

## 7. Open for the owner

- A maintenance-window option for setup runs that page W-4 (documented, not built).
- D24 (central collector), and dropping GH-ACCESS's `app` category once GH-ORG has run live.
- Whether to rename the repo watch's check id `advisory-watch` to `repo-watch`.
