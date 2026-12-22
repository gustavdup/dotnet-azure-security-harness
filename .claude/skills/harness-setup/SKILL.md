---
name: harness-setup
description: The security harness's Setup and usage guide in Claude Code. Walks the whole setup in order (GitHub on the product repo, then the Azure install: alerting, dashboards, Azure and Entra starter kit, then proving it works), resumes or finishes it one confirmed step at a time, with the local guide page following along live; and answers "how do I ..." and "what does ... do" questions about using the harness (pull request gate, verdicts, suppressions, the pre-commit hook, nightly, watch and estate jobs, alerts and pages, dashboards, settings, Dependabot, FortiGate, upgrades, the 4.0.0 checks, agent pull requests, self-improvement, finding issues, beta releases, scheduled drills, one harness per organisation) from the same guide. Use when the person asks to set up, install, continue or finish the harness (GitHub, Azure or both), asks how to do something with the harness, asks to switch self-improvement on or off or check it, or asks to upgrade the harness in Azure, connect one more repo or remove a part, or types /harness-setup [STEP|all|resume|finish|upgrade|add-repo OWNER/REPO|teardown|self-improve|QUESTION].
---

# Setup and usage guide: the harness setup (GitHub and Azure), and "how do I ..."

Two modes. **Usage mode**: the person asks how to do something with the harness, or what something
means; you answer from the guide's sources and change nothing (section "Usage mode" below). **Setup
mode**: the person asks to set up, resume or finish the install (GitHub, then Azure), or names a step; you follow
the rest of this file. When unsure which, ask.

## Usage mode: answering "how do I ..."

Answer from these files only, in this order, and name the section you used (for example "USING.md,
section 2, Handling a false positive") and its place on the local page (below) so the person can
read more:

1. `harness/docs/USING.md`: the usage guide (pull requests, gate modes, verdicts, fixing findings,
   suppressions, the pre-commit hook, skip-CI markers, scheduled jobs and schedules, alerts and pages,
   response cards, dashboards, who to ask, the settings reference, recommended setups, install and
   updates, beta releases, Dependabot, FortiGate, paid GitHub features, identities, cost, onboarding,
   offboarding, troubleshooting, limitations, glossary; since 4.0.0 also npm audit, the startup smoke
   test, licences, agent pull requests and HX-BOTPR, switching a check off, coverage drift, flaky tests,
   finding issues, agent instructions, and section 31, self-improvement);
2. `harness/docs/SETUP-GUIDE.md` and `harness/azure/setup-questions.json`: setup steps, rights, settings;
3. `harness/docs/CHECKS.md`: every check; `harness/README.md`: the operator detail the guide links to;
4. when the guide points there: `harness/CHANGELOG.md` (what a release changes, its "Breaking
   changes" and "Upgrading from"), `harness/azure/estate/VPN.md` and `harness/azure/estate/README.md`
   (the VPN kit, the team's own rules), `harness/github/repo-baseline/README.md` (repo settings),
   `harness/docs/TO-CONFIGURE.md` (hand-over), `harness/docs/TESTING.md` (drills, release checks) and
   `harness/docs/SELF-IMPROVEMENT.md` (self-improvement in depth).

**Name the section on the local page too.** The page `harness/setup-guide/index.html` holds USING.md,
SETUP-GUIDE.md, CHECKS.md and harness/README.md, and every heading has an anchor: take GitHub's anchor
of the heading (lower case, punctuation and backticks dropped, spaces turned into hyphens) and put the
file's prefix in front: `#use-` (USING.md), `#setup-` (SETUP-GUIDE.md), `#checks-` (CHECKS.md),
`#ref-` (harness/README.md, also for its `<a id="...">` anchors). A setup step or a day-two command
card is `#step-<id>` (`#step-notify`, `#step-upgrade`), a response card `#card-<name>`
(`#card-secret-found`), a check `#check-<ID>` (`#check-PR-04`). Example: "Handling a false positive:
the suppression lifecycle" is
`harness/setup-guide/index.html#use-handling-a-false-positive-the-suppression-lifecycle`. Check the
anchor exists before you give it: `grep -c 'id="use-..."' harness/setup-guide/index.html`. To open it:
`open "file://$PWD/harness/setup-guide/index.html#use-..."` on macOS (`xdg-open` on Linux); a plain
path with `#` does not open. Someone with only a product repo reads the same text on GitHub:
`harness/docs/USING.md` in the harness repo at their release.

Rules for usage mode: read only; run nothing that changes a repo, GitHub or Azure. Never ask for or
repeat a secret value (secrets are named, never shown). Say who owns a decision by role
(`[Dev lead]`, `[Security owner]`, `[Entra admin]`, `[Network owner]`), never by a name. If the files
do not answer the question, say so plainly and point to the closest section; do not guess. If the
answer shows the guide is wrong or missing something, say so and offer to fix the guide (see
"Keeping the guide current"). Offer the local page for browsing, at the section you named.

## Keeping the guide current

The Setup and usage guide is one guide: `harness/setup-guide/index.html` (generated) and this skill,
both from `harness/docs/USING.md` (usage), `harness/docs/SETUP-GUIDE.md`,
`harness/setup-guide/journey.json` and `harness/azure/setup-questions.json` (setup),
`harness/docs/CHECKS.md` (generated from `harness/config/checks.yml`) and `harness/README.md`. Whenever you change the harness itself (behaviour, a setting, a setup
step or command, a workflow, a check, an alert rule, a script), update those sources in the same pull
request and run `python3 harness/setup-guide/build.py`, then
`(cd harness && python3 -m pytest -q tests/test_guide_coverage.py)`. The test fails when the page is
stale or when anything in `python3 harness/setup-guide/inventory.py` has no guide entry. Fill in the
pull request template's line "Setup and usage guide updated (or not needed because ...)".

## Setup mode

The setup is one journey, in this order (the page's stages, `harness/setup-guide/journey.json`):
0 before you start (`#prep`: setup kind, people, rights, tools), 1 GitHub (`#gh-release` to
`#gh-uptime`, then the optional `#gh-new-checks` and `#gh-self-improve`), 2 Azure (`#start`, then each step card `#step-<id>`, then `#repos` to connect the
product repos, `#estate-jobs` for the estate jobs in the harness repo, then `#finish`), 3 prove it works
(`#prove-pr`, `#prove-jobs`, `#prove-dash`), 4 day to day (`#daytoday`), 5 upgrades, one more repo,
removal (`#step-upgrade`, `#step-add-repo`, `#step-teardown`). `/harness-setup` with no argument
starts at the first stage that is not done; `/harness-setup github` (or a GitHub step id such as
`gh-callers`) runs stage 1, `/harness-setup azure` (or an Azure step id) stage 2,
`/harness-setup prove` stage 3.

For stage 2 you guide a person through `harness/azure/setup.sh`. You run read-only commands freely, and you
apply a step only after the person says yes to that step in the chat. The local guide,
`harness/setup-guide/index.html`, shows every step's state live while you work.

## Rules (never break these)

- The person signs in themselves (`az login`, `gh auth login`); never run a sign-in command for them.
- Never ask for, type or read a password, token, client secret or the Teams webhook URL.
- Apply a step only after the person says yes in the chat for that step; a yes for one step never covers the next.
- Stop on any REFUSED line in a plan and explain it; never work around it.
- Never pass `--overwrite-drift`, `--remove-stale-rules`, `--lower-retention` or run any `teardown` unless the person asks for that exact thing.
- Teardown needs the resource group name typed by the person in the chat.
- Add no permanent permission rules (no settings.json or settings.local.json changes).
- Never remove a role assignment; give the admin the command instead.
- Before a step that writes action groups, alert rules, data collection rules, tables, Logic Apps or diagnostic settings, warn that it will page the on-call person through rule W-4 and ask before running it.
- Write only allow-listed progress with `harness/setup-guide/progress.py`; never put a contact detail, a secret or a value from setup.env in it.

This skill is the exception named in CLAUDE.md: it may run `setup.sh` because it acts only at the
person's request, one confirmed step at a time.

## Where everything comes from

Read `harness/azure/setup-questions.json` at the start. It is the only source of the steps
(entries with `kind` `step`: id, number, part, title, what, why, roles, needs, tools, commands,
by_hand, side effects,
`pages_w4`, `optional`; entries with `kind` `command` are tools such as status or doctor, not
steps) and of the settings (key, step, ask, question, help, pattern, default, example, sensitive).
Ask settings with the `question` and `help` text from that file, check answers with its `pattern`
(the whole answer must match), and never invent a question of your own. A default of `=OTHER_KEY`
means "the same as OTHER_KEY". Run the step commands exactly as its `commands` give them, with
`--config harness/azure/setup.env` added when they name no file; add `--yes` to an `apply` command, after the person's yes in the chat (there is no terminal for
setup.sh to ask in).

Keep the guide in step: after every action below, run
`python3 harness/setup-guide/progress.py step STEP STATE --message "SHORT PLAIN TEXT"` with STATE
one of `explaining`, `waiting-for-yes`, `running`, `done`, `failed`, `skipped`. Messages say what
happened in plain words ("Plan shows 3 dashboards to create"), never a setting value. If
`progress.py` refuses a message, shorten it to the plain fact and try again.

## Flow

1. **Start.** Offer to open the guide so the person can follow along:
   `open harness/setup-guide/index.html` (macOS) or `xdg-open harness/setup-guide/index.html` (Linux).
   Explain in two sentences what will happen: a read-only check, the answers, then each step with
   its plan and a yes from them.
   For a first install, ask which setup the person chose (GitHub only, GitHub plus Azure, full;
   `#prep`) and whether stage 1, GitHub, is done for the product repo. If not, it comes first: run
   the GitHub part below, then come back to step 2.

   **GitHub part (stage 1).** Read the `github` list of `harness/setup-guide/journey.json`. For each
   step in order: say its number, title and `why` in plain words, check `needs`, show the `do`
   commands, and name the page section (`harness/setup-guide/index.html#<id>`). Run read-only
   commands yourself (`gh release view`, `gh repo view`, `repo-baseline ... plan --resolve`,
   `repo-baseline ... verify`, `gh secret list --env harness-main`, `git status`). Run a command that
   changes something (copying the callers into the app clone, `gh pr create`, `gh workflow run`) only
   after the person's yes in the chat for that step. `repo-baseline init` and `plan --apply` ask in a
   terminal, which you do not have: either the person runs them in their own terminal, or you ask the
   answers-file keys (`dev_lead`, `security_owner`, `network_owner`, as roles), show the
   `answers.toml` you wrote, and after their yes run `repo-baseline init --repo OWNER/APP --config
   answers.toml --yes`; for 1.8 run `plan --apply --yes` only after their yes for that step. Never set a secret, never read or type the Teams webhook URL or a token: the person adds
   `TEAMS_WEBHOOK_URL` and `BASELINE_TOKEN` themselves (browser, or `gh secret set` with their own
   paste). The webhook (1.4) and UptimeRobot (1.11) are done by people in Teams and UptimeRobot;
   explain them and wait. Apply the repo rules (1.8) only after the setup pull request (1.7) has
   merged. After each step compare the outcome with its `success` text; on a failure give its
   `if_fails` text and the matching section. Record each step with
   `progress.py step gh-<id> STATE`, so the page shows it.
   `gh-new-checks` (agent instructions, the startup smoke test, the 4.0.0 checks) writes files in the
   app clone: `agents-md --write` and copying the smoke test template run only after the person's yes,
   on a new branch, and go in by a pull request (the files are agent-locked, so a person opens it).
   `gh-self-improve` runs only when the person asks for it: follow "Self-improvement" below.

   **Self-improvement (`/harness-setup self-improve`, optional, off by default).** One step at a time,
   in this order, each after the person's yes (SETUP-GUIDE 1.15, `#setup-115-self-improvement-optional-off-by-default`):
   1. Ask whether the team has decided which AI provider may receive the repo's code, and who approved
      it. Without that decision stop here: no AI call happens without `data.approved_by` and
      `data.approved_on`. Never fill those in yourself.
   2. `harness/azure/setup.sh self-improve settings` asks in a terminal: the person runs it, or you
      ask the `self-improve` keys of `setup-questions.json` with their `question` and `help`, write them
      to `setup.env`, and run it with `--yes` after their yes. It only stages files; show them and
      say they go in by the person's own pull request. Recommend `start: never` for the first week.
   3. repo-baseline `plan` with the `[harness_variables] self_improve` values, then `plan --apply --yes`
      after their yes (labels, variables and the environment `harness-self-improve`, default branch
      only; planned even when an older `baseline.toml` does not list it). `agents-md --write`, after
      their yes, for a pull request. This comes before any secret: the environment must exist with its
      branch limit first (one made in Settings by hand has none).
   4. Credentials: explain which the settings need (the GitHub App, the agent token, the provider's key
      or sign-in) and that every secret goes in environment `harness-self-improve` only. The person
      creates and sets them; you never see, type or read a value. `gh secret list --env
      harness-self-improve -R OWNER/APP` shows the names.
   5. `harness/azure/setup.sh self-improve on --repo OWNER/APP --dry-run` (the plan only), show it, then
      `self-improve on --repo OWNER/APP --yes` only after a clear yes for switching on. A refusal names
      the missing file, `enabled`, validity or data approval: explain it, never work around it.
   6. `harness/azure/setup.sh self-improve doctor --repo OWNER/APP` (read only); `--live` makes one
      small AI call per role with the person's own shell credentials, so ask first.
   Record with `progress.py step gh-self-improve STATE`. Switching off (`self-improve off`) is never
   refused; still ask before you run it, unless the person asked for exactly that.

   **Beta releases.** `PYTHONPATH=. python3.12 -P -m harnesslib.channel show --repo-dir APP` (from
   `harness/lib`; `-P` needs `PYTHONPATH=.` to find `harnesslib`) is read only;
   `PYTHONPATH=. python3.12 -P -m harnesslib.channel set --repo-dir APP --channel beta|stable` edits the app clone's callers and `updates.yml`, so run it only
   after the person's yes, on a new branch, for a pull request.
2. **Preflight (read only).** Ask the person to sign in if they have not (`az login`, then
   `gh auth login`, in their own terminal). Then run `harness/azure/setup.sh doctor`. It checks the
   tools, the sign-in, the subscription, the resource providers and which steps the account has the
   rights for. Explain each problem it reports in plain words with the fix it names. Do not start a
   step whose rights doctor says are missing: tell the person which role on which scope to ask
   their admin for.
3. **Snapshot.** Run `harness/azure/setup.sh access snapshot` (read only), so the end can show
   which rights were added for the setup.
4. **Resume.** Run `python3 harness/setup-guide/progress.py show` and `harness/azure/setup.sh status`.
   `status` is the truth about what is installed; the progress file only says where the last session
   stopped. Tell the person which steps are done and which one is next. Reset stale progress with
   `progress.py reset` only when status shows nothing installed.
5. **Answers.** Use `harness/azure/setup.env` if it exists (the page's "Save your answers as
   setup.env", `#answers-file`; if the person installed before and lost it, follow USING.md "Keep this
   file", `#use-keep-setup-env`, and never apply `notify` before the contacts are back) (the guide page writes it: the person
   downloads it and moves it there). For a key that a step needs (ask `always`) and that is empty,
   ask the person with that key's `question` and `help`, check the answer, and write the file in
   the `KEY='value'` form of `setup.env.example`, mode 600 (`chmod 600 harness/azure/setup.env`).
   Ask `advanced` keys only when the person wants to change a default. Keys marked `secret` are
   never asked: see step 6.
   **Which repo is which.** Ask plainly which repo is the harness repo (the clone holding the estate
   jobs and `.harness/estate.yml`) and which are the product repos. `GITHUB_REPO` is the first repo
   `core` connects: the harness repo. `ESTATE_REPO` is always asked, and under `--yes` it has no
   default: it is the harness repo, never a product repo (a wrong one makes `estate-jobs-missed` fire
   for jobs that never run there). The product repos are connected after the Azure steps (step 6a).
   Keys with a `when` (for example `USES_FORTIGATE=yes`) are asked only when that holds: ask
   whether the team runs a FortiGate once, and skip every FortiGate and VPN key on no.
   **Paging levels (3.4.0).** Each wake-up item in `harness/config/alert-routes.yml` pages at
   `level: call` (voice, SMS, e-mail) or `level: text` (SMS, e-mail); the rest is notify. Ask
   `PAGE_SMS` (every level's SMS number) always; ask `PAGE_VOICE` only when
   `python3 -I harness/azure/lib/paging_levels.py --has call` exits 0. Ask `CALL_VOICE`, `CALL_SMS`
   and `TEXT_SMS` only when the person says different people should get calls and texts; empty
   means "same as PAGE_VOICE / PAGE_SMS". Changing a level is a pull request to `alert-routes.yml`
   (README "Paging levels"), then a rerun of the rule's step (`github-alerts`, `estate-vpn`; a starter
   rule: `estate-alerts --rule NAME`, since a bare `estate-alerts` is refused once installed); never edit
   the rule templates for it.
   **Answers that belong in other files.** A key whose `targets` name a file other than
   `setup.env` (the top-level `targets` give the path: the stack manifest and estate.yml in the
   harness repo) is also written there:
   - stack manifest, component `fortigate-vpn`: if the component is missing, copy its block from
     `harness/templates/settings/stack-manifest.yml` (uncommented), then set the target fields.
     An empty FortiOS version is written as `version: unknown`; say that this matches every
     FortiOS advisory until the real version is set.
   - estate.yml, section `fortigate_diff`: set the target fields. A target with `value_when_set`
     and `value_when_empty` writes that value instead of the answer (so `enabled` is true only when
     a storage account is given; otherwise EST-04 stays off). Explain how scheduled configuration
     backups reach the storage, from that key's `help`.
   Make these edits on a new local branch, show the diff, and commit, push or open a pull request
   only after the person says yes to that (these files change by pull request).
   If the person does not know how VPN users sign in, whether the tenant has Entra ID P1, or the
   FortiOS version: point them to "Things you may need to find out first" in the guide and to
   `harness/azure/estate/VPN.md`, and keep the defaults (VPN log source `none`, FortiOS version
   empty). Both can be changed later by running the step again.
6. **Each step, in the order of `number`** (or only the step the person named):
   1. `progress.py step ID explaining`. Explain in plain words, from the JSON: what it does, why
      (`why`), the tools it uses (`tools`),
      what it needs first, the rights it needs, and every side effect (for example that new
      contacts get a "you were added" message).
      If the step writes action groups, alert rules, data collection rules, tables, Logic Apps or
      diagnostic settings (`pages_w4` true in the JSON; the guide marks it "Pages the on-call person"),
      say plainly that running it pages the on-call person through rule W-4 at its level in
      `harness/config/alert-routes.yml` (text by default: SMS and e-mail), that
      the page is expected, and that they should tell whoever is on call first. List which writes
      in the plan will page.
      If the person would rather do the step themselves, give them the step's `commands`, or its
      `by_hand` actions (text and az command, with `<KEY>` filled from their answers), and wait
      until they say it is done; then run the `check` command.
   2. Run the step's `plan` command. Show the important lines (what it creates, changes or skips,
      the cost line). If any line starts with REFUSED: `progress.py step ID failed`, explain the
      reason and the fix the line gives, and stop.
   3. `progress.py step ID waiting-for-yes --message "Plan shown, waiting for yes"`. Ask:
      "Apply step NUMBER, TITLE, as planned? Answer yes to apply it, or no to skip it."
   4. Only on a clear yes for this step: `progress.py step ID running`, then run the step's
      `apply` command with `--yes`. A step that needs a `secret` key in the environment (for example
      `TEAMS_WEBHOOK_URL` when `USE_TEAMS='yes'`) is run by the person in their own terminal:
      give them `read -rs KEY && export KEY` and the apply command, and wait until they say it ran.
   5. After the notify step: tell the person that every newly added e-mail receiver (list them
      from the plan output, but do not write them to the progress file) gets a message from
      Microsoft with a one-time confirmation code and must enter it within 30 minutes, or that
      receiver gets no alerts.
   6. Run the step's `check` command. Report the result in one or two sentences, then
      `progress.py step ID done` (or `failed` with the reason). On no: `progress.py step ID skipped`.
   7. Optional steps (marked `optional`) run only when the person asks or their answers turn them on.
6a. **Product repos and the estate jobs (`#repos`, `#estate-jobs` in `journey.json` `azure_more`).**
   For each product repo: `progress.py step repos explaining`, run `plan add-repo OWNER/APP`, show it,
   and after the person's yes `add-repo OWNER/APP --yes`; setup gives the harness repo's daily watch its
   30-hour limit by itself (no `DAILY_WATCH_REPOS` entry, no second `github-alerts` run). Then the
   estate jobs in the harness repo: the product repos under `repos:` in `.harness/estate.yml` (a pull
   request after their yes). Check that `harness-main` and `harness-estate` exist limited to the default
   branch before any secret goes in (the step's commands). The person sets `ESTATE_GITHUB_TOKEN` on
   environment `harness-main` and `ESTATE_DEPLOYMENTS_TOKEN` on environment `harness-estate` themselves
   (never repo secrets; you never see the values). After their yes, run the workflows in the step's
   order: `estate-watch.yml` twice (the first run is red by design), then `estate-github.yml`, then
   `estate-azure.yml`, and compare with the step's `success`. Record with `progress.py step estate-jobs STATE`.
7. **Optional: Entra read for the nightly check.** The nightly Azure and Entra check (EST-08)
   reads Entra's diagnostic settings, which needs Reader at `/providers/Microsoft.aadiam`. Only a
   Global Administrator can grant it, once, after raising their own access. You cannot do this:
   explain why it helps (without it the check reports "not configured", nothing fails) and point
   the person to "Let the nightly check read Entra's log settings" in the guide, which has the
   commands for that administrator, including lowering their access again.
   When the VPN log source is a FortiGate (`fortigate-syslog`), say that its rows land in the
   Syslog table; CommonSecurityLog is only used when Microsoft Sentinel is already on the workspace.
8. **Finish (stage 2).**
   - Run `harness/azure/setup.sh status`. Add each dashboard link it prints with
     `progress.py link "TITLE" "URL"` and list the links for the person.
   - Run `harness/azure/setup.sh access check` (read only). For each role it lists as added since
     the snapshot, run `progress.py access "ROLE" "SCOPE"` and give the person the removal command
     for the admin who granted it. Setup never removes a role, and neither do you.
   - Go through the checklist with the person: `harness/azure/setup.env` is mode 600 and not
     listed by `git status`; `TEAMS_WEBHOOK_URL` is unset in their shell; `status` shows no
     federated credential beyond the connected repos and no drift; then they sign out with `az logout`.
   - Tell the person to keep a copy of `harness/azure/setup.env` where the team can get it (USING.md
     "Keep this file"): upgrades, another repo and on-call changes need it.
   - Give a short summary: steps done, steps skipped and why, links, rights to remove, what to do next.

9. **Prove it works (stage 3).** After the GitHub part (and Azure, if chosen), walk the `prove`
   list of `journey.json` the same way: the drill pull request (closed without merging), the
   nightly and the watch run by hand, the action group test, then the rows and dashboards. Record
   each with `progress.py step prove-<id> STATE`. For a GitHub-only setup, come here straight after
   the GitHub part and skip the Azure parts (the action group test and `prove-dash`). Then point to
   `#daytoday` for day to day.

10. **Upgrade, one more repo, removal (stage 5)** (`/harness-setup upgrade`, `/harness-setup add-repo OWNER/REPO`,
   `/harness-setup teardown`). `upgrade`, `add-repo OWNER/REPO` and `teardown TARGET` (TARGET `github`,
   `harness` or `all`) are
   entries with `kind` `command` that change Azure; the page has a card for each (`#step-upgrade`,
   `#step-add-repo`, `#step-teardown`). Run each like a step, with `progress.py` left out (they are not
   install steps): explain from the JSON (what, roles, side effects, the W-4 page), check that
   `harness/azure/setup.env` holds the install's answers, run its `plan` command, show the plan, ask
   "Apply TITLE as planned? Answer yes to apply it, or no to stop.", apply with `--yes` only on a clear
   yes, then run `status`. Compare with the card's `success` and `if_fails` (`journey.json` `day_two`).
   - `upgrade`: first read the release's "Breaking changes" and "Upgrading from" in
     `harness/CHANGELOG.md` to the person, and say the order they give (no order given: Azure first,
     then the bump pull request in each product repo; USING.md section 11). Drift in the plan
     (REFUSED) stops it: never add `--overwrite-drift` unless the person asks for that exact thing.
     A refusal for a missing drift record (the record's write failed, or the step was deployed before
     records existed): ask the person to check Harness health, "Harness resources: last change"; if
     nobody changed them, the person may ask for one run with `--overwrite-drift`, which on `upgrade`
     or `all` covers every step of the run. An action group: the receivers they want go in `setup.env`
     first, or the portal change is reverted.
   - `add-repo OWNER/REPO`: the repo's GitHub part (SETUP-GUIDE part 1) comes first; the person must
     be a repo admin of it.
   - `teardown`: run `plan teardown TARGET` (the part the person named) and show what it deletes; never choose the part
     for the person. The person types the resource group name in the chat and you pass it as
     `--confirm-group NAME`. Removing a product repo is not a teardown: point to USING.md section 21
     (`#use-21-offboarding-and-teardown`), which starts with the repo's ruleset.

## Commands you may run without asking

Read only: `harness/azure/setup.sh doctor`, `status`, `plan STEP`, `access snapshot`,
`access check`, `self-improve status`, `self-improve doctor` (without `--live`),
`python3 -m harnesslib agents-md --check`, `PYTHONPATH=. python3.12 -P -m harnesslib.channel show` (from `harness/lib`), `harness/setup-guide/progress.py` (any subcommand), `git status`, `az account show`,
`gh auth status`, `gh release view`, `gh repo view`, `gh secret list` (names only), `gh run list`,
`repo-baseline ... plan --resolve` (without `--apply`) and `repo-baseline ... verify`.
Everything else that changes Azure or GitHub needs the per-step yes above.
