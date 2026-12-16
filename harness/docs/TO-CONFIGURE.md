# To configure: things the harness cannot switch on by itself

These need a licence, a decision, someone else's access, or the team's real values. Until they
are done, the related checks show **NOT_CONFIGURED** (never a pass) or run with test values.
Build work is in [TODO.md](TODO.md); live proof still missing is in [TO-TEST.md](TO-TEST.md).

Updated for 3.3.0 (December 2026).

## GitHub

| Item | Why | Who | How |
|---|---|---|---|
| **GitHub Code Security and Secret Protection** on the private repo | Turns on dependency review (PR-03), CodeQL, the code scanning ruleset rule, secret scanning and push protection. Without them these do not run | Organisation owner (billing) | Buy per active committer, set `tier` in `.harness/baseline.toml`, run `repo-baseline plan --apply` |
| **Private harness repo: access for callers** | A private harness repo must allow Actions access from the product repos, and the harness image package (GHCR) must grant each product repo read access, or every caller fails to start | Organisation owner | Harness repo Settings > Actions > Access; package settings > Manage Actions access (harness README, `#central-harness`) |
| **Required reviewers on the production environment and on `harness-release`** | A person approves each production deploy, and each harness release step | Organisation owner | Needs GitHub Enterprise for private repos (the same holds for the `harness-release` approval once the harness repo is private). Set `plan = "enterprise"`, run `plan --apply`. Without it, what is left for releases: only a repo admin can create a `v*` tag (the creation ruleset), nobody can move or delete one, and `releasecheck` ties each release to a reviewed main commit |
| **Team values in `baseline.toml`** (every line marked `# TEST REPO`) | Test repos use relaxed values: public, 0 approvals, no code owner review, self-approval allowed | Dev lead | Restore the team defaults, run `repo-baseline plan --apply`. Remove `single_maintainer` the day a second person can write to the repo, or GH-BASELINE is FAIL |
| **Repository visibility: private** | Test repos are public only while testing | Owner | Repo settings, then `--apply` to confirm the baseline |
| **Two real code owners** | With one person in both roles, nobody else can approve their own `.github/` and `.harness/` changes; code owner review is only proven with two people | Team | Name a dev lead and a security owner who are different people in `repo-baseline init` |
| **Reader token permissions** (`BASELINE_TOKEN`, from 3.3.0) | GH-BASELINE and GH-ACCESS read settings, CODEOWNERS and access. A permission missing shows as ERROR naming it, never PASS | Repo admin; organisation owner for organisation repos | Fine-grained token on each repo, all read: Administration, Metadata, Variables, Environments, Actions, Issues, Contents, Webhooks, Code scanning alerts, Secret scanning alerts, Dependabot alerts (`harnesslib.tokens.READER_PERMISSIONS`; SETUP-GUIDE 1.2). Store it as `BASELINE_TOKEN` in the `harness-main` environment. Organisation repos: organisation Administration: read (2FA row, apps), or `[access] require_two_factor = false` |
| **Harness repo code owner** | The harness repo's own CODEOWNERS names the test owner | Owner, at hand-over | Put the real owners in `.github/CODEOWNERS` |
| **Release attestation when the harness repo goes private** (hand-over step) | Artifact attestations on a private repo need GitHub Enterprise Cloud, which the owner does not have. With `attestation: required` a private repo's release stops in preflight | Owner, at hand-over | In the pull request that goes with the visibility change, set `attestation: unavailable` and `attestation_unavailable_reason` in `harness/config/release.yml`. Releases then show the attestation row as NOT_CONFIGURED and their notes say "Not attested". An attested release from a private repo is not tested (TO-TEST 22c) |
| **Immutable releases** on the harness repo | Stops a published release's assets from being changed | Owner | Switch on by hand (repo settings) if the plan offers it. Not built or tested in 3.3.0 (TODO 28) |
| **Reader token**: replace the personal access token with a GitHub App | A personal token is tied to one person and must be rotated by hand | Organisation owner | Create the App with the read permissions listed in SETUP-GUIDE, store its credentials as secrets |
| **Owners in `rollout.yml` and CODEOWNERS** (`[Dev lead]`, `[Security owner]`) | Every alert and every gate needs a named owner | Team | Run `repo-baseline init` with the real owners |
| **Gate dates in `rollout.yml`** | The shipped dates are examples (the template's top comment says so). They must come from the real backlog size, and be set before the first pull request: an expired baseline date blocks every pull request | Dev lead and security owner | Run the **Full security scan** once on the real repo (SETUP-GUIDE 1.6), then set each gate's mode and date from its "By area" table |
| **Old secrets in history** | The Full security scan lists secrets in old commits; each must be rotated or judged not valid | Security owner | Rotate, then record them in `.harness/baselines/history-secrets.baseline.json` (harness README "Full security scan") |
| **Local secret hook** | Catches a secret before it is pushed; each developer needs Gitleaks 8.19 or later | Dev lead, then each developer | `harness/bin/install-hooks.sh --target . --msbuild` once (SETUP-GUIDE 1.12); developers install Gitleaks |
| **Dependabot for the app** (`updates.yml`: `app_version_updates`, `app_security_updates`) | App updates can break the app, so version updates are off by default | Dev lead | Decide, then change `updates.yml` |
| **Teams channel** for notifications | Failures on the default branch and the nightly are posted to Teams; without a channel, a KEV page keeps the advisory watch red | Team | A Teams Workflows webhook (host ending in `.logic.azure.com`, `.powerplatform.com` or `.azure-api.net`; any other host is refused). Add the secret named in SETUP-GUIDE 1.10, then do the watch's first run (1.7) |
| **Full security scan re-run** in the harness and product repos | The old drill and test branches were deleted on 16 December 2026; a new scan shows the history as it is now | Repo admin | Run the Full security scan by hand once and review it |

## Azure

| Item | Why | Who | How |
|---|---|---|---|
| **`setup.sh` with the team's values** (resource group, contacts, repo) | Creates the results table, alert rules, paging, escalation and the dashboards | Azure admin | Run `harness/azure/setup.sh` (it asks for each value). It stops if a repo already holds `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` or `AZURE_SUBSCRIPTION_ID` with other values (the repo's own deploys); list the harness repo in `DAILY_WATCH_REPOS` if it is connected |
| **Activity Log and Entra exports for the app install** | An install with the exports off cannot fire its identity alert rules (from 3.2.0 those rules are not deployed at all when the exports are off) | Azure admin | Re-run `setup.sh` with the exports on, once no other install's export would be moved. Then check that rows arrive (`AuditLogs` and `AzureActivity`, SETUP-GUIDE 2.4, 2.5 and 2.11): W-4b and W-4c fire until they do |
| **OIDC federated credential for the real repo** | Lets the workflows write results to Azure without a stored secret. The subject uses the repo's immutable ids | Azure admin | `setup.sh` creates it; check the subject in SETUP-GUIDE 2.7 |
| **Monitoring Contributor for on-call people** | Needed to acknowledge an alert and stop escalation | Azure admin | Role assignment on the subscription |
| **Results retention** | 3.2.0 keeps harness results 365 days by default; longer costs more | Azure admin | Set it in `setup.env`, re-run `setup.sh` |
| **Entra ID P1** | Sign-in alerts need SignInLogs, which need P1 (the rules themselves are scheduled for 3.4: [ROADMAP-3.4.md](ROADMAP-3.4.md) item 1). Audit log alerts work without it | Licence owner | Buy P1, enable the SignInLogs diagnostic setting |
| **Grafana tabs** | Azure has temporarily disabled dynamic dashboards, so sections are folding rows | Nobody yet | When Azure re-enables them, build with `--layout tabs` and redeploy |

## Network and app

| Item | Why | Who | How |
|---|---|---|---|
| **Uptime monitors** (heartbeats, production down, Swagger and Hangfire exposure) | A missed run, a down site or an exposed admin page is noticed. The heartbeat pings only when the watch or nightly and notify ran (3.3.0), so a configuration error or a crash now shows as a missed heartbeat | On-call owner | SETUP-GUIDE 1.11 |
| **EST-04 FortiGate config diff** | Daily alert on any firewall or VPN configuration change | Network owner | Save a daily config backup to a blob the nightly can read, enable EST-04 in `estate.yml` |
| **EST-05 deployed runtime and hash** | Proves production runs the built package | Dev lead | After the deploy workflow and its hook exist (TODO 1, 2), enable it in `estate.yml` |
| **ABP guard rules on the real code** (PR-05) | Rules were proven on the public template; rule locations may differ in the real code | Dev lead | Run the Full security scan on the real repo, adjust `guard.yml` |
| **The example security tests** in the app | Authorisation, tenant isolation and login tests live in the app repo, not the harness | Dev lead | Add the test project, name it to match `app.yml` `security_test_projects` |
| **Stack list for advisory watch** (`.harness/stack-manifest.yml`, required) | Advisories are matched against what the team actually runs; without the file every pull request is blocked (HX-POLICY) | Dev lead | Copy the template, list products, versions and `match` patterns, and keep each component's `kev_product_patterns` and `kev_canary` (SETUP-GUIDE 1.1 and 6.3) |
