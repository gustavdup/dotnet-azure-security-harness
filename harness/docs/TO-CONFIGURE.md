# To configure: things the harness cannot switch on by itself

These need a licence, a decision, someone else's access, or the team's real values. Until they
are done, the related checks show **NOT_CONFIGURED** (never a pass) or run with test values.
Build work is in [TODO.md](TODO.md); live proof still missing is in [TO-TEST.md](TO-TEST.md).

Updated for 3.2.0 (December 2026).

## GitHub

| Item | Why | Who | How |
|---|---|---|---|
| **GitHub Code Security and Secret Protection** on the private repo | Turns on dependency review (PR-03), CodeQL, the code scanning ruleset rule, secret scanning and push protection. Without them these do not run | Organisation owner (billing) | Buy per active committer, set `tier` in `.harness/baseline.toml`, run `repo-baseline plan --apply` |
| **Private harness repo: access for callers** | A private harness repo must allow Actions access from the product repos, and the harness image package (GHCR) must grant each product repo read access, or every caller fails to start | Organisation owner | Harness repo Settings > Actions > Access; package settings > Manage Actions access (harness README, `#central-harness`) |
| **Required reviewers on the production environment** | A person approves each production deploy | Organisation owner | Needs GitHub Enterprise for private repos. Set `plan = "enterprise"`, run `--apply` |
| **Team values in `baseline.toml`** (every line marked `# TEST REPO`) | Test repos use relaxed values: public, 0 approvals, no code owner review, self-approval allowed | Dev lead | Restore the team defaults, run `repo-baseline plan --apply` |
| **Repository visibility: private** | Test repos are public only while testing | Owner | Repo settings, then `--apply` to confirm the baseline |
| **Two real code owners** | With one person in both roles, nobody else can approve their own `.github/` and `.harness/` changes; code owner review is only proven with two people | Team | Name a dev lead and a security owner who are different people in `repo-baseline init` |
| **Reader token permissions** (`BASELINE_TOKEN`, from 3.3.0) | GH-BASELINE and GH-ACCESS read settings, CODEOWNERS and access. A permission missing shows as ERROR naming it, never PASS | Repo admin; organisation owner for organisation repos | Fine-grained token on each repo: Administration, Contents and Webhooks: read. Organisation repos: organisation Administration: read (2FA row, apps), or `[access] require_two_factor = false` |
| **Harness repo code owner and release attestation** | The harness repo's own CODEOWNERS names the test owner; a private harness repo without Enterprise Cloud has no artifact attestations | Owner, at hand-over | Put the real owners in `.github/CODEOWNERS`; for a private repo without attestations set `attestation: unavailable` with a reason in `harness/config/release.yml` |
| **Reader token**: replace the personal access token with a GitHub App | A personal token is tied to one person and must be rotated by hand | Organisation owner | Create the App with the read permissions listed in SETUP-GUIDE, store its credentials as secrets |
| **Owners in `rollout.yml` and CODEOWNERS** (`[Dev lead]`, `[Security owner]`) | Every alert and every gate needs a named owner | Team | Run `repo-baseline init` with the real owners |
| **Gate dates in `rollout.yml`** | The shipped dates are suggestions. They must come from the real backlog size | Dev lead and security owner | Run the **Full security scan** once on the real repo (SETUP-GUIDE 1.6), then set each gate's mode and date from its "By area" table |
| **Old secrets in history** | The Full security scan lists secrets in old commits; each must be rotated or judged not valid | Security owner | Rotate, then record them in `.harness/baselines/history-secrets.baseline.json` (harness README "Full security scan") |
| **Local secret hook** | Catches a secret before it is pushed; each developer needs Gitleaks 8.19 or later | Dev lead, then each developer | `harness/bin/install-hooks.sh --target . --msbuild` once (SETUP-GUIDE 1.12); developers install Gitleaks |
| **Dependabot for the app** (`updates.yml`: `app_version_updates`, `app_security_updates`) | App updates can break the app, so version updates are off by default | Dev lead | Decide, then change `updates.yml` |
| **Teams channel** for notifications | Failures on the default branch and the nightly are posted to Teams | Team | Add the webhook secret named in SETUP-GUIDE 1.10 |
| **Stale branches** in the harness and product repos (old drill and test branches, some holding throwaway test secrets) | Old branches keep test secrets reachable and clutter the Full security scan | Repo admin | Delete them after review; then re-run the Full security scan |

## Azure

| Item | Why | Who | How |
|---|---|---|---|
| **`setup.sh` with the team's values** (resource group, contacts, repo) | Creates the results table, alert rules, paging, escalation and the dashboards | Azure admin | Run `harness/azure/setup.sh` (it asks for each value) |
| **Activity Log and Entra exports for the app install** | An install with the exports off cannot fire its identity alert rules (from 3.2.0 those rules are not deployed at all when the exports are off) | Azure admin | Re-run `setup.sh` with the exports on, once no other install's export would be moved |
| **Earlier test installs** | A test install with a paging rule switched off (W-4) should be either switched back on or deleted, so it neither pages by mistake nor hides a gap | Azure admin | Re-enable the rule, or tear the test install down by its tag |
| **OIDC federated credential for the real repo** | Lets the workflows write results to Azure without a stored secret. The subject uses the repo's immutable ids | Azure admin | `setup.sh` creates it; check the subject in SETUP-GUIDE 2.7 |
| **Monitoring Contributor for on-call people** | Needed to acknowledge an alert and stop escalation | Azure admin | Role assignment on the subscription |
| **Results retention** | 3.2.0 keeps harness results 365 days by default; longer costs more | Azure admin | Set it in `setup.env`, re-run `setup.sh` |
| **Entra ID P1** | Sign-in alerts need SignInLogs, which need P1 (the rules themselves are scheduled for 3.4: [ROADMAP-3.4.md](ROADMAP-3.4.md) item 1). Audit log alerts work without it | Licence owner | Buy P1, enable the SignInLogs diagnostic setting |
| **Grafana tabs** | Azure has temporarily disabled dynamic dashboards, so sections are folding rows | Nobody yet | When Azure re-enables them, build with `--layout tabs` and redeploy |

## Network and app

| Item | Why | Who | How |
|---|---|---|---|
| **Uptime monitors** (heartbeats, production down, Swagger and Hangfire exposure) | A missed run, a down site or an exposed admin page is noticed | On-call owner | SETUP-GUIDE 1.11 |
| **EST-04 FortiGate config diff** | Daily alert on any firewall or VPN configuration change | Network owner | Save a daily config backup to a blob the nightly can read, enable EST-04 in `estate.yml` |
| **EST-05 deployed runtime and hash** | Proves production runs the built package | Dev lead | After the deploy workflow and its hook exist (TODO 1, 2), enable it in `estate.yml` |
| **ABP guard rules on the real code** (PR-05) | Rules were proven on the public template; rule locations may differ in the real code | Dev lead | Run the Full security scan on the real repo, adjust `guard.yml` |
| **The example security tests** in the app | Authorisation, tenant isolation and login tests live in the app repo, not the harness | Dev lead | Add the test project, name it to match `app.yml` `security_test_projects` |
| **Stack list for advisory watch** (`stack-manifest.yml`) | Advisories are matched against what the team actually runs | Dev lead | List products and versions (SETUP-GUIDE 1.1) |
