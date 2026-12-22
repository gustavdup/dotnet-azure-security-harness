# advisory-watch

A watcher for new vulnerabilities in the parts of the stack that
Dependabot cannot see: the FortiGate, the .NET runtime that App Service and
Functions supply, ASP.NET Boilerplate and ASP.NET Zero, Azure platform services,
Entra ID and GitHub Actions. It is part of the preventive security harness
(harness/README.md#what-runs-when). Dependabot stays responsible for the NuGet
packages in the repo. A product repo runs it every 4 hours (the cron in its
caller, `harness/templates/caller/repo-watch.yml`); the harness repo itself
runs it once a day.

Each run:

1. reads every enabled public feed;
2. matches each advisory against the stack manifest (in a product repo
   `.harness/stack-manifest.yml`, required; the harness repo has its own
   `.harness/stack-manifest.yml` from 3.3.1, and `stack-manifest.yml` here is
   the full example the tests use);
3. drops anything already alerted (dedup state);
4. decides per match whether it pages, using the `advisory_watch` section of `alert-routes.yml`;
5. sends alerts to the configured sinks as the shared harness payload;
6. saves state and writes a harness result file.

A feed that cannot be reached or parsed is ERROR for that run, never PASS, and
the other feeds still run.

## Layout

| Path | What it is |
|---|---|
| `stack-manifest.yml` | The full example stack (example values, FortiGate included; the tests' stack). The harness repo's own manifest is `.harness/stack-manifest.yml` (3.3.1) |
| `config.yml` | Feeds on or off, feed options, sinks, state directory |
| `alert-payload.schema.json` | JSON Schema for the shared alert payload |
| `advisory_watch/feeds/` | One module per feed, all `FeedAdapter` subclasses |
| `advisory_watch/sinks/` | `stdout`, `file`, `teams`, and the stubs `azure_monitor` and `uptimerobot_heartbeat` |
| `advisory_watch/matching.py`, `rules.py`, `state.py`, `runner.py` | Matching, paging, state, the run |
| `tests/` | pytest suite, recorded fixtures in `tests/fixtures/`, no live network |
| `SMOKE-RUN.md` | Result of one live run against the real feeds |

## Running it

```sh
python3.12 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q

# Local run: stdout only, throwaway state, nothing posted.
.venv/bin/python -m advisory_watch --sink stdout --state-dir /tmp/aw-state
```

Options: `--baseline`, `--baseline-if-missing`, `--sink TYPE` (repeatable,
replaces the configured sinks), `--feed ID` (repeatable, also switches on a
disabled feed), `--state-dir`, `--result-file`, `--summary-json`, `--config`,
`--manifest`, `--rules`, `--decisions` (`advisory-decisions.yml`: a decided
match stops escalating), `--open-items` (where to write the open items for the
notify step), `--tracked-file` (the tracked items and their fixed due times;
default `tracked.json` in the state dir). The workflow
(`.github/workflows/repo-watch.yml`) always passes `--baseline-if-missing`,
`--decisions`, `--open-items` and `--tracked-file`.

Exit codes follow the harness contract: `0` run completed (status PASS, FAIL
for new matches, which the watch reports but never blocks on, or BASELINE:
reason `baseline_absorbed`, a new feed's first good run, quiet), `2` ERROR (a
feed failed, an alert could not be delivered, the state was reset or a manual
baseline ran: reasons `feed_error`, `delivery_failed`, `state_reset`,
`baseline_run`), `3` configuration error. A new alert (FAIL) or an ERROR in the
same run wins over BASELINE.
Alerts held back by the Teams per-run cap (`max_posts_per_run`, default 20,
pages first) are left unseen and sent on later runs; that is not ERROR.

Environment variables: `TEAMS_WEBHOOK_URL` (Teams sink), `GITHUB_TOKEN`
(optional, raises the GitHub API limit from 60 to 1,000 requests an hour),
`NVD_API_KEY` (optional, NVD only). The `GITHUB_RUN_ID`, `GITHUB_REPOSITORY`
and `GITHUB_SERVER_URL` variables set by Actions fill in `run_url`.

## Feeds

| Feed id | Source | Default |
|---|---|---|
| `cisa_kev` | CISA KEV JSON | on |
| `fortinet_psirt` | Fortinet PSIRT RSS (`filestore.fortinet.com/fortiguard/rss/ir.xml`) plus each advisory's CSAF JSON | on |
| `msrc` | MSRC CVRF v3.0 API (`/updates`, then the CVRF documents released in the last 45 days) | on |
| `dotnet_announcements` | `dotnet/announcements` issues labelled Security (REST API; `issues.atom` returns 406) | on |
| `dotnet_releases` | `releases.json` per .NET channel from the manifest, `security: true` releases | on |
| `abp_github` | `aspnetboilerplate/aspnetboilerplate` repo security advisories (API) and `releases.atom` | on |
| `github_advisories` | GitHub Advisory Database, only the manifest's packages, 30-day `updated` window | on |
| `nvd` | NVD CVE API 2.0 by CPE and last-modified date | off |

Each adapter module starts with a docstring that records the URL, the format
seen on 14 Dec 2026 and anything uncertain (marked `# VERIFY`). Only hosts on
the allowlist in `advisory_watch/http.py` can be fetched. Redirects are followed
by hand and every hop must be https and on the allowlist; the GitHub token and
the NVD key are only sent to their own host. A body over `http.max_response_mb`
(64, counted after decompression) or a fetch longer than
`http.deadline_seconds` (120) is refused. A refused fetch is never retried; the
feed is ERROR with the reason named.

## Matching and confidence

For each advisory and each component:

1. **Identifier match.** The advisory names the component by package
   (ecosystem and name), GitHub repo, .NET channel, CPE `vendor:product`, or
   vendor plus product name (exact `products`, or a `product_patterns` regex).
   - If both the manifest version and the advisory's affected range are known
     and overlap: **high** confidence.
   - If they are known and do not overlap: **no match**, and no keyword fallback.
   - If either is unknown (a manifest `version` of `unknown`, or none at all): confidence comes from `unknown_version_confidence`
     in `alert-routes.yml` `advisory_watch` (default **high**). This is deliberate. If the FortiGate
     component is in the manifest, its FortiOS version is unknown today, and with `low` a KEV entry for FortiOS could
     never page.
2. **Keyword match** on title and summary, word-bounded: always **low**, and only
   for an advisory that names no affected product, package, CPE, repo or channel
   at all (3.3.1). When the feed says what is affected (MSRC product, KEV
   vendor and product, Fortinet CSAF product, GitHub package, NVD CPE), that
   field decides and free text never matches: CVE-2026-146567 (SSSD on Azure
   Linux) matched `entra-id` only because its title says "Entra ID". A Fortinet
   item whose CSAF lists no product, or a dotnet issue without a channel label,
   still falls back to keywords.

Special cases:

- KEV matches need the vendor plus the product (never the description). The product is the component's
  `products` list or its `kev_product_patterns` (CISA's own spelling, for
  example "FortiOS and FortiProxy"). For KEV entries filed under "Multiple
  Products", the entry's own text is offered as the product name, so an
  unanchored pattern such as `\bFortiOS\b` names it, but the vendor must still
  match exactly. Switch off with `multiple_products_text_match: false`.
- KEV also joins on CVE: a KEV entry whose CVE already matched a component
  through another feed (this run or an earlier one) is a KEV match for that
  component, whatever CISA calls the product. It alerts and pages like any KEV
  match.
- ABP release notes that use security words are reported with confidence
  capped at low: a release is a hint, not an advisory.
- Feeds whose items are all scoped (GitHub advisories, dotnet issues with a
  channel label, releases.json, NVD) do not keyword-match.

Version ranges are handled in `advisory_watch/versions.py` as intervals, so
`>= 10.0.0, <= 10.0.15`, `>=7.4.0|<=7.4.12`, `= 11.0.0`, a plain version and a
manifest range all compare the same way. Text such as "7.2 all versions" is
refused rather than guessed (the Fortinet adapter converts that one phrase).

## Paging rules

From the `advisory_watch` section of `alert-routes.yml` (`<settings>/alert-routes.yml`, else the harness's
`harness/config/alert-routes.yml`; the workflow passes it with `--rules`). Until 3.2.x this was a separate
`paging-rules.yml`; from 3.3.0 that file, or an `alert-routes.yml` without the section, is a
configuration error that says what to move. Only KEV pages, enforced in
code: a `page_when` rule without `kev: true` is a configuration error. A match **pages** when any
`page_when` rule holds:

| Rule | Condition |
|---|---|
| `kev-any-component` | The advisory is in CISA KEV (feed `cisa_kev`), and the match is high confidence |

`notify_when` rules never page. A match that holds one goes to **Teams** (and e-mail on
`ag-harness-notify`), and is escalated when still open after the hours given:

| Rule | Condition | Escalation |
|---|---|---|
| `critical-internet-facing` | Severity critical, the component is `internet_facing: true`, high confidence | still open after 24 hours (with Azure) |

"Open" means no decision in force in `<settings>/advisory-decisions.yml` (advisory id, component
id, `affected` or `not_affected`, owner, `approved_by` (a second person, not the owner), date and
`expires` (at most 365 days after the date); template in `harness/templates/settings/`). A decision
covers one advisory id on one component, as the feed names it: the same CVE seen through MSRC
(`CVE-...`), GitHub advisories (`GHSA-...`) and dotnet announcements is three open items and needs
three decisions. A decision for a KEV page changes nothing (pages are not tracked). From the run
that first sees such a match, every run writes it to `advisory-open-items.json` in the run archive
with a fixed `due` (first seen plus the hours above). The notify step sends it to
`HarnessResults_CL` as an `advisory_item` row (state Open), so the Azure overdue rule escalates it
once `due` passes. A decision sends it once more as Resolved; the item then stays quiet while the
decision holds. When the decision expires (or is removed) the item is Open again with a new `due`,
even if the feed no longer lists the advisory. The item stays open after the advisory leaves the
feed's window, and a baseline never absorbs it. A malformed decisions file, or a decision without
an approver, with the owner as approver or without a bounded expiry, is a configuration error
(ERROR), never read as "no decisions".

The tracked items and their due times live in their own file (`--tracked-file`), not in the watch
state: the workflow keeps it in its own cache entry and saves it after every run. The watch state is
saved only when notify delivered everything, so while delivery keeps failing every run starts from
the same older state; the due time still does not move, and the overdue rule still fires.

### Vendor-managed components (3.3.1)

A component with `managed_by: vendor` in the stack manifest is a service the vendor runs and
patches (Entra ID, the App Service platform, Azure SQL, Key Vault in the template). Its advisories
are informational: sent once with severity `info` on the `status` route (stdout, the file sink, so
the run archive and `HarnessResults_CL` through notify, which routes `info` to the summary), never
tracked, so no due date, never overdue, no Teams post and no finding-opened alert. The summary names
the vendor's own severity. Two exceptions keep today's behaviour:

- the advisory is in CISA KEV (it pages as before, and a KEV CVE join still applies);
- the vendor says customer action is required. MSRC carries it as the CVRF note "Customer Action
  Required" (Yes or No); other feeds have no such field, so for them only KEV makes a
  vendor-managed match a finding. If MSRC later changes the flag to Yes, the match is sent again as
  a finding (level info to high) and tracked from then.

Informational matches are counted per feed (`informational`) and listed in the run summary
(`advisory-watch-summary.json`, `informational`); they do not make the run FAIL.

### Estate components and `--scope` (3.4.0)

`scope: estate` marks a shared cloud service or network device (Entra ID, App Service, Azure SQL,
Key Vault, Azure Functions, GitHub Actions, the FortiGate); `scope: repo` (the default) is the repo's
own code (.NET runtime, ABP). Two workflows split them with the `--scope` option:

| Run | Where | `--scope` | Check id (result file, dedup keys) | Components |
|---|---|---|---|---|
| `repo-watch.yml` | every repo, the harness repo included | `repo` | `repo-watch` | `scope: repo` only |
| `estate-watch.yml` | the harness repo only, every 4 hours | `estate` | `estate-watch` | `scope: estate` only |
| a local run | anywhere | `all` (the default) | `repo-watch` (config.yml `check_id`) | every component |

So an advisory on an estate component, KEV included, is alerted once, in the harness repo, never once
per product repo. A product repo's manifest may still list estate components: its watch skips them
and says so in one line (stderr, the job summary, `out_of_scope` in the run summary). List every
estate component in the harness repo's `.harness/stack-manifest.yml`; the nightly coverage check
(EST-09) reports one a product repo lists that the harness repo does not. `--check-id` overrides
the check id. A run with no component in its scope reads no feed and writes `NOT_RUN`
`not_configured`. The 3.3.1 setting `estate_owner_repo` is gone: a `config.yml` that still has it
is a configuration error.

The two watches keep separate state: `estate-watch.yml` passes its own `--state-dir` and
`--tracked-file`. Its first run is a baseline: its dedup keys (`estate-watch:...`) are all new, so
non-KEV matches are absorbed, and every KEV match on an estate component is alerted once more (with
the FortiOS version unknown, that is every FortiOS KEV entry; Teams takes 20 posts a run, the rest
follow on the next runs).

### Items this watch no longer tracks

An open item whose component left the manifest, is outside this run's `--scope` (an estate item in
a repo watch, a repo item in the estate watch), or became `managed_by: vendor` (and the advisory asks
no customer action) is sent once more as Resolved (same `dedup_key` and `due`, so the overdue rule
sees the newer row) with the reason, then dropped from the tracked file (`retired_items` in the run
summary). A KEV item is dropped this way only when it left the manifest or the scope: the other
watch alerts and tracks it, under its own check id, with a new due.

`github.page_allowed_sources` in the same file lists the KEV sources the notify step accepts a
page from; a test fails when the two sections disagree. Every other match goes to **Teams**. Low-confidence matches never page, whatever
the rules file says; this is enforced in the code and in the payload schema
(`page: true` requires `confidence: high` and `status: FAIL`).

Severity: KEV entries are reported as critical (exploited in the wild). MSRC
Important maps to high, Moderate to medium; GitHub "moderate" to medium;
Fortinet from the CSAF CVSS base severity (or the RSS CVSS score). Feeds with
no severity (dotnet announcements) are reported as medium and the summary says
so.

Routes: `page`, `teams` and `status`. Each sink lists the routes it takes in
`config.yml`. `status` is one PASS, FAIL or ERROR record per feed per run; it
goes to stdout and the file sink only, so Teams is not flooded on every run.
A feed that is ERROR on two runs in a row gets one Teams alert (see State
handling).

## Alert payload

Shared by every harness check; see `alert-payload.schema.json`:

```json
{"schema_version": "2.0", "check_id": "repo-watch", "source": "cisa_kev",
 "severity": "critical", "status": "FAIL", "confidence": "high",
 "title": "fortigate-vpn: CVE-2024-21762 Fortinet FortiOS Out-of-Bound Write Vulnerability",
 "summary": "... Match: product 'FortiOS', version not evaluated; confidence high. Owner: <network-owner>. ...",
 "component_id": "fortigate-vpn", "advisory_id": "CVE-2024-21762",
 "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-21762", "run_url": "https://github.com/<org>/<repo>/actions/runs/<id>",
 "dedup_key": "repo-watch:cisa_kev:CVE-2024-21762:fortigate-vpn", "page": true,
 "timestamp": "2026-12-14T12:00:00Z"}
```

ERROR records have `component_id` and `advisory_id` set to null.

## Adding a component

1. Add an entry to the stack manifest (`.harness/stack-manifest.yml` in a
   product repo) with `id`, `vendor`, `product`,
   `version` (or `unknown`), `internet_facing`, `owner` and a `match` block.
2. Prefer exact identifiers: `packages` for anything on the GitHub Advisory
   Database, `products` and anchored `product_patterns` as MSRC, KEV or the
   Fortinet CSAF spell the product, `cpe` for NVD. Keep `keywords` few and
   specific; they only ever give low confidence. For a component KEV lists,
   copy `kev_product_patterns` and `kev_canary` from the template
   (`harness/templates/settings/stack-manifest.yml`); an unknown key is a
   configuration error. Set `managed_by: vendor` for a service the vendor
   patches, and `scope: estate` for a shared cloud or network component (see
   Paging rules: vendor-managed and estate components).
3. Run the tests. `tests/test_config.py` loads the shipped manifest.
4. Decide about history. The next run sees that the manifest changed, reads
   each feed's long history once and alerts on every advisory that matches the
   new component. To hold back the non-KEV history, run the workflow by hand
   with the baseline box ticked straight after merging (`--baseline`): that run
   is ERROR `baseline_run`, names what it absorbed in one Teams post, and still
   alerts KEV and paging matches (see Baseline procedure).

## Adding a feed

1. Write `advisory_watch/feeds/<name>.py` with a `FeedAdapter` subclass that
   sets `feed_id` and implements `fetch(ctx) -> FeedResult`. Use `ctx.http.get`
   (never `requests` directly), check the shape of what you parse and call
   `require(...)` or raise `FeedError` when it is wrong. Return `Advisory`
   objects with `Affected` entries.
2. Register it in `advisory_watch/feeds/__init__.py` and add its host to
   `ALLOWED_HOSTS` in `advisory_watch/http.py`.
3. Add it to `config.yml`. With `--baseline-if-missing` (as in the workflow), a
   feed with no state yet is baselined on its first run, so switching it on
   does not flood Teams: its non-KEV matches are absorbed and listed in the run
   archive (`baseline_absorbed` in `advisory-watch-summary.json`) and the
   dashboard, not in Teams. That run is BASELINE (exit 0, quiet) unless it also
   found new alerts (FAIL) or an ERROR.
4. Record a fixture response in `tests/fixtures/`, map its URL in
   `tests/conftest.py`, and add a parse test and a malformed-input test.
5. If the source asks for a slower cadence, set `min_interval_minutes` on the
   adapter (NVD uses 120).

## State handling

State is one JSON file, `<state_dir>/state.json`, written atomically. Per feed
it holds `seen` (dedup key to first-alerted time: matches that were alerted),
`seen_baseline` (matches a baseline absorbed without an alert), `consecutive_errors`,
`last_status`, `last_run`, `last_success`, `last_attempt`, `baselined_at`, and a
small adapter `cache` (the Fortinet CSAF product lists). The file has
`schema_version: 3` (4.0.0); an older file is treated as missing and re-seeded:
a schema 1 file because its `seen` mixed alerted and absorbed matches, a schema 2
file because its dedup keys start with the check id from before 4.0.0
(`advisory-watch`, now `repo-watch`). The tracked-items file (`tracked.json`) rose
to schema 2 for the same reason; an older one is moved aside and the open items
are tracked again from that run. A re-seed alerts a KEV match again (it pages
once) and absorbs the rest.

- The dedup key is `check_id:feed:advisory_id:component_id`. A match is marked
  seen once every sink on its route accepted it. In CI the watch's own sink is
  the file the notify step reads, so "accepted" is not yet "delivered": the
  workflow saves the watch state only when notify delivered everything (notify
  exit 0, and the Azure login worked when Azure is on). A Teams outage, a failed
  Azure login or Logs Ingestion call, or any alert that reached no channel (a
  page, or a Teams-route match, with no Teams webhook and no Azure: 3.3.1)
  leaves the state unsaved and the run red; the next run finds the same matches
  and sends them again (a KEV page included), so a match is not lost. Without
  Azure, `TEAMS_WEBHOOK_URL` is therefore required: with neither, every run
  with a new match is red until one is set.
- Notify records an alert as open per channel (Teams, Azure). It folds a
  repeat of an open alert to the `summary` route for a channel only after
  that channel took the first send, so a channel that missed the first send
  still gets it. A Teams post that keeps failing is a final failure from its
  third attempt (`retry.max_attempts`), and every run until Teams takes it is
  ERROR. A page row Azure refused is sent again as a page.
- A match that was alerted is sent again when its level rises: low confidence
  to high, or not paging to paging (for example after a manifest fix).
- A feed counts as unseeded until its first successful run, so a feed that was
  ERROR during a baseline is still baselined (with `--baseline-if-missing`)
  when it recovers, instead of flooding.
- **A baseline never absorbs a KEV or paging match.** On any baseline run
  (`--baseline`, a re-seeded state, a feed's first good run) such a match alerts
  as usual. Every other new match goes to `seen_baseline` and is listed in the
  run summary (`baseline_absorbed` in `advisory-watch-summary.json`). The run is
  never a pass: a re-seeded state (`state_reset`) or a manual baseline
  (`baseline_run`) is ERROR and names the absorbed matches in one Teams post; a
  new feed's first good run is BASELINE, quiet (no Teams post). EST-01 (the nightly KEV sweep)
  counts only `seen` as recorded: a KEV match found only in `seen_baseline`
  fails it with `kev_match_absorbed_by_baseline`.
- An ERROR feed leaves its `seen` set and cache untouched and increments
  `consecutive_errors`. When it reaches 2 (`advisory_watch.error.escalate_after_consecutive` in alert-routes.yml),
  one ERROR alert goes to Teams. It is not repeated on every run after that. A
  good run resets the count.
- A corrupt state file is moved aside as `state.json.corrupt-<time>`.

**Why `actions/cache` and not a state branch.** A state branch needs the job to
push, which means `permissions: contents: write` on a scheduled job, and a
token that can write to the repo running every few hours. The workflow is meant to
run with `contents: read` only. `actions/cache` works under that, needs no extra
secret, and its writes cannot touch code. The cost: cache entries are immutable
(so every run saves under a new key, `repo-watch-state-<run_id>-<attempt>`,
and restores the newest by prefix), they are evicted after 7 days unused or
when the repo's 10 GB cache limit is reached, and they are scoped to the
branch. The workflow protects against eviction with `--baseline-if-missing`: a
missing or unreadable state is re-seeded and raises one ERROR alert saying so,
instead of flooding Teams with every historical advisory. KEV and paging
matches still alert. The ERROR alert names every match it absorbed (up to 25,
the rest in the run summary) and every feed it could not read, so the gap can
be checked by hand. The save step runs only when notify delivered everything
(see above), so a run that could not deliver is repeated rather than lost; the
price is that such a run does not save its feed ERROR counts either. The
concurrency group never cancels a run in progress, so two runs cannot race on
the cache.

## Baseline procedure

On day one every feed holds years of history. So:

1. Fill in `.harness/stack-manifest.yml` with real versions and owners.
2. Connect Teams (or Azure) first: a page that reaches no channel keeps the run
   red and the state unsaved (SETUP-GUIDE 1.7 and 1.10).
3. Run the workflow by hand. With no saved state the run is a baseline anyway
   (`--baseline-if-missing`, ERROR `state_reset`); ticking the baseline box
   makes it a manual baseline (ERROR `baseline_run`). Either way it reads every
   feed and absorbs every current non-KEV match without an alert (named in one
   Teams post and in the run summary). **KEV and paging matches are never
   absorbed:** they alert, and page, on this run too (if you uncommented the
   FortiGate component in the manifest, CISA KEV alone has 21 FortiOS entries that page; a repo
   that does not run it gets none). Expect those pages and check each against the
   KEV due date; EST-01 counts a KEV match as recorded only once it was
   alerted. Fortinet advisories over the per-run CSAF budget are read on the
   next run, not marked baselined unread, so a FortiOS item cannot slip past.
4. Check the job summary: every feed should have been read. A feed that was
   ERROR stays unseeded and is baselined on its first good run (BASELINE,
   quiet), so nothing needs repeating by hand.
5. From then on the schedule alerts only on new matches.

Re-baseline after a large manifest change if historical matches for the change
are not wanted. Locally, `--baseline` with a throwaway `--state-dir` shows what
the baseline would record.

## Known limits

- **Lookback windows.** GitHub Advisory Database (30 days `updated`), NVD (7
  days), MSRC (45 days) and dotnet/announcements (newest 50 issues) read a
  window. When the manifest changes (a component, package or version), each of
  these feeds reads a long history once on its next good run (GHSA without the
  window, NVD 119 days, MSRC 400 days, 100 announcements), so a new component
  or a corrected version is checked against older advisories too. The summary
  says `full_history: true` for that run.

- **Versions are mostly unknown.** With `unknown` versions most matches are
  "version not evaluated", which is noisy but safe. Nothing checks the manifest
  versions: EST-02 checks the repo's `global.json` and target frameworks, not
  the manifest. Keep them current by hand.
- **KEV has no version data**, so KEV matches never narrow by version.
- **Platform services** (App Service, Functions, Key Vault, Entra ID, Azure SQL)
  are matched only on MSRC product names. Microsoft fixes most cloud CVEs
  server-side; an alert there often needs only a check that no customer action
  is required.
- **Cross-feed duplicates.** The same CVE can alert once per feed (for example
  MSRC, GitHub advisories and dotnet announcements for one .NET CVE). Dedup is
  per feed by design, so a later KEV listing still pages.
- **No re-alert on change.** A later severity increase on an already-seen
  advisory does not re-alert, except through KEV (a different feed).
- **Windows of view.** MSRC reads documents released in the last 45 days; the
  GitHub Advisory Database query looks back 30 days by `updated`; the
  dotnet/announcements query reads the latest 50 issues; Fortinet's RSS holds
  about 50 items. A run gap longer than these windows can miss advisories.
- **Fortinet CSAF** is fetched for a new item (up to 60 per run), again when
  the RSS item changes (a revision) and every `refresh_hours` (24), and on a
  baseline run like any run. Items over the per-run budget wait for the next
  run.
- **ASP.NET Zero** has no public advisory feed. Only ASP.NET Boilerplate is
  watched.
- **NVD** matches on CPE without evaluating the configuration version ranges,
  so `microsoft:.net` returns old .NET Framework and .NET Core CVEs. It is off by
  default and limited to one poll every 2 hours.
- **Dependencies are pinned by version, not by hash.** `pip install
  --require-hashes` would need hashes for the transitive dependencies of
  `requests` as well.
- **Sinks.** The watch's own `azure_monitor` and `uptimerobot_heartbeat` sinks
  are interface stubs; enabling either is a configuration error. In the
  workflow, Azure rows and the heartbeat come from the shared notify and
  heartbeat steps instead. The heartbeat pings only when the watch and notify
  both ran (exit 0 or 2); a configuration error or a crash does not ping. The
  Teams card has not been tested against a real Workflows webhook.
- **GitHub rate limit.** Unauthenticated, a run uses about 4 to 5 GitHub API
  calls (60 an hour allowed). The workflow passes the job's own read-only
  token.
- **Escalation needs Azure.** A critical internet-facing match escalates after
  24 hours through the Azure overdue rule; without Azure it is tracked in the
  run archive only.

## VERIFY items

Searched with `grep -rn VERIFY`. Each one is a fact to confirm before relying on
the watch:

- `stack-manifest.yml`: App Service OS (Windows or Linux) for the runtime pack
  packages.
- `feeds/abp_github.py`: how the ASP.NET Zero licence holder is told about
  security fixes.
- `feeds/github_advisories.py`: the `updated` date-range filter stays supported.
- `feeds/nvd.py`: the date format and 120-day range limit;
  `virtualMatchString` with a wildcard part (`cpe:2.3:*:vendor:product`). Both
  worked in the smoke run, but neither is documented as stable.
- `sinks/teams.py`: the card renders in the team's channel, and the Workflows
  webhook host is on the allowlist (`.logic.azure.com`, `.powerplatform.com`,
  `.azure-api.net`).
- `sinks/azure_monitor.py`: API version and stream name, when built.
