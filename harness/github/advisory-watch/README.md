# advisory-watch (prototype)

An hourly watcher for new vulnerabilities in the parts of the stack that
Dependabot cannot see: the FortiGate, the .NET runtime that App Service and
Functions supply, ASP.NET Boilerplate and ASP.NET Zero, Azure platform services,
Entra ID and GitHub Actions. It is part of the preventive security harness
(harness/README.md#what-runs-when). Dependabot stays responsible for the NuGet
packages in the repo.

Each run:

1. reads every enabled public feed;
2. matches each advisory against `stack-manifest.yml`;
3. drops anything already alerted (dedup state);
4. decides per match whether it pages, using the `advisory_watch` section of `alert-routes.yml`;
5. sends alerts to the configured sinks as the shared harness payload;
6. saves state and writes a harness result file.

A feed that cannot be reached or parsed is ERROR for that run, never PASS, and
the other feeds still run.

## Layout

| Path | What it is |
|---|---|
| `stack-manifest.yml` | The components the team runs (example values) |
| `config.yml` | Feeds on or off, feed options, sinks, state directory |
| `alert-payload.schema.json` | JSON Schema for the shared alert payload |
| `advisory_watch/feeds/` | One module per feed, all `FeedAdapter` subclasses |
| `advisory_watch/sinks/` | `stdout`, `file`, `teams`, and the stubs `azure_monitor` and `uptimerobot_heartbeat` |
| `advisory_watch/matching.py`, `rules.py`, `state.py`, `runner.py` | Matching, paging, state, the run |
| `tests/` | pytest suite, recorded fixtures in `tests/fixtures/`, no live network |
| `workflow-example.yml` | Example GitHub Actions workflow (not under `.github/`) |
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
`--manifest`, `--rules`.

Exit codes follow the harness contract: `0` run completed (new matches are
reported, but the watch never blocks anything), `2` ERROR (a feed failed, an
alert could not be delivered, the state was reset, or a baseline ran: reasons
`state_reset`, `baseline_run`, `baseline_absorbed`), `3` configuration error.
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
   - If either is unknown: confidence comes from `unknown_version_confidence`
     in `alert-routes.yml` `advisory_watch` (default **high**). This is deliberate. The FortiOS
     version is unknown today, and with `low` a KEV entry for FortiOS could
     never page.
2. **Keyword match** on title and summary, word-bounded: always **low**.

Special cases:

- KEV matches are strict: vendor plus product. For KEV entries filed under
  "Multiple Products", the entry's own text is offered as the product name, so
  an unanchored pattern such as `\bFortiOS\b` names it, but the vendor must
  still match exactly. Switch off with `multiple_products_text_match: false`.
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
| `critical-internet-facing` | Severity critical, the component is `internet_facing: true`, high confidence | still open after 24 hours |

"Open" means no decision yet in `<settings>/advisory-decisions.yml` (advisory id, component id,
`affected` or `not_affected`, owner, date; template in `harness/templates/settings/`). From the run
that first sees such a match, every run writes it to `advisory-open-items.json` in the run archive
with a fixed `due` (first seen plus the hours above). The notify step sends it to
`HarnessResults_CL` as an `advisory_item` row (state Open), so the Azure overdue rule escalates it
once `due` passes. A decision sends it once more as Resolved and ends the tracking. The item stays
open after the advisory leaves the feed's window, and a baseline never absorbs it. A malformed
decisions file is a configuration error (ERROR), never read as "no decisions".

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
goes to stdout and the file sink only, so Teams is not flooded hourly.

## Alert payload

Shared by every harness check; see `alert-payload.schema.json`:

```json
{"schema_version": "2.0", "check_id": "advisory-watch", "source": "cisa_kev",
 "severity": "critical", "status": "FAIL", "confidence": "high",
 "title": "fortigate-vpn: CVE-2024-21762 Fortinet FortiOS Out-of-Bound Write Vulnerability",
 "summary": "... Match: product 'FortiOS', version not evaluated; confidence high. Owner: <network-owner>. ...",
 "component_id": "fortigate-vpn", "advisory_id": "CVE-2024-21762",
 "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-21762", "run_url": "https://github.com/<org>/<repo>/actions/runs/<id>",
 "dedup_key": "advisory-watch:cisa_kev:CVE-2024-21762:fortigate-vpn", "page": true,
 "timestamp": "2026-12-14T12:00:00Z"}
```

ERROR records have `component_id` and `advisory_id` set to null.

## Adding a component

1. Add an entry to `stack-manifest.yml` with `id`, `vendor`, `product`,
   `version` (or `unknown`), `internet_facing`, `owner` and a `match` block.
2. Prefer exact identifiers: `packages` for anything on the GitHub Advisory
   Database, `products` and anchored `product_patterns` as MSRC, KEV or the
   Fortinet CSAF spell the product, `cpe` for NVD. Keep `keywords` few and
   specific; they only ever give low confidence.
3. Run the tests. `tests/test_config.py` loads the shipped manifest.
4. Decide about history. The next run alerts on every current advisory that
   matches the new component. To hold back the non-KEV history, run once with
   `--baseline` (in CI: run the workflow by hand with `baseline` ticked) straight
   after merging. KEV and paging matches still alert (see Baseline procedure).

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
   does not flood Teams: its non-KEV matches are absorbed and named in one post,
   and that run is ERROR `baseline_absorbed`.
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
`schema_version: 2` (3.3.0); an older file is treated as missing and re-seeded,
because its `seen` mixed alerted and absorbed matches.

- The dedup key is `check_id:feed:advisory_id:component_id`. A match is marked
  seen only after every sink on its route accepted it, so a Teams outage means
  a retry next hour, not a lost alert. In CI the watch's own sink is the file
  the notify step reads, so the workflow saves the watch state only when notify
  delivered everything (Teams, and Azure Monitor when it is on). A failed Azure
  login or Logs Ingestion call leaves the state unsaved and the run red; the
  next run finds the same matches and sends them again (a KEV page included).
- A match that was alerted is sent again when its level rises: low confidence
  to high, or not paging to paging (for example after a manifest fix).
- A feed counts as unseeded until its first successful run, so a feed that was
  ERROR during a baseline is still baselined (with `--baseline-if-missing`)
  when it recovers, instead of flooding.
- **A baseline never absorbs a KEV or paging match.** On any baseline run
  (`--baseline`, a re-seeded state, a feed's first good run) such a match alerts
  as usual. Every other new match goes to `seen_baseline`, is listed in the run
  summary (`baseline_absorbed` in `advisory-watch-summary.json`) and named in one
  Teams post, and the run is ERROR, never a pass. EST-01 (the nightly KEV sweep)
  counts only `seen` as recorded: a KEV match found only in `seen_baseline`
  fails it with `kev_match_absorbed_by_baseline`.
- An ERROR feed leaves its `seen` set and cache untouched and increments
  `consecutive_errors`. When it reaches 2 (`advisory_watch.error.escalate_after_consecutive` in alert-routes.yml),
  one ERROR alert goes to Teams. It is not repeated every hour after that. A
  good run resets the count.
- A corrupt state file is moved aside as `state.json.corrupt-<time>`.

**Why `actions/cache` and not a state branch.** A state branch needs the job to
push, which means `permissions: contents: write` on a scheduled job, and a
token that can write to the repo running every hour. The workflow is meant to
run with `contents: read` only. `actions/cache` works under that, needs no extra
secret, and its writes cannot touch code. The cost: cache entries are immutable
(so every run saves under a new key, `advisory-watch-state-<run_id>-<attempt>`,
and restores the newest by prefix), they are evicted after 7 days unused or
when the repo's 10 GB cache limit is reached, and they are scoped to the
branch. The workflow protects against eviction with `--baseline-if-missing`: a
missing or unreadable state is re-seeded and raises one ERROR alert saying so,
instead of flooding Teams with every historical advisory. KEV and paging
matches still alert. The ERROR alert names every match it absorbed (up to 25,
the rest in the run summary) and every feed it could not read, so the gap can
be checked by hand. The save step runs with `if: always()`, so ERROR
counts survive failed runs, and the concurrency group never cancels a run in
progress, so two runs cannot race on the cache.

## Baseline procedure

On day one every feed holds years of history. So:

1. Fill in `stack-manifest.yml` with real versions and owners.
2. Run the workflow by hand with `baseline` ticked. This reads every feed and
   absorbs every current non-KEV match without an alert (named in one Teams
   post and in the run summary). **KEV and paging matches are never absorbed:**
   they alert, and page, on this run too (CISA KEV alone has 21 FortiOS entries
   that would page). Expect those pages, and record each as affected or not
   affected; EST-01 counts a KEV match as recorded only once it was alerted.
   The run is ERROR (`baseline_run`), never a pass.
3. Check the job summary: every feed should have been read. Anything ERROR must
   be fixed and the baseline repeated for that feed (`--feed <id> --baseline`).
4. From then on the schedule alerts only on new matches.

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

- **Prototype language.** The original design assumed PowerShell 7 for harness glue and "no
  Python toolchain". This was built in Python 3.12 on request; the team should
  decide whether to keep it or port it.
- **Versions are mostly unknown.** With `unknown` versions most matches are
  "version not evaluated", which is noisy but safe. The nightly check (EST-02)
  is meant to keep manifest versions current.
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
- **Fortinet CSAF** is fetched once per new item (up to 60 per run). Items seen
  during `--baseline` are never enriched or reported.
- **ASP.NET Zero** has no public advisory feed. Only ASP.NET Boilerplate is
  watched.
- **NVD** matches on CPE without evaluating the configuration version ranges,
  so `microsoft:.net` returns old .NET Framework and .NET Core CVEs. It is off by
  default and limited to one poll every 2 hours.
- **Dependencies are pinned by version, not by hash.** `pip install
  --require-hashes` would need hashes for the transitive dependencies of
  `requests` as well.
- **Sinks.** `azure_monitor` and `uptimerobot_heartbeat` are interface stubs;
  enabling either is a configuration error. The Teams card has not been tested
  against a real Workflows webhook.
- **GitHub rate limit.** Unauthenticated, a run uses about 4 to 5 GitHub API
  calls (60 an hour allowed). The workflow passes the job's own read-only
  token.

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
  webhook host is on the allowlist.
- `sinks/azure_monitor.py`: API version and stream name, when built.
