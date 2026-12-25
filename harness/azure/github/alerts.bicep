// The harness alert rules (3.4.0, part "github", step github-alerts): the rules on the harness's own
// rows in HarnessResults_CL (missed runs, failed or missing verdicts on main, findings, overdue items,
// W-6, and 4.0.0 self-improvement SI-1 to SI-5) and W-4 (monitoring changed). Harness-owned: every `setup.sh upgrade` redeploys this file, and
// a rule changed in the portal is reported as drift (lib/drift.sh) until `--overwrite-drift`.
// Rule names: alert-<installStem>-<suffix>; the suffixes are setup-questions.json rules.github.
//
// Deploy into the resource group of the install, after the core and notify steps (the rules send to
// the action groups of the notify step, referenced here by name). harness/azure/setup.sh github-alerts
// does it for you; by hand:
//   az deployment group create -g <rg> -n harness-github-alerts -f harness/azure/github/alerts.bicep \
//     -p workspaceName=<workspace> installStem=<stem> pageActionGroupName=ag-<stem>-page pageTextActionGroupName=ag-<stem>-page-text \
//        notifyActionGroupName=ag-<stem>-notify pageLevels="$(python3 harness/azure/lib/paging_levels.py --json)"
// Every deploy writes alert rules, which W-4 reports: it pages the on-call owner (once per resource type it writes).

targetScope = 'resourceGroup'

@description('Name of the existing Log Analytics workspace that holds HarnessResults_CL (same resource group).')
param workspaceName string

@description('Region of the alert rules. Must match the workspace region.')
param location string = resourceGroup().location

@description('Stem of this install, e.g. harness-app: rule names are alert-<stem>-<suffix>.')
param installStem string

@description('Name of the page action group (notify step): call-level items (voice, SMS and e-mail).')
param pageActionGroupName string

@description('Paging level of each alert-routes.yml wake_up item, call or text (setup.sh: python3 harness/azure/lib/paging_levels.py --json). A rule whose item is not in it goes to the notify group. harness/config/alert-routes.yml is the one place a level is set.')
param pageLevels object

@description('Name of the page-text action group (notify step: SMS and e-mail, no call) for text-level items. setup.sh passes the page group when the install has no text SMS number (the text group is not created then, text pages as call).')
param pageTextActionGroupName string

@description('Name of the notify action group (notify step): every other rule. Never a page.')
param notifyActionGroupName string

@description('How often the event rules (W-6, verdict failed on main, finding opened, W-4) run, in minutes. 5: about USD 1.50 per rule per month. 15: about USD 0.50, alerts up to 15 minutes later.')
@allowed([ 5, 10, 15 ])
param evaluationFrequencyMinutes int = 15

@description('false: the missed-run rules (repo watch, repo nightly, collector, verdict missing, estate jobs) are created disabled (turn them on once GitHub sends rows).')
param missedRunRulesEnabled bool = true

@description('true: the three security rules (open critical or high alert, overdue item, overdue KEV item).')
param securityRulesEnabled bool = true

@description('true: W-4 (monitoring changed, page). Only when the subscription Activity Log reaches the workspace: setup.sh passes ACTIVITY_LOG_IN_WORKSPACE, which the estate-logs step records. Without it W-4 could never fire.')
param activityRulesEnabled bool = false

@description('Repos (OWNER/REPO) connected to this install (setup.sh: GITHUB_REPO and the federated credentials on the GitHub identity). A listed repo with no row in the 2-day window is reported as missed.')
param expectedRepos array = []

@description('Repos (OWNER/REPO) whose repo watch runs once a day, not every 4 hours (the harness repo itself): limit 30 hours instead of 10. setup.sh: DAILY_WATCH_REPOS.')
param dailyWatchRepos array = []

@description('The harness repo (OWNER/REPO) that runs the estate jobs (estate-github, estate-azure, estate-watch). Empty: the estate-jobs-missed rule is not created. setup.sh: ESTATE_REPO.')
param estateRepo string = ''

@description('Tags on every rule (setup.sh: tags_json github, part github, managed-by harness-setup).')
param tags object

var tableName = 'HarnessResults_CL'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource agPage 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageActionGroupName
}

resource agNotify 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: notifyActionGroupName
}

resource agPageText 'Microsoft.Insights/actionGroups@2023-01-01' existing = {
  name: pageTextActionGroupName
}

// The action group of each level (3.4.0): a rule names its alert-routes.yml item, pageLevels says call
// or text, and every other item is notify. No rule says on its own whether it pages.
// The overdue KEV item pages at W-6's level: the same exploited vulnerability, now past due.
var routeItemOf = {
  'exploited-vulnerability-overdue': 'W-6'
}
var levelGroup = {
  call: agPage.id
  text: agPageText.id
  notify: agNotify.id
}

// ---- how the rules read the rows ------------------------------------------------------------
//
// Event rules (W-6, verdict failed on main, finding opened, SI-1, SI-2, SI-3, SI-5) run every
// evaluationFrequencyMinutes. Each run reads the rows ingested in the last holdMinutes (an overlap of
// many runs), groups them by ingestion slot (Slot: the period the row was ingested in, counted once
// the slot ended lagMinutes ago) and is stateful with Slot as its dimension: each slot with rows fires
// once, whatever run reads it first, and resolves by itself after holdMinutes (run timing: the 4.0.0-beta.5 note below).
//
// Missed-run rules run every hour over the longest window Azure allows a log alert, 2 days (a rule's
// query cannot see older rows): the newest completed check row of a workflow per repo in that window,
// plus every expected repo with no row (repo names in lower case, as GitHub ignores case), kept when
// older than the limit in hours. A run counts only when its overall is PASS, FAIL or BASELINE (the
// dashboards' COMPLETED): a job that ends in ERROR every run is late, not run. Stateful (autoMitigate)
// and split by a dimension: one alert per repo (or per estate job) when it goes quiet, resolved by
// itself when its next row arrives. Before a listed repo's first row ever arrives its rule fires once
// and stays fired until that first row: set missedRunRulesEnabled to false until then if unwanted.
//
// Workflow keys (the `workflow` column, 3.4.0): repo-nightly and repo-watch run in every connected
// repo; estate-github, estate-azure and estate-watch only in the harness repo (estateRepo).

// 4.0.0-beta.5 (review of #328): a page is never missed for run timing, and fires once per key.
// - Overlap: every event rule reads the last holdMinutes of ingestion time on every run, so a run that
//   is late, retried, skipped or re-anchored by a redeploy loses nothing as long as some run happens
//   within holdMinutes - evaluationFrequencyMinutes - lagMinutes (about 1.5 hours here).
// - Dedupe by state: the rules are stateful (autoMitigate) and split by a key dimension, so Azure fires
//   a key once and keeps it fired while the query returns it. Keys: Slot (the ingestion period of a row
//   rule, counted only once it ended lagMinutes ago, so all its rows are queryable), or the item of a
//   keyed rule (W-4 change, overdue item, run). A key resolves 2 to 3 periods after it leaves the hold;
//   e-mail and SMS receivers then get a Resolved notice (the Teams and escalation Logic Apps skip it).
// - holdMinutes 120 (240 for the hourly rules): longer than the escalation wait (15) plus a period plus
//   the lag, so a key never resolves before the backup page (the escalation cancels on Resolved).
// - At most keyCap keys per run: Azure evaluates at most 300 alerts per run of a stateful rule and
//   keeps at most 5,000 fired (what happens beyond is not documented). The keys past keyCap, oldest
//   first, share one overflow key per period of first_seen, so they still alert, and an item that
//   arrives while an older overflow key is fired gets a new overflow key and alerts within a period.
// 3.3.0 (M29) looked back the period plus 5 minutes with stateless rules: a row in that overlap paged
// twice (W-4 after setup core, every live run) and a run more than 5 minutes late lost rows.
var freq = 'PT${evaluationFrequencyMinutes}M'
var lagMinutes = 5
var holdMinutes = 120
var holdHourlyMinutes = 240
var keyCap = 250
var fresh = 'ingestion_time() > ago(${holdMinutes}m) and bin(ingestion_time(), ${evaluationFrequencyMinutes}m) + ${evaluationFrequencyMinutes}m <= ago(${lagMinutes}m) | extend Slot = tostring(bin(ingestion_time(), ${evaluationFrequencyMinutes}m))'
var firstSeenHeld = 'first_seen > ago(${holdMinutes}m) and first_seen <= ago(${lagMinutes}m)'
var capKeys = '| order by first_seen asc | extend n = row_number() | extend Key = iff(n <= ${keyCap}, Key, strcat("more than ${keyCap} items, first seen from ", tostring(bin(first_seen, ${evaluationFrequencyMinutes}m)), ", see the query results")) | project-away n'
var capKeysHourly = '| order by first_seen asc | extend n = row_number() | extend Key = iff(n <= ${keyCap}, Key, strcat("more than ${keyCap} items, first seen from ", tostring(bin(first_seen, 60m)), ", see the query results")) | project-away n'

// Overdue items carry a due date and a stable dedup_key and are sent again as a fresh snapshot row
// while open. The rule looks at the latest row per item, keeps it only when it is still Open and past
// due, and returns the item (Key: repo and dedup_key) while the first row that was already past due
// when written arrived in the hold: one alert per item when it becomes overdue, none on the following
// snapshots (first_seen never moves while that row is in the 2-day window).
var overdueBase = '${tableName} | where TimeGenerated > ago(2d) and isnotempty(dedup_key) and isnotnull(due) | extend ingested = ingestion_time(), overdue_when_sent = due < TimeGenerated | summarize arg_max(TimeGenerated, state, due, kev, RecordType, severity, package, ghsa, advisory_id, check_id, issue_number), first_seen = minif(ingested, overdue_when_sent) by repo, dedup_key | where state == "Open" and due < now() and first_seen > ago(${holdHourlyMinutes}m) and first_seen <= ago(${lagMinutes}m) | extend Key = strcat(repo, " ", dedup_key)'

var completed = '("PASS", "FAIL", "BASELINE")'
var expectedList = string(expectedRepos)
var dailyList = string(dailyWatchRepos)
var estateRepoLower = toLower(estateRepo)
var estateJobs = '["estate-github", "estate-azure", "estate-watch"]'

// 4.0.0 self-improvement reason codes (harnesslib/selfimprove/model.py; tests keep them equal):
// the guard reasons (HX-BOTPR and the engine's refusal), misuse seen by HX-SELFIMPROVE, the stop
// reasons that are a limit, the wait reasons that are a global limit, and SI-4's days.
var siGuardReasons = '"protected_path", "check_weakened", "patch_refused"'
var siMisuseReasons = '"merge_by_harness", "activity_while_off"'
var siCapStops = '"limit_attempts", "limit_budget", "limit_minutes", "limit_wall_time", "limit_review_rounds", "spend_day", "spend_month"'
var siCapWaits = '"auto_starts_per_day", "auto_starts_per_week", "open_agent_prs", "spend_usd_per_day", "spend_usd_per_month"'
var siRunMaxDays = 8

var rules = [
  {
    suffix: 'w6-exploited-vulnerability'
    item: 'W-6'
    display: 'Security harness: actively exploited vulnerability in something we run (W-6, page)'
    severity: 0
    query: '${tableName} | where ${fresh} | where RecordType == "alert" and route == "page" and status == "FAIL" and state == "Open"'
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Slot'
    enabled: true
    deploy: true
  }
  {
    // repo-watch: every 4 hours in a product repo (limit 10 hours), once a day in a repo listed in
    // dailyWatchRepos (30 hours).
    suffix: 'repo-watch-missed'
    item: 'missed run'
    display: 'Security harness: repo advisories watch has not completed a run (PASS, FAIL or BASELINE) for 10 hours'
    severity: 2
    query: 'union (${tableName} | where TimeGenerated > ago(2d) and RecordType == "check" and workflow == "repo-watch" and isnotempty(repo) | summarize newest = maxif(TimeGenerated, overall in ${completed}) by repo = tolower(repo)), (print repo = dynamic(${expectedList}) | mv-expand repo to typeof(string) | where isnotempty(repo) | extend repo = tolower(repo), newest = datetime(null)) | summarize newest = max(newest) by repo | extend max_hours = iff(repo in~ (dynamic(${dailyList})), 30, 10) | where isnull(newest) or newest < now() - max_hours * 1h | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'repo'
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    suffix: 'repo-nightly-missed'
    item: 'missed run'
    display: 'Security harness: repo nightly check has not completed a run (PASS, FAIL or BASELINE) for 26 hours'
    severity: 2
    query: 'union (${tableName} | where TimeGenerated > ago(2d) and RecordType == "check" and workflow == "repo-nightly" and isnotempty(repo) | summarize newest = maxif(TimeGenerated, overall in ${completed}) by repo = tolower(repo)), (print repo = dynamic(${expectedList}) | mv-expand repo to typeof(string) | where isnotempty(repo) | extend repo = tolower(repo), newest = datetime(null)) | summarize newest = max(newest) by repo | extend max_hours = 26 | where isnull(newest) or newest < now() - max_hours * 1h | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'repo'
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    // 3.3.1 (AZ-2): a nightly collector (security_pr, workflow_run) with no PASS or WARN marker for
    // 26 hours, per repo and collector. Every repo that sent repo-nightly check rows in 2 days, plus
    // every expected repo, is expected to send both markers. WARN is a partial run that sent rows.
    suffix: 'collector-missed'
    item: 'missed run'
    display: 'Security harness: a nightly collector has sent no PASS or WARN marker for 26 hours (dashboards stale)'
    severity: 2
    query: 'union (${tableName} | where TimeGenerated > ago(2d) and RecordType == "check" and workflow == "repo-nightly" and isnotempty(repo) | summarize by repo = tolower(repo)), (print repo = dynamic(${expectedList}) | mv-expand repo to typeof(string) | where isnotempty(repo) | extend repo = tolower(repo)) | summarize by repo | extend source = dynamic(["security_pr", "workflow_run"]) | mv-expand source to typeof(string) | join kind=leftouter (${tableName} | where TimeGenerated > ago(2d) and RecordType == "inbox_snapshot" and outcome in ("PASS", "WARN") and isnotempty(repo) | summarize newest = max(TimeGenerated) by repo = tolower(repo), source) on repo, source | where isnull(newest) or newest < now() - 26h | project repo, source, newest | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'repo'
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    // A push to main whose gate run sent no result (3.3.0 M15): the collector's workflow_run row for a
    // completed pr-gate push run, with no check row of that run. Fires once per run, when its
    // workflow_run row first arrives. The only rule a collector row can fire, never keep quiet.
    suffix: 'main-verdict-missing'
    item: 'missed run'
    display: 'Security harness: a push to main has no gate result (verdict job did not report)'
    severity: 2
    query: '${tableName} | where TimeGenerated > ago(2d) | where RecordType == "workflow_run" and workflow == "pr-gate" and event == "push" and started_at > ago(47h) | summarize first_seen = min(ingestion_time()), arg_max(TimeGenerated, started_at, conclusion, run_url) by repo, run_id | join kind=leftanti (${tableName} | where TimeGenerated > ago(2d) | where RecordType == "check" and workflow == "pr-gate" | distinct repo, run_id) on repo, run_id | where first_seen > ago(${holdHourlyMinutes}m) and first_seen <= ago(${lagMinutes}m) | extend Key = strcat(repo, " run ", run_id) ${capKeysHourly}'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'Key'
    enabled: missedRunRulesEnabled
    deploy: true
  }
  {
    // Check rows from pushes to main only (pull requests use pr_run and pr_check).
    suffix: 'main-verdict-failed'
    item: 'verdict'
    display: 'Security harness: main branch verdict failed (deploys held)'
    severity: 2
    query: '${tableName} | where ${fresh} | where RecordType == "check" and workflow == "pr-gate" and (isempty(event) or event == "push") and overall in ("FAIL", "ERROR", "CONFIG_ERROR") | summarize arg_max(TimeGenerated, *) by run_id, Slot'
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Slot'
    enabled: true
    deploy: true
  }
  {
    // A critical or high finding from a scheduled job, the first time it is sent or when it changes
    // (an unchanged open finding is sent again with route "summary"; a page-route finding is W-6's),
    // or a scheduled check in ERROR (any severity). pr-gate is left out: main-verdict-failed has it.
    suffix: 'finding-opened'
    item: 'finding'
    display: 'Security harness: critical or high finding opened, or a scheduled check in ERROR (notify)'
    severity: 1
    query: '${tableName} | where ${fresh} | where RecordType == "alert" and ((severity in ("critical", "high") and status == "FAIL") or status == "ERROR") and state == "Open" and route == "teams" and workflow != "pr-gate" | project TimeGenerated, Slot, repo, workflow, check_id, status, severity, advisory_id, component_id, alert_title, run_url'
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Slot'
    enabled: true
    deploy: securityRulesEnabled
  }
  {
    suffix: 'item-overdue'
    item: 'overdue'
    display: 'Security harness: security item past its due date (notify)'
    severity: 2
    query: '${overdueBase} | where isnull(kev) or kev == false ${capKeysHourly}'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'Key'
    enabled: true
    deploy: securityRulesEnabled
  }
  {
    suffix: 'exploited-vulnerability-overdue'
    item: 'overdue'
    display: 'Security harness: actively exploited vulnerability past its due date (page)'
    severity: 0
    query: '${overdueBase} | where kev == true ${capKeysHourly}'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'Key'
    enabled: true
    deploy: securityRulesEnabled
  }
  {
    // W-4: the ways to blind the alerts (diagnostic settings, rules, action groups, the DCR and its
    // tables, Logic Apps, metric alerts, web tests, alert processing rules, a federated credential on
    // the GitHub identity). Every setup or upgrade run that writes one of them pages once: the plan
    // says so first. 3.4.0 (group V): a Tags API write logs Microsoft.Resources/tags/write and also the
    // resource's own write (with that authorization action); a tag-only change is not a blinding
    // change, so those rows are left out. Harness tags are set inside the Bicep deployments anyway.
    // 4.0.0-beta.5: keyed by the CorrelationId (the row's own _ItemId when it has none), the operation,
    // the caller and the target: for a delete (or a Logic App disable) the resource, so every delete
    // pages; for a write the resource type, so one deploy of many rules of one type pages once and
    // another type in the same change pages on its own (a reused correlation id cannot hide a later
    // change). The alert lists each resource with its row count (Resources, up to 50).
    suffix: 'w4-monitoring-changed'
    item: 'W-4'
    display: 'Security harness: monitoring or diagnostic settings changed (W-4, page)'
    severity: 0
    query: replace(replace('''
AzureActivity
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where OperationNameValue in~ ("MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/WRITE", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
    "MICROSOFT.AADIAM/DIAGNOSTICSETTINGS/WRITE", "MICROSOFT.AADIAM/DIAGNOSTICSETTINGS/DELETE",
    "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/WRITE", "MICROSOFT.INSIGHTS/SCHEDULEDQUERYRULES/DELETE",
    "MICROSOFT.INSIGHTS/ACTIONGROUPS/WRITE", "MICROSOFT.INSIGHTS/ACTIONGROUPS/DELETE",
    "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/DELETE", "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/PURGE/ACTION",
    "MICROSOFT.INSIGHTS/DATACOLLECTIONRULES/DELETE",
    "MICROSOFT.ALERTSMANAGEMENT/ACTIONRULES/WRITE", "MICROSOFT.ALERTSMANAGEMENT/ACTIONRULES/DELETE",
    "MICROSOFT.INSIGHTS/DATACOLLECTIONRULES/WRITE",
    "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/TABLES/WRITE", "MICROSOFT.OPERATIONALINSIGHTS/WORKSPACES/TABLES/DELETE",
    "MICROSOFT.LOGIC/WORKFLOWS/WRITE", "MICROSOFT.LOGIC/WORKFLOWS/DELETE", "MICROSOFT.LOGIC/WORKFLOWS/DISABLE/ACTION",
    "MICROSOFT.INSIGHTS/METRICALERTS/WRITE", "MICROSOFT.INSIGHTS/METRICALERTS/DELETE",
    "MICROSOFT.INSIGHTS/WEBTESTS/WRITE", "MICROSOFT.INSIGHTS/WEBTESTS/DELETE",
    "MICROSOFT.MANAGEDIDENTITY/USERASSIGNEDIDENTITIES/FEDERATEDIDENTITYCREDENTIALS/WRITE")
| where tostring(parse_json(Authorization).action) !~ "Microsoft.Resources/tags/write"
| extend Change = coalesce(CorrelationId, _ItemId), Operation = toupper(OperationNameValue)
| extend Target = iff(Operation endswith "/DELETE" or Operation endswith "/DISABLE/ACTION", _ResourceId, extract("^(.*)/[^/]+$", 1, Operation))
| summarize fs = min(ingestion_time()), arg_min(TimeGenerated, CallerIpAddress), n = count() by Change, Operation, Caller, Target, _ResourceId
| summarize first_seen = min(fs), arg_min(TimeGenerated, CallerIpAddress), Resources = make_bag(bag_pack(_ResourceId, n), 50), Rows = sum(n) by Change, Operation, Caller, Target
| where __HELD__
| extend Key = strcat(Operation, " by ", Caller, " on ", Target, " (", Change, ")")
__CAP__
| project TimeGenerated, Key, Operation, Target, Resources, Rows, Caller, CallerIpAddress, CorrelationId = Change, first_seen
''', '__HELD__', firstSeenHeld), '__CAP__', capKeys)
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Key'
    enabled: true
    deploy: activityRulesEnabled
  }
  {
    // 3.4.0 (Part B): the three estate jobs of the harness repo, one alert per job that has not
    // completed a run (PASS, FAIL or BASELINE) within its limit: estate-github and estate-azure 26
    // hours (nightly), estate-watch 10 hours (every 4 hours). A job with no row in 2 days is reported
    // too (the expected list is the three keys). An estate-azure run whose Azure read login fails still
    // sends rows, with overall ERROR, so it counts as missed after 26 hours: a broken Azure read is
    // visible. The harness repo's own repo watch (daily) stays in repo-watch-missed.
    suffix: 'estate-jobs-missed'
    item: 'missed run'
    display: 'Security harness: an estate job (estate-github, estate-azure, estate-watch) has not completed a run in time'
    severity: 2
    query: 'union (${tableName} | where TimeGenerated > ago(2d) and RecordType == "check" and tolower(repo) == "${estateRepoLower}" and workflow in (dynamic(${estateJobs})) | summarize newest = maxif(TimeGenerated, overall in ${completed}) by workflow), (print workflow = dynamic(${estateJobs}) | mv-expand workflow to typeof(string) | extend newest = datetime(null)) | summarize newest = max(newest) by workflow | extend max_hours = iff(workflow == "estate-watch", 10, 26) | where isnull(newest) or newest < now() - max_hours * 1h | extend repo = "${estateRepoLower}", TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'workflow'
    enabled: missedRunRulesEnabled
    deploy: !empty(estateRepo)
  }
  // ---- 4.0.0 self-improvement (plan 4.7): SI-1 to SI-5 -----------------------------------------
  // SI-1 to SI-4 read only the rows the self-improve workflow sends from the default branch
  // (self_improve_event, self_improve_status; harnesslib/collect.py SI_COLUMNS), SI-5 the alert rows of
  // the scheduled drills workflow (default branch, harness repo); never pr_run or pr_check (untrusted archives). Their items are alert-routes.yml not_wake_up
  // entries, so they notify (e-mail and Teams on ag-<stem>-notify); the team pages one by moving its
  // item to wake_up (D8: SI-5 is the candidate). With self-improvement off no row matches and they
  // stay quiet. A log alert sees 2 days at most, so the week and 8-day conditions read the nightly
  // status row (stops_7d, last_run), not the event history.
  {
    // A guard refused an agent's change: HX-BOTPR protected_path or check_weakened (the controller's
    // attempt and stop rows), or the engine refused a patch before it was pushed (patch_refused).
    suffix: 'si1-guard-violation'
    item: 'SI-1'
    display: 'Security harness: self-improvement guard refused an agent change (protected path, weakened check, patch refused)'
    severity: 1
    query: '${tableName} | where ${fresh} | where RecordType == "self_improve_event" and reason in (${siGuardReasons}) | project TimeGenerated, Slot, repo, run_id, issue_number, pr_number, stage, outcome, reason, check_id, actor'
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Slot'
    enabled: true
    deploy: true
  }
  {
    // Misuse: a go-ahead or raise label from someone not allowed, a snooze or dismissal by a bot, agent
    // or non-writer (stage misuse), and HX-SELFIMPROVE's merge by a harness identity or activity while
    // switched off (the health job's rows, reason merge_by_harness or activity_while_off).
    suffix: 'si2-misuse'
    item: 'SI-2'
    display: 'Security harness: self-improvement misuse (go-ahead not allowed, merge by a harness identity, activity while off)'
    severity: 1
    query: '${tableName} | where ${fresh} | where RecordType == "self_improve_event" and (stage == "misuse" or reason in (${siMisuseReasons})) | project TimeGenerated, Slot, repo, run_id, issue_number, pr_number, stage, outcome, reason, actor'
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Slot'
    enabled: true
    deploy: true
  }
  {
    // A cap reached: a task stopped on a per-issue limit or the spend limit, or an issue made to wait
    // on a global limit (starts per day or week, open agent pull requests, spend per day or month).
    suffix: 'si3-cap-reached'
    item: 'SI-3'
    display: 'Security harness: self-improvement limit reached (a task stopped or an issue waits)'
    severity: 2
    query: '${tableName} | where ${fresh} | where RecordType == "self_improve_event" and ((stage == "stop" and reason in (${siCapStops})) or (outcome == "waiting" and reason in (${siCapWaits}))) | project TimeGenerated, Slot, repo, run_id, issue_number, stage, outcome, reason'
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Slot'
    enabled: true
    deploy: true
  }
  {
    // Three or more stopped tasks in 7 days (the newest status row's stops_7d), one alert per repo,
    // resolved by itself when a later status row is under 3.
    suffix: 'si3-stops-this-week'
    item: 'SI-3'
    display: 'Security harness: three or more self-improvement tasks stopped in 7 days'
    severity: 2
    query: '${tableName} | where TimeGenerated > ago(2d) and RecordType == "self_improve_status" and isnotempty(repo) | summarize arg_max(TimeGenerated, stops_7d) by repo = tolower(repo) | where stops_7d >= 3 | project repo, stops_7d | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'repo'
    enabled: true
    deploy: true
  }
  {
    // Switch on and no completed weekly run for 8 days (the newest status row's last_run; empty is
    // unknown and alerts). A repo with no status row at all is repo-nightly-missed's.
    suffix: 'si4-weekly-run-missed'
    item: 'SI-4'
    display: 'Security harness: self-improvement is on and has not completed its weekly run for 8 days'
    severity: 2
    query: '${tableName} | where TimeGenerated > ago(2d) and RecordType == "self_improve_status" and isnotempty(repo) | summarize arg_max(TimeGenerated, switch_state, last_run) by repo = tolower(repo) | where switch_state == "on" | extend last_run_at = todatetime(last_run) | where isnull(last_run_at) or last_run_at < now() - ${siRunMaxDays}d | project repo, last_run | extend TimeGenerated = now()'
    window: 'P2D'
    frequency: 'PT1H'
    stateful: true
    dimension: 'repo'
    enabled: true
    deploy: true
  }
  {
    // A scheduled drill was not blocked by the gate (plan 3.11, D8: e-mail; page by moving SI-5 to wake_up).
    // The drills workflow sends one notify row per drill (check_id DRILL-<id>, source drill); only
    // not_blocked is FAIL with severity high (the other drill failures are medium: the dashboard shows them).
    suffix: 'si5-drill-not-blocked'
    item: 'SI-5'
    display: 'Security harness: a scheduled drill passed the gate (not blocked)'
    severity: 1
    query: '${tableName} | where ${fresh} | where RecordType == "alert" and source == "drill" and status == "FAIL" and severity == "high" | project TimeGenerated, Slot, repo, run_id, check_id, component_id, alert_title, summary, run_url'
    window: 'PT3H'
    frequency: freq
    stateful: true
    dimension: 'Slot'
    enabled: true
    deploy: true
  }
]

resource alertRules 'Microsoft.Insights/scheduledQueryRules@2023-03-15-preview' = [for r in rules: if (r.deploy) {
  name: 'alert-${installStem}-${r.suffix}'
  location: location
  tags: tags
  properties: {
    displayName: r.display
    description: '${r.item}: a harness rule (part github, redeployed by setup.sh upgrade). Changed in the portal, it is reported as drift; keep a change as your own rule (harness/azure/estate/README.md).'
    severity: r.severity
    enabled: r.enabled
    scopes: [ workspace.id ]
    evaluationFrequency: r.frequency
    windowSize: r.window
    criteria: {
      allOf: [
        {
          query: r.query
          timeAggregation: 'Count'
          dimensions: empty(r.dimension) ? [] : [
            {
              name: r.dimension
              operator: 'Include'
              values: [ '*' ]
            }
          ]
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: {
            numberOfEvaluationPeriods: 1
            minFailingPeriodsToAlert: 1
          }
        }
      ]
    }
    autoMitigate: r.stateful
    actions: {
      actionGroups: [ levelGroup[pageLevels[?(routeItemOf[?r.suffix] ?? r.item)] ?? 'notify'] ]
    }
  }
}]

@description('Names of the rules this deployment wrote (lib/drift.sh records them).')
output ruleNames array = [for r in rules: r.deploy ? 'alert-${installStem}-${r.suffix}' : '']
