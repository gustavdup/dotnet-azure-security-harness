# Smoke run, 14 Dec 2026

One live run against the real public feeds, on a developer Mac (Python 3.12.13). The run predates
3.2.0: the "Would page" counts below follow the paging rules of that time. Under today's rules only
KEV pages (`harness/github/advisory-watch/README.md#paging-rules`), so the same run would page 21
times (the CISA KEV FortiOS entries); the other 9 are Teams alerts, and a critical internet-facing
one escalates after 24 hours (with Azure) until it has a decision.

- Command: `python -m advisory_watch --sink stdout --state-dir <temp dir> --summary-json ... --result-file ...`
- `--baseline` off, empty temp state dir, so every current match was reported.
- Sink: `stdout` only. `TEAMS_WEBHOOK_URL`, `GITHUB_TOKEN` and `GH_TOKEN` were unset, so nothing was posted anywhere and GitHub calls were unauthenticated.
- Default config: seven feeds on, NVD off. NVD was then run once on its own (see below).
- Manifest: the example `stack-manifest.yml`, every version `unknown`, so every exact product or package match was "version not evaluated" and high confidence (`unknown_version_confidence: high`).

## Result

Exit code 0. Result file: `STATUS=FAIL REASON=ok PASSED=7 TOTAL=7 NEW_FINDINGS=173`. FAIL here means "new matches found". The advisory watch only alerts and never blocks, so the exit code stays 0.

| Feed | Status | Items read | Matches | High | Low | Would page | Notes |
|---|---|---|---|---|---|---|---|
| cisa_kev | FAIL (matches) | 1826 | 24 | 21 | 3 | 21 | catalogVersion 2026.12.11 |
| fortinet_psirt | FAIL (matches) | 50 | 10 | 10 | 0 | 3 | 50 CSAF documents fetched |
| msrc | FAIL (matches) | 5933 CVEs | 62 | 62 | 0 | 5 | documents 2026-Dec, Dec-2026, 2026-Nov |
| dotnet_announcements | FAIL (matches) | 50 | 37 | 36 | 1 | 0 | |
| dotnet_releases | FAIL (matches) | 26 releases | 14 | 14 | 0 | 0 | 10.0 latest 10.0.16, security release |
| abp_github | FAIL (matches) | 10 | 3 | 0 | 3 | 0 | no repo advisories; 3 releases mention security |
| github_advisories | FAIL (matches) | 23 | 23 | 23 | 0 | 1 | 30-day lookback |
| **Total** | | | **173** | | **7** | **30** | 0 ERROR, 0 delivery failures |

No feed was ERROR in the final run.

### What would have paged (30 under the rules of the time; 21 today)

- 21 CISA KEV entries for FortiOS on `fortigate-vpn`, for example CVE-2024-21762, CVE-2023-27997, CVE-2022-42475, CVE-2018-13379. Six of these are KEV "Multiple Products" entries whose own text names FortiOS (for example CVE-2025-61624).
- 3 Fortinet PSIRT critical FortiOS advisories: FG-IR-26-273, FG-IR-26-268, FG-IR-26-267.
- 5 MSRC critical matches on internet-facing components: CVE-2026-135352 and CVE-2026-139922 (.NET QUIC, `dotnet-runtime`), CVE-2026-109484 (Azure App Service for Linux), CVE-2026-109490 and CVE-2026-120777 (`entra-id`).
- 1 GitHub Advisory Database critical: GHSA-xgmw-vgg5-rr4v (the same .NET QUIC CVE, through the runtime pack packages).

KEV gives no version ranges, so these historical FortiOS entries would page even with a real FortiOS version in the manifest. From 3.3.0 a baseline run no longer absorbs them: KEV and paging matches alert on a baseline run too (the baseline holds back the non-KEV history only), so expect the 21 KEV pages once on the first run and check each against its KEV due date.

### Low-confidence matches (Teams only, 7)

- KEV: two third-party GitHub Actions supply-chain entries (tj-actions/changed-files, reviewdog/action-setup) on keyword "GitHub Actions", and MOVEit Transfer on keyword "Azure SQL".
- dotnet/announcements: one issue with no channel label (CVE-2026-118750), keyword "ASP.NET Core".
- ABP releases v10.5.2, v10.2 and v10.1, whose notes use security words (v10.5.2: "Harden AbpAppViewController").

### Second run (dedup)

Run again straight after, on the same state: all seven feeds PASS, 0 new alerts, 0 pages.

### NVD (optional, run once on its own)

`--feed nvd`, 7-day lookback, no API key: PASS (reachable and parsed), 55 CVEs, 55 high-confidence matches (`microsoft:.net` and `fortinet:fortios`), 5 would page. The `.net` CPE also returns old .NET Framework and .NET Core CVEs modified in the last week. That noise is why NVD stays off by default.

## Problems found by the smoke run and fixed

1. **Fortinet ERROR on the first attempt.** FG-IR-26-278 (a third-party Java CVE) has a valid CSAF document with no products and no `vulnerabilities` section. The adapter treated that as malformed, so the whole feed was ERROR. It now accepts it and keyword-matches the item on its RSS text (low confidence). A regression test and fixture were added.
2. **Keyword noise.** "SSL-VPN" and "SSLVPN" matched SonicWall KEV entries on `fortigate-vpn`. They were removed from the FortiGate keywords.
3. **KEV "Multiple Products".** Seven Fortinet KEV entries, including CVE-2022-40684, use product "Multiple Products" and only matched on keyword (low, no page). The KEV adapter now offers the entry's own text as a product name, so `\bFortiOS\b` names it while the vendor still has to match exactly. It is a config switch (`multiple_products_text_match`) with tests.
4. **MSRC document choice** (found while probing the feeds, before the smoke run). Ordering `/updates` by `CurrentReleaseDate` put 2026-May (revised the same day) above 2026-Nov. Documents are now chosen by `InitialReleaseDate` within 45 days.
