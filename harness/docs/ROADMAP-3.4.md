# Roadmap: 3.4

Items from the design review (December 2026) planned after 3.3. The design review was split over three releases: 3.2.0 shipped the controls (the lock policy, EST-07 deadlines with the KEV join, failed Dependabot security updates, Dependabot groups and labels, the Azure schema 2 and security rules, Azure names); [ROADMAP-3.3.md](ROADMAP-3.3.md) has the visibility work (plain names, the pull request comment rewrite, the collectors and issues per finding, the three dashboards); this file has the rest.

Drills, coverage drift, escape tracking, effectiveness numbers, accepted-risk records, the upgrade helper, Copilot improvement pull requests and the monthly review live in [SELF-IMPROVEMENT.md](SELF-IMPROVEMENT.md), not here.

## Planned for 3.4

| Item | Why | Effort |
|---|---|---|
| One build per gate run | A real ASP.NET Zero app is built twice per gate run (estimated 20 to 30 billable minutes). Building once and sharing the output between the analyser, unit test and security test jobs cuts that roughly in half, without weakening the result seals. | M |
| Id aliases or workflow file renames (major version only, if still wanted) | 3.2 changes display names only. Renaming check ids or workflow files breaks installed `rollout.yml` / `suppressions.yml` keys, Azure row keys, alert queries and every caller at its next pin bump, so it needs aliases and a major version. | L |
| Anything 3.3 defers | Listed with the reason in the 3.3 CHANGELOG. | n/a |
