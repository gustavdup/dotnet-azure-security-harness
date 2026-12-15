# Roadmap: 3.3

Items from the design review (December 2026) that are **not** in 3.2.0. Copilot work and the coverage drift check are tracked in [GAPS.md](GAPS.md), not here.

3.2.0 already takes everything the review proposed for 3.2 and 3.3: the three dashboards and collectors, issues per finding, Dependabot labels and failed-update detection, comment history, "passed with warnings", plain names, the lock policy, the injection rules in PR-02-HX, and Azure names derived from the resource group. See the CHANGELOG once it ships.

## Planned for 3.3

| Item | Why | Effort |
|---|---|---|
| Time-limited acceptance records for advisory matches with no fix | When KEV or a critical advisory hits a package with no fixed version, the team needs a recorded, expiring "accepted with compensating control" decision instead of a permanent open alert. Same model as `suppressions.yml`: owner, approver, reason, expiry, shown on the "Action needed" dashboard. | M |
| One build per gate run | A real ASP.NET Zero app is built twice per gate run (estimated 20 to 30 billable minutes). Building once and sharing the output between the analyser, unit test and security test jobs cuts that roughly in half, without weakening the result seals. | M |
| Id aliases or workflow file renames (major version only, if still wanted) | 3.2 changes display names only. Renaming check ids or workflow files breaks installed `rollout.yml` / `suppressions.yml` keys, Azure row keys, alert queries and every caller at its next pin bump, so it needs aliases and a major version. | L |
| Anything 3.2.0 defers | The 3.2.0 builder lists deferred items with reasons in the CHANGELOG; they land here. | n/a |

## Verify while building (could not be tested read-only)

1. `minimizeComment` with the job token and `pull-requests: write` on a private repo.
2. How a neutral check run and its title look in the merge box, and which workflow group it lands under.
3. Whether a label can be added to a pull request with only `pull-requests: write`.
4. GraphQL `vulnerabilityAlerts.dependabotUpdate` (linked pull request and update error) with the reader token.
5. Whether `allow: dependency-type: all` lets Dependabot fix transitive npm alerts.
6. Whether Dependabot alerts are raised for SHA-pinned actions.
7. The exact rule ids in the pinned Semgrep `p/csharp` pack for each injection class.
8. Whether Azure's built-in Grafana renders dashboard-level links.
9. Whether alert e-mails and the portal show a scheduled query rule's `displayName`; the length limit for a data collection rule name; the 12-character action group short name.
