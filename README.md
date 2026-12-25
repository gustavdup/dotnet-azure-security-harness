# A security harness for .NET apps on GitHub and Azure

The harness checks your app in three places:

| When | Where it runs | What it does |
| --- | --- | --- |
| **Before code merges** | GitHub Actions, on every pull request | One required check, "Final verdict", blocks the merge if it finds secrets, vulnerable packages, unsafe code, failing security tests, unsafe Azure infrastructure code or unsafe pipeline changes. The pull request comment says what to fix. Draft pull requests run only the quick checks. |
| **Every night** | GitHub Actions, on main | Checks that the GitHub repo settings and who has access have not drifted, that Dependabot and other GitHub security alerts are fixed in time, that nothing on main has a newly published or actively exploited vulnerability, and that the .NET version still gets security fixes. A watch every 4 hours looks for new advisories that affect the stack. |
| **Each week, if switched on** | GitHub Actions | Self-improvement (off by default): the harness finds its own gaps and breakages, opens an issue for each, has an AI plan, write and review the fix, runs the full gate until it is green, and asks people to review a ready pull request. People always approve and merge. |
| **All the time** | Azure Monitor | Alerts when something risky happens in Azure: admin role changes, new app credentials, changes to production resources outside the pipeline, and anyone switching off the logs or alerts the harness relies on. |

Every result goes to one Azure Log Analytics workspace. Four dashboards show what needs action,
whether the harness itself is healthy, how pull requests are going, and the Azure and Entra estate.

**What you need:** a GitHub repository, and an Azure subscription for the alerts, results and
dashboards. The pull request gate and the nightly checks work without Azure.

**Start here: the Setup and usage guide.** One guide for developers, the person on call and whoever
installs or upgrades the harness, in three forms built from the same sources:

- **On GitHub:** [how to use it](harness/docs/USING.md) (pull requests, verdicts, fixing a finding,
  suppressions, pages, settings, upgrades), [how to set it up](harness/docs/SETUP-GUIDE.md) (GitHub
  first, then Azure) and [every check](harness/docs/CHECKS.md).
- **As one local page:** clone this repo and open `harness/setup-guide/index.html` in a browser. It
  works offline, has a search box, and walks the whole setup step by step: GitHub, then Azure, then the proof.
- **In Claude Code:** in a clone of this repo, run `claude`, then type `/harness-setup` to set up
  the harness (GitHub, then Azure) one confirmed step at a time, or ask a question, for example
  `/harness-setup how do I add a suppression?`. It answers from the same guide and names the section.

### Built for .NET, ready for other stacks

Today it is set up for .NET (ASP.NET Core and ABP) on Azure. Most of it does not depend on the
language, so it can be extended to other stacks, for example a JavaScript front end (npm), Python
or Go, and other infrastructure code such as Terraform (Checkov supports it; the gate runs it on
Bicep today).

- **.NET specific:** NuGet package audit, the .NET security analysers, the build and test job
  (`dotnet test`, security test projects), Semgrep C# and ABP rules, .NET SDK currency, the .NET
  and ABP advisory feeds.
- **Works for any stack:** secret scanning, pipeline hardening, the verdict and exceptions, the pull
  request comment, repo settings and access drift, Dependabot management, CodeQL, Checkov, alerts,
  results and dashboards.
- **Adding a stack** means a few new jobs (dependency audit, code rules, build and test, version
  currency) and a `checks.yml` entry for each. Each job writes a result file; the verdict, pull
  request comment, exceptions, rollout, alerts and dashboards pick it up without changes. The npm
  and yarn package gate (PR-01-JS, 4.0.0) is the first example.
- **One repo with two stacks** (for example a .NET API and a JavaScript front end) runs both sets of
  jobs in the same gate. The design supports it; it has not been tested yet.

## This repo

This repo is the **central security harness**: GitHub Actions reusable workflows that product repos
call at a pinned release (the pull request gate, the nightly check, the advisory watch, CodeQL,
Dependabot auto-merge, the manual full scan and self-improvement), the Azure templates and `setup.sh`, and the
repo-baseline tool. The harness code runs from a versioned container image pinned by digest.

| Path | What |
| --- | --- |
| `.github/workflows/` | The reusable workflows (`pr-gate`, `repo-nightly`, `repo-watch`, `codeql`, `dependabot-auto-merge`, the manual `full-scan` and `self-improve`; all but `codeql` run harness code from the image), this repo's own `gate` and `full-scan-harness` callers, the estate jobs, the monthly `drills`, and `release` |
| `harness/` | The harness: code, config defaults, scanners, tests, docs. Setup and usage guide: [how to use it](harness/docs/USING.md), [setup](harness/docs/SETUP-GUIDE.md), the local page `harness/setup-guide/index.html` and the skill `/harness-setup`; operator reference: [harness/README.md](harness/README.md); next: the planned work is in [to do](harness/docs/TODO.md) (3.3 plan of record: [ROADMAP-3.3.md](harness/docs/ROADMAP-3.3.md)); keeping it effective and self-improvement: [harness/docs/SELF-IMPROVEMENT.md](harness/docs/SELF-IMPROVEMENT.md), with its decisions in [harness/docs/DECISIONS-4.0.md](harness/docs/DECISIONS-4.0.md); how it is tested and released: [harness/docs/TESTING.md](harness/docs/TESTING.md); open work: [to do](harness/docs/TODO.md), [to configure](harness/docs/TO-CONFIGURE.md), [to test](harness/docs/TO-TEST.md) |
| `harness/templates/` | What a product repo copies: the caller workflows, the `.harness/` settings folder, `dependabot.yml`, the optional local secret hook (`githooks/`, installed by `harness/bin/install-hooks.sh`), the agent instructions and the startup smoke test project |
| `.harness/` | This repo's own settings (the fixture's `app.yml`, the repo baseline) |
| `fixture-app/` | A tiny ASP.NET Core app with unit and security tests and Bicep, so every gate check has something to check here. Not a product |
| `examples/integration-tests/` | Example integration tests for the critical paths (sign-in, tenant resolution, data access, a key API), marked so the coverage check can find them. Models, not for copying |
| `examples/security-tests/` | Example security tests (login required, tenants kept apart, no template secrets, nothing exposed in production), written for the sample app the harness was first tested on. Models for your own tests, not for copying |

**Installing in a product repo:** clone the harness at a release tag (for example
`git -c advice.detachedHead=false clone --branch v4.0.0-beta.5 https://github.com/OWNER/dotnet-azure-security-harness`), copy the callers
with `harness/bin/install-callers` and the settings templates, and run `repo-baseline init` from that
release tree: [harness/README.md, section 11](harness/README.md#central-harness)
and [harness/docs/SETUP-GUIDE.md](harness/docs/SETUP-GUIDE.md), part 1.
**One harness per organisation:** every product repo of an organisation calls that organisation's
own harness repo; another organisation makes its own copy, never shares one
([USING, One harness per organisation](harness/docs/USING.md#one-harness-per-organisation)).
**Changing or releasing the harness:** [changing](harness/README.md#changing-the-harness),
[releasing](harness/README.md#releasing-the-harness).

Never put real secrets, real credentials or real connection strings in this repository.
