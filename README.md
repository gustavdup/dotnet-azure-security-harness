# Security harness for .NET repos (central)

This repo is the **central security harness**: GitHub Actions reusable workflows that gate every
pull request of a .NET product repo (secrets, Semgrep, build with NuGet Audit and the analysers,
unit and security tests, Checkov on infra, SDK currency, workflow hardening), plus a nightly estate
check, an advisory watch, CodeQL and Dependabot auto-merge. Product repos call it at a pinned
release; the harness code runs from a versioned container image pinned by digest.

| Path | What |
| --- | --- |
| `.github/workflows/` | The reusable workflows (`pr-gate`, `nightly-estate`, `advisory-watch`, `codeql`, `dependabot-auto-merge`, and the manual `full-scan`; all but `codeql` run harness code from the image), this repo's own `gate` and `full-scan-harness` callers, and `release` |
| `harness/` | The harness: code, config defaults, scanners, tests, docs. Operator guide: [harness/README.md](harness/README.md); setup: [harness/docs/SETUP-GUIDE.md](harness/docs/SETUP-GUIDE.md); known gaps: [harness/docs/GAPS.md](harness/docs/GAPS.md); next: [3.3](harness/docs/ROADMAP-3.3.md), [3.4](harness/docs/ROADMAP-3.4.md); keeping it effective: [harness/docs/SELF-IMPROVEMENT.md](harness/docs/SELF-IMPROVEMENT.md); open work: [to do](harness/docs/TODO.md), [to configure](harness/docs/TO-CONFIGURE.md), [to test](harness/docs/TO-TEST.md) |
| `harness/templates/` | What a product repo copies: the caller workflows, the `.harness/` settings folder, `dependabot.yml`, the optional local secret hook (`githooks/`, installed by `harness/bin/install-hooks.sh`) |
| `.harness/` | This repo's own settings (the fixture's `app.yml`, the repo baseline) |
| `fixture-app/` | A tiny ASP.NET Core app with unit and security tests and Bicep, so every gate check has something to check here. Not a product |
| `examples/security-tests/` | Example security tests (login required, tenants kept apart, no template secrets, nothing exposed in production), written for the sample app the harness was first tested on. Models for your own tests, not for copying |

**Installing in a product repo:** clone the harness at a release tag (for example
`git -c advice.detachedHead=false clone --branch v3.1.3 https://github.com/OWNER/dotnet-security-harness`), copy the templates and
run `repo-baseline init` from that release tree: [harness/README.md, section 11](harness/README.md#central-harness)
and [harness/docs/SETUP-GUIDE.md](harness/docs/SETUP-GUIDE.md), part 1.
**Changing or releasing the harness:** [changing](harness/README.md#changing-the-harness),
[releasing](harness/README.md#releasing-the-harness).

Never put real secrets, real credentials or real connection strings in this repository.
