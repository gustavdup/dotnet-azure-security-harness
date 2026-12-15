<!-- Security harness 3.2.1: paste into AGENTS.md, CLAUDE.md or .github/copilot-instructions.md -->
## Pull requests: work in drafts, mark ready to merge

- Open every pull request as a draft: `gh pr create --draft`.
- While it is a draft, each push runs the harness quick checks only (secrets and key files, Semgrep,
  workflow and policy guards). Their result is the "Draft: quick checks" check: fix what it reports.
  The required `verdict` check waits ("expected") until the full checks run: a draft is never mergeable.
- Run the build and the tests locally before you mark it ready.
- When the change is done, mark it ready once: `gh pr ready`. That runs the full gate (build, NuGet
  Audit, analysers, unit and security tests, infrastructure checks, CodeQL).
- To keep iterating after that, convert it back to a draft first: `gh pr ready --undo`.
- Never bypass or edit the harness checks, `.harness/` settings or workflow files to make a check pass.
