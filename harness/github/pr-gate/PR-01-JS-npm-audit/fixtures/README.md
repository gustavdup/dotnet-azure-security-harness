# PR-01-JS fixtures

Recorded audit output for the PR-01-JS tests and the `jsgate` plants (synthetic packages and
advisory ids; nothing here is a real advisory). The tests and plants feed these files to
`harnesslib.jsaudit.run` through its `runner` argument, so they never reach the network.

| File | What it is |
|---|---|
| `npm-runtime.json`, `npm-all.json` | `npm audit --json --package-lock-only` with `--omit=dev` and with dev packages: a High runtime advisory, a Critical build-only one, a Moderate one (ignored) |
| `npm-dev-only-runtime.json`, `npm-dev-only-all.json` | A Critical advisory in a build-only package only |
| `npm-clean.json` | No advisory |
| `npm-error.json` | npm's error object (no lock file) |
| `yarn-classic-*.ndjson` | `yarn audit --json` (yarn 1), runtime groups and all |
| `yarn-berry-*.ndjson` | `yarn npm audit --json` (yarn 4), production and all |
