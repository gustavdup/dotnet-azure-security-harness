# Scanner-rule corpus

The sentinel's scanner-rule comparison runs the base branch's pinned Gitleaks, Semgrep and Checkov
images over this corpus twice: once with the base's rule files, once with the pull request's. A
finding the base rules give that the pull request's rules do not is a weaker item.

`make_corpus.py` builds the corpus into a work folder on each run. Nothing generated is committed.

**What goes into the corpus**
- **The fixture app** (`fixture-app/` at the repo root), as the gate scans it.
- **Ten secret families:**
  - GitHub classic and fine-grained tokens;
  - Azure storage keys and connection strings;
  - Entra client secrets;
  - an AWS key pair;
  - a Slack token;
  - a PEM private key;
  - a JWT;
  - a generic password.

  Each family is written three ways: a C# file, an `appsettings.json` and a UTF-16 text file. The
  values are fakes, derived from a hash of the family name, so every run gives the same bytes. The
  known prefixes are split in the source (`"gh" + "p_"`), so this script is not a finding itself.
- **The Checkov and analyser canaries** already in the repo: the PR-07 Bicep and the PR-01 C#.
- **One sample per local Semgrep rule**, from `semgrep/` here, so each rule has a finding on the
  base side.

**Adding a Semgrep sample.** When a local Semgrep rule has no finding in the corpus, the sentinel
shows the WARN row `INT-SENTINEL/scanner-corpus` with the rule id. Add a small file under
`semgrep/` that the rule flags, and nothing else. The test `test_semgrep_sample_for_every_local_rule`
checks that every rule is covered.
