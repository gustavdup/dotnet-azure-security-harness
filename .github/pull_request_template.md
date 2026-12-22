## What changed and why

<!-- One or two plain sentences. Link the issue or decision if there is one. -->

## Checklist

- [ ] Tests added or changed for every behaviour change (a plant for every security fix)
- [ ] `harness/CHANGELOG.md` entry added (and `harness/VERSION` raised when releasing)
- [ ] Setup and usage guide updated (or not needed because ...): `harness/docs/USING.md`, `harness/docs/SETUP-GUIDE.md` or `harness/azure/setup-questions.json`, then `python3 harness/setup-guide/build.py`
- [ ] Generated files rebuilt where their source changed (check tables, dashboards, setup.env.example, repo-baseline samples, the agent instructions block: `python -m harnesslib agents-md --write`)
- [ ] No secrets, contact details, personal or company names in the change

## For the reviewer

- [ ] Authorization: every new endpoint or service method checks who may call it
- [ ] Tenants: new queries keep the tenant filter; nothing reads across tenants
- [ ] Input: values from a request, a file or another system are checked before use (no SQL, paths or commands built from them)
- [ ] Secrets and logging: no secret in code, config or logs; errors do not leak internals
- [ ] An agent pull request (self-improvement): it changes only what its issue's plan names, no check is weakened, and "Final verdict" is green on its last commit. People review and merge it; the harness never does
