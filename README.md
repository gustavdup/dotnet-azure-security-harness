# Security harness for GitHub Actions, and a sample app to test it on

This repo holds two things:

| Folder | What | Copy into your repo? |
| --- | --- | --- |
| `.github/`, `harness/` | The security harness: pull request gate, nightly checks, advisory watch, Azure alert rules and dashboard | Yes |
| `sample-app/` | A sample ASP.NET Boilerplate application the harness is tested against, with planted defects on the `planted` branch | No |

The harness finds the application through `harness/config/app.yml`. Here it points at
`sample-app/`; in a repo with the app at the root, set `root: .`.

- Operator guide: [harness/README.md](harness/README.md)
- Setup, step by step: [harness/docs/SETUP-GUIDE.md](harness/docs/SETUP-GUIDE.md)
- The sample application: [sample-app/README.md](sample-app/README.md)

Every secret, password, key and certificate in this repo is fake. Never put real data, real
credentials or real connection strings here, and never deploy the sample app.
