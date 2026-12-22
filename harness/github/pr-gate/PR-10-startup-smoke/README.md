# Startup smoke test: PR-10 (pull requests) and EST-10 (every night)

The build and the unit tests do not prove the app starts. A package update can build and pass every test and still fail at startup: a service that is no longer registered, a configuration key a new version needs, a module that throws. PR-10 starts the web host on a pull request; EST-10 starts it every night on the default branch.

## What it checks

For each host in `startup_smoke.hosts` in the settings folder's `app.yml` (`.harness/app.yml`):

- the host starts with a test configuration (plain values only, never a secret) within `timeout_seconds`;
- the container resolves every service the app registered (Microsoft DI with `ValidateOnBuild` and `ValidateScopes`; for ASP.NET Boilerplate and ASP.NET Zero, every Castle Windsor handler must be valid);
- the health path (`health_path`, default `/health`) answers with a success status.

It fails, with the reason, on a startup exception (`startup_exception`), a missing configuration key (`missing_config_key`), a service that cannot be resolved (`unresolved_service`), a health answer that is not a success (`health_not_success`) or the timeout (`startup_timeout`). It also fails when the host does not build (`build_failed`), when there is no smoke test project for the host (`smoke_project_missing`), when the harness's part of the smoke test was changed (`smoke_template_changed`) or when the smoke test did not run (`smoke_tests_not_run`). `dotnet` missing is an error (`smoke_could_not_run`). None of these is ever a pass.

## Two ways to start a host

- `mode: test-project` (the default, and the one to use for ASP.NET Zero Web.Host and MVC): a test project made from the harness template [`harness/templates/tests/StartupSmokeTests/`](../../../templates/tests/StartupSmokeTests/). The harness builds it and runs it with `dotnet test`; it passes only when the template's test `HarnessStartupSmokeTests.the_app_starts` ran and passed.
- `mode: process`: `dotnet run` on a free local port with the host's `env`. The harness calls the health path itself and passes only on its own 2xx answer. This proves the host starts and answers; it cannot check every registration.

### Adding the smoke test project

1. Copy the three files of the template into a new folder next to your other test projects, for example `test/YourApp.StartupSmokeTests/`. Rename `App.StartupSmokeTests.csproj` to `YourApp.StartupSmokeTests.csproj` (keep the `.StartupSmokeTests` ending), point its `ProjectReference` at the web host, set the target framework and the `Microsoft.AspNetCore.Mvc.Testing` version to your host's, and add the project to the solution.
2. Leave `HarnessStartupSmoke.cs` exactly as shipped. PR-10 compares it with the harness copy (line endings and trailing spaces aside).
3. Edit `SmokeSetup.cs`: name the entry point (`HarnessSmokeHost<Program>`; for minimal hosting add `public partial class Program;` to `Program.cs`), give the test configuration values the app needs to start, and swap the database when `Database` says `sqlite-inmemory` or `sql-container`.
4. Add a health endpoint to the host if it has none (`app.MapHealthChecks("/health")` or a plain `MapGet`), reachable without a login.
5. Add the host to `app.yml`:

```yaml
startup_smoke:
  run_on: dependency-and-agent      # off | all | dependency-and-agent (default)
  also_when_changed: true           # also a person's pull request that changes a startup file
  hosts:
    - project: src/YourApp.Web.Host/YourApp.Web.Host.csproj
      mode: test-project
      health_path: /health
      timeout_seconds: 120
      database: sqlite-inmemory     # none | sqlite-inmemory | sql-container
      env: { ASPNETCORE_ENVIRONMENT: HarnessSmoke }
```

Write `run_on: 'off'` in quotes: unquoted, YAML reads `off` as false.

The smoke test project is a test project like the others, so PR-06 also runs it with the unit tests. The harness fixture has one: `fixture-app/test/Fixture.StartupSmokeTests/`.

## Which pull requests get PR-10

`startup_smoke` is read from the base commit, like the other scope keys in `app.yml`.

- `run_on: all`: every ready pull request.
- `run_on: dependency-and-agent` (the default): a pull request whose author is a bot account (Dependabot, Copilot, the Claude app, the harness App) or a login in the repo variable `HARNESS_AGENT_LOGINS`. With `also_when_changed: true` also a person's pull request that changes a startup file: `Program.cs`, `Startup*.cs`, `*Module.cs` or `appsettings*.json` (change the list with `startup_files`).
- `run_on: off`: PR-10 shows as not configured. EST-10 still runs every night.
- A draft, or a light run, is not run.

The author comes from the pull request in the event payload only. Labels, branch names, titles and who pushed last never choose it, so naming a branch `dependabot/...` changes nothing.

A pull request that is not chosen shows PR-10 under "Not running in this repo" with the reason, for example "not run: human pull request, no startup files changed". It is never a pass. A person's pull request that breaks startup some other way is found by EST-10 the next night, not at merge, unless `run_on: all`.

## Trust

The app's own code runs in this job. It runs in a child process that gets only what `dotnet` needs and the host's `env` values: no GitHub token, no harness paths, no private feed credentials outside the build. The harness writes the result itself after the app has stopped, so a result file the app writes is replaced. Text the app prints can only choose between failure reasons; a pass needs the harness's own evidence. Review changes to the smoke test project like any other test code (CODEOWNERS).
