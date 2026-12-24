# GHA Security Checks

Reusable security audit checks for GitHub Actions and CI workflows.

The project is built as a TypeScript library, CLI, and Docker-backed GitHub Action. The default mode is `audit`, which reports findings without failing CI.

**Scan dependencies across Rust, Python, Go, Java and Kotlin, .NET, JavaScript and TypeScript, PHP, Ruby, Swift, Dart and Flutter, C and C++, Elixir, Haskell, and R.** See the [supported dependency files](#dependency-vulnerability-coverage).

## Checks

- PHP Composer vulnerabilities via `composer audit`
- PHP Composer outdated and abandoned packages
- Node.js npm vulnerabilities via `npm audit`
- Node.js outdated packages via `npm outdated`
- OSV-Scanner vulnerability results when `osv-scanner` is available
- Secret and sensitive-file checks
- GitHub Actions workflow hardening checks
- JSON, Markdown, and SARIF reports
- Pull request comment, job summary, and annotations

### Dependency vulnerability coverage

The Docker action bundles OSV-Scanner. For the CLI or JavaScript action, install `osv-scanner` on your PATH to enable the same ecosystem coverage.

| Ecosystem | Example dependency files |
| --- | --- |
| Rust | `Cargo.lock` |
| Python | `uv.lock`, `poetry.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, pinned `requirements.txt` |
| Go | `go.mod` |
| Java and Kotlin | `pom.xml`, `gradle.lockfile`, `gradle/verification-metadata.xml` |
| .NET | `packages.lock.json`, `packages.config`, `*.csproj`, `*.deps.json` |
| JavaScript and TypeScript | `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` |
| PHP | `composer.lock` |
| Ruby | `Gemfile.lock` |
| Swift | `Package.resolved` |
| Dart and Flutter | `pubspec.lock` |
| C and C++ | `conan.lock` |
| Elixir, Haskell, and R | `mix.lock`, `cabal.project.freeze`, `stack.yaml.lock`, `renv.lock` |

In diff mode, a change to a recognized dependency file triggers OSV's recursive scan. These checks report known dependency vulnerabilities. Outdated-package checks are available for npm and Composer.

## GitHub Action

```yaml
permissions:
  contents: read
  pull-requests: write
  issues: write
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: lavluda/GHA-security-checks@v0.7.0
    with:
      mode: audit
      comment: true
      summary: true
      annotations: true
```

The action pulls the published GHCR image for the release version, so consumer workflows do not rebuild the container on every run. Composer, npm, and OSV-Scanner are included in the container.

## CLI

```bash
npx gha-security-checks --mode audit
```

## Policy Modes

- `audit`: report only
- `warn`: report and annotate only
- `fail-on-high`: fail on high or critical findings
- `fail-on-critical`: fail only on critical findings
- `strict`: fail on medium or higher findings, secrets, and workflow risks
- `custom`: use `failOn` settings from config

## Pull request security checks

The required **Docker build smoke test** check runs a security scan on pull requests. Open high or critical findings fail the check and block merges into `main`.

To see the findings, open the pull request's **Checks** tab, select the **CI** workflow run, and open its **Summary** page. Look for the security scan report under **Docker build smoke test**.

## Config

Copy `gha-security-checks.example.yml` to one of:

- `gha-security-checks.yml`
- `gha-security-checks.yaml`
- `.gha-security-checks.yml`
- `.gha-security-checks.yaml`

Example:

```yaml
mode: audit

scanners:
  php: true
  node: true
  osv: true
  secrets: true
  githubActions: true

outputs:
  json: security-results.json
  markdown: security-summary.md
  sarif: security-results.sarif
  githubSummary: true
  prComment: true
  annotations: true
```
