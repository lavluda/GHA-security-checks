<div align="center">

# GHA Security Checks

**Reusable security audit checks for GitHub Actions and CI workflows.**

[![CI](https://github.com/lavluda/GHA-security-checks/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lavluda/GHA-security-checks/actions/workflows/ci.yml)
[![Self Security Audit](https://github.com/lavluda/GHA-security-checks/actions/workflows/self-audit.yml/badge.svg?branch=main)](https://github.com/lavluda/GHA-security-checks/actions/workflows/self-audit.yml)
[![Release](https://img.shields.io/github/v/release/lavluda/GHA-security-checks?sort=semver)](https://github.com/lavluda/GHA-security-checks/releases/latest)
[![npm](https://img.shields.io/npm/v/gha-security-checks)](https://www.npmjs.com/package/gha-security-checks)
[![GitHub Marketplace](https://img.shields.io/badge/marketplace-GHA%20Security%20Checks-2088FF?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/gha-security-checks)
[![License](https://img.shields.io/github/license/lavluda/GHA-security-checks)](https://github.com/lavluda/GHA-security-checks/blob/main/LICENSE)

[Checks](#checks) · [GitHub Action](#github-action) · [CLI](#cli) · [Policy Modes](#policy-modes) · [Config](#config) · [Contributing](#contributing) · [License](#license)

</div>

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

### Scan pull requests

Save this as `.github/workflows/security.yml`. The Docker action scans supported dependency files, including Rust's `Cargo.lock`, Python's `uv.lock`, and Go's `go.mod`, without installing each language's toolchain. Commit the lockfiles for the dependencies you want checked.

```yaml
name: Dependency and secret audit

on:
  pull_request:

permissions:
  contents: read

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Scan dependencies, secrets, and workflows
        uses: lavluda/GHA-security-checks@v0.7.0
        with:
          mode: audit
          comment: false
          summary: true
          annotations: true
```

Open the workflow run's **Summary** page for the report. Set `mode: fail-on-high` to fail the job on open high or critical findings, then require the **security** check in your branch rules to enforce it before merge.

### Upload SARIF to GitHub Code Scanning

For a repository with GitHub Code Scanning enabled, save this as a separate workflow such as `.github/workflows/security-sarif.yml`. It scans pushes to `main`, where the workflow can use `security-events: write`.

```yaml
name: Publish security findings

on:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  security-sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Generate SARIF
        uses: lavluda/GHA-security-checks@v0.7.0
        with:
          mode: audit
          comment: false
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@6f2ac81f5cd81fe351a197ba0b00d91d03cd2aee # v4.39.0
        with:
          sarif_file: security-results.sarif
```

## CLI

With `osv-scanner` installed on your PATH, run a local scan and write a Markdown report.

```bash
npx --yes gha-security-checks@0.7.0 scan --mode audit --markdown-file security-summary.md
```

Use `--mode diff` to scan changes relative to `origin/main`. In a pull request workflow, configure checkout with `fetch-depth: 0` so the action can compare against the base branch.

## Policy Modes

- `audit`: report only
- `warn`: report and annotate only
- `fail-on-high`: fail on high or critical findings
- `fail-on-critical`: fail only on critical findings
- `strict`: fail on medium or higher findings, secrets, and workflow risks
- `custom`: use `failOn` settings from config

## Pull request security checks

The required **Docker build smoke test** check runs a security scan on pull requests. Open high or critical findings and incomplete scans fail the check and block merges into `main`. Expected skips, such as Composer checks in a repository without a Composer manifest or `npm outdated` on a fresh checkout, do not block merges.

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

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started,
the [roadmap](ROADMAP.md) for what is planned, and the [changelog](CHANGELOG.md) for what changed.

## License

[MIT](LICENSE)
