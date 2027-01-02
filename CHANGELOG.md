# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] - 2027-01-02

### Security
- OSV-Scanner findings for known malware (an id or alias that starts with `MAL-`) are now critical. They were medium, so `fail-on-high` and `fail-on-critical` passed. Jobs that depend on such a package now fail. If your baseline or suppressions contain an `osv.` id with `MAL-` in it, check it again: you may have accepted it as medium.
- Accepting one finding in a baseline or suppression no longer hides a later, different one. The ids of these findings changed:
  - `npm audit`: one finding per advisory, `npm.audit.<package>.<advisory>`. It was one finding per package, so an accepted low advisory also hid a later critical one. Packages that are vulnerable only through a dependency keep `npm.audit.<package>`; the dependency has its own findings.
  - `workflow.action-unpinned` and `workflow.untrusted-expression`: the id ends with a hash of the action reference or script instead of the step number. Moving a step inside its job does not change it. Changing the reference or script does.
  - `composer.filter`: the id now always contains the list name, `composer.filter.<package>.<list>.<id>`. Entries without an id of their own end with a hash of the entry.

### Changed
- **Action needed if you use a baseline or suppressions:** entries with the old ids above no longer match, so accepted findings show up again and can fail the job. Follow "Baselines and suppressions" in the README.
- Reports can list more `npm audit` findings than before, because each advisory is counted. In SARIF each advisory has its own rule, `npm.audit.<advisory>`, so GitHub Code Scanning may close old npm alerts and open new ones. The first pull request comment after the update lists the old ids as fixed and the new ones as new.

## [0.8.0] - 2027-01-01

### Added
- `fail-on-incomplete` action input. The entry point already read it, but no action manifest declared it.
- The workflow scanner checks the steps of composite actions (`action.yml` / `action.yaml`) anywhere in the repository.
- `composer audit` findings for packages on a Composer filter list, such as known malware.
- The PR comment lists checks that did not run.

### Changed
- `mode`, report and output inputs that are not set no longer override the config file. A workflow that relied on a config file with a failing `mode` being ignored can now fail.
- A `--config` path or `config` input that does not exist is now an error instead of a silent fallback to the defaults.

### Security
- Composer runs with `--no-plugins` and `--no-scripts`. The scanned repository could otherwise run its own code through `composer.json` scripts or a committed plugin. Private repositories that need a Composer plugin to authenticate are now reported as a check that did not run.
- npm checks ignore the scanned repository's `.npmrc`, including one in a parent workspace root. Registry, proxy and credential settings now come only from the workflow: environment variables (`NPM_CONFIG_*`, `NODE_AUTH_TOKEN`, `NPM_TOKEN`) or the runner's user-level npm config. See "Private registries" in the README.
- npm, Composer, OSV-Scanner and git receive only the environment variables they need. Workflow tokens and other secrets are no longer passed to them.
- Composer runs without the workflow's credentials, global Composer config and tokens from git config, because the scanned `composer.json` decides where requests go. Private Composer repositories are reported as incomplete unless the workflow sets `GHA_SECURITY_CHECKS_COMPOSER_CREDENTIALS: true`. See "Private registries" in the README.
- Tools are never taken from the scanned repository: `PATH` entries inside it, relative entries and `node_modules/.bin` of parent directories are ignored. A workflow that installs `composer`, `npm` or `osv-scanner` inside the checkout must install it elsewhere.
- When npm or npx starts the CLI, lowercase `npm_config_*` variables are ignored because they can come from the project. `NPM_CONFIG_*` still works.
- `githubActions.workflowDir` in the config file must stay inside the scanned directory, also through symlinks.
- Composer ignores an `auth.json` in the scanned directory unless the workflow sets the opt-in above.
- npm and Composer checks do not run, and are reported as incomplete, when a manifest, lockfile or directory in the project is a symlink that leads outside the repository or nowhere.
- Findings, reports and logs no longer contain the output of a failed tool or the text of a YAML error, because both can quote file contents. They show the exit code, a known error code, and the command to run locally.
- A config file that is a symlink to a file outside the scanned directory is an error, unless the `config` input or `--config` names it.
- Git commands do not use a bare repository committed inside the scanned code, and never use the `ext` transport. Diff mode then falls back to a full scan.
- Report paths in the config file, and the baseline path that `baseline update` writes to, must stay inside the scanned directory and outside `.git`, also through symlinks. Set an action input or CLI option to write a report elsewhere.

### Fixed
- Workflow scanner: untrusted expressions are found when written with index syntax (`github.event['issue']['title']`, `commits[0]`), inside `format()` with braces, through wildcards, or through `toJSON(github.event)`; `workflow_run.display_title` is covered.
- Workflow scanner: an empty job or step no longer discards every workflow finding, and many unclosed `${{` no longer take quadratic time.
- Secret scanner: detects fine-grained GitHub tokens (`github_pat_`), PGP private key blocks, and secrets under quoted keys (JSON, PHP arrays). `"${{ secrets.NAME }}"` is no longer flagged. Unreadable files are reported.
- Diff mode: files with non-ASCII names, and any file when `cwd` is a subdirectory, were skipped. `npm-shrinkwrap.json` and `requirements-*.txt` style names now trigger dependency scans.
- `composer audit` failures without a recognised reason are reported as incomplete instead of clean.
- `composer audit` reports repositories it could not reach, and `npm audit` reports a reply without audit totals, as incomplete instead of clean.
- Secret scanner: full sentences such as `'password' => 'The provided password is incorrect.'` are no longer flagged.
- OSV-Scanner: a dependency file that cannot be read is reported as incomplete, also when it is the only one.
- Symbolic links that are not followed are reported as incomplete: dependency files for OSV-Scanner, unless it read the target in the same scan, and workflow or action files.
- `npm audit` with a `package-lock.json` or `npm-shrinkwrap.json` that is not a lockfile is reported as incomplete instead of clean.
- `composer outdated` results are read when `composer.lock` exists. They were reported as incomplete.
- The first PR comment no longer lists every finding twice.

## [0.7.0] - 2026-12-25

### Changed

- Expanded the dependency files that trigger OSV vulnerability scans in diff mode. Supported ecosystems include Rust, Python, Go, Java and Kotlin, .NET, JavaScript and TypeScript, PHP, Ruby, Swift, Dart and Flutter, C and C++, Elixir, Haskell, and R.
- Documented supported dependency files and the required pull request security check.

### Security

- Pull request CI now blocks merges into `main` when the security scan reports open high or critical findings.

## [0.6.0] - 2026-12-24

### Changed
- Markdown report and job summary are reorganised: checks that did not run are listed first, vulnerable packages get a "Fix first" table (installed and fixed versions), findings are grouped by category and sorted by severity, outdated dependencies are collapsed, and suppressed findings are counted instead of listed.
- Findings that fail the policy are marked **blocking** in the report, job summary and PR comment. The JSON report gains a `blockingIds` array.
- PR comment findings are sorted by severity and show references and the fixed version, using the same rendering as the report.

### Security
- Update the Vite development dependency to resolve a critical advisory.

## [0.5.0] - 2026-12-04

### Security
- The `tools` section of a repository config file is now ignored. A pull request could otherwise point `tools.composer` / `tools.npm` / `tools.osvScanner` at an executable inside the checked-out code and have the action run it.
- PR comment lookup only trusts comments authored by a bot account; the HTML marker alone could be forged by any commenter.
- Diff mode runs git with an argument list instead of a shell string and rejects base refs that look like options.
- Docker image: OSV-Scanner binary is verified against the release checksum file (and bumped to v2.7.0); `npm ci` is used for reproducible builds.
- Release workflow pins the published action image by digest (`image:tag@sha256:...`).

### Fixed
- OSV scanner read the wrong JSON shape (`results[].packages[]`) and mapped CVSS vector strings to `low`; it now uses the numeric group severity, then the database severity label.
- Composer audit/outdated use `--locked` when `composer.lock` exists, so they work on a fresh checkout without `vendor/`.
- `npm outdated` reports a skipped finding when `node_modules` is missing instead of silently returning nothing; `npm audit` errors are surfaced; all advisories of a package are kept and the highest severity is used.
- `suppressions` in the config file are now applied during scans (previously only added/listed by the CLI). `secrets.include` is now honoured.
- `baseline update` no longer drops previously baselined findings when run again, and defaults to the config's `baseline` path.
- `suppressions add` no longer crashes when the config file already contains other settings.
- Diff mode works inside the Docker action (safe.directory, base branch fetch, shallow-history fallback) and warns when it falls back to a full scan.
- A failed PR comment / job summary (read-only fork token) is now a warning instead of failing the job; action outputs are set first.
- Scanner commands time out after 5 minutes instead of hanging the job; every scanner reports unavailable / timed-out / unparsable tools with a distinct skipped finding id.
- Secret scanner: custom patterns that match the empty string no longer loop forever; line lookup is no longer quadratic; `.env.example`-style templates and `.npmrc` without a literal credential are no longer flagged; finding ids no longer contain line numbers so baselines survive unrelated edits.
- Workflow scanner: no more false "missing permissions" when every job sets its own; an unparsable workflow no longer discards other findings; added `workflow_run`, reusable-workflow pinning, `github-script` and a much wider list of untrusted expressions.
- `listWorkflowFiles` no longer walks the whole repository.
- PR comment: truncated comments link to the workflow run (was a literal `$SUMMARY_URL`), all pages of comments are searched, config-suppressed findings are counted.
- SARIF: one rule per check (not per finding), `security-severity`, `%SRCROOT%` base id, stable fingerprints, suppressed results marked as suppressed, correct `informationUri`.
- SARIF: every result now has a location (dependency and tooling findings point at `composer.json` / `package.json`); GitHub Code Scanning rejected the whole upload otherwise.
- Action failure message reports blocking findings rather than the total.
- `suppress` alias now supports `--category` and `--path`.

### Changed
- `npm run prepare:action` bundles the compiled `dist/` output instead of `src/`: `@vercel/ncc`'s TypeScript loader cannot run on TypeScript 7.
- `js/action.yml` runs on `node24`; `docker/action.yml` now uses the same `__VERSION__` placeholder as the root action.
- Dependencies updated to latest majors (zod 4, commander 15, TypeScript 7, vitest 5, eslint 10, @types/node 26).
- CI runs tests with coverage (`npm run test:coverage`); pinned GitHub Actions updated to their latest releases.
- `tsc` now also fails on unused locals/parameters and implicit returns.
- Invalid regular expressions in `secrets.patterns` are rejected when the config is loaded.

## [0.4.0] - 2026-05-27

### Added
- `diff` mode: scanners limit scope to changed files only (secret scanner, workflow hardening, dependency scanners all filter by `changedFiles`)
- `changedFiles` context field on `ScannerContext` — populated from `GITHUB_BASE_REF` or `git merge-base HEAD origin/main` in diff mode
- `baseline` config option: suppress pre-existing findings; `baseline update` CLI command writes the current findings to a baseline file
- `gha-security-checks baseline update` — runs a full scan and writes all open findings to baseline
- `gha-security-checks suppress <id> --reason` and `suppressions add/list/remove` CLI subcommands
- JS action variant at `js/action.yml` (node20, no Docker pull) for repos with toolchains pre-installed
- PR comment delta view: **New** / **Fixed since last run** / **Still open** sections; finding IDs persisted in HTML comment for cross-run diffing; 60KB truncation guard
- `src/core/diff.ts`, `src/core/baseline.ts`, `src/core/config-editor.ts` — new core modules
- Release workflow now builds and commits `dist-action/` bundle so JS action always matches the tag
- 14 new tests (baseline round-trips, diff-mode scanner filtering, scanner context propagation) — 68 total

## [0.3.0] - 2026-05-27

### Added
- CI workflow: lint, typecheck, vitest, and Docker smoke test on every PR and push to main
- Release workflow: tag-driven, atomic — builds multi-arch GHCR image, publishes to npm, creates GitHub release
- Self-audit workflow: dogfoods the action against this repo on PRs, pushes, and weekly schedule; uploads SARIF to GitHub Security
- `action.yml` now uses `__VERSION__` placeholder substituted at release time (prevents version drift between package.json and the image tag)
- `action-yml-guard` CI job rejects any push to main where `action.yml` has a pinned tag instead of the placeholder
- Dockerfile base images pinned by digest for reproducible builds
- `.nvmrc` pinning Node 24
- `CHANGELOG.md`, `RELEASING.md`, `CONTRIBUTING.md`
- `--version` CLI flag with embedded build SHA
- Version log line at the start of every action run
- `scripts/generate-version.mjs` prebuild script generating `src/core/version.ts`
- Test coverage: config schema, reporter round-trips (JSON / Markdown / SARIF), CLI e2e
- Vitest coverage reporting with threshold gates

## [0.2.0] - 2026-05-25

### Added
- Node.js npm vulnerability scanner (`npm audit`)
- Node.js outdated package scanner (`npm outdated`)
- Multi-architecture Docker image (`linux/amd64`, `linux/arm64`)

### Fixed
- Scoped workflow permission handling (e.g. `pull-requests: write` no longer triggers write-all warning)
- Action metadata parsing for CLI arguments

## [0.1.0] - 2026-05-24

### Added
- PHP Composer vulnerability scanner (`composer audit`)
- PHP outdated and abandoned package detection (`composer outdated`)
- OSV-Scanner integration (when binary is present)
- Secret and sensitive-file scanner with configurable regex patterns
- GitHub Actions workflow hardening scanner
- JSON, Markdown, and SARIF reporters
- Pull request comment, job summary, and annotation outputs
- Policy modes: `audit`, `warn`, `fail-on-high`, `fail-on-critical`, `strict`, `custom`
- YAML config file with Zod schema validation
- CLI (`npx gha-security-checks`)
- Docker-backed GitHub Action published to GitHub Marketplace

[Unreleased]: https://github.com/lavluda/GHA-security-checks/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/lavluda/GHA-security-checks/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/lavluda/GHA-security-checks/releases/tag/v0.1.0
