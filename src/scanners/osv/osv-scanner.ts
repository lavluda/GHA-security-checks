import { listFiles } from "../../core/filesystem.js";
import { realpathSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import type { Finding } from "../../core/finding.js";
import { parseJson } from "../../core/json.js";
import type { Scanner, ScannerContext } from "../../core/scanner.js";
import { skippedToolFinding, toolFailureText, toolUnavailableFinding, unparsableOutputFinding } from "../../core/tooling.js";

interface OsvPackage {
  name?: string;
  version?: string;
  ecosystem?: string;
}

interface OsvVulnerability {
  id?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  modified?: string;
  severity?: Array<{ type?: string; score?: string }>;
  affected?: Array<{ ranges?: Array<{ events?: Array<{ fixed?: string }> }> }>;
  database_specific?: Record<string, unknown>;
}

interface OsvGroup {
  ids?: string[];
  aliases?: string[];
  max_severity?: string;
}

interface OsvPackageResult {
  package?: OsvPackage;
  vulnerabilities?: OsvVulnerability[];
  groups?: OsvGroup[];
}

interface OsvSource {
  path?: string;
  type?: string;
}

interface OsvResult {
  source?: OsvSource;
  packages?: OsvPackageResult[];
}

interface OsvJson {
  results?: OsvResult[];
}

// Source manifests supported by the OSV-Scanner version bundled in the Docker image.
const dependencyFileNames = new Set([
  "bun.lock",
  "buildscript-gradle.lockfile",
  "cabal.project.freeze",
  "Cargo.lock",
  "composer.lock",
  "conan.lock",
  "Directory.Packages.props",
  "Gemfile.lock",
  "gems.locked",
  "go.mod",
  "go.sum",
  "gradle.lockfile",
  "mix.lock",
  "npm-shrinkwrap.json",
  "package-lock.json",
  "package_config.json",
  "Package.resolved",
  "packages.config",
  "packages.lock.json",
  "pdm.lock",
  "Pipfile.lock",
  "pnpm-lock.yaml",
  "poetry.lock",
  "pom.xml",
  "pubspec.lock",
  "pylock.toml",
  "renv.lock",
  "stack.yaml.lock",
  "uv.lock",
  "verification-metadata.xml",
  "yarn.lock"
]);

function isDependencyFile(file: string): boolean {
  return dependencyFileNames.has(basename(file)) || /requirements[^/]*\.txt$/.test(file) || file.endsWith(".csproj") || file.endsWith(".deps.json");
}

/** True when the scan read the link's target as the same kind of file. */
function isTargetScanned(cwd: string, link: string, scanned: Set<string>): boolean {
  const kind = (file: string): string => basename(file).replace(/^.*requirements.*\.txt$/, "requirements.txt");
  try {
    const target = realpathSync(join(cwd, link));
    return kind(target) === kind(link) && scanned.has(resolve(cwd, relative(realpathSync(cwd), target)));
  } catch {
    return false;
  }
}

export class OsvScanner implements Scanner {
  readonly name = "osv-scanner";

  async scan(context: ScannerContext): Promise<Finding[]> {
    if (!context.config.scanners.osv) {
      return [];
    }

    // A dependency file change triggers the same recursive scan as a full run.
    if (context.changedFiles !== undefined) {
      if (![...context.changedFiles].some(isDependencyFile)) {
        return [];
      }
    }

    const result = await context.toolRunner.run(
      context.config.tools.osvScanner,
      ["scan", "source", "--format=json", "--all-packages", "--recursive", context.cwd],
      { cwd: context.cwd }
    );

    // OSV-Scanner exits with 128 or 127 when it cannot read a lockfile, the same codes as for "no lockfiles" and "missing".
    const unreadable = result.stderr
      .split("\n")
      .filter((line) => /Error during extraction:|Attempted to scan lockfile but failed/.test(line));
    const parsed = parseJson<OsvJson>(result.stdout);
    // OSV-Scanner skips symlinks without a message. With --all-packages the results name every file it read.
    const scanned = new Set(
      (Array.isArray(parsed?.results) ? parsed.results : []).map((entry) => resolve(context.cwd, entry.source?.path ?? ""))
    );
    const linked = listFiles({ root: context.cwd, exclude: [".git"], links: true }).filter(
      (link) => isDependencyFile(link) && !isTargetScanned(context.cwd, link, scanned)
    );
    const incomplete: Finding[] = [];
    if (unreadable.length > 0) {
      incomplete.push(
        skippedToolFinding(
          this.name,
          "tooling.osv-scanner.extraction-failed",
          "OSV-Scanner could not read every dependency file",
          `Files that could not be read: ${unreadable.length}. ${toolFailureText("OSV-Scanner", result)}`
        )
      );
    }
    if (linked.length > 0) {
      incomplete.push(
        skippedToolFinding(
          this.name,
          "tooling.osv-scanner.linked-files",
          "OSV-Scanner does not read dependency files that are symbolic links",
          linked.join("\n")
        )
      );
    }

    const unavailable = unreadable.length > 0 ? undefined : toolUnavailableFinding(this.name, "tooling.osv-scanner", "OSV-Scanner", result);
    if (unavailable) {
      return [unavailable];
    }

    // osv-scanner exits with 128 when it finds no scannable sources.
    if (result.exitCode === 128) {
      return incomplete;
    }

    if (!Array.isArray(parsed?.results) ||
      (result.exitCode !== 0 && unreadable.length === 0 && (result.exitCode !== 1 || parsed.results.length === 0))) {
      return [unparsableOutputFinding(this.name, "tooling.osv-scanner", "OSV-Scanner", result)];
    }

    const findings = new Map<string, Finding>();
    for (const resultEntry of parsed.results ?? []) {
      const sourcePath = relativeSourcePath(context.cwd, resultEntry.source?.path);
      for (const pkgResult of resultEntry.packages ?? []) {
        const packageName = pkgResult.package?.name ?? "unknown-package";
        for (const vulnerability of pkgResult.vulnerabilities ?? []) {
          const vulnId = vulnerability.id ?? vulnerability.aliases?.[0] ?? "unknown";
          const id = `osv.${packageName}.${vulnId}`;
          if (findings.has(id)) {
            continue;
          }
          findings.set(id, {
            id,
            ruleId: `osv.${vulnId}`,
            title: vulnerability.summary ?? `Vulnerability in ${packageName}`,
            description:
              vulnerability.details ?? `OSV reported a vulnerability for ${packageName}.`,
            category: "vulnerability",
            severity: normalizeOsvSeverity(vulnerability, pkgResult.groups),
            scanner: this.name,
            status: "open",
            packageName,
            installedVersion: pkgResult.package?.version,
            fixedVersion: findFixedVersion(vulnerability),
            location: sourcePath ? { file: sourcePath } : undefined,
            references: vulnerability.id
              ? [`https://osv.dev/vulnerability/${vulnerability.id}`]
              : undefined,
            metadata: {
              aliases: vulnerability.aliases,
              ecosystem: pkgResult.package?.ecosystem,
              modified: vulnerability.modified,
              severity: vulnerability.severity,
              databaseSpecific: vulnerability.database_specific
            }
          });
        }
      }
    }

    return [...incomplete, ...findings.values()];
  }
}

function relativeSourcePath(cwd: string, path: string | undefined): string | undefined {
  if (!path) {
    return undefined;
  }
  const value = isAbsolute(path) ? relative(cwd, path) : path;
  return value.replace(/\\/g, "/");
}

function severityFromScore(score: number): Finding["severity"] {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function normalizeOsvSeverity(
  vulnerability: OsvVulnerability,
  groups: OsvGroup[] = []
): Finding["severity"] {
  const knownIds = new Set([vulnerability.id, ...(vulnerability.aliases ?? [])].filter(Boolean));
  // MAL- records are known malware. They have no score.
  if ([...knownIds].some((id) => id?.startsWith("MAL-"))) {
    return "critical";
  }

  // osv-scanner reports a numeric CVSS base score per vulnerability group.
  const group = groups.find((candidate) =>
    [...(candidate.ids ?? []), ...(candidate.aliases ?? [])].some((id) => knownIds.has(id))
  );
  const score = Number(group?.max_severity);
  if (group?.max_severity !== undefined && group.max_severity !== "" && !Number.isNaN(score)) {
    return severityFromScore(score);
  }

  // Many OSV databases (GHSA, ...) carry a plain-text rating instead.
  const label = vulnerability.database_specific?.severity;
  if (typeof label === "string") {
    switch (label.toUpperCase()) {
      case "CRITICAL":
        return "critical";
      case "HIGH":
        return "high";
      case "MODERATE":
      case "MEDIUM":
        return "medium";
      case "LOW":
        return "low";
    }
  }

  return "medium";
}

function findFixedVersion(vulnerability: OsvVulnerability): string | undefined {
  for (const affected of vulnerability.affected ?? []) {
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) {
          return event.fixed;
        }
      }
    }
  }
  return undefined;
}
