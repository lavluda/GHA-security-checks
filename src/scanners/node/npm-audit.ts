import { readFileSync } from "node:fs";
import { join } from "node:path";
import { hasFile } from "../../core/filesystem.js";
import { fingerprint, severityRank, type Finding } from "../../core/finding.js";
import { parseJson } from "../../core/json.js";
import type { Scanner, ScannerContext } from "../../core/scanner.js";
import {
  skippedToolFinding,
  toolFailureText,
  toolUnavailableFinding,
  unparsableOutputFinding
} from "../../core/tooling.js";
import { runNpm } from "./run-npm.js";

interface NpmAuditVulnerability {
  name?: string;
  severity?: string;
  title?: string;
  url?: string;
  range?: string;
  via?: Array<string | NpmAdvisory>;
  fixAvailable?: boolean | { name?: string; version?: string; isSemVerMajor?: boolean };
}

interface NpmAuditJson {
  vulnerabilities?: Record<string, NpmAuditVulnerability>;
  metadata?: { vulnerabilities?: Record<string, number> };
  error?: { code?: string };
}

interface NpmAdvisory {
  source?: number;
  title?: string;
  url?: string;
  severity?: string;
  range?: string;
}

export class NpmAuditScanner implements Scanner {
  readonly name = "npm-audit";

  async scan(context: ScannerContext): Promise<Finding[]> {
    if (!context.config.scanners.node || !context.config.node.npmAudit) {
      return [];
    }

    if (!hasFile(context.cwd, "package.json")) {
      return [];
    }

    // In diff mode, skip if no Node manifest was changed
    if (context.changedFiles !== undefined) {
      const manifests = ["package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"];
      if (!manifests.some((m) => context.changedFiles!.has(m))) {
        return [];
      }
    }

    const result = await runNpm(context, ["audit", "--json"]);

    const unavailable = toolUnavailableFinding(this.name, "tooling.npm.audit", "npm audit", result);
    if (unavailable) {
      return [unavailable];
    }

    const parsed = parseJson<NpmAuditJson>(result.stdout);
    if (!parsed) {
      return [unparsableOutputFinding(this.name, "tooling.npm.audit", "npm audit", result)];
    }

    if (parsed.error) {
      return [
        skippedToolFinding(
          this.name,
          "tooling.npm.audit.error",
          "npm audit could not run",
          toolFailureText("npm audit", result, parsed.error.code)
        )
      ];
    }

    if (!parsed.vulnerabilities || typeof parsed.vulnerabilities !== "object" ||
      Array.isArray(parsed.vulnerabilities) ||
      // A completed audit always has these totals, so an empty reply without them is not a clean result.
      (Object.keys(parsed.vulnerabilities).length === 0 && !parsed.metadata?.vulnerabilities) ||
      (result.exitCode !== 0 && (result.exitCode !== 1 || Object.keys(parsed.vulnerabilities).length === 0))) {
      return [unparsableOutputFinding(this.name, "tooling.npm.audit", "npm audit", result)];
    }

    // npm accepts any JSON object as a lockfile and then finds nothing to audit.
    const lockfile = ["npm-shrinkwrap.json", "package-lock.json"].find((file) => hasFile(context.cwd, file));
    if (lockfile && !isLockfile(readFileSync(join(context.cwd, lockfile), "utf8"))) {
      return [
        skippedToolFinding(
          this.name,
          "tooling.npm.audit.invalid-lockfile",
          "npm audit could not use the lockfile",
          `${lockfile} has no lockfileVersion, or no packages or dependencies.`
        )
      ];
    }

    return Object.entries(parsed.vulnerabilities).flatMap(([packageName, vulnerability]) => {
      const finding = (advisory?: NpmAdvisory, advisoryId?: string): Finding => {
        const range = advisory?.range ?? vulnerability.range;
        const url = advisory?.url ?? vulnerability.url;
        return {
          id: advisoryId ? `npm.audit.${packageName}.${advisoryId}` : `npm.audit.${packageName}`,
          ruleId: advisoryId ? `npm.audit.${advisoryId}` : "npm.audit",
          title: advisory?.title ?? vulnerability.title ?? `Vulnerability in ${packageName}`,
          description:
            `npm reported a vulnerability for ${packageName}.` + (range ? ` Affected versions: ${range}.` : ""),
          category: "vulnerability",
          severity: normalizeSeverity(advisory?.severity ?? vulnerability.severity),
          scanner: this.name,
          status: "open",
          packageName: vulnerability.name ?? packageName,
          fixedVersion: fixedVersionFrom(vulnerability.fixAvailable),
          references: url ? [url] : undefined,
          metadata: {
            range,
            fixAvailable: vulnerability.fixAvailable,
            advisories: advisory?.title ? [advisory.title] : []
          }
        };
      };

      const advisories = advisoriesOf(vulnerability);
      // Vulnerable only through a dependency: npm reports that dependency and its advisories separately.
      return advisories.size === 0 ? [finding()] : [...advisories].map(([id, advisory]) => finding(advisory, id));
    });
  }
}

function isLockfile(text: string): boolean {
  const lock = parseJson<{ lockfileVersion?: unknown; packages?: unknown; dependencies?: unknown }>(
    text.replace(/^\uFEFF/, "")
  );
  return (
    typeof lock?.lockfileVersion === "number" &&
    [lock.packages, lock.dependencies].some(
      (entries) => typeof entries === "object" && entries !== null && !Array.isArray(entries)
    )
  );
}

/**
 * Advisories of one package by id. npm lists an advisory once per affected range, so the ranges are joined.
 * Sorting puts the highest severity first and makes the result independent of npm's order.
 */
function advisoriesOf(vulnerability: NpmAuditVulnerability): Map<string, NpmAdvisory> {
  const entries = (vulnerability.via ?? [])
    .filter((entry): entry is NpmAdvisory => typeof entry === "object" && entry !== null)
    .map((entry) => ({ entry, severity: normalizeSeverity(entry.severity ?? vulnerability.severity) }))
    .sort(
      (a, b) =>
        severityRank[b.severity] - severityRank[a.severity] ||
        JSON.stringify(a.entry).localeCompare(JSON.stringify(b.entry))
    );
  const advisories = new Map<string, NpmAdvisory>();
  for (const { entry } of entries) {
    const id = advisoryId(entry);
    const known = advisories.get(id);
    const ranges = [known?.range, entry.range].filter(Boolean);
    advisories.set(id, { ...(known ?? entry), range: ranges.length > 0 ? ranges.join(" || ") : undefined });
  }
  return advisories;
}

/** Without a GHSA id the URL alone is not enough: another registry can leave it empty or share it between advisories. */
function advisoryId(advisory: NpmAdvisory): string {
  return (
    /GHSA(?:-[a-z0-9]{4}){3}/i.exec(advisory.url ?? "")?.[0] ??
    fingerprint(JSON.stringify([advisory.url, advisory.source, advisory.title]))
  );
}

function fixedVersionFrom(value: NpmAuditVulnerability["fixAvailable"]): string | undefined {
  if (value && typeof value === "object") {
    return value.version;
  }
  return undefined;
}

function normalizeSeverity(value?: string): Finding["severity"] {
  const normalized = value?.toLowerCase();
  if (
    normalized === "critical" ||
    normalized === "high" ||
    normalized === "medium" ||
    normalized === "low"
  ) {
    return normalized;
  }
  return "medium";
}
