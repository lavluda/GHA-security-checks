import { hasFile } from "../../core/filesystem.js";
import { fingerprint, type Finding } from "../../core/finding.js";
import { parseJson } from "../../core/json.js";
import type { Scanner, ScannerContext } from "../../core/scanner.js";
import { skippedToolFinding, toolFailureText, toolUnavailableFinding, unparsableOutputFinding } from "../../core/tooling.js";
import { runComposer } from "./run-composer.js";

interface ComposerAuditAdvisory {
  advisoryId?: string;
  advisory_id?: string;
  cve?: string;
  title?: string;
  link?: string;
  affectedVersions?: string;
  affected_versions?: string;
  reportedAt?: string;
  severity?: string;
  sources?: Array<{ name?: string; remoteId?: string }>;
}

interface ComposerAuditJson {
  advisories?: Record<string, ComposerAuditAdvisory[]>;
  abandoned?: Record<string, string | null | boolean>;
  /** Packages on a Composer filter list, such as known malware. */
  filter?: Record<string, ComposerFilterEntry[]>;
  "unreachable-repositories"?: string[];
}

interface ComposerFilterEntry {
  listName?: string;
  id?: string | null;
  reason?: string | null;
  url?: string | null;
}

export class ComposerAuditScanner implements Scanner {
  readonly name = "composer-audit";

  async scan(context: ScannerContext): Promise<Finding[]> {
    if (!context.config.scanners.php || !context.config.php.composerAudit) {
      return [];
    }

    if (!hasFile(context.cwd, "composer.json")) {
      return [];
    }

    // In diff mode, skip if no PHP manifest was changed
    if (context.changedFiles !== undefined) {
      const manifests = ["composer.json", "composer.lock"];
      if (!manifests.some((m) => context.changedFiles!.has(m))) {
        return [];
      }
    }

    // Without --locked Composer audits the installed vendor/ directory, which is empty on a fresh checkout.
    // --no-plugins and --no-scripts stop the scanned repository from running its own code through Composer.
    const args = ["audit", "--format=json", "--no-interaction", "--no-plugins", "--no-scripts"];
    if (hasFile(context.cwd, "composer.lock")) {
      args.push("--locked");
    }

    const result = await runComposer(context, args);

    const unavailable = toolUnavailableFinding(
      this.name,
      "tooling.composer.audit",
      "Composer audit",
      result
    );
    if (unavailable) {
      return [unavailable];
    }

    const parsed = parseJson<ComposerAuditJson>(result.stdout);
    if (!parsed?.advisories || typeof parsed.advisories !== "object" || result.exitCode > 3) {
      return [unparsableOutputFinding(this.name, "tooling.composer.audit", "Composer audit", result)];
    }

    const reported = [parsed.advisories, parsed.abandoned, parsed.filter].some(
      (section) => Object.keys(section ?? {}).length > 0
    );
    // Composer failed the audit for a reason this scanner does not know; do not report a clean result.
    if (result.exitCode !== 0 && !reported && !parsed["unreachable-repositories"]) {
      return [unparsableOutputFinding(this.name, "tooling.composer.audit", "Composer audit", result)];
    }

    const findings: Finding[] = [];

    const unreachable = Object.values(parsed["unreachable-repositories"] ?? {});
    if (unreachable.length > 0) {
      findings.push(
        skippedToolFinding(
          this.name,
          "tooling.composer.audit.unreachable",
          "Composer audit could not reach every repository",
          `Repositories that could not be reached: ${unreachable.length}. ${toolFailureText("Composer audit", result)}`
        )
      );
    }

    for (const [packageName, entries] of Object.entries(parsed.filter ?? {})) {
      for (const entry of entries) {
        const list = entry.listName ?? "filter";
        findings.push({
          // Lists can use the same ids, and an entry may have none. The list name alone would also cover later entries.
          id: `composer.filter.${packageName}.${list}.${entry.id ?? fingerprint(JSON.stringify(entry))}`,
          ruleId: `composer.filter.${list}`,
          title: `Composer package on the ${list} list: ${packageName}`,
          description: entry.reason ?? `Composer flagged ${packageName} through its ${list} list.`,
          category: "vulnerability",
          severity: list === "malware" ? "critical" : "high",
          scanner: this.name,
          status: "open",
          packageName,
          references: entry.url ? [entry.url] : undefined
        });
      }
    }

    for (const [packageName, advisories] of Object.entries(parsed.advisories ?? {})) {
      for (const advisory of advisories) {
        const advisoryId = advisory.advisoryId ?? advisory.advisory_id ?? advisory.cve ?? packageName;
        findings.push({
          id: `composer.audit.${packageName}.${advisoryId}`,
          ruleId: `composer.audit.${advisoryId}`,
          title: advisory.title ?? `Vulnerability in ${packageName}`,
          description: buildDescription(packageName, advisory),
          category: "vulnerability",
          severity: normalizeSeverity(advisory.severity),
          scanner: this.name,
          status: "open",
          packageName,
          references: advisory.link ? [advisory.link] : undefined,
          metadata: {
            advisoryId,
            cve: advisory.cve,
            affectedVersions: advisory.affectedVersions ?? advisory.affected_versions,
            reportedAt: advisory.reportedAt,
            sources: advisory.sources
          }
        });
      }
    }

    if (context.config.php.abandonedPackages) {
      for (const [packageName, replacement] of Object.entries(parsed.abandoned ?? {})) {
        findings.push({
          id: `composer.abandoned.${packageName}`,
          ruleId: "composer.abandoned",
          title: `Abandoned Composer package: ${packageName}`,
          description:
            typeof replacement === "string" && replacement.length > 0
              ? `The package is abandoned. Suggested replacement: ${replacement}.`
              : "The package is abandoned and should be replaced or removed.",
          category: "outdated-dependency",
          severity: "medium",
          scanner: this.name,
          status: "open",
          packageName,
          metadata: { replacement }
        });
      }
    }

    return findings;
  }
}

function buildDescription(packageName: string, advisory: ComposerAuditAdvisory): string {
  const affected = advisory.affectedVersions ?? advisory.affected_versions;
  const parts = [`Composer reported a vulnerability for ${packageName}.`];
  if (affected) {
    parts.push(`Affected versions: ${affected}.`);
  }
  if (advisory.cve) {
    parts.push(`CVE: ${advisory.cve}.`);
  }
  return parts.join(" ");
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
