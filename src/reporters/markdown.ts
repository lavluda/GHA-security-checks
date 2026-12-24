import { writeFileSync } from "node:fs";
import {
  severityRank,
  type Finding,
  type FindingCategory,
  type ScanResult
} from "../core/finding.js";

const categoryLabels: Record<FindingCategory, string> = {
  vulnerability: "Vulnerabilities",
  secret: "Secrets",
  "workflow-risk": "Workflow risks",
  configuration: "Configuration",
  tooling: "Tooling",
  "outdated-dependency": "Outdated dependencies"
};

export function renderMarkdownReport(result: ScanResult): string {
  const blocking = new Set(result.blockingIds ?? []);
  const open = sortBySeverity(result.findings.filter((f) => f.status === "open"));
  const skipped = result.findings.filter((f) => f.status === "skipped");
  const suppressed = result.findings.filter((f) => f.status === "suppressed").length;
  const outdated = open.filter((f) => f.category === "outdated-dependency");
  const main = open.filter((f) => f.category !== "outdated-dependency");

  const lines = [
    "# Security Audit Report",
    "",
    `Generated: ${result.generatedAt}`,
    `Mode: ${result.mode}`,
    `Status: ${result.failed ? "failed" : "passed"}`,
    "",
    "## Summary",
    "",
    `Total findings: ${result.summary.total}`,
    `Open: ${open.length} (${open.filter((f) => blocking.has(f.id)).length} blocking) · Suppressed: ${suppressed} · Skipped checks: ${skipped.length}`,
    "",
    "| Severity | Count |",
    "| --- | ---: |",
    ...Object.entries(result.summary.bySeverity)
      .reverse()
      .map(([severity, count]) => `| ${severity} | ${count} |`),
    ""
  ];

  if (result.findings.length === 0) {
    lines.push("No findings reported.");
    return `${lines.join("\n")}\n`;
  }

  // A clean report means little if a scanner never ran, so say so before anything else.
  if (skipped.length > 0) {
    lines.push("## Checks that did not run", "");
    for (const finding of skipped) {
      const marker = blocking.has(finding.id) ? " **blocking**" : "";
      lines.push(`- **${finding.title}**${marker} (${finding.scanner}): ${finding.description}`);
    }
    lines.push("");
  }

  const fixable = main.filter((f) => f.category === "vulnerability" && f.packageName);
  if (fixable.length > 0) {
    lines.push(
      "## Fix first",
      "",
      "| Severity | Package | Installed | Fixed in | Advisory |",
      "| --- | --- | --- | --- | --- |",
      ...fixable.map((f) =>
        row([
          f.severity + (blocking.has(f.id) ? " (blocking)" : ""),
          code(f.packageName),
          code(f.installedVersion),
          code(f.fixedVersion),
          f.references?.[0] ? `[details](${f.references[0]})` : ""
        ])
      ),
      ""
    );
  }

  if (main.length > 0) {
    lines.push("## Findings", "");
    for (const category of Object.keys(categoryLabels) as FindingCategory[]) {
      const group = main.filter((f) => f.category === category);
      if (group.length === 0) {
        continue;
      }
      lines.push(`### ${categoryLabels[category]} (${group.length})`, "");
      for (const finding of group) {
        lines.push(...renderFinding(finding, blocking.has(finding.id)));
      }
    }
  }

  if (outdated.length > 0) {
    lines.push(
      `<details><summary>${categoryLabels["outdated-dependency"]} (${outdated.length})</summary>`,
      "",
      "| Severity | Finding | Installed | Latest |",
      "| --- | --- | --- | --- |",
      ...outdated.map((f) =>
        row([
          f.severity + (blocking.has(f.id) ? " (blocking)" : ""),
          f.title,
          code(f.installedVersion),
          code(f.fixedVersion)
        ])
      ),
      "",
      "</details>",
      ""
    );
  }

  if (suppressed > 0) {
    lines.push(
      `${suppressed} finding(s) are covered by the baseline or a configured suppression and are not shown.`,
      ""
    );
  }

  return `${lines.join("\n")}\n`;
}

export function writeMarkdownReport(result: ScanResult, path: string): void {
  writeFileSync(path, renderMarkdownReport(result), "utf8");
}

/** Highest severity first; findings of equal severity keep their scanner order. */
export function sortBySeverity(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => severityRank[b.severity] - severityRank[a.severity]);
}

/** One finding as a Markdown list item. Shared by the file report, the job summary and the PR comment. */
export function renderFinding(finding: Finding, blocking = false): string[] {
  const location = finding.location
    ? ` — \`${finding.location.file}${finding.location.startLine ? `:${finding.location.startLine}` : ""}\``
    : "";
  const pkg = finding.packageName ? ` (\`${finding.packageName}\`)` : "";
  const fix = finding.fixedVersion ? ` Fixed in \`${finding.fixedVersion}\`.` : "";
  const lines = [
    `- **[${finding.severity.toUpperCase()}]**${blocking ? " **blocking**" : ""} ${finding.title}${pkg}${location}`,
    `  ${finding.description}${fix}`
  ];
  if (finding.references?.length) {
    lines.push(`  References: ${finding.references.join(", ")}`);
  }
  lines.push("");
  return lines;
}

function code(value: string | undefined): string {
  return value ? `\`${value}\`` : "";
}

function row(cells: string[]): string {
  return `| ${cells.map((cell) => cell.replace(/\|/g, "\\|")).join(" | ")} |`;
}
