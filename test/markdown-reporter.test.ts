import { mkdtemp } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import { renderMarkdownReport, writeMarkdownReport } from "../src/reporters/markdown.js";
import type { Finding, ScanResult } from "../src/core/finding.js";

const sampleResult: ScanResult = {
  mode: "warn",
  failed: false,
  generatedAt: "2026-01-01T00:00:00.000Z",
  findings: [
    {
      id: "test.vuln.pkg-a",
      title: "Vulnerable package pkg-a",
      description: "Package A has a known vulnerability.",
      category: "vulnerability",
      severity: "high",
      scanner: "composer-audit",
      status: "open",
      packageName: "vendor/pkg-a",
      installedVersion: "1.0.0",
      fixedVersion: "1.0.1",
      location: { file: "composer.lock", startLine: 12 },
      references: ["https://example.com/advisory/123"]
    },
    {
      id: "test.secret",
      title: "GitHub token detected",
      description: "A GitHub personal access token was found in source code.",
      category: "secret",
      severity: "critical",
      scanner: "secret-scanner",
      status: "open",
      location: { file: "src/config.php", startLine: 5 }
    }
  ],
  summary: {
    total: 2,
    bySeverity: { info: 0, low: 0, medium: 0, high: 1, critical: 1 },
    byCategory: {
      vulnerability: 1,
      "outdated-dependency": 0,
      secret: 1,
      "workflow-risk": 0,
      configuration: 0,
      tooling: 0
    }
  }
};

describe("renderMarkdownReport", () => {
  it("contains a top-level heading", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md).toContain("# Security Audit Report");
  });

  it("includes mode and status", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md).toContain("Mode: warn");
    expect(md).toContain("Status: passed");
  });

  it("includes total finding count in summary", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md).toContain("Total findings: 2");
  });

  it("includes each finding title", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md).toContain("Vulnerable package pkg-a");
    expect(md).toContain("GitHub token detected");
  });

  it("includes location when present", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md).toContain("composer.lock:12");
    expect(md).toContain("src/config.php:5");
  });

  it("includes package name when present", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md).toContain("vendor/pkg-a");
  });

  it("includes references when present", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md).toContain("https://example.com/advisory/123");
  });

  it("shows 'No findings reported' for empty results", () => {
    const emptyResult: ScanResult = {
      mode: "audit",
      failed: false,
      generatedAt: "2026-01-01T00:00:00.000Z",
      findings: [],
      summary: {
        total: 0,
        bySeverity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
        byCategory: {
          vulnerability: 0,
          "outdated-dependency": 0,
          secret: 0,
          "workflow-risk": 0,
          configuration: 0,
          tooling: 0
        }
      }
    };
    const md = renderMarkdownReport(emptyResult);
    expect(md).toContain("No findings reported");
  });

  it("ends with a newline", () => {
    const md = renderMarkdownReport(sampleResult);
    expect(md.endsWith("\n")).toBe(true);
  });
});

describe("renderMarkdownReport — layout", () => {
  const finding = (overrides: Partial<Finding>): Finding => ({
    id: "f",
    title: "Title",
    description: "Description.",
    category: "vulnerability",
    severity: "medium",
    scanner: "npm-audit",
    status: "open",
    ...overrides
  });

  const result: ScanResult = {
    ...sampleResult,
    mode: "fail-on-high",
    failed: true,
    blockingIds: ["vuln.critical"],
    findings: [
      finding({ id: "outdated", title: "Outdated npm package: left-pad", category: "outdated-dependency", installedVersion: "1.0.0", fixedVersion: "1.3.0" }),
      finding({ id: "vuln.low", title: "Low one", severity: "low", packageName: "a|b" }),
      finding({
        id: "vuln.critical",
        title: "Critical one",
        severity: "critical",
        packageName: "lodash",
        installedVersion: "4.17.20",
        fixedVersion: "4.17.21",
        references: ["https://example.com/a"]
      }),
      finding({ id: "wf", title: "Unpinned action", category: "workflow-risk", location: { file: ".github/workflows/ci.yml" } }),
      finding({ id: "skip", title: "OSV-Scanner is not available", category: "tooling", severity: "info", scanner: "osv-scanner", status: "skipped" }),
      finding({ id: "hidden", title: "Hidden finding", status: "suppressed" })
    ]
  };
  const md = renderMarkdownReport(result);

  it("lists checks that did not run before any finding", () => {
    expect(md).toContain("## Checks that did not run");
    expect(md).toContain("- **OSV-Scanner is not available** (osv-scanner)");
    expect(md.indexOf("## Checks that did not run")).toBeLessThan(md.indexOf("## Fix first"));
  });

  it("puts vulnerable packages in a fix-first table, highest severity first", () => {
    expect(md).toContain("| critical (blocking) | `lodash` | `4.17.20` | `4.17.21` | [details](https://example.com/a) |");
    expect(md).toContain("| low | `a\\|b` |  |  |  |");
    expect(md.indexOf("`lodash`")).toBeLessThan(md.indexOf("`a\\|b`"));
  });

  it("groups findings by category and marks the blocking ones", () => {
    expect(md).toContain("### Vulnerabilities (2)");
    expect(md).toContain("### Workflow risks (1)");
    expect(md).toContain("- **[CRITICAL]** **blocking** Critical one (`lodash`)");
    expect(md).toContain("Description. Fixed in `4.17.21`.");
    expect(md).toContain("- **[MEDIUM]** Unpinned action — `.github/workflows/ci.yml`");
    expect(md.indexOf("Critical one (")).toBeLessThan(md.indexOf("Low one ("));
  });

  it("collapses outdated dependencies and hides suppressed findings", () => {
    expect(md).toContain("<details><summary>Outdated dependencies (1)</summary>");
    expect(md).toContain("| medium | Outdated npm package: left-pad | `1.0.0` | `1.3.0` |");
    expect(md).not.toContain("### Outdated dependencies");
    expect(md).not.toContain("Hidden finding");
    expect(md).toContain("1 finding(s) are covered by the baseline or a configured suppression");
    expect(md).toContain("Open: 4 (1 blocking) · Suppressed: 1 · Skipped checks: 1");
  });
});

describe("writeMarkdownReport", () => {
  it("writes the rendered content to the given path", async () => {
    const cwd = await mkdtemp(join(tmpdir(), "gha-md-test-"));
    const path = join(cwd, "report.md");

    writeMarkdownReport(sampleResult, path);

    const content = readFileSync(path, "utf8");
    expect(content).toContain("# Security Audit Report");
    expect(content).toContain("Vulnerable package pkg-a");
  });
});
