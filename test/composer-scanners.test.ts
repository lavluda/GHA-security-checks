import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/core/config.js";
import { ComposerAuditScanner } from "../src/scanners/php/composer-audit.js";
import { ComposerOutdatedScanner } from "../src/scanners/php/composer-outdated.js";
import { runnerReturning, tempProject } from "./helpers.js";

const auditJson = {
  advisories: {
    "symfony/http-foundation": [
      {
        advisoryId: "PKSA-1234",
        packageName: "symfony/http-foundation",
        affectedVersions: ">=5.4.0,<5.4.20",
        title: "Request poisoning",
        cve: "CVE-2023-0001",
        link: "https://symfony.com/cve-2023-0001",
        severity: "high"
      }
    ]
  },
  abandoned: { "old/package": "new/package", "dead/package": null }
};

describe("ComposerAuditScanner", () => {
  it("audits the lock file when composer.lock exists", async () => {
    const cwd = await tempProject({ "composer.json": "{}", "composer.lock": "{}" });
    const toolRunner = runnerReturning(1, auditJson);

    const findings = await new ComposerAuditScanner().scan({ cwd, config: loadConfig({ cwd }), toolRunner });

    expect(toolRunner.calls[0]?.args).toContain("--locked");
    expect(findings.find((f) => f.id.startsWith("composer.audit."))).toMatchObject({
      id: "composer.audit.symfony/http-foundation.PKSA-1234",
      ruleId: "composer.audit.PKSA-1234",
      severity: "high"
    });
    expect(findings.filter((f) => f.id.startsWith("composer.abandoned."))).toHaveLength(2);
  });

  it("does not pass --locked without a lock file", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const toolRunner = runnerReturning(0, { advisories: {} });

    await new ComposerAuditScanner().scan({ cwd, config: loadConfig({ cwd }), toolRunner });

    expect(toolRunner.calls[0]?.args).not.toContain("--locked");
  });

  it("reports skipped findings when composer is missing or output is garbled", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const config = loadConfig({ cwd });

    const missing = await new ComposerAuditScanner().scan({ cwd, config, toolRunner: runnerReturning(127) });
    expect(missing[0]).toMatchObject({ id: "tooling.composer.audit.missing", status: "skipped" });

    const garbled = await new ComposerAuditScanner().scan({
      cwd,
      config,
      toolRunner: runnerReturning(1, "nope", "composer exploded")
    });
    expect(garbled[0]).toMatchObject({
      id: "tooling.composer.audit.parse-failed",
      description: "composer exploded"
    });
  });
});

describe("ComposerOutdatedScanner", () => {
  it("lists outdated locked packages and uses --locked", async () => {
    const cwd = await tempProject({ "composer.json": "{}", "composer.lock": "{}" });
    const toolRunner = runnerReturning(0, {
      installed: [
        { name: "a/a", version: "1.0.0", latest: "1.0.1", "latest-status": "semver-safe-update" },
        { name: "b/b", version: "1.0.0", latest: "2.0.0", "latest-status": "update-possible" },
        { name: "c/c", version: "1.0.0", latest: "1.0.0", "latest-status": "up-to-date" }
      ]
    });

    const findings = await new ComposerOutdatedScanner().scan({ cwd, config: loadConfig({ cwd }), toolRunner });

    expect(toolRunner.calls[0]?.args).toContain("--locked");
    expect(findings.map((f) => [f.id, f.severity])).toEqual([
      ["composer.outdated.a/a", "low"],
      ["composer.outdated.b/b", "medium"]
    ]);
  });

  it("reads the reply Composer gives for --locked", async () => {
    const cwd = await tempProject({ "composer.json": "{}", "composer.lock": "{}" });
    const findings = await new ComposerOutdatedScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(0, { locked: [{ name: "a/a", version: "1.0.0", latest: "2.0.0" }] })
    });
    expect(findings).toMatchObject([{ id: "composer.outdated.a/a", status: "open" }]);
  });

  it("uses distinct tooling ids from the audit scanner", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const findings = await new ComposerOutdatedScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(127)
    });
    expect(findings[0]?.id).toBe("tooling.composer.outdated.missing");
  });
});

describe("Composer scanners — untrusted repositories and unknown failures", () => {
  it("never lets the scanned repository run its scripts or plugins", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const config = loadConfig({ cwd });
    const toolRunner = runnerReturning(0, { advisories: {}, installed: [] });

    await new ComposerAuditScanner().scan({ cwd, config, toolRunner });
    await new ComposerOutdatedScanner().scan({ cwd, config, toolRunner });

    expect(toolRunner.calls).toHaveLength(2);
    for (const call of toolRunner.calls) {
      expect(call.args).toEqual(expect.arrayContaining(["--no-plugins", "--no-scripts"]));
    }
  });

  it("reports packages on Composer's malware list", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const findings = await new ComposerAuditScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(1, {
        advisories: [],
        abandoned: [],
        filter: { "evil/pkg": [{ packageName: "evil/pkg", listName: "malware", id: "M-1", url: "https://example.com/m", reason: "Steals tokens" }] }
      })
    });
    expect(findings).toMatchObject([
      { id: "composer.filter.evil/pkg.M-1", severity: "critical", status: "open", description: "Steals tokens" }
    ]);
  });

  it("does not report a clean result when Composer failed the audit for an unknown reason", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const findings = await new ComposerAuditScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(1, { advisories: [], abandoned: [] })
    });
    expect(findings).toMatchObject([{ status: "skipped", category: "tooling" }]);
  });

  it("does not quote a file that Composer could not parse", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const stderr = '"/other/composer.json" does not contain valid JSON\nParse error on line 1:\nquoted-content...\n^';
    const [finding] = await new ComposerAuditScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(1, "", stderr)
    });
    expect(finding?.description).toBe('"/other/composer.json" does not contain valid JSON');
  });

  it.each([0, 1])("reports unreachable repositories as incomplete (exit code %i)", async (exitCode) => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const findings = await new ComposerAuditScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(exitCode, {
        ...auditJson,
        abandoned: [],
        "unreachable-repositories": ["https://repo.example.com could not be loaded"]
      })
    });
    expect(findings).toMatchObject([
      {
        id: "tooling.composer.audit.unreachable",
        status: "skipped",
        description: "https://repo.example.com could not be loaded"
      },
      { id: "composer.audit.symfony/http-foundation.PKSA-1234", status: "open" }
    ]);
  });
});
