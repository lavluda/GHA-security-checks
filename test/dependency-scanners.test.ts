import { describe, expect, it } from "vitest";
import { loadConfig, type SecurityCheckConfigOverrides } from "../src/core/config.js";
import type { Scanner } from "../src/core/scanner.js";
import { NpmAuditScanner } from "../src/scanners/node/npm-audit.js";
import { NpmOutdatedScanner } from "../src/scanners/node/npm-outdated.js";
import { OsvScanner } from "../src/scanners/osv/osv-scanner.js";
import { ComposerAuditScanner } from "../src/scanners/php/composer-audit.js";
import { ComposerOutdatedScanner } from "../src/scanners/php/composer-outdated.js";
import { runnerReturning, tempProject } from "./helpers.js";

const nodeFiles = { "package.json": "{}", "node_modules/.keep": "" };
const phpFiles = { "composer.json": "{}" };

interface ManifestScannerCase {
  scanner: Scanner;
  files: Record<string, string>;
  manifest: string;
  disabled: SecurityCheckConfigOverrides[];
}

const manifestScanners: ManifestScannerCase[] = [
  {
    scanner: new NpmAuditScanner(),
    files: nodeFiles,
    manifest: "package-lock.json",
    disabled: [{ scanners: { node: false } }, { node: { npmAudit: false } }]
  },
  {
    scanner: new NpmOutdatedScanner(),
    files: nodeFiles,
    manifest: "package.json",
    disabled: [{ scanners: { node: false } }, { node: { npmOutdated: false } }]
  },
  {
    scanner: new ComposerAuditScanner(),
    files: phpFiles,
    manifest: "composer.lock",
    disabled: [{ scanners: { php: false } }, { php: { composerAudit: false } }]
  },
  {
    scanner: new ComposerOutdatedScanner(),
    files: phpFiles,
    manifest: "composer.json",
    disabled: [{ scanners: { php: false } }, { php: { composerOutdated: false } }]
  }
];

describe.each(manifestScanners)("$scanner.name skip conditions", ({ scanner, files, manifest, disabled }) => {
  it("does not run when disabled in config", async () => {
    const cwd = await tempProject(files);
    for (const overrides of disabled) {
      const toolRunner = runnerReturning(0, {});
      const findings = await scanner.scan({ cwd, config: loadConfig({ cwd, overrides }), toolRunner });
      expect(findings).toEqual([]);
      expect(toolRunner.calls).toHaveLength(0);
    }
  });

  it("does not run without its manifest", async () => {
    const cwd = await tempProject();
    const toolRunner = runnerReturning(0, {});
    expect(await scanner.scan({ cwd, config: loadConfig({ cwd }), toolRunner })).toEqual([]);
    expect(toolRunner.calls).toHaveLength(0);
  });

  it("runs in diff mode only when a manifest changed", async () => {
    const cwd = await tempProject(files);
    const config = loadConfig({ cwd });

    const untouched = runnerReturning(0, {});
    const skipped = await scanner.scan({
      cwd,
      config,
      toolRunner: untouched,
      changedFiles: new Set(["src/app.php"])
    });
    expect(skipped).toEqual([]);
    expect(untouched.calls).toHaveLength(0);

    const touched = runnerReturning(0, {});
    await scanner.scan({ cwd, config, toolRunner: touched, changedFiles: new Set([manifest]) });
    expect(touched.calls).toHaveLength(1);
  });
});

describe("OsvScanner skip conditions", () => {
  it("does not run when disabled or when no lockfile changed", async () => {
    const cwd = await tempProject();
    const toolRunner = runnerReturning(0, {});

    const disabled = loadConfig({ cwd, overrides: { scanners: { osv: false } } });
    expect(await new OsvScanner().scan({ cwd, config: disabled, toolRunner })).toEqual([]);

    const config = loadConfig({ cwd });
    const changedFiles = new Set(["src/app.php"]);
    expect(await new OsvScanner().scan({ cwd, config, toolRunner, changedFiles })).toEqual([]);
    expect(toolRunner.calls).toHaveLength(0);

    await new OsvScanner().scan({ cwd, config, toolRunner, changedFiles: new Set(["api/composer.lock"]) });
    expect(toolRunner.calls).toHaveLength(1);
  });
});

describe("diff mode dependency file names", () => {
  it.each([
    [new OsvScanner(), "api/requirements-dev.txt"],
    [new OsvScanner(), "npm-shrinkwrap.json"],
    [new NpmAuditScanner(), "npm-shrinkwrap.json"],
    [new NpmOutdatedScanner(), "npm-shrinkwrap.json"]
  ] as const)("%o runs when %s changed", async (scanner, file) => {
    const cwd = await tempProject(nodeFiles);
    const toolRunner = runnerReturning(0, {});
    await scanner.scan({ cwd, config: loadConfig({ cwd }), toolRunner, changedFiles: new Set([file]) });
    expect(toolRunner.calls).toHaveLength(1);
  });
});

describe("tool failures", () => {
  it.each([
    [new NpmAuditScanner(), nodeFiles, "tooling.npm.audit"],
    [new NpmOutdatedScanner(), nodeFiles, "tooling.npm.outdated"],
    [new ComposerOutdatedScanner(), phpFiles, "tooling.composer.outdated"]
  ] as const)("%o reports a missing tool and garbled output as skipped", async (scanner, files, idPrefix) => {
    const cwd = await tempProject(files);
    const config = loadConfig({ cwd });

    const missing = await scanner.scan({ cwd, config, toolRunner: runnerReturning(127) });
    expect(missing).toHaveLength(1);
    expect(missing[0]).toMatchObject({ id: `${idPrefix}.missing`, status: "skipped" });

    const garbled = await scanner.scan({ cwd, config, toolRunner: runnerReturning(1, "not json") });
    expect(garbled).toHaveLength(1);
    expect(garbled[0]).toMatchObject({ id: `${idPrefix}.parse-failed`, status: "skipped" });
  });
});

describe("severity fallbacks", () => {
  it("npm audit defaults to medium for unknown or missing severities", async () => {
    const cwd = await tempProject(nodeFiles);
    const findings = await new NpmAuditScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(1, {
        vulnerabilities: {
          // Transitive entry: `via` only names another package, no severity anywhere.
          bare: { via: ["other-package"], fixAvailable: true },
          odd: { severity: "moderate", via: [{ title: "Odd", severity: "bogus" }] }
        }
      })
    });

    expect(findings.map((f) => [f.id, f.severity, f.fixedVersion])).toEqual([
      ["npm.audit.bare", "medium", undefined],
      [expect.stringMatching(/^npm\.audit\.odd\.[a-f0-9]{10}$/), "medium", undefined]
    ]);
    expect(findings[0]?.title).toBe("Vulnerability in bare");
  });

  it("npm outdated is low when the wanted version is already installed", async () => {
    const cwd = await tempProject(nodeFiles);
    const findings = await new NpmOutdatedScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(1, {
        pinned: { current: "1.0.0", wanted: "1.0.0", latest: "2.0.0" },
        current: { current: "1.0.0", wanted: "1.0.0", latest: "1.0.0" }
      })
    });

    expect(findings.map((f) => [f.id, f.severity])).toEqual([["npm.outdated.pinned", "low"]]);
  });

  it("composer audit defaults to medium and falls back through advisory id fields", async () => {
    const cwd = await tempProject(phpFiles);
    const findings = await new ComposerAuditScanner().scan({
      cwd,
      config: loadConfig({ cwd, overrides: { php: { abandonedPackages: false } } }),
      toolRunner: runnerReturning(1, {
        advisories: {
          "a/a": [{ advisory_id: "PKSA-1", affected_versions: "<2.0", severity: "unknown" }],
          "b/b": [{ cve: "CVE-2026-0001" }],
          "c/c": [{}]
        },
        abandoned: { "old/package": "new/package" }
      })
    });

    expect(findings.map((f) => [f.id, f.severity])).toEqual([
      ["composer.audit.a/a.PKSA-1", "medium"],
      ["composer.audit.b/b.CVE-2026-0001", "medium"],
      ["composer.audit.c/c.c/c", "medium"]
    ]);
    expect(findings[0]?.description).toContain("Affected versions: <2.0.");
    expect(findings[1]?.description).toContain("CVE: CVE-2026-0001.");
  });

  it("composer outdated is info for a status it does not recognise", async () => {
    const cwd = await tempProject(phpFiles);
    const findings = await new ComposerOutdatedScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(0, {
        installed: [{ name: "a/a", version: "1.0.0", latest: "1.1.0", "latest-status": "something-new" }]
      })
    });

    expect(findings.map((f) => [f.id, f.severity])).toEqual([["composer.outdated.a/a", "info"]]);
  });

  it.each([
    ["CRITICAL", "critical"],
    ["moderate", "medium"],
    ["MEDIUM", "medium"],
    ["LOW", "low"],
    ["UNRATED", "medium"]
  ])("OSV maps the database label %s to %s", async (label, expected) => {
    const cwd = await tempProject();
    const findings = await new OsvScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(1, {
        results: [
          {
            packages: [
              {
                package: { name: "pkg" },
                vulnerabilities: [{ aliases: ["CVE-2026-0002"], database_specific: { severity: label } }]
              }
            ]
          }
        ]
      })
    });

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      id: "osv.pkg.CVE-2026-0002",
      severity: expected,
      title: "Vulnerability in pkg"
    });
    expect(findings[0]?.location).toBeUndefined();
    expect(findings[0]?.fixedVersion).toBeUndefined();
  });
});
