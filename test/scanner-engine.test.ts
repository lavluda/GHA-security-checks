import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/core/config.js";
import { ScannerEngine } from "../src/core/scanner-engine.js";
import type { Scanner } from "../src/core/scanner.js";
import type { ToolRunner } from "../src/integrations/tool-runner.js";
import { tempProject } from "./helpers.js";

const toolRunner: ToolRunner = {
  async run(command, args) {
    return { command, args, exitCode: 0, stdout: "", stderr: "" };
  }
};

describe("ScannerEngine", () => {
  it("turns scanner errors into skipped tooling findings", async () => {
    const scanner: Scanner = {
      name: "broken-scanner",
      async scan() {
        throw new Error("boom");
      }
    };
    const config = loadConfig({ cwd: process.cwd() });
    const engine = new ScannerEngine([scanner]);

    const result = await engine.run({ cwd: process.cwd(), config, toolRunner });

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.category).toBe("tooling");
    expect(result.findings[0]?.status).toBe("skipped");
  });

  it("records which findings block the build", async () => {
    const scanner: Scanner = {
      name: "fake",
      async scan() {
        const base = { title: "t", description: "d", category: "vulnerability", scanner: "fake", status: "open" } as const;
        return [
          { ...base, id: "high", severity: "high" },
          { ...base, id: "low", severity: "low" }
        ];
      }
    };
    const cwd = process.cwd();
    const run = (mode: "audit" | "fail-on-high") =>
      new ScannerEngine([scanner]).run({ cwd, config: loadConfig({ cwd, overrides: { mode } }), toolRunner });

    expect((await run("fail-on-high")).blockingIds).toEqual(["high"]);
    expect((await run("audit")).blockingIds).toEqual([]);
  });

  it("blocks an incomplete scan even if a baseline or suppression matches it", async () => {
    const id = "tooling.broken-scanner.failed";
    const cwd = await tempProject({ "baseline.json": JSON.stringify([{ id }]) });
    const engine = new ScannerEngine([{
      name: "broken-scanner",
      async scan() {
        throw new Error("scanner failed");
      }
    }]);
    const config = loadConfig({
      cwd,
      overrides: {
        mode: "fail-on-high",
        failOnIncomplete: true,
        baseline: "baseline.json",
        suppressions: [{ id }]
      }
    });

    const result = await engine.run({ cwd, config, toolRunner });
    expect(result.failed).toBe(true);
    expect(result.blockingIds).toEqual([id]);
    expect(result.findings[0]?.status).toBe("skipped");
  });
});
