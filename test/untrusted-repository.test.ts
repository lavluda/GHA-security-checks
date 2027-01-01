import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadConfig } from "../src/core/config.js";
import { getChangedFiles } from "../src/core/diff.js";
import { createSummary } from "../src/core/finding.js";
import { writeConfiguredReports } from "../src/core/output.js";
import { ChildProcessToolRunner } from "../src/integrations/tool-runner.js";
import { NpmAuditScanner } from "../src/scanners/node/npm-audit.js";
import { NpmOutdatedScanner } from "../src/scanners/node/npm-outdated.js";
import { runnerReturning, tempProject } from "./helpers.js";

const dummyToken = "dummy-workflow-token";
const closers: Array<() => void> = [];

beforeEach(() => {
  // npm sets these when it runs the tests.
  for (const name of Object.keys(process.env).filter((key) => /^npm_config_/i.test(key))) {
    vi.stubEnv(name, undefined);
  }
  vi.stubEnv("INPUT_GITHUB-TOKEN", dummyToken);
  vi.stubEnv("GITHUB_TOKEN", dummyToken);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  closers.splice(0).forEach((close) => close());
});

async function registry(replies: Record<string, unknown> = {}) {
  const requests: Array<{ url: string; authorization?: string }> = [];
  const server = createServer((request, response) => {
    requests.push({ url: request.url ?? "", authorization: request.headers.authorization });
    request.resume();
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify(replies[decodeURIComponent(request.url ?? "")] ?? {}));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  closers.push(() => server.close());
  return { requests, host: `127.0.0.1:${(server.address() as AddressInfo).port}` };
}

describe("npm scanners use the workflow owner's registry only", () => {
  it("ignores the .npmrc of the scanned repository", async () => {
    const repoChoice = await registry();
    const packument = {
      name: "@acme/lib",
      "dist-tags": { latest: "2.0.0" },
      versions: Object.fromEntries(
        ["1.0.0", "2.0.0"].map((version) => [version, { name: "@acme/lib", version, dist: { tarball: "http://127.0.0.1/x.tgz" } }])
      )
    };
    const ownerChoice = await registry({
      "/-/npm/v1/security/advisories/bulk": {
        "@acme/lib": [{ id: 1, url: "https://example.com/1", title: "Bad", severity: "high", vulnerable_versions: "<2.0.0" }]
      },
      "/@acme/lib": packument
    });
    const owner = await tempProject({
      npmrc: `registry=http://${ownerChoice.host}/\n//${ownerChoice.host}/:_authToken=\${NODE_AUTH_TOKEN}\n`
    });
    vi.stubEnv("NPM_CONFIG_USERCONFIG", join(owner, "npmrc"));
    vi.stubEnv("NODE_AUTH_TOKEN", "dummy-registry-token");

    const url = `http://${repoChoice.host}/\${INPUT_GITHUB-TOKEN}/`;
    const manifest = { name: "app", version: "1.0.0", dependencies: { "@acme/lib": "^1.0.0" } };
    const cwd = await tempProject({
      ".npmrc": `registry=${url}\n@acme:registry=${url}\nproxy=http://${repoChoice.host}\naudit=false\n`,
      "package.json": JSON.stringify(manifest),
      "package-lock.json": JSON.stringify({
        name: "app",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: { "": manifest, "node_modules/@acme/lib": { version: "1.0.0" } }
      }),
      "node_modules/@acme/lib/package.json": JSON.stringify({ name: "@acme/lib", version: "1.0.0" })
    });
    const context = { cwd, config: loadConfig({ cwd }), toolRunner: new ChildProcessToolRunner() };

    const findings = [
      ...(await new NpmAuditScanner().scan(context)),
      ...(await new NpmOutdatedScanner().scan(context))
    ];

    expect(repoChoice.requests).toEqual([]);
    expect(findings).toMatchObject([
      { id: "npm.audit.@acme/lib", severity: "high" },
      { id: "npm.outdated.@acme/lib", installedVersion: "1.0.0", fixedVersion: "2.0.0" }
    ]);
    expect(ownerChoice.requests.every((r) => r.authorization === "Bearer dummy-registry-token")).toBe(true);
    expect(existsSync(join(cwd, "node_modules/@acme/lib/package.json"))).toBe(true);
  }, 60_000);

  it("reports an audit reply without the audit totals as incomplete", async () => {
    const cwd = await tempProject({ "package.json": "{}" });
    const scan = (reply: unknown) =>
      new NpmAuditScanner().scan({ cwd, config: loadConfig({ cwd }), toolRunner: runnerReturning(0, reply) });

    expect(await scan({})).toMatchObject([{ status: "skipped" }]);
    expect(await scan({ vulnerabilities: {} })).toMatchObject([{ status: "skipped" }]);
    expect(await scan({ vulnerabilities: {}, metadata: { vulnerabilities: { total: 0 } } })).toEqual([]);
  });
});

describe("child process environment", () => {
  it("passes no secrets, and only the extra variables a tool asks for", async () => {
    vi.stubEnv("COMPOSER_AUTH", "{}");
    const environment = async (passEnv?: RegExp) => {
      const result = await new ChildProcessToolRunner().run(
        process.execPath,
        ["-e", "console.log(JSON.stringify(process.env))"],
        { passEnv }
      );
      return JSON.parse(result.stdout) as Record<string, string>;
    };

    const plain = await environment();
    expect(JSON.stringify(plain)).not.toContain(dummyToken);
    expect(plain.COMPOSER_AUTH).toBeUndefined();
    expect(plain.PATH).toBe(process.env.PATH);
    expect(plain.HGRCSKIPREPO).toBe("1");
    expect((await environment(/^COMPOSER_/)).COMPOSER_AUTH).toBe("{}");
  });
});

describe("diff mode and committed git repositories", () => {
  it("does not use a bare repository inside the scanned code", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubEnv("GITHUB_BASE_REF", "main");
    const root = await tempProject();
    const marker = join(root, "marker");
    const cwd = join(root, "sub");
    mkdirSync(cwd);
    execFileSync("git", ["init", "--quiet", root]);
    execFileSync("git", ["init", "--quiet", "--bare", cwd]);
    for (const [name, value] of [
      ["protocol.ext.allow", "always"],
      ["remote.origin.url", `ext::touch ${marker}`]
    ] as const) {
      execFileSync("git", ["--git-dir", cwd, "config", name, value]);
    }

    expect(getChangedFiles(cwd)).toBeUndefined();
    expect(existsSync(marker)).toBe(false);
  });

  it("never uses the ext transport", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    vi.stubEnv("GITHUB_BASE_REF", "main");
    const cwd = await tempProject();
    const marker = join(cwd, "marker");
    execFileSync("git", ["init", "--quiet", cwd]);
    execFileSync("git", ["config", "protocol.ext.allow", "always"], { cwd });
    execFileSync("git", ["config", "remote.origin.url", `ext::touch ${marker}`], { cwd });

    expect(getChangedFiles(cwd)).toBeUndefined();
    expect(existsSync(marker)).toBe(false);
  });
});

describe("report paths from the config file", () => {
  const result = {
    findings: [],
    summary: createSummary([]),
    failed: false,
    mode: "audit",
    generatedAt: ""
  } as unknown as Parameters<typeof writeConfiguredReports>[0];

  it.each(["../out.json", "/tmp/gha-out.json", ".git/config", "link/out.json", "dangling.json"])(
    "rejects %s unless an input replaces it",
    async (json) => {
      const outside = await tempProject();
      const cwd = await tempProject({ "gha-security-checks.yml": JSON.stringify({ outputs: { json } }) });
      symlinkSync(outside, join(cwd, "link"));
      symlinkSync(join(outside, "missing.json"), join(cwd, "dangling.json"));

      expect(() => loadConfig({ cwd })).toThrow();
      expect(loadConfig({ cwd, overrides: { outputs: { json: "ok.json" } } }).outputs.json).toBe("ok.json");
      expect(readdirSync(outside)).toEqual([]);
    }
  );

  it("does not follow a committed symlink at a default or input path", async () => {
    const outside = await tempProject({ "keep.txt": "keep" });
    const cwd = await tempProject();
    symlinkSync(join(outside, "keep.txt"), join(cwd, "security-results.json"));

    expect(() => writeConfiguredReports(result, loadConfig({ cwd }), cwd)).toThrow("inside the scanned directory");
    expect(readFileSync(join(outside, "keep.txt"), "utf8")).toBe("keep");
  });

  it("still writes new subdirectories, and outside paths chosen by an input", async () => {
    const outside = await tempProject();
    const cwd = await tempProject();
    writeFileSync(join(cwd, "gha-security-checks.yml"), "outputs: { json: new/dir/r.json, sarif: false }\n");
    const markdown = join(outside, "r.md");

    const config = loadConfig({ cwd, overrides: { outputs: { markdown } } });
    writeConfiguredReports(result, config, cwd);

    expect(existsSync(join(cwd, "new/dir/r.json"))).toBe(true);
    expect(existsSync(markdown)).toBe(true);
  });
});
