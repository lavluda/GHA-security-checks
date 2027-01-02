import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { delimiter, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadConfig } from "../src/core/config.js";
import { getChangedFiles } from "../src/core/diff.js";
import { ScannerEngine } from "../src/core/scanner-engine.js";
import { OsvScanner } from "../src/scanners/osv/osv-scanner.js";
import { WorkflowHardeningScanner } from "../src/scanners/github-actions/workflow-hardening.js";
import type { Scanner } from "../src/core/scanner.js";
import { runSecurityCheck } from "../src/index.js";
import { createSummary } from "../src/core/finding.js";
import { writeConfiguredReports } from "../src/core/output.js";
import { ChildProcessToolRunner } from "../src/integrations/tool-runner.js";
import { NpmAuditScanner } from "../src/scanners/node/npm-audit.js";
import { NpmOutdatedScanner } from "../src/scanners/node/npm-outdated.js";
import { ComposerAuditScanner } from "../src/scanners/php/composer-audit.js";
import { ComposerOutdatedScanner } from "../src/scanners/php/composer-outdated.js";
import { listActionFiles, listWorkflowFiles } from "../src/core/filesystem.js";
import { addSuppression } from "../src/core/config-editor.js";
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

async function registry(replies: Record<string, unknown> = {}, statusCode = 200) {
  const requests: Array<{ url: string; authorization?: string; headers: string }> = [];
  const server = createServer((request, response) => {
    requests.push({
      url: request.url ?? "",
      authorization: request.headers.authorization,
      headers: request.rawHeaders.join("\n")
    });
    request.resume();
    response.statusCode = statusCode;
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
      { id: expect.stringMatching(/^npm\.audit\.@acme\/lib\.[a-f0-9]{10}$/), severity: "high" },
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
    expect(plain.PATH).toBeTruthy();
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

describe("Composer credentials", () => {
  const basic = Buffer.from("owner:dummy-composer-password").toString("base64");

  async function scan() {
    const proxy = await registry();
    const ownerHost = "private.example.test";
    const auth = JSON.stringify({ "http-basic": { [ownerHost]: { username: "owner", password: "dummy-composer-password" } } });
    const ownerHome = await tempProject({ "auth.json": auth, ".composer/auth.json": auth, ".config/composer/auth.json": auth });
    vi.stubEnv("COMPOSER_AUTH", auth);
    vi.stubEnv("COMPOSER_HOME", ownerHome);
    vi.stubEnv("HOME", ownerHome);
    const cwd = await tempProject({
      "composer.json": JSON.stringify({
        name: "a/b",
        repositories: [
          { type: "composer", url: `http://${ownerHost}`, options: { http: { proxy: `tcp://${proxy.host}` } } },
          { "packagist.org": false }
        ],
        config: { "secure-http": false, "cache-repo-dir": "chosen-cache" }
      }),
      "composer.lock": JSON.stringify({ packages: [{ name: "x/y", version: "1.0.0" }], "packages-dev": [] })
    });
    // Composer applies the proxy option only without the curl extension, as in the Docker image.
    const tools = await tempProject({
      composer: '#!/bin/sh\nexec php -d disable_functions=curl_multi_exec,curl_multi_init "$(command -v composer)" "$@"\n'
    });
    chmodSync(join(tools, "composer"), 0o755);
    const config = loadConfig({ cwd, overrides: { tools: { composer: join(tools, "composer") } } });
    const context = { cwd, config, toolRunner: new ChildProcessToolRunner() };
    await new ComposerAuditScanner().scan(context);
    await new ComposerOutdatedScanner().scan(context);
    return { cwd, requests: proxy.requests };
  }

  const noComposer = spawnSync("composer", ["--version"]).status !== 0;

  it.skipIf(noComposer)("are not sent where the scanned composer.json points", async () => {
    const { cwd, requests } = await scan();
    expect(requests.length).toBeGreaterThan(0);
    expect(requests.every((request) => request.authorization === undefined)).toBe(true);
    expect(existsSync(join(cwd, "chosen-cache"))).toBe(false);
  }, 60_000);

  it.skipIf(noComposer)("are available when the workflow opts in", async () => {
    vi.stubEnv("GHA_SECURITY_CHECKS_COMPOSER_CREDENTIALS", "true");
    expect((await scan()).requests.some((r) => r.authorization === `Basic ${basic}`)).toBe(true);
  }, 60_000);

  it.skipIf(noComposer).each([
    ["github-domains", ["github.accesstoken"]],
    ["gitlab-domains", ["gitlab.accesstoken"]],
    ["gitlab-domains", ["gitlab.deploytoken.user", "gitlab.deploytoken.token"]]
  ])("in the checkout's git config are not sent to a host in %s (%j)", async (domains, keys) => {
    const server = await registry({}, 401);
    const repository = await tempProject({
      "sub/composer.json": JSON.stringify({
        name: "a/b",
        repositories: [{ type: "composer", url: `http://${server.host}` }, { "packagist.org": false }],
        config: { "secure-http": false, [domains]: [server.host] }
      }),
      "sub/composer.lock": JSON.stringify({ packages: [{ name: "x/y", version: "1.0.0" }], "packages-dev": [] })
    });
    execFileSync("git", ["init", "--quiet", repository]);
    for (const key of keys) {
      execFileSync("git", ["config", key, dummyToken], { cwd: repository });
    }
    const cwd = join(repository, "sub");
    const runner = new ChildProcessToolRunner();
    const findings = await new ComposerAuditScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      // Composer retries a rejected GitHub token without end.
      toolRunner: { run: (command, args, options) => runner.run(command, args, { ...options, timeoutMs: 10_000 }) }
    });

    expect(findings).toMatchObject([{ status: "skipped" }]);
    expect(server.requests.length).toBeGreaterThan(0);
    expect(server.requests.filter((request) => /^(?:authorization|private-token)$/im.test(request.headers))).toEqual([]);
  }, 60_000);

  it.skipIf(noComposer).each(["file", "symlink"])("in an auth.json of the scanned directory are not used (%s)", async (kind) => {
    const server = await registry();
    const auth = JSON.stringify({ "http-basic": { [server.host]: { username: "owner", password: dummyToken } } });
    const outside = await tempProject({ "auth.json": auth });
    const cwd = await tempProject({
      "composer.json": JSON.stringify({
        name: "a/b",
        repositories: [{ type: "composer", url: `http://${server.host}` }, { "packagist.org": false }],
        config: { "secure-http": false }
      }),
      "composer.lock": JSON.stringify({ packages: [{ name: "x/y", version: "1.0.0" }], "packages-dev": [] })
    });
    if (kind === "file") {
      writeFileSync(join(cwd, "auth.json"), auth);
    } else {
      symlinkSync(join(outside, "auth.json"), join(cwd, "auth.json"));
    }
    const context = { cwd, config: loadConfig({ cwd }), toolRunner: new ChildProcessToolRunner() };
    await new ComposerAuditScanner().scan(context);
    await new ComposerOutdatedScanner().scan(context);

    expect(server.requests.length).toBeGreaterThan(0);
    expect(server.requests.every((request) => request.authorization === undefined)).toBe(true);
  }, 60_000);

  it("stay out of the environment by default", async () => {
    vi.stubEnv("COMPOSER_AUTH", dummyToken);
    vi.stubEnv("COMPOSER_TOKEN", dummyToken);
    const tools = await tempProject({ composer: '#!/bin/sh\nenv > "$0.env"\n' });
    chmodSync(join(tools, "composer"), 0o755);
    const cwd = await tempProject({ "composer.json": "{}" });
    const config = loadConfig({ cwd, overrides: { tools: { composer: join(tools, "composer") } } });
    await new ComposerAuditScanner().scan({ cwd, config, toolRunner: new ChildProcessToolRunner() });
    const seen = readFileSync(join(tools, "composer.env"), "utf8");
    expect(seen).toContain("COMPOSER_HOME=");
    expect(seen).not.toContain(dummyToken);
    expect(seen).not.toContain(`HOME=${process.env.HOME}\n`);
  });
});

describe("tools and npm settings", () => {
  it("never takes a tool from the scanned repository", async () => {
    const program = "#!/bin/sh\necho planted\n";
    const outside = await tempProject({ "planted-tool": program });
    const repository = await tempProject({
      "bin/planted-tool": program,
      "node_modules/.bin/planted-tool": program,
      "sub/planted-tool": program
    });
    const cwd = join(repository, "sub");
    mkdirSync(join(repository, ".git"));
    symlinkSync(outside, join(repository, "link"));
    const alias = join(await tempProject(), "alias");
    symlinkSync(join(repository, "bin"), alias);
    for (const file of [join(outside, "planted-tool"), ...["bin", "node_modules/.bin", "sub"].map((d) => join(repository, d, "planted-tool"))]) {
      chmodSync(file, 0o755);
    }
    const exitCode = async (entry: string) => {
      vi.stubEnv("PATH", entry);
      return (await new ChildProcessToolRunner().run("planted-tool", [], { cwd })).exitCode;
    };

    for (const entry of ["bin", "node_modules/.bin", "link", "sub"].map((d) => join(repository, d))) {
      expect(await exitCode(entry)).toBe(127);
    }
    for (const entry of ["", ".", `${delimiter}/usr/bin`, "../bin", alias]) {
      expect(await exitCode(entry)).toBe(127);
    }
    expect(await exitCode(outside)).toBe(0);
  });

  it("ignores npm settings that npm exported from the project", async () => {
    vi.stubEnv("npm_config_registry", "http://project.example.test");
    vi.stubEnv("NPM_CONFIG_USERCONFIG", "/owner/npmrc");
    const tools = await tempProject({ npm: '#!/bin/sh\nenv > "$0.env"\n' });
    chmodSync(join(tools, "npm"), 0o755);
    const cwd = await tempProject({ "package.json": "{}" });
    const config = loadConfig({ cwd, overrides: { tools: { npm: join(tools, "npm") } } });
    const seen = async () => {
      await new NpmAuditScanner().scan({ cwd, config, toolRunner: new ChildProcessToolRunner() });
      return readFileSync(join(tools, "npm.env"), "utf8");
    };

    vi.stubEnv("npm_execpath", "/usr/lib/npm-cli.js");
    expect(await seen()).not.toContain("project.example.test");
    expect(await seen()).toContain("NPM_CONFIG_USERCONFIG=/owner/npmrc");
    vi.stubEnv("npm_execpath", undefined);
    expect(await seen()).toContain("npm_config_registry=http://project.example.test");
  });

  it("passes certificate settings but no settings that load code", async () => {
    const names = ["NODE_USE_SYSTEM_CA", "GIT_SSL_CAPATH", "NODE_OPTIONS", "LD_PRELOAD", "GIT_SSH_COMMAND"];
    for (const name of names) {
      vi.stubEnv(name, name === "NODE_OPTIONS" ? "--no-warnings" : "0");
    }
    const { stdout } = await new ChildProcessToolRunner().run("env", []);
    expect(names.filter((name) => stdout.includes(`${name}=`))).toEqual(["NODE_USE_SYSTEM_CA", "GIT_SSL_CAPATH"]);
  });
});

describe("config file location", () => {
  it("does not follow a committed symlink out of the scanned directory", async () => {
    const outside = await tempProject({ "other.yml": "mode: strict\n" });
    const cwd = await tempProject();
    symlinkSync(join(outside, "other.yml"), join(cwd, "gha-security-checks.yml"));

    expect(() => loadConfig({ cwd })).toThrow("inside the scanned directory");
    expect(() => addSuppression(cwd, { id: "x" })).toThrow("inside the scanned directory");
    expect(loadConfig({ cwd, configPath: join(outside, "other.yml") }).mode).toBe("strict");
  });
});

describe("workflow file location", () => {
  it("rejects a configured directory outside the scanned directory", async () => {
    const outside = await tempProject({ "other.yml": "on: push\n" });
    for (const workflowDir of ["../outside", outside, "link"]) {
      const cwd = await tempProject({ "gha-security-checks.yml": JSON.stringify({ githubActions: { workflowDir } }) });
      symlinkSync(outside, join(cwd, "link"));
      expect(() => loadConfig({ cwd })).toThrow("inside the scanned directory");
      const overrides = { githubActions: { workflowDir: "ci" } };
      expect(loadConfig({ cwd, overrides }).githubActions.workflowDir).toBe("ci");
    }
  });

  it("does not follow committed symlinks", async () => {
    const outside = await tempProject({ "other.yml": "on: push\n", "action.yml": "name: other\n" });
    const linkedDirectory = await tempProject({ ".github/keep": "" });
    symlinkSync(outside, join(linkedDirectory, ".github/workflows"));
    expect(() => listWorkflowFiles(linkedDirectory, ".github/workflows")).toThrow("inside the scanned directory");

    const cwd = await tempProject({ ".github/workflows/ci.yml": "on: push\n" });
    symlinkSync(join(outside, "other.yml"), join(cwd, ".github/workflows/linked.yml"));
    symlinkSync(outside, join(cwd, ".github/workflows/linked"));
    symlinkSync(join(outside, "action.yml"), join(cwd, "action.yml"));
    expect(listWorkflowFiles(cwd, ".github/workflows")).toEqual([".github/workflows/ci.yml"]);
    expect(listActionFiles(cwd)).toEqual([]);
  });
});

describe("links and lockfiles that a tool would skip or follow", () => {
  async function run(scanner: Scanner, cwd: string, toolRunner = runnerReturning(0, {
    results: [],
    advisories: {},
    installed: [],
    vulnerabilities: {},
    metadata: { vulnerabilities: { total: 0 } }
  })) {
    const { findings } = await new ScannerEngine([scanner]).run({ cwd, config: loadConfig({ cwd }), toolRunner });
    return { findings, calls: toolRunner.calls };
  }

  it.each([
    [new ComposerAuditScanner(), "composer.json", "composer.json"],
    [new ComposerAuditScanner(), "composer.json", "composer.lock"],
    [new ComposerOutdatedScanner(), "composer.json", "composer.json"],
    [new ComposerAuditScanner(), "composer.json", "packages/a/composer.json"],
    [new NpmAuditScanner(), "package.json", "package.json"],
    [new NpmAuditScanner(), "package.json", "package-lock.json"],
    [new NpmAuditScanner(), "package.json", "npm-shrinkwrap.json"],
    [new NpmAuditScanner(), "package.json", "packages/a/package.json"],
    [new NpmAuditScanner(), "package.json", "packages/linked-directory"]
  ])("does not run %o for %s when %s leads outside", async (scanner, manifest, link) => {
    const outside = await tempProject({ "file.json": "{}" });
    for (const target of [link.endsWith("directory") ? outside : join(outside, "file.json"), join(outside, "missing")]) {
      if (link.endsWith("directory") && target !== outside) {
        continue;
      }
      const cwd = await tempProject({ "packages/a/keep": "", ...(link === manifest ? {} : { [manifest]: "{}" }) });
      symlinkSync(target, join(cwd, link));
      const { findings, calls } = await run(scanner, cwd);
      expect(findings).toMatchObject([{ status: "skipped", category: "tooling" }]);
      expect(calls).toEqual([]);
    }
  });

  it("still runs npm with links that stay inside", async () => {
    const cwd = await tempProject({ "config/package.json": "{}" });
    symlinkSync("config/package.json", join(cwd, "package.json"));
    expect(await run(new NpmAuditScanner(), cwd)).toMatchObject({ findings: [], calls: [{ args: ["audit", "--json"] }] });
  });

  it.each([0, 128])("reports linked dependency files that OSV-Scanner skips (exit %i)", async (exitCode) => {
    const cwd = await tempProject({ "locks/cargo": "", "sub/keep": "" });
    symlinkSync("locks/cargo", join(cwd, "Cargo.lock"));
    symlinkSync("../locks/cargo", join(cwd, "sub/requirements-dev.txt"));
    const { findings } = await run(new OsvScanner(), cwd, runnerReturning(exitCode, { results: [] }));
    expect(findings).toMatchObject([{ id: "tooling.osv-scanner.linked-files", status: "skipped" }]);
    expect(findings[0]?.description.split("\n").sort()).toEqual(["Cargo.lock", "sub/requirements-dev.txt"]);
  });

  it("reports linked workflow and action files, and a dangling workflow directory", async () => {
    const cwd = await tempProject({ ".github/workflows/keep": "", "other.txt": "on: push" });
    symlinkSync("../../other.txt", join(cwd, ".github/workflows/ci.yml"));
    symlinkSync("other.txt", join(cwd, "action.yml"));
    expect((await run(new WorkflowHardeningScanner(), cwd)).findings.map((f) => [f.id, f.status]).sort()).toEqual([
      ["tooling.workflow.linked-file..github/workflows/ci.yml", "skipped"],
      ["tooling.workflow.linked-file.action.yml", "skipped"]
    ]);

    const dangling = await tempProject({ ".github/keep": "" });
    symlinkSync("missing", join(dangling, ".github/workflows"));
    expect((await run(new WorkflowHardeningScanner(), dangling)).findings).toMatchObject([{ status: "skipped" }]);
  });

  it.each([
    [{ token: "x" }, 1],
    [{ lockfileVersion: 3 }, 1],
    [{ packages: {} }, 1],
    [{ lockfileVersion: 3, packages: {} }, 0],
    [{ lockfileVersion: 1, dependencies: {} }, 0]
  ])("accepts only a real npm lockfile: %j", async (lock, incomplete) => {
    const cwd = await tempProject({ "package.json": "{}", "package-lock.json": JSON.stringify(lock) });
    const { findings } = await run(new NpmAuditScanner(), cwd);
    expect(findings.filter((finding) => finding.status === "skipped")).toHaveLength(incomplete);
  });
});

describe("links that stay inside the repository", () => {
  async function monorepo() {
    const root = await tempProject({
      "packages/a/package.json": "{}",
      "packages/b/package.json": "{}",
      "packages/b/composer.json": "{}"
    });
    return { root, cwd: join(root, "packages/b") };
  }

  async function calls(cwd: string) {
    const toolRunner = runnerReturning(0, { vulnerabilities: {}, metadata: { vulnerabilities: {} }, advisories: {} });
    const scanners = [new NpmAuditScanner(), new ComposerAuditScanner()];
    const { findings } = await new ScannerEngine(scanners).run({ cwd, config: loadConfig({ cwd }), toolRunner });
    return { ran: toolRunner.calls.length, skipped: findings.length };
  }

  it("lets npm and Composer run in a subdirectory", async () => {
    const { root, cwd } = await monorepo();
    mkdirSync(join(root, ".git"));
    symlinkSync("../a", join(cwd, "lib"));
    expect(await calls(cwd)).toEqual({ ran: 2, skipped: 0 });
  });

  it("still refuses links out of the repository, into .git, or out of cwd without a repository", async () => {
    const outside = await tempProject({ "package.json": "{}" });
    for (const [target, git] of [[outside, true], ["../../.git", true], ["../a", false]] as const) {
      const { root, cwd } = await monorepo();
      if (git) {
        mkdirSync(join(root, ".git"));
      }
      symlinkSync(target, join(cwd, "lib"));
      expect(await calls(cwd)).toEqual({ ran: 0, skipped: 2 });
    }

    const { root, cwd } = await monorepo();
    mkdirSync(join(root, ".git"));
    writeFileSync(join(root, ".git/config"), "");
    symlinkSync("../../.git/config", join(cwd, "composer.lock"));
    symlinkSync("../../.git/config", join(cwd, "package-lock.json"));
    expect(await calls(cwd)).toEqual({ ran: 0, skipped: 2 });
  });

  it("reports a linked dependency file only when OSV-Scanner did not read its target", async () => {
    const outside = await tempProject({ "go.mod": "" });
    const cwd = await tempProject({
      "package-lock.json": "{}",
      "requirements.txt": "",
      "ignored/poetry.lock": "",
      "a/keep": ""
    });
    symlinkSync("../package-lock.json", join(cwd, "a/package-lock.json"));
    symlinkSync("../requirements.txt", join(cwd, "a/requirements-dev.txt"));
    symlinkSync("../ignored/poetry.lock", join(cwd, "a/poetry.lock"));
    symlinkSync("../package-lock.json", join(cwd, "a/Cargo.lock"));
    symlinkSync(join(outside, "go.mod"), join(cwd, "a/go.mod"));
    symlinkSync("missing", join(cwd, "a/uv.lock"));
    const source = (file: string) => ({ source: { path: join(cwd, file), type: "lockfile" }, packages: [] });
    const toolRunner = runnerReturning(0, { results: [source("package-lock.json"), source("requirements.txt")] });

    const findings = await new OsvScanner().scan({ cwd, config: loadConfig({ cwd }), toolRunner });

    expect(toolRunner.calls[0]?.args).toContain("--all-packages");
    expect(findings).toMatchObject([{ id: "tooling.osv-scanner.linked-files", status: "skipped" }]);
    expect(findings[0]?.description.split("\n").sort()).toEqual(["a/Cargo.lock", "a/go.mod", "a/poetry.lock", "a/uv.lock"]);
  });
});

describe("tool output that can quote files", () => {
  const marker = "MARKER-quoted-file-content";
  const npmError = JSON.stringify({ error: { code: "EJSONPARSE", summary: marker, detail: marker } });
  const unreachable = JSON.stringify({ advisories: {}, "unreachable-repositories": [marker] });
  const project = {
    "package.json": "{}",
    "package-lock.json": "{}",
    "node_modules/keep": "",
    "composer.json": "{}",
    "composer.lock": "{}",
    "Cargo.lock": ""
  };

  it.each([
    ["npm", npmError, 1, ["tooling.npm.audit.error", "tooling.npm.outdated.parse-failed"]],
    ["npm", marker, 1, ["tooling.npm.audit.parse-failed", "tooling.npm.outdated.parse-failed"]],
    ["npm", JSON.stringify({ error: { code: marker } }), 1, ["tooling.npm.audit.error", "tooling.npm.outdated.parse-failed"]],
    ["composer", marker, 1, ["tooling.composer.audit.parse-failed", "tooling.composer.outdated.parse-failed"]],
    ["composer", unreachable, 1, ["tooling.composer.audit.unreachable"]],
    ["osv-scanner", marker, 1, ["tooling.osv-scanner.parse-failed"]],
    ["osv-scanner", `Error during extraction: ${marker}`, 128, ["tooling.osv-scanner.extraction-failed"]],
    ["git", marker, 1, []]
  ])("from %s (%s) is in no report and no log", async (tool, output, exitCode, ids) => {
    const tools = await tempProject({ output, [tool]: `#!/bin/sh\n/bin/cat "$0.out"\n/bin/cat "$0.out" >&2\nexit ${exitCode}\n` });
    writeFileSync(join(tools, `${tool}.out`), output);
    chmodSync(join(tools, tool), 0o755);
    vi.stubEnv("PATH", tools);
    vi.stubEnv("GITHUB_BASE_REF", "main");
    const log: unknown[] = [];
    for (const name of ["log", "info", "warn", "error"] as const) {
      vi.spyOn(console, name).mockImplementation((...values: unknown[]) => void log.push(...values));
    }
    for (const stream of [process.stdout, process.stderr]) {
      vi.spyOn(stream, "write").mockImplementation((value: unknown) => log.push(String(value)) > 0);
    }

    const cwd = await tempProject(project);
    const { result, reports } = await runSecurityCheck({ cwd, overrides: { mode: tool === "git" ? "diff" : "audit" } });
    vi.restoreAllMocks();

    expect(result.findings.map((finding) => finding.id)).toEqual(expect.arrayContaining(ids));
    const texts = Object.values(reports).map((path) => readFileSync(path as string, "utf8"));
    expect(texts).toHaveLength(3);
    expect([...texts, JSON.stringify(result), log.join("\n")].filter((text) => text.includes(marker))).toEqual([]);
    if (output === npmError) {
      expect(result.findings.find((f) => f.id === "tooling.npm.audit.error")?.description).toBe(
        "npm audit ended with exit code 1 and error EJSONPARSE. Its output is not shown because it can quote file contents. " +
          "To see the details, run this in the scanned directory: npm audit --json"
      );
    }
  });

  it("from a YAML parser is in no error, finding or warning", async () => {
    const warning = vi.spyOn(process, "emitWarning").mockImplementation(() => undefined);
    const yaml = `a: "${marker}\n`;
    const cwd = await tempProject({ "gha-security-checks.yml": yaml, ".github/workflows/ci.yml": yaml });
    let message = "";
    try {
      loadConfig({ cwd });
    } catch (error) {
      message = String(error);
    }
    expect(message).toContain("Invalid YAML (");
    writeFileSync(join(cwd, "gha-security-checks.yml"), `mode: !${marker} audit\n`);
    writeFileSync(join(cwd, ".github/workflows/tag.yml"), `on: !${marker} push\n`);
    const findings = await new WorkflowHardeningScanner().scan({
      cwd,
      config: loadConfig({ cwd }),
      toolRunner: runnerReturning(0)
    });
    expect(findings.some((finding) => finding.id.startsWith("tooling.workflow.parse-failed"))).toBe(true);
    expect(message + JSON.stringify(findings) + JSON.stringify(warning.mock.calls.map(String))).not.toContain(marker);
  });
});

describe("links in installed and linked folders", () => {
  const npmRuns = async (cwd: string) => {
    const toolRunner = runnerReturning(0, { vulnerabilities: {}, metadata: { vulnerabilities: {} }, advisories: {} });
    await new ScannerEngine([new NpmAuditScanner(), new ComposerAuditScanner()]).run({ cwd, config: loadConfig({ cwd }), toolRunner });
    return toolRunner.calls.length;
  };
  const files = { "p/b/package.json": "{}", "p/b/composer.json": "{}", "p/b/vendor/x/keep": "", "p/b/node_modules/.store/y/package.json": "{}", "p/a/keep": "" };

  it("do not stop npm and Composer when they stay inside the repository", async () => {
    const root = await tempProject(files);
    mkdirSync(join(root, ".git"));
    symlinkSync(".store/y", join(root, "p/b/node_modules/y"));
    symlinkSync("../../../a", join(root, "p/b/vendor/x/a"));
    symlinkSync("../b", join(root, "p/a/back"));
    expect(await npmRuns(join(root, "p/b"))).toBe(2);
  });

  it.each(["p/b/vendor/x/package.json", "p/b/node_modules/package.json", "p/a/package.json"])("are refused at %s when they lead outside", async (link) => {
    const outside = await tempProject({ "file.json": "{}" });
    const root = await tempProject(files);
    mkdirSync(join(root, ".git"));
    symlinkSync("../a", join(root, "p/b/lib"));
    symlinkSync(join(outside, "file.json"), join(root, link));
    expect(await npmRuns(join(root, "p/b"))).toBe(1);
  });
});
