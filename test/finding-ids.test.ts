import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runSecurityCheck, saveBaseline } from "../src/index.js";
import type { SecurityCheckConfig } from "../src/index.js";
import { toSarif } from "../src/reporters/sarif.js";
import { runnerReturning, tempProject } from "./helpers.js";

const scanners = { php: false, node: false, osv: false, secrets: false, githubActions: false };
const workflowFile = ".github/workflows/ci.yml";
const workflow = (...steps: string[]) =>
  ["on: push", "permissions: {}", "jobs:", "  build:", "    steps:", ...steps.map((step) => `      - ${step}`)].join("\n");

async function scan(
  cwd: string,
  only: Partial<typeof scanners>,
  reply?: unknown,
  accepted?: { baseline?: string; suppressions?: SecurityCheckConfig["suppressions"] }
) {
  const { result } = await runSecurityCheck({
    cwd,
    overrides: { mode: "fail-on-high", scanners: { ...scanners, ...only }, node: { npmOutdated: false }, php: { composerOutdated: false }, ...accepted },
    toolRunner: runnerReturning(1, reply),
    writeReports: false
  });
  return result;
}

const ghsa = (id: string, severity: string) => ({
  title: `Advisory ${id}`,
  severity,
  url: `https://github.com/advisories/GHSA-${id}`
});
const npmReply = (...via: unknown[]) => ({ vulnerabilities: { lodash: { name: "lodash", severity: "critical", via } } });
const oldAdvisory = ghsa("aaaa-aaaa-aaaa", "high");
const newAdvisory = ghsa("bbbb-bbbb-bbbb", "critical");

describe("accepting one finding does not hide a later one", () => {
  it("npm: another advisory for the same package", async () => {
    const cwd = await tempProject({ "package.json": "{}" });
    const before = await scan(cwd, { node: true }, npmReply(oldAdvisory));
    saveBaseline(cwd, "baseline.json", before.findings);
    const id = before.findings[0]!.id;

    for (const accepted of [{ baseline: "baseline.json" }, { suppressions: [{ id }] }]) {
      expect((await scan(cwd, { node: true }, npmReply(oldAdvisory), accepted)).failed).toBe(false);
      const after = await scan(cwd, { node: true }, npmReply(newAdvisory, oldAdvisory), accepted);
      expect(after.failed).toBe(true);
      expect(after.findings.map((f) => [f.title, f.status])).toEqual([
        [newAdvisory.title, "open"],
        [oldAdvisory.title, "suppressed"]
      ]);
      // A dismissed Code Scanning alert is tied to its rule and fingerprint.
      const results = toSarif(after).runs[0]!.results;
      expect(new Set(results.map((r) => r.ruleId)).size).toBe(2);
      expect(new Set(results.map((r) => r.partialFingerprints["ghaSecurityChecks/findingId"])).size).toBe(2);
    }
  });

  it.each([
    ["no url", {}, {}],
    ["an empty url", { url: "" }, { url: "" }],
    ["a shared url", { url: "https://example.com/advisories" }, { url: "https://example.com/advisories" }]
  ])("npm: different advisories with %s, in both orders", async (_case, lowUrl, criticalUrl) => {
    const cwd = await tempProject({ "package.json": "{}" });
    const low = { source: 1, title: "Low", severity: "low", ...lowUrl };
    const critical = { source: 2, title: "Critical", severity: "critical", ...criticalUrl };
    const ids = [];
    for (const via of [[low, critical], [critical, low]]) {
      const result = await scan(cwd, { node: true }, npmReply(...via));
      expect(result.failed).toBe(true);
      expect(result.findings.map((f) => f.severity).sort()).toEqual(["critical", "low"]);
      ids.push(result.findings.map((f) => f.id).sort());
    }
    expect(ids[0]).toEqual(ids[1]);
    expect(new Set(ids[0]).size).toBe(2);
  });

  it("npm: one advisory listed twice keeps its highest severity, in both orders", async () => {
    const cwd = await tempProject({ "package.json": "{}" });
    const low = { ...ghsa("aaaa-aaaa-aaaa", "low"), source: 1, range: "<1.0.0" };
    const critical = { ...ghsa("aaaa-aaaa-aaaa", "critical"), source: 2, range: "<2.0.0" };
    const first = await scan(cwd, { node: true }, npmReply(low, critical));
    expect(first.failed).toBe(true);
    expect(first.findings.map((f) => f.severity)).toEqual(["critical"]);
    expect((await scan(cwd, { node: true }, npmReply(critical, low))).findings).toMatchObject([
      { id: first.findings[0]!.id, severity: "critical", description: first.findings[0]!.description }
    ]);
  });

  it("workflows: another action or script at the same step position", async () => {
    const cwd = await tempProject({
      [workflowFile]: workflow("uses: third/party@v1", "run: echo ${{ github.head_ref }}")
    });
    saveBaseline(cwd, "baseline.json", (await scan(cwd, { githubActions: true })).findings);
    const accepted = { baseline: "baseline.json" };

    writeFileSync(
      join(cwd, workflowFile),
      workflow("uses: other/action@v1", "run: sh -c '${{ github.event.issue.title }}'")
    );
    const after = await scan(cwd, { githubActions: true }, undefined, accepted);
    expect(after.failed).toBe(true);
    expect(after.findings.map((f) => f.status)).toEqual(["open", "open"]);
  });

  it("workflows: another reusable workflow in the same job", async () => {
    const job = (uses: string) => `on: push\npermissions: {}\njobs:\n  build:\n    uses: ${uses}`;
    const cwd = await tempProject({ [workflowFile]: job("org/a/.github/workflows/x.yml@main") });
    saveBaseline(cwd, "baseline.json", (await scan(cwd, { githubActions: true })).findings);

    writeFileSync(join(cwd, workflowFile), job("org/b/.github/workflows/x.yml@main"));
    const after = await scan(cwd, { githubActions: true }, undefined, { baseline: "baseline.json" });
    expect(after.findings.map((f) => f.status)).toEqual(["open"]);
  });

  it("workflows: accepted steps stay accepted when other steps move, and a new copy is reported", async () => {
    const risky = ["uses: third/party@v1", "run: echo ${{ github.head_ref }}"];
    const cwd = await tempProject({ [workflowFile]: workflow(...risky) });
    saveBaseline(cwd, "baseline.json", (await scan(cwd, { githubActions: true })).findings);
    const statuses = async (...steps: string[]) => {
      writeFileSync(join(cwd, workflowFile), workflow(...steps));
      const { findings } = await scan(cwd, { githubActions: true }, undefined, { baseline: "baseline.json" });
      return findings.map((f) => f.status);
    };

    expect(await statuses("run: echo first", risky[1]!, "run: echo middle", risky[0]!)).toEqual(["suppressed", "suppressed"]);
    expect(await statuses(...risky, risky[1]!)).toEqual(["suppressed", "suppressed", "open"]);
  });

  it("Composer: the same entry id on another filter list", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const entry = (listName: string) => ({ listName, id: "1", url: null, reason: listName });
    const reply = (...entries: unknown[]) => ({ advisories: {}, filter: { "a/b": entries } });
    saveBaseline(cwd, "baseline.json", (await scan(cwd, { php: true }, reply(entry("old")))).findings);

    const after = await scan(cwd, { php: true }, reply(entry("old"), entry("malware")), { baseline: "baseline.json" });
    expect(after.failed).toBe(true);
    expect(after.findings.map((f) => f.status)).toEqual(["suppressed", "open"]);
  });

  it("Composer: another filter list entry without an id", async () => {
    const cwd = await tempProject({ "composer.json": "{}" });
    const entry = (reason: string) => ({ listName: "malware", id: null, url: null, reason });
    const reply = (...entries: unknown[]) => ({ advisories: {}, filter: { "a/b": entries } });
    saveBaseline(cwd, "baseline.json", (await scan(cwd, { php: true }, reply(entry("first")))).findings);

    const after = await scan(cwd, { php: true }, reply(entry("first"), entry("second")), { baseline: "baseline.json" });
    expect(after.findings.map((f) => f.status)).toEqual(["suppressed", "open"]);
  });
});

it("baselines and suppressions with v0.8.0 ids hide nothing that has its own id now", async () => {
  const cwd = await tempProject({
    "package.json": "{}",
    [workflowFile]: workflow("uses: third/party@v1", "run: echo ${{ github.head_ref }}"),
    "baseline.json": JSON.stringify([{ id: "npm.audit.lodash" }, { id: `workflow.action-unpinned.${workflowFile}.build.0` }])
  });
  const result = await scan(cwd, { node: true, githubActions: true }, npmReply(newAdvisory), {
    baseline: "baseline.json",
    suppressions: [{ id: "npm.audit.lodash" }, { id: `workflow.untrusted-expression.${workflowFile}.build.1` }]
  });
  expect(result.findings.map((f) => f.status)).toEqual(["open", "open", "open"]);
});
