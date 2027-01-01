import * as core from "@actions/core";
import { runSecurityCheck, type PolicyMode } from "../index.js";
import { publishGitHubReport } from "../integrations/github.js";
import { VERSION, COMMIT } from "../core/version.js";

async function main(): Promise<void> {
  core.info(`[gha-security-checks] v${VERSION} (${COMMIT})`);
  const args = parseArgs(process.argv.slice(2));
  const mode = input("mode", args) as PolicyMode | undefined;
  const configPath = input("config", args);
  const cwd = input("cwd", args) || process.cwd();
  const token = input("github-token", args);

  const requireCompleteScan = input("fail-on-incomplete", args);
  const { config, result, reports } = await runSecurityCheck({
    cwd,
    configPath,
    overrides: {
      mode,
      ...(requireCompleteScan === undefined ? {} : { failOnIncomplete: requireCompleteScan.toLowerCase() === "true" }),
      // Inputs left unset are undefined, so the config file (then the built-in default) decides.
      outputs: {
        json: outputInput("json-report", args),
        markdown: outputInput("markdown-report", args),
        sarif: outputInput("sarif-report", args),
        prComment: booleanInput("comment", args),
        githubSummary: booleanInput("summary", args),
        annotations: booleanInput("annotations", args)
      }
    }
  });

  core.setOutput("failed", String(result.failed));
  core.setOutput("findings", String(result.summary.total));
  core.setOutput("json-report", reports.json ?? "");
  core.setOutput("markdown-report", reports.markdown ?? "");
  core.setOutput("sarif-report", reports.sarif ?? "");

  // Reporting is best effort: a read-only token (e.g. on fork PRs) must not fail the audit itself.
  try {
    await publishGitHubReport(result, {
      token,
      prComment: config.outputs.prComment,
      jobSummary: config.outputs.githubSummary,
      annotations: config.outputs.annotations
    });
  } catch (error) {
    core.warning(
      `Could not publish the GitHub report: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  if (result.failed) {
    const blocking = result.blockingIds?.length ?? 0;
    core.setFailed(
      `Security policy failed: ${blocking} blocking finding(s) of ${result.summary.total} total.`
    );
  }
}

function input(name: string, args: Record<string, string | undefined> = {}): string | undefined {
  const argValue = args[name];
  if (argValue !== undefined && argValue.length > 0) {
    return argValue;
  }
  const value = core.getInput(name);
  return value.length > 0 ? value : undefined;
}

function booleanInput(
  name: string,
  args: Record<string, string | undefined> = {}
): boolean | undefined {
  const value = input(name, args);
  return value === undefined ? undefined : value.toLowerCase() === "true";
}

function outputInput(
  name: string,
  args: Record<string, string | undefined> = {}
): string | false | undefined {
  return booleanInput(`${name}-enabled`, args) === false ? false : input(name, args);
}

function parseArgs(argv: string[]): Record<string, string | undefined> {
  const parsed: Record<string, string | undefined> = {};
  for (let index = 0; index < argv.length; index += 1) {
    const current = argv[index];
    if (!current?.startsWith("--")) {
      continue;
    }

    const key = current.slice(2);
    const next = argv[index + 1];
    if (next === undefined || next.startsWith("--")) {
      parsed[key] = "true";
      continue;
    }

    parsed[key] = next;
    index += 1;
  }
  return parsed;
}

main().catch((error: unknown) => {
  core.setFailed(error instanceof Error ? error.message : String(error));
});
