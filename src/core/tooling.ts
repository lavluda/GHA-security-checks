import { YAMLParseError } from "yaml";
import type { Finding } from "./finding.js";
import type { ToolResult } from "../integrations/tool-runner.js";
import { TOOL_MISSING_EXIT_CODE, TOOL_TIMEOUT_EXIT_CODE } from "../integrations/tool-runner.js";

export function skippedToolFinding(
  scanner: string,
  id: string,
  title: string,
  description: string,
  expectedSkip = false
): Finding {
  return {
    id,
    title,
    description,
    category: "tooling",
    severity: "info",
    scanner,
    status: "skipped",
    ...(expectedSkip ? { metadata: { expectedSkip } } : {})
  };
}

/** Returns a skipped finding when the tool could not run at all (missing or timed out). */
export function toolUnavailableFinding(
  scanner: string,
  idPrefix: string,
  label: string,
  result: ToolResult
): Finding | undefined {
  if (result.exitCode === TOOL_MISSING_EXIT_CODE) {
    return skippedToolFinding(
      scanner,
      `${idPrefix}.missing`,
      `${label} is not available`,
      `${label} was skipped because the configured command was not found.`
    );
  }
  if (result.exitCode === TOOL_TIMEOUT_EXIT_CODE) {
    return skippedToolFinding(
      scanner,
      `${idPrefix}.timeout`,
      `${label} timed out`,
      `${label} was skipped because the command did not finish in time.`
    );
  }
  return undefined;
}

const knownErrorCodes = new Set([
  "EJSONPARSE", "ENOLOCK", "EUSAGE", "ENOAUDIT", "E401", "E403", "E404", "ENOTFOUND", "EAI_AGAIN", "ECONNREFUSED",
  "ECONNRESET", "ETIMEDOUT", "ENETUNREACH", "ERESOLVE", "EACCES", "ENOENT"
]);

/** Describes a failure without the tool's own output, which can quote the files it read. */
export function toolFailureText(label: string, result: ToolResult, errorCode?: unknown): string {
  const code = typeof errorCode === "string" && knownErrorCodes.has(errorCode) ? ` and error ${errorCode}` : "";
  return (
    `${label} ended with exit code ${result.exitCode}${code}. Its output is not shown because it can quote file contents. ` +
    `To see the details, run this in the scanned directory: ${[result.command, ...result.args].join(" ")}`
  );
}

/** Describes a YAML error without the parser's message, which quotes the file. */
export function yamlErrorText(error: unknown): string {
  return error instanceof YAMLParseError
    ? `Invalid YAML (${error.code}) at line ${error.linePos?.[0].line ?? "unknown"}.`
    : "Invalid YAML.";
}

export function unparsableOutputFinding(
  scanner: string,
  idPrefix: string,
  label: string,
  result: ToolResult,
  errorCode?: unknown
): Finding {
  return skippedToolFinding(
    scanner,
    `${idPrefix}.parse-failed`,
    `${label} did not return a usable result`,
    toolFailureText(label, result, errorCode)
  );
}
