import { mkdtempSync, readdirSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { env } from "node:process";
import { assertLinksInside } from "../../core/filesystem.js";
import type { ScannerContext } from "../../core/scanner.js";
import type { ToolResult } from "../../integrations/tool-runner.js";

/**
 * Runs npm on the scanned project without its .npmrc, which could choose the registry or a proxy, or turn the audit off.
 * npm has no option to skip that file, so npm gets a directory that links to everything else in the project.
 */
export async function runNpm(context: ScannerContext, args: string[]): Promise<ToolResult> {
  assertLinksInside(context.cwd, ["package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "node_modules"]);
  const directory = mkdtempSync(join(tmpdir(), "gha-security-checks-npm-"));
  try {
    for (const entry of readdirSync(context.cwd)) {
      // Case-insensitive file systems also open ".NPMRC" as ".npmrc".
      if (entry.toLowerCase() !== ".npmrc") {
        symlinkSync(join(context.cwd, entry), join(directory, entry));
      }
    }
    return await context.toolRunner.run(context.config.tools.npm, args, {
      cwd: directory,
      scannedDir: context.cwd,
      // The workflow owner's own npm settings, including the variables actions/setup-node uses.
      // When npm or npx started this process, lowercase npm_config_* names can come from the project's .npmrc.
      passEnv: env.npm_execpath
        ? /^(?:NPM_CONFIG_.+|NODE_AUTH_TOKEN|NPM_TOKEN)$/
        : /^(?:npm_config_.+|NODE_AUTH_TOKEN|NPM_TOKEN)$/i
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}
