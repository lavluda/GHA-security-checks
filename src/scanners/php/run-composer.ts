import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { env } from "node:process";
import { assertLinksInside, hasFile } from "../../core/filesystem.js";
import type { ScannerContext } from "../../core/scanner.js";
import type { ToolResult } from "../../integrations/tool-runner.js";

/**
 * Runs Composer without the workflow owner's credentials. The scanned composer.json chooses repositories, proxies and
 * TLS settings, so it also decides where credentials go. Only the workflow can opt in, through an environment variable.
 */
export async function runComposer(context: ScannerContext, args: string[]): Promise<ToolResult> {
  const { composer } = context.config.tools;
  assertLinksInside(context.cwd, ["composer.json", "composer.lock", "vendor"]);
  if (env.GHA_SECURITY_CHECKS_COMPOSER_CREDENTIALS === "true") {
    return context.toolRunner.run(composer, args, { cwd: context.cwd, passEnv: /^COMPOSER_/i });
  }

  const home = mkdtempSync(join(tmpdir(), "gha-security-checks-composer-"));
  // Composer asks `git config` for tokens, which also reads the checkout's own .git/config. GIT_CONFIG replaces every
  // config file for that command only. Composer needs this one setting to keep using its own bare clones.
  const gitConfig = join(home, "git-config");
  try {
    // Composer reads auth.json next to composer.json. A copy leaves it behind, and paths still start at the project.
    for (const file of ["composer.json", "composer.lock"]) {
      if (hasFile(context.cwd, file)) {
        copyFileSync(join(context.cwd, file), join(home, file));
      }
    }
    writeFileSync(gitConfig, "[safe]\n\tbareRepository = explicit\n");
    return await context.toolRunner.run(composer, args, {
      cwd: context.cwd,
      passEnv: /^COMPOSER_(?:ALLOW_SUPERUSER|MEMORY_LIMIT|ROOT_VERSION|PROCESS_TIMEOUT|IPRESOLVE)$/i,
      env: {
        // Composer reads tokens from auth.json in its home, and through git from the user's git config.
        HOME: home,
        XDG_CONFIG_HOME: home,
        COMPOSER_HOME: join(home, "home"),
        COMPOSER: join(home, "composer.json"),
        GIT_CONFIG: gitConfig,
        // The scanned composer.json can otherwise choose where Composer writes its cache.
        COMPOSER_CACHE_DIR: join(home, "cache"),
        COMPOSER_CACHE_REPO_DIR: join(home, "cache", "repo"),
        COMPOSER_CACHE_FILES_DIR: join(home, "cache", "files"),
        COMPOSER_CACHE_VCS_DIR: join(home, "cache", "vcs")
      }
    });
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}
