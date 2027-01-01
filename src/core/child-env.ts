import { existsSync, realpathSync } from "node:fs";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { env } from "node:process";
import { isOutside } from "./filesystem.js";

/** Variables the tools need to start and reach the network. Anything else may be a secret and stays out. */
const passedNames =
  /^(?:PATH|PATHEXT|HOME|USER|LOGNAME|USERPROFILE|APPDATA|LOCALAPPDATA|PROGRAMDATA|SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC|TMPDIR|TMP|TEMP|TZ|LANG|LC_\w+|XDG_\w+|(?:HTTPS?|ALL|NO)_PROXY|SSL_CERT_(?:FILE|DIR)|NODE_EXTRA_CA_CERTS|NODE_USE_SYSTEM_CA|GIT_SSL_CA(?:INFO|PATH)|PHPRC|PHP_INI_SCAN_DIR|OSV_SCANNER_\w+)$/i;

/** `path` and all its parent directories. */
function withParents(path: string): string[] {
  const parent = dirname(path);
  return parent === path ? [path] : [path, ...withParents(parent)];
}

/** PATH without entries the scanned repository controls, so it cannot supply its own `composer` or `git`. */
function safePath(scannedDir: string): string {
  const parents = withParents(realpathSync(scannedDir));
  const repository = parents.find((directory) => existsSync(join(directory, ".git"))) ?? parents[0]!;
  // npm and npx add node_modules/.bin of every parent directory, also above a submodule.
  const untrusted = [repository, ...parents.map((directory) => join(directory, "node_modules"))];
  const entries = (env.PATH ?? "").split(delimiter).filter(
    (entry) =>
      // Empty and relative entries mean the current directory, which is the scanned code.
      isAbsolute(entry) &&
      existsSync(entry) &&
      // Checking each parent also finds a symlink inside the repository that leads out of it.
      withParents(resolve(entry)).every((directory) => {
        const real = realpathSync(directory);
        return untrusted.every((root) => isOutside(root, real));
      })
  );
  // An empty PATH would mean the current directory again.
  return entries.join(delimiter) || "/usr/bin:/bin";
}

/**
 * Environment for every child process that works on scanned content.
 * `passEnv` names extra variables one tool needs, such as the credentials of its own registry.
 */
export function childEnv(scannedDir: string, passEnv?: RegExp): NodeJS.ProcessEnv {
  return {
    ...Object.fromEntries(
      Object.entries(env).filter(([name]) => passedNames.test(name) || passEnv?.test(name))
    ),
    PATH: safePath(scannedDir),
    // Some tools start git or hg themselves. These settings win over any config file in the scanned code.
    GIT_CONFIG_COUNT: "2",
    GIT_CONFIG_KEY_0: "safe.bareRepository",
    GIT_CONFIG_VALUE_0: "explicit",
    GIT_CONFIG_KEY_1: "protocol.ext.allow",
    GIT_CONFIG_VALUE_1: "never",
    GIT_TERMINAL_PROMPT: "0",
    HGRCSKIPREPO: "1"
  };
}
