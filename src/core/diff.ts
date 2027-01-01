import { execFileSync } from "node:child_process";
import { env } from "node:process";
import { childEnv } from "./child-env.js";

function git(cwd: string, args: string[]): string {
  // safe.directory: inside the Docker action the workspace is owned by a different user than root.
  return execFileSync("git", ["-c", `safe.directory=${cwd}`, ...args], {
    cwd,
    // childEnv also stops git from using a bare repository committed inside the scanned code.
    env: childEnv(cwd, /^SSH_AUTH_SOCK$/),
    stdio: ["ignore", "pipe", "ignore"],
    timeout: 60_000
  }).toString();
}

function refExists(cwd: string, ref: string): boolean {
  try {
    git(cwd, ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

/** Branch names starting with "-" would be parsed as git options. */
function isSafeRefName(name: string): boolean {
  return name.length > 0 && !name.startsWith("-") && !/[\s\0]/.test(name);
}

function resolveBase(cwd: string): string {
  const baseRef = env.GITHUB_BASE_REF;
  if (baseRef) {
    if (!isSafeRefName(baseRef)) {
      throw new Error("Unsafe base ref");
    }
    const remoteRef = `origin/${baseRef}`;
    if (!refExists(cwd, remoteRef)) {
      // actions/checkout fetches a single commit by default, so the base branch may be missing.
      git(cwd, [
        "fetch",
        "--no-tags",
        "--no-recurse-submodules",
        "--depth=100",
        "origin",
        `+refs/heads/${baseRef}:refs/remotes/origin/${baseRef}`
      ]);
    }
    return remoteRef;
  }

  // Local dev — find the common ancestor with origin/main
  return git(cwd, ["merge-base", "HEAD", "origin/main"]).trim();
}

/** Describes a failure without git's own message. */
function gitFailure(error: unknown): string {
  const { status } = error as { status?: number | null };
  return typeof status === "number" ? `git ended with exit code ${status}` : "git could not run or the base ref is not valid";
}

/**
 * Resolves the set of files changed vs the PR base (or origin/main).
 * Returns undefined if git is unavailable — callers should fall back to a full scan.
 */
export function getChangedFiles(cwd: string): Set<string> | undefined {
  try {
    const base = resolveBase(cwd);

    // -z keeps non-ASCII names unquoted; --relative matches the cwd-relative paths scanners use.
    const diff = ["diff", "--name-only", "-z", "--relative"];
    let output: string;
    try {
      output = git(cwd, [...diff, `${base}...HEAD`]);
    } catch {
      // Shallow history may have no merge base; compare the trees directly instead.
      output = git(cwd, [...diff, base, "HEAD"]);
    }

    return new Set(output.split("\0").filter(Boolean));
  } catch (error) {
    console.warn(
      `gha-security-checks: could not determine changed files (${
        gitFailure(error)
      }); falling back to a full scan.`
    );
    return undefined;
  }
}
