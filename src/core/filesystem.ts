import { existsSync, lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

export interface WalkOptions {
  root: string;
  exclude: string[];
  maxFileBytes?: number;
}

export function hasFile(root: string, file: string): boolean {
  return existsSync(join(root, file));
}

export function isOutside(root: string, path: string): boolean {
  const fromRoot = relative(root, path);
  return fromRoot === ".." || fromRoot.startsWith(`..${sep}`) || isAbsolute(fromRoot);
}

/** Resolves a path the scanned repository controls. Throws when it leaves `root`, also through a symlink, or is inside `.git`. */
export function resolveInside(root: string, path: string): string {
  const target = resolve(root, path);
  let existing = target;
  // lstat also sees a dangling symlink, which a write would follow; realpath then throws.
  while (!lstatSync(existing, { throwIfNoEntry: false })) {
    existing = dirname(existing);
  }
  const realRoot = realpathSync(root);
  const real = join(realpathSync(existing), relative(existing, target));
  if (
    isOutside(resolve(root), target) ||
    isOutside(realRoot, real) ||
    relative(realRoot, real).toLowerCase().split(sep).includes(".git")
  ) {
    throw new Error(`Path must stay inside the scanned directory and outside .git: ${path}`);
  }
  return target;
}

export function listFiles(options: WalkOptions): string[] {
  const files: string[] = [];
  const excluded = new Set(options.exclude);

  function walk(directory: string): void {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      if (excluded.has(entry.name)) {
        continue;
      }

      const absolute = join(directory, entry.name);
      const repoRelative = relative(options.root, absolute);

      if (entry.isDirectory()) {
        walk(absolute);
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      if (options.maxFileBytes !== undefined && statSync(absolute).size > options.maxFileBytes) {
        continue;
      }

      files.push(repoRelative);
    }
  }

  if (existsSync(options.root)) {
    walk(options.root);
  }

  return files;
}

export function listWorkflowFiles(root: string, workflowDir: string): string[] {
  const dir = workflowDir.replace(/\\/g, "/").replace(/\/+$/, "");
  const absolute = join(root, dir);
  if (!existsSync(absolute)) {
    return [];
  }
  // loadConfig rejects outside paths from the config file. A committed symlink must not lead outside either.
  if (!isOutside(root, absolute)) {
    resolveInside(root, dir);
  }

  return listFiles({
    root: absolute,
    exclude: [],
    maxFileBytes: 512 * 1024
  })
    .map((file) => `${dir}/${file.replace(/\\/g, "/")}`)
    .filter((file) => file.endsWith(".yml") || file.endsWith(".yaml"));
}

/** Finds action metadata files anywhere in the repository (`action.yml` at the root, `.github/actions/*`, ...). */
export function listActionFiles(root: string): string[] {
  return listFiles({ root, exclude: [".git", "node_modules", "vendor"], maxFileBytes: 512 * 1024 })
    .map((file) => file.replace(/\\/g, "/"))
    .filter((file) => /(?:^|\/)action\.ya?ml$/.test(file));
}

/** Converts a glob (`**`, `*`, `?`) to a RegExp that matches repo-relative, forward-slash paths. */
export function globToRegExp(glob: string): RegExp {
  let source = "";
  for (let i = 0; i < glob.length; i += 1) {
    const char = glob[i] as string;
    if (char === "*") {
      if (glob[i + 1] === "*") {
        i += 1;
        if (glob[i + 1] === "/") {
          i += 1;
          source += "(?:.*/)?";
        } else {
          source += ".*";
        }
      } else {
        source += "[^/]*";
      }
    } else if (char === "?") {
      source += "[^/]";
    } else {
      source += char.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`^${source}$`);
}

export function matchesAnyGlob(file: string, globs: string[]): boolean {
  const normalized = file.replace(/\\/g, "/");
  return globs.some((glob) => globToRegExp(glob).test(normalized));
}
