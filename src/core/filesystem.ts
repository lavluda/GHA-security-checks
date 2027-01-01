import { existsSync, lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

export interface WalkOptions {
  root: string;
  exclude: string[];
  maxFileBytes?: number;
  /** Lists the symbolic links instead of the files. Links are never followed. */
  links?: boolean;
}

/** Also true for a dangling symlink, so that a check reports it instead of finding nothing to do. */
export function hasFile(root: string, file: string): boolean {
  return lstatSync(join(root, file), { throwIfNoEntry: false }) !== undefined;
}

/** `path` and all its parent directories. */
export function withParents(path: string): string[] {
  const parent = dirname(path);
  return parent === path ? [path] : [path, ...withParents(parent)];
}

/** The closest directory with a `.git`, which git cannot commit, or `directory` itself when there is none. */
export function repositoryRoot(directory: string): string {
  const parents = withParents(realpathSync(directory));
  return parents.find((parent) => existsSync(join(parent, ".git"))) ?? parents[0]!;
}

/**
 * Throws when a tool would leave the repository of `root` through a symlink: one of the named manifests, or any directory, because
 * workspaces and path repositories can point to it. The engine reports the error as a check that did not run.
 */
export function assertLinksInside(root: string, manifests: string[]): void {
  const repository = repositoryRoot(root);
  const directories = [realpathSync(root)];
  for (const directory of directories) {
    for (const link of listFiles({ root: directory, exclude: [".git"], links: true })) {
      const path = join(directory, link);
      const isDirectory = statSync(path, { throwIfNoEntry: false })?.isDirectory();
      if (isDirectory || manifests.includes(basename(link))) {
        resolveInside(repository, path);
      }
      // A linked directory elsewhere in the repository can hold links of its own.
      if (isDirectory && directories.every((checked) => isOutside(checked, realpathSync(path)))) {
        directories.push(realpathSync(path));
      }
    }
  }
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
      const absolute = join(directory, entry.name);
      const repoRelative = relative(options.root, absolute);

      if (options.links && entry.isSymbolicLink()) {
        files.push(repoRelative);
        continue;
      }

      if (excluded.has(entry.name)) {
        continue;
      }

      if (entry.isDirectory()) {
        walk(absolute);
        continue;
      }

      if (!entry.isFile() || options.links) {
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
  // loadConfig rejects outside paths from the config file. A committed symlink must not lead outside or nowhere either.
  if (!isOutside(root, absolute)) {
    resolveInside(root, dir);
  }
  if (!existsSync(absolute)) {
    return [];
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
