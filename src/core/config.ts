import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import YAML from "yaml";
import { z } from "zod";
import { resolveInside } from "./filesystem.js";
import { yamlErrorText } from "./tooling.js";
import { severityRank, type FindingCategory, type FindingSeverity } from "./finding.js";

export const configFileCandidates = [
  "gha-security-checks.yml",
  "gha-security-checks.yaml",
  ".gha-security-checks.yml",
  ".gha-security-checks.yaml"
] as const;

export const defaultToolCommands = {
  composer: "composer",
  npm: "npm",
  osvScanner: "osv-scanner"
} as const;

export const defaultOutputFiles = {
  json: "security-results.json",
  markdown: "security-summary.md",
  sarif: "security-results.sarif"
} as const;

const regexSchema = z.string().refine(
  (value) => {
    try {
      new RegExp(value, "gi");
      return true;
    } catch {
      return false;
    }
  },
  { message: "Invalid regular expression" }
);

const severitySchema = z.enum(["info", "low", "medium", "high", "critical"]);

// A sentence such as "The password is incorrect.": a capital or non-ASCII first letter, only words and short numbers,
// final punctuation, and a word that is common in messages or a non-ASCII letter. Anything less clear is reported.
const messageWord =
  "(?:\\d{1,3}|[:(]?[a-z\\u0080-\\uffff]+(?:[-_][a-z\\u0080-\\uffff]+)*)[,:;)]?";
const messageText =
  "(?=(?-i:[A-Z])|[^\\x00-\\x7f])" +
  "(?=[^'\"]*(?:[^\\x00-\\x7f]|\\b(?:the|this|your|is|are|was|must|please|cannot|not|forgot|invalid|incorrect|required)\\b))" +
  `${messageWord}(?: ${messageWord})*(?:[.?!]|(?<=[\\u3002\\uff01\\uff1f]))['"]`;

const defaultSecretPatterns = [
  {
    id: "private-key",
    label: "Private key material",
    regex: "-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----",
    severity: "critical" as const
  },
  {
    id: "github-token",
    label: "GitHub token",
    regex: "(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{36,255}",
    severity: "critical" as const
  },
  {
    id: "aws-access-key",
    label: "AWS access key",
    regex: "AKIA[0-9A-Z]{16}",
    severity: "high" as const
  },
  {
    id: "generic-secret-assignment",
    label: "Potential secret assignment",
    // Also matches quoted keys (JSON, PHP arrays). A value that is only a `${{ }}` expression is not a secret.
    regex:
      `(api[_-]?key|secret|token|password)['"]?\\s*(?:=>|[:=])\\s*['"](?!\\$\\{\\{[^'"}]*\\}\\}['"])(?!${messageText})[^'"]{12,}['"]`,
    severity: "medium" as const
  }
];

const categorySchema = z.enum([
  "vulnerability",
  "outdated-dependency",
  "secret",
  "workflow-risk",
  "configuration",
  "tooling"
]);

const configSchema = z.object({
  root: z.string().default("."),
  mode: z
    .enum(["audit", "diff", "warn", "fail-on-high", "fail-on-critical", "strict", "custom"])
    .default("audit"),
  failOnIncomplete: z.boolean().default(false),
  failOn: z
    .object({
      severity: severitySchema.default("high"),
      categories: z.array(categorySchema).default([])
    })
    .default({ severity: "high", categories: [] }),
  scanners: z
    .object({
      php: z.boolean().default(true),
      node: z.boolean().default(true),
      osv: z.boolean().default(true),
      secrets: z.boolean().default(true),
      githubActions: z.boolean().default(true)
    })
    .default({ php: true, node: true, osv: true, secrets: true, githubActions: true }),
  php: z
    .object({
      composerAudit: z.boolean().default(true),
      composerOutdated: z.boolean().default(true),
      abandonedPackages: z.boolean().default(true)
    })
    .default({ composerAudit: true, composerOutdated: true, abandonedPackages: true }),
  node: z
    .object({
      npmAudit: z.boolean().default(true),
      npmOutdated: z.boolean().default(true)
    })
    .default({ npmAudit: true, npmOutdated: true }),
  secrets: z
    .object({
      maxFileBytes: z.number().int().positive().default(1024 * 1024),
      include: z.array(z.string()).default([]),
      exclude: z
        .array(z.string())
        .default([".git", "node_modules", "vendor", "dist", "dist-action", "coverage"]),
      patterns: z
        .array(
          z.object({
            id: z.string(),
            label: z.string(),
            regex: regexSchema,
            severity: severitySchema.default("high")
          })
        )
        .default(defaultSecretPatterns)
    })
    .default({
      maxFileBytes: 1024 * 1024,
      include: [],
      exclude: [".git", "node_modules", "vendor", "dist", "dist-action", "coverage"],
      patterns: defaultSecretPatterns
    }),
  githubActions: z
    .object({
      workflowDir: z.string().default(".github/workflows"),
      allowUnpinnedOfficialActions: z.boolean().default(true)
    })
    .default({ workflowDir: ".github/workflows", allowUnpinnedOfficialActions: true }),
  tools: z
    .object({
      composer: z.string().default(defaultToolCommands.composer),
      npm: z.string().default(defaultToolCommands.npm),
      osvScanner: z.string().default(defaultToolCommands.osvScanner)
    })
    .default(defaultToolCommands),
  outputs: z
    .object({
      json: z.union([z.boolean(), z.string()]).default(defaultOutputFiles.json),
      markdown: z.union([z.boolean(), z.string()]).default(defaultOutputFiles.markdown),
      sarif: z.union([z.boolean(), z.string()]).default(defaultOutputFiles.sarif),
      githubSummary: z.boolean().default(true),
      prComment: z.boolean().default(true),
      annotations: z.boolean().default(true)
    })
    .default({
      json: defaultOutputFiles.json,
      markdown: defaultOutputFiles.markdown,
      sarif: defaultOutputFiles.sarif,
      githubSummary: true,
      prComment: true,
      annotations: true
    }),
  baseline: z.string().optional(),
  suppressions: z
    .array(
      z.object({
        id: z.string().optional(),
        category: categorySchema.optional(),
        path: z.string().optional(),
        reason: z.string().optional()
      })
    )
    .default([])
});

export type SecurityCheckConfig = z.infer<typeof configSchema>;
export type PolicyMode = SecurityCheckConfig["mode"];
export type SecurityCheckConfigOverrides = Omit<
  Partial<SecurityCheckConfig>,
  "failOn" | "scanners" | "outputs" | "php" | "node" | "secrets" | "githubActions" | "tools"
> & {
  failOn?: Partial<SecurityCheckConfig["failOn"]>;
  scanners?: Partial<SecurityCheckConfig["scanners"]>;
  outputs?: Partial<SecurityCheckConfig["outputs"]>;
  php?: Partial<SecurityCheckConfig["php"]>;
  node?: Partial<SecurityCheckConfig["node"]>;
  secrets?: Partial<SecurityCheckConfig["secrets"]>;
  githubActions?: Partial<SecurityCheckConfig["githubActions"]>;
  tools?: Partial<SecurityCheckConfig["tools"]>;
};

export interface LoadConfigOptions {
  cwd: string;
  configPath?: string;
  overrides?: SecurityCheckConfigOverrides;
}

export function loadConfig(options: LoadConfigOptions): SecurityCheckConfig {
  const fileConfig = readConfigFile(options.cwd, options.configPath);
  if (fileConfig.tools !== undefined) {
    console.warn(
      "gha-security-checks: the `tools` key in the config file is ignored; tool commands can only be set programmatically."
    );
  }
  // The scanned repository owns this file. Only an input, CLI option or override may use a path elsewhere.
  for (const [name, path] of Object.entries(objectValue(fileConfig.outputs))) {
    const override = options.overrides?.outputs?.[name as keyof SecurityCheckConfig["outputs"]];
    if (typeof path === "string" && override === undefined) {
      resolveInside(options.cwd, path);
    }
  }
  const { workflowDir } = objectValue(fileConfig.githubActions);
  if (typeof workflowDir === "string" && options.overrides?.githubActions?.workflowDir === undefined) {
    resolveInside(options.cwd, workflowDir);
  }
  return configSchema.parse({
    ...fileConfig,
    ...options.overrides,
    // Callers pass `undefined` for options the user did not set; that must not hide the config file.
    mode: options.overrides?.mode ?? fileConfig.mode,
    failOn: {
      ...objectValue(fileConfig.failOn),
      ...options.overrides?.failOn
    },
    scanners: {
      ...objectValue(fileConfig.scanners),
      ...options.overrides?.scanners
    },
    php: {
      ...objectValue(fileConfig.php),
      ...options.overrides?.php
    },
    node: {
      ...objectValue(fileConfig.node),
      ...options.overrides?.node
    },
    secrets: {
      ...objectValue(fileConfig.secrets),
      ...options.overrides?.secrets
    },
    githubActions: {
      ...objectValue(fileConfig.githubActions),
      ...options.overrides?.githubActions
    },
    // Tool commands are never read from the repository's config file: a pull request could
    // otherwise point them at an arbitrary executable inside the checked-out code.
    tools: {
      ...options.overrides?.tools
    },
    outputs: {
      ...objectValue(fileConfig.outputs),
      ...Object.fromEntries(
        Object.entries(options.overrides?.outputs ?? {}).filter(([, value]) => value !== undefined)
      )
    }
  });
}

function readConfigFile(cwd: string, configPath?: string): Record<string, unknown> {
  const paths = configPath
    ? [resolve(cwd, configPath)]
    : configFileCandidates.map((candidate) => resolve(cwd, candidate));

  for (const path of paths) {
    if (!existsSync(path)) {
      continue;
    }

    // An input or CLI option may name any file, but a committed symlink may not.
    if (!configPath) {
      resolveInside(cwd, path);
    }
    const raw = readFileSync(path, "utf8");
    let parsed: unknown;
    try {
      // Warnings would go to the log and quote the file, like the error message does.
      parsed = YAML.parse(raw, { logLevel: "error" });
    } catch (error) {
      throw new Error(`Config file could not be read: ${path}. ${yamlErrorText(error)}`);
    }
    return objectValue(parsed);
  }

  // Falling back to the defaults here would silently drop the policy the user asked for.
  if (configPath) {
    throw new Error(`Config file not found: ${configPath}`);
  }

  return {};
}

function objectValue(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

export function shouldFailForSeverity(
  severity: FindingSeverity,
  threshold: FindingSeverity
): boolean {
  return severityRank[severity] >= severityRank[threshold];
}

export function categorySet(categories: FindingCategory[]): Set<FindingCategory> {
  return new Set(categories);
}
