import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      exclude: [
        "src/core/version.ts", // generated file
        "src/action/main.ts",  // integration boundary — tested via e2e
        "src/cli/index.ts"     // integration boundary — tested via e2e
      ],
      thresholds: {
        lines: 90,
        functions: 90,
        branches: 80,
        statements: 90
      }
    }
  }
});
