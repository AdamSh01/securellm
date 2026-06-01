import { defineConfig } from "vitest/config";
import { config as loadEnv } from "dotenv";
import { existsSync } from "node:fs";

// Load test environment from .env.test if present (does not override real env).
if (existsSync(".env.test")) {
  loadEnv({ path: ".env.test" });
}

export default defineConfig({
  test: {
    globals: true,
    testTimeout: 30000,
    environment: "node",
    include: ["tests/**/*.{test,spec}.ts"],
    // No test files exist yet at bootstrap; the implementation agents add them.
    // Treat an empty suite as a pass so `npm test` is green in the skeleton.
    passWithNoTests: true,
  },
});
