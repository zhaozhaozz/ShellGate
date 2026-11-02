import { fileURLToPath } from "node:url";
import { defineConfig } from "@playwright/test";
import { E2E_PASSWORD } from "./e2e/env";

// Browser end-to-end tests of the web UI (scripts/e2e.sh builds and runs them).
// Each run starts a throwaway ShellGate from bin/shellgate with fresh data under
// temp/e2e, a fixed password, no SSH ingress and an empty ssh_config, so the
// tests never touch the dev instance or import the real ~/.ssh/config hosts.
// Browsers live in temp/ms-playwright (gitignored), not in the user cache.
process.env.PLAYWRIGHT_BROWSERS_PATH ??= fileURLToPath(new URL("../temp/ms-playwright", import.meta.url));

const PORT = Number(process.env.E2E_PORT ?? 18190);

export default defineConfig({
  testDir: "e2e",
  outputDir: "../temp/e2e/results",
  workers: 1,
  timeout: 45_000,
  expect: { timeout: 8_000 },
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    viewport: { width: 1440, height: 900 },
    locale: "zh-CN",
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
  webServer: {
    command: "rm -rf ../temp/e2e/data && mkdir -p ../temp/e2e && : > ../temp/e2e/ssh_config && exec ../bin/shellgate serve",
    url: `http://127.0.0.1:${PORT}/api/health`,
    reuseExistingServer: false,
    timeout: 30_000,
    env: {
      SHELLGATE_LISTEN: `127.0.0.1:${PORT}`,
      SHELLGATE_SSH_LISTEN: "off",
      SHELLGATE_DATA_DIR: "../temp/e2e/data",
      SHELLGATE_SSH_CONFIG: fileURLToPath(new URL("../temp/e2e/ssh_config", import.meta.url)),
      SHELLGATE_PASSWORD: E2E_PASSWORD,
      SHELLGATE_PUBLIC_URL: `http://127.0.0.1:${PORT}`,
    },
  },
});
