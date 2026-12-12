import { defineConfig } from "@playwright/test";

const port = 4173;

export default defineConfig({
  testDir: "./e2e",
  retries: 0,
  workers: 1,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? `http://localhost:${port}`,
    // Authorization inputs must never appear in a screenshot, trace or HTML artifact.
    trace: "off",
    screenshot: "off",
  },
  webServer: process.env.E2E_BASE_URL
    ? undefined
    : {
        command: process.env.E2E_SERVER_CMD ?? `npm run build && npx wrangler d1 migrations apply kevins-vault --local && npx wrangler dev --local --port ${port}`,
        url: `http://localhost:${port}`,
        timeout: 120_000,
        reuseExistingServer: !process.env.CI,
      },
});
