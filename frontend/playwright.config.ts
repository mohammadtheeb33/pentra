import { defineConfig, devices } from "@playwright/test";
import { resolve } from "node:path";

// Browser journeys of the operator console (ADIS-P7-003). The web server is the whole
// stack (tests/browser/stack.py): loopback Auth fixture, operator API, response engine
// and a production build of this console, on the disposable test database
// (TEST_DATABASE_URL must be set). Run: npm run test:e2e
const root = resolve(__dirname, "..");
const state = resolve(root, ".verification", "browser-e2e");
const python =
  process.env.ADIS_PYTHON ??
  resolve(root, process.platform === "win32" ? ".venv/Scripts/python.exe" : ".venv/bin/python");

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 30_000 },
  outputDir: resolve(state, "test-results"),
  reporter: [["list"], ["junit", { outputFile: resolve(state, "junit.xml") }]],
  use: { ...devices["Desktop Chrome"], baseURL: "http://127.0.0.1:3100", trace: "retain-on-failure" },
  webServer: {
    command: `"${python}" -m tests.browser.stack serve`,
    cwd: root,
    url: "http://127.0.0.1:3100/login",
    timeout: 600_000,
    reuseExistingServer: false,
    stdout: "pipe",
    stderr: "pipe",
  },
});
