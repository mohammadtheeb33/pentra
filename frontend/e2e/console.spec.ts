import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test, type Page } from "@playwright/test";

// The journeys of docs/PHASE_7_REMEDIATION_PLAN.md §2 against the real stack.

type Role = "viewer" | "analyst" | "admin";
type Account = { role: Role; email: string; password: string; subject: string };
type Stack = { accounts: Account[]; lab_host: string };

const root = resolve(__dirname, "..", "..");
const apiUrl = "http://127.0.0.1:8011/api/v1/operator";

function stack(): Stack {
  const file = resolve(root, ".verification", "browser-e2e", "accounts.json");
  return JSON.parse(readFileSync(file, "utf-8")) as Stack;
}

function account(role: Role): Account {
  const found = stack().accounts.find(item => item.role === role);
  if (!found) throw new Error(`no ${role} account`);
  return found;
}

/** Sign in; the seeded data has no network, so the journeys work in the lab workspace. */
async function signIn(page: Page, role: Role, { lab = true }: { lab?: boolean } = {}): Promise<void> {
  const { email, password } = account(role);
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  if (lab) {
    await page.getByLabel("Workspace").selectOption({ label: "Lab (replayed data)" });
    await expect(page.getByRole("region", { name: "Security posture" })).toBeVisible();
  }
}

/** Unfold the sidebar's System group (models, training, operations, agents, audit). */
async function openSystem(page: Page): Promise<void> {
  const toggle = page.getByRole("button", { name: "SYSTEM" });
  if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
}

async function operatorFetch(page: Page, path: string, method: "GET" | "POST" = "GET"): Promise<{ status: number; body: unknown }> {
  return page.evaluate(async ({ url, verb }) => {
    const key = Object.keys(localStorage).find(name => name.startsWith("sb-") && name.endsWith("-auth-token"));
    const session = key ? (JSON.parse(localStorage.getItem(key) ?? "{}") as { access_token?: string }) : {};
    const response = await fetch(url, {
      method: verb,
      headers: { Authorization: `Bearer ${session.access_token ?? ""}`, "Content-Type": "application/json", "X-ADIS-Workspace": localStorage.getItem("adis-workspace") ?? "" },
      body: verb === "POST" ? JSON.stringify({ reason: "Browser test: viewer tries to approve" }) : undefined,
    });
    return { status: response.status, body: response.status === 200 ? await response.json() : null };
  }, { url: `${apiUrl}${path}`, verb: method });
}

type ResponseRow = { id: string; status: string; action_type: string };

async function rateLimitResponse(page: Page): Promise<ResponseRow> {
  let found: ResponseRow | undefined;
  await expect.poll(async () => {
    const { body } = await operatorFetch(page, "/responses?action=rate_limit");
    found = (body as { items?: ResponseRow[] } | null)?.items?.[0];
    return found?.status ?? "none";
  }, { timeout: 60_000 }).not.toBe("none");
  if (!found) throw new Error("no rate_limit response");
  return found;
}

async function openResponse(page: Page, id: string): Promise<void> {
  await page.goto("/responses");
  await page.getByRole("button", { name: id.slice(0, 8) }).click();
  await expect(page.getByRole("heading", { name: `Response ${id.slice(0, 8)}` }).or(page.getByText(`Response ${id.slice(0, 8)}`))).toBeVisible();
}

async function waitForStatus(page: Page, id: string, status: string): Promise<void> {
  await expect.poll(async () => ((await operatorFetch(page, `/responses/${id}`)).body as ResponseRow | null)?.status, { timeout: 90_000 }).toBe(status);
}

test.describe.configure({ mode: "serial" });

test("a wrong password is refused", async ({ page }) => {
  await page.goto("/login");
  await page.getByLabel("Email").fill(account("viewer").email);
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Sign in failed" })).toBeVisible();
  await expect(page).toHaveURL(/\/login$/);
});

test("an operator signs in, sees real data on every page and signs out", async ({ page }) => {
  await signIn(page, "viewer");
  await page.getByRole("link", { name: "Live events" }).click();
  await page.getByRole("button", { name: "History" }).click();
  await expect(page.getByRole("cell", { name: "browser-host-1" })).toBeVisible();
  await page.getByRole("link", { name: "Threats" }).click();
  await expect(page.getByRole("cell", { name: stack().lab_host }).first()).toBeVisible();
  const response = await rateLimitResponse(page);
  await page.getByRole("link", { name: "Responses" }).click();
  await expect(page.getByRole("button", { name: response.id.slice(0, 8) })).toBeVisible();
  await page.getByRole("button", { name: "viewer" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await page.goto("/events");
  await expect(page).toHaveURL(/\/login$/);
});

test("detections, models and memory read the stored results", async ({ page }) => {
  await signIn(page, "viewer");
  await expect(page.getByRole("region", { name: "Security posture" })).toBeVisible();
  await page.getByRole("link", { name: "Detections", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Fused detection results" })).toBeVisible();
  await expect(page.getByRole("cell", { name: stack().lab_host }).first()).toBeVisible();
  await page.getByLabel("Host filter").fill("no-such-host");
  await expect(page.getByText("No records found")).toBeVisible();
  await page.getByRole("link", { name: "Immune memory", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Learned behavior memory" })).toBeVisible();
  await openSystem(page);
  await page.getByRole("link", { name: "Models" }).click();
  await expect(page.getByRole("heading", { name: "Registry versions" })).toBeVisible();
});

test("control pages are read-only for a viewer, and Arabic switches the console to right-to-left", async ({ page }) => {
  await signIn(page, "viewer");
  await page.getByRole("link", { name: "Networks", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Networks & sensors" })).toBeVisible();
  await expect(page.getByText("Only an admin of this workspace can connect networks and control sensors.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Advanced: other sources" })).toHaveCount(0);
  await openSystem(page);
  await page.getByRole("link", { name: "Training", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Data available for training" })).toBeVisible();
  await expect(page.getByText("Only an admin can start training.")).toBeVisible();
  await page.getByRole("link", { name: "Operations", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Detection pipeline" })).toBeVisible();
  await page.getByRole("button", { name: "Switch language" }).click();
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "العمليات", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "تبديل اللغة" }).click();
  await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
});

test("the detection lifecycle page reads, in English and Arabic, without actions for a viewer", async ({ page }) => {
  await signIn(page, "viewer");
  // The lifecycle moved to each network's Journey tab; its old address still opens.
  await page.goto("/lifecycle");
  await expect(page.getByRole("heading", { name: "Detection lifecycle" })).toBeVisible();
  await expect(page.getByText("No networks connected yet")).toBeVisible();
  await expect(page.getByRole("button", { name: "Train network detectors" })).toHaveCount(0);
  await page.getByRole("button", { name: "Switch language" }).click();
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "دورة الكشف", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "تبديل اللغة" }).click();
  await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
});

test("empty and error states render", async ({ page }) => {
  await signIn(page, "viewer");
  await page.goto("/events");
  await page.getByRole("button", { name: "History" }).click();
  await page.getByLabel("Host filter").fill("no-such-host");
  await expect(page.getByText("No records found")).toBeVisible();
  await page.route(`${apiUrl}/threats**`, route => route.abort());
  await page.goto("/threats");
  await expect(page.getByRole("alert").filter({ hasText: "Unable to load data" })).toContainText("Network unavailable");
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
});

test("the live stream shows an event stored after the page opened", async ({ page }) => {
  await signIn(page, "viewer");
  await page.goto("/events");
  await expect(page.getByText("Connected", { exact: true })).toBeVisible();
  const python = process.env.ADIS_PYTHON ?? resolve(root, process.platform === "win32" ? ".venv/Scripts/python.exe" : ".venv/bin/python");
  const host = execFileSync(python, ["-m", "tests.browser.stack", "insert-event"], { cwd: root, encoding: "utf-8" }).trim();
  await expect(page.getByRole("cell", { name: host })).toBeVisible();
});

test("a viewer cannot approve, in the console or through the API", async ({ page }) => {
  await signIn(page, "viewer");
  const response = await rateLimitResponse(page);
  await waitForStatus(page, response.id, "pending_approval");
  await openResponse(page, response.id);
  await expect(page.locator(".badge.status", { hasText: "pending_approval" }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve" })).toHaveCount(0);
  expect((await operatorFetch(page, `/responses/${response.id}/approve`, "POST")).status).toBe(403);
  await waitForStatus(page, response.id, "pending_approval");
});

test("an analyst approves, the lab executes it, and the analyst rolls it back", async ({ page }) => {
  await signIn(page, "analyst");
  const response = await rateLimitResponse(page);
  await openResponse(page, response.id);
  await page.getByRole("button", { name: "Approve" }).click();
  await page.getByRole("textbox", { name: "Reason" }).fill("Browser test: approved against the lab runbook");
  await page.getByRole("button", { name: "Record approval" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await waitForStatus(page, response.id, "successful");
  await openResponse(page, response.id);
  await page.getByRole("button", { name: "Request rollback" }).click();
  await page.getByRole("textbox", { name: "Reason" }).fill("Browser test: roll the lab control back");
  await page.getByRole("dialog").getByRole("button", { name: "Request rollback" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await waitForStatus(page, response.id, "rolled_back");
  await openResponse(page, response.id);
  await expect(page.locator(".badge.status", { hasText: "rolled_back" }).first()).toBeVisible();
});

test("an expired session returns to sign-in", async ({ page }) => {
  await signIn(page, "analyst");
  await page.evaluate(() => {
    const key = Object.keys(localStorage).find(name => name.startsWith("sb-") && name.endsWith("-auth-token"));
    if (!key) throw new Error("no stored session");
    const session = JSON.parse(localStorage.getItem(key) ?? "{}") as Record<string, unknown>;
    localStorage.setItem(key, JSON.stringify({ ...session, expires_at: Math.floor(Date.now() / 1000) - 60, refresh_token: "expired-refresh-token" }));
  });
  await page.goto("/responses");
  await expect(page).toHaveURL(/\/login$/);
});

test("a new account starts in its own empty workspace with one-step onboarding", async ({ page }) => {
  await signIn(page, "analyst", { lab: false });
  await expect(page.getByRole("heading", { name: "Protect your home network in one step" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Connect the network this computer is on" })).toBeVisible();
  await expect(page.getByLabel("Workspace")).toHaveValue(/.+/);
  await page.getByRole("link", { name: "Live events" }).click();
  await page.getByRole("button", { name: "History" }).click();
  await expect(page.getByText("No records found")).toBeVisible();  // the lab's events are not here
});

test("an admin starts the guided setup, which waits for the control worker", async ({ page }) => {
  await signIn(page, "admin", { lab: false });
  await page.getByRole("link", { name: "Set up your first network" }).click();
  await expect(page).toHaveURL(/\/setup$/);
  await expect(page.getByRole("heading", { name: "Set up a network" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Is this computer ready?" })).toBeVisible();
  // No control worker runs in this stack: the one required check fails with its fix.
  await expect(page.getByText("The control worker is not running. It runs jobs and sensors for the console.")).toBeVisible();
  await expect(page.getByText("python -m apps.control_worker")).toBeVisible();
  await expect(page.getByRole("button", { name: "Next" })).toBeDisabled();
  await expect(page.getByRole("complementary", { name: "What happens next" })).toContainText("Turn on active protection.");
  await page.getByRole("button", { name: "Switch language" }).click();
  await expect(page.getByRole("heading", { name: "هل هذا الحاسوب جاهز؟" })).toBeVisible();
  await page.getByRole("button", { name: "تبديل اللغة" }).click();
});

test("the sidebar groups the work, the system group folds, and the view switches", async ({ page }) => {
  await signIn(page, "viewer");
  await expect(page.getByRole("link", { name: "Models" })).toHaveCount(0);
  await openSystem(page);
  await expect(page.getByRole("link", { name: "Audit log" })).toBeVisible();
  await page.getByRole("button", { name: "SYSTEM" }).click();
  await expect(page.getByRole("link", { name: "Audit log" })).toHaveCount(0);
  await page.getByRole("radio", { name: "Advanced" }).click();
  await expect(page.getByRole("radio", { name: "Advanced" })).toHaveAttribute("aria-checked", "true");
  await page.reload();
  await expect(page.getByRole("radio", { name: "Advanced" })).toHaveAttribute("aria-checked", "true");
  await page.getByRole("radio", { name: "Simple" }).click();
  // A viewer may not set up networks.
  await page.goto("/setup");
  await expect(page.getByText("Only an admin of this workspace can connect networks and control sensors.")).toBeVisible();
});
