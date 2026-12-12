import { test, expect } from "@playwright/test";
import { closeVault, envelope, issue, openVault } from "./fixtures";

test("TC-02 关闭态", async ({ page, request }) => {
  closeVault();
  await page.goto("/");
  await expect(page.getByRole("status")).toContainText("The vault is currently closed");
  await expect(page.getByRole("button", { name: /Encrypt & create receipt/ })).toBeDisabled();
  expect((await request.get("/api/key")).status()).toBe(403);
});

test("TC-03 表单校验", async ({ page }) => {
  openVault();
  let submissions = 0;
  page.on("request", req => { if (req.url().endsWith("/api/submit")) submissions++; });
  await page.goto("/");
  await expect(page.getByRole("button", { name: /Encrypt & create receipt/ })).toBeDisabled();
  await page.getByLabel("CREDENTIAL ID").fill("../notes");
  await page.getByLabel("ONE-TIME AUTHORIZATION CODE").fill("short");
  await page.getByLabel("CREDENTIAL VALUE").fill("Today I watered the plants.");
  await expect(page.getByRole("alert")).toContainText("Invalid ID");
  await expect(page.getByRole("button", { name: /Encrypt & create receipt/ })).toBeDisabled();
  await page.getByLabel("CREDENTIAL ID").fill("daily-note");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Encrypt & create receipt/ })).toBeDisabled();
  expect(submissions).toBe(0);
});

test("TC-04 新增单项", async ({ page, request }) => {
  const session = openVault();
  const code = issue(session);
  let plaintextLeaked = false;
  page.on("request", req => {
    if (req.url().endsWith("/api/submit")) plaintextLeaked ||= (req.postData() || "").includes("Today I watered the plants.");
  });
  await page.goto("/");
  await page.getByLabel("ONE-TIME AUTHORIZATION CODE").fill(code);
  await page.getByLabel("CREDENTIAL ID").fill("daily-note");
  await page.getByLabel("CREDENTIAL VALUE").fill("Today I watered the plants.");
  const response = page.waitForResponse(res => res.url().endsWith("/api/submit"));
  await page.getByRole("button", { name: /Encrypt & create receipt/ }).click();
  expect((await response).status()).toBe(201);
  expect(plaintextLeaked).toBe(false);
  await expect(page.getByRole("heading", { name: "Sealed and ready." })).toBeVisible();
  const receipt = await page.getByLabel("YOUR ONE-TIME RECEIPT").inputValue();
  expect(receipt).toMatch(/^[A-Za-z0-9_-]{43}$/);
  const claimed = await request.get(`/api/claim/${receipt}`);
  expect(claimed.status()).toBe(200);
  expect(await claimed.json()).toMatchObject({ name: "daily-note", action: "add", sessionId: session });
});

test("TC-05 重放拒绝", async ({ request }) => {
  const session = openVault();
  const code = issue(session);
  const first = envelope(session, code);
  expect((await request.post("/api/submit", { data: first })).status()).toBe(201);
  expect((await request.post("/api/submit", { data: envelope(session, code) })).status()).toBe(403);
  expect((await request.get(`/api/claim/${first.receipt}`)).status()).toBe(200);
  expect((await request.get(`/api/claim/${first.receipt}`)).status()).toBe(404);
});

test("TC-06 错名或操作拒绝", async ({ request }) => {
  const session = openVault();
  const code = issue(session);
  expect((await request.post("/api/submit", { data: envelope(session, code, "other-note") })).status()).toBe(403);
  expect((await request.post("/api/submit", { data: envelope(session, code, "daily-note", "modify") })).status()).toBe(403);
  expect((await request.post("/api/submit", { data: envelope(session, code) })).status()).toBe(201);
});

test("TC-07 禁用阻断写入", async ({ page, request }) => {
  const session = openVault();
  const code = issue(session);
  closeVault();
  await page.goto("/");
  await expect(page.getByRole("status")).toContainText("The vault is currently closed");
  await expect(page.getByRole("button", { name: /Encrypt & create receipt/ })).toBeDisabled();
  expect((await request.post("/api/submit", { data: envelope(session, code) })).status()).toBe(403);
});
