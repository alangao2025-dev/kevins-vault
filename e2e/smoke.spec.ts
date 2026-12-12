import { test, expect } from "@playwright/test";
import { closeVault } from "./fixtures";

test("TC-01 首页无脚本错误", async ({ page }) => {
  closeVault();
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  const response = await page.goto("/");
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { name: /Share a credential/ })).toBeVisible();
  expect(errors).toEqual([]);
});
