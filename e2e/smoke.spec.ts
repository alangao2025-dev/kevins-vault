import { test, expect } from "@playwright/test";

test("TC-01 首页无脚本错误", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  const response = await page.goto("/");
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { name: "这里没有录入表单" })).toBeVisible();
  expect(errors).toEqual([]);
});
