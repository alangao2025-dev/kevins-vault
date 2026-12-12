import { test, expect } from "@playwright/test";

// Stage 3 (docs/保险箱工具方案-V2.md §10): the legacy open/issue/claim flow is retired.

test("TC-19 根页面只有说明，没有旧录入表单", async ({ page }) => {
  const calls: string[] = [];
  page.on("request", req => { if (new URL(req.url()).pathname.startsWith("/api/")) calls.push(req.url()); });
  for (const path of ["/", "/anything"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: "这里没有录入表单" })).toBeVisible();
    await expect(page.getByText("一次性链接", { exact: false }).first()).toBeVisible();
    await expect(page.getByRole("textbox")).toHaveCount(0);
    await expect(page.getByRole("button")).toHaveCount(0);
    await expect(page.getByRole("combobox")).toHaveCount(0);
    await expect(page.getByText(/AUTHORIZATION CODE|RECEIPT|Encrypt & create receipt/i)).toHaveCount(0);
  }
  expect(calls).toEqual([]);   // the info page never calls the old /api/key
});

test("TC-20 旧接口返回 410", async ({ request }) => {
  const receipt = "A".repeat(43);
  const checks = [
    request.get("/api/key"),
    request.post("/api/submit", { data: { receipt, name: "daily-note", action: "add" } }),
    request.get(`/api/claim/${receipt}`),
    request.post(`/api/claim/${receipt}`),
  ];
  for (const response of await Promise.all(checks)) {
    expect(response.status()).toBe(410);
    expect((await response.json()).error).toBe("gone");
  }
});
