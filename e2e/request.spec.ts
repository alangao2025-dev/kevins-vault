import { test, expect, type Page } from "@playwright/test";
import { createRequest, decryptSubmitted, requestRow, uniqueName } from "./request-fixtures";

// V2 one-time entry page /r (docs/保险箱工具方案-V2.md §4.2). Values are ordinary daily sentences.
const SUCCESS = "已提交，机器人会自动保存，可以关闭本页。";
const DEAD = "链接已失效，请让机器人重新发起。";

function watchNetwork(page: Page, secrets: string[], token: string) {
  const seen = { tokenInUrl: false, plaintextSent: false };
  page.on("request", req => {
    if (req.url().includes(token)) seen.tokenInUrl = true;
    const body = req.postData() || "";
    if (secrets.some(s => body.includes(s))) seen.plaintextSent = true;
  });
  return seen;
}

test("TC-10 多字段录入：显示请求信息，按字段分别输入，一次提交", async ({ page }) => {
  const name = uniqueName("mail");
  const entry = createRequest({ name, fields: ["username", "password"], purpose: "每天早上发天气提醒邮件", requester: "测试机器人" });
  const values = { username: "周末去公园散步", password: "晚饭后记得倒垃圾" };
  const net = watchNetwork(page, Object.values(values), entry.token);
  const errors: string[] = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.goto("/r" + entry.hash);
  await expect(page.getByTestId("requester")).toHaveText("测试机器人");
  await expect(page.getByTestId("name")).toHaveText(name);
  await expect(page.getByTestId("fields")).toHaveText("username、password");
  await expect(page.getByTestId("purpose")).toHaveText("每天早上发天气提醒邮件");
  await expect(page.getByTestId("action")).toHaveText("新增");
  await expect(page.getByTestId("remaining")).toHaveText(/^(9|10) 分 \d{2} 秒$/);
  const submit = page.getByRole("button", { name: "加密并提交" });
  const user = page.getByLabel("username", { exact: true });
  const pass = page.getByLabel("password", { exact: true });
  await expect(user).toHaveAttribute("type", "password");
  await expect(pass).toHaveAttribute("type", "password");
  await expect(submit).toBeDisabled();
  await user.fill(values.username);
  await expect(submit).toBeDisabled();             // every field is required
  await pass.fill(values.password);
  await page.getByRole("button", { name: "显示 password" }).click();
  await expect(pass).toHaveAttribute("type", "text");
  await expect(submit).toBeEnabled();
  const response = page.waitForResponse(r => r.url().endsWith("/api/r/submit"));
  await submit.click();
  expect((await response).status()).toBe(201);
  await expect(page.getByRole("heading", { name: SUCCESS })).toBeVisible();
  expect(requestRow(entry.id).status).toBe("submitted");
  expect(decryptSubmitted(entry)).toEqual({ request_id: entry.id, name, action: "add", confirm_replace: false, fields: values });
  expect(net).toEqual({ tokenInUrl: false, plaintextSent: false });
  expect(errors).toEqual([]);
});

test("TC-11 替换须勾选：显示新旧字段，不勾选不能提交", async ({ page }) => {
  const name = uniqueName("demo");
  const entry = createRequest({ name, fields: ["card", "phone"], oldFields: ["card", "pin"], action: "replace", purpose: "借书" });
  await page.goto("/r" + entry.hash);
  await expect(page.getByTestId("action")).toHaveText("替换已有凭据");
  await expect(page.getByText(`将用新值替换已有的 ${name} 的全部字段。`)).toBeVisible();
  await expect(page.getByTestId("field-change")).toHaveText("原有字段：card、pin；新字段：card、phone");
  await page.getByLabel("card", { exact: true }).fill("明天上午去买菜");
  await page.getByLabel("phone", { exact: true }).fill("下周二给奶奶打电话");
  const submit = page.getByRole("button", { name: "加密并提交" });
  await expect(submit).toBeDisabled();
  const confirm = page.getByLabel("我确认替换");
  await confirm.check();
  await expect(submit).toBeEnabled();
  await confirm.uncheck();
  await expect(submit).toBeDisabled();
  expect(requestRow(entry.id).status).toBe("pending");
  await confirm.check();
  await submit.click();
  await expect(page.getByRole("heading", { name: SUCCESS })).toBeVisible();
  const row = requestRow(entry.id);
  expect([row.status, row.confirm_replace]).toEqual(["submitted", 1]);
  expect(decryptSubmitted(entry)).toMatchObject({ action: "replace", confirm_replace: true, fields: { card: "明天上午去买菜", phone: "下周二给奶奶打电话" } });
});

test("TC-12 链接一次失效：提交成功后再打开显示已失效", async ({ page, request }) => {
  const entry = createRequest({ name: uniqueName("demo"), purpose: "提醒开会" });
  await page.goto("/r" + entry.hash);
  await expect(page.getByTestId("action")).toHaveText("新增");
  await expect(page.getByTestId("fields")).toHaveCount(0);
  await page.getByLabel("值", { exact: true }).fill("今天下午三点开会");
  await page.getByRole("button", { name: "加密并提交" }).click();
  await expect(page.getByRole("heading", { name: SUCCESS })).toBeVisible();
  expect(decryptSubmitted(entry)).toMatchObject({ value: "今天下午三点开会", confirm_replace: false });
  await page.reload();
  await expect(page.getByRole("status")).toHaveText(DEAD);
  await expect(page.getByRole("button", { name: "加密并提交" })).toHaveCount(0);
  const view = await request.post("/api/r/view", { data: { request_id: entry.id, entry_token: entry.token } });
  expect(view.status()).toBe(404);
});

test("TC-13 页面不显示任何码：成功后无令牌、无回执、无输入框", async ({ page }) => {
  const entry = createRequest({ name: uniqueName("demo"), purpose: "提醒开会" });
  await page.goto("/r" + entry.hash);
  await page.getByLabel("值", { exact: true }).fill("今天下午三点开会");
  await page.getByRole("button", { name: "加密并提交" }).click();
  await expect(page.getByRole("heading", { name: SUCCESS })).toBeVisible();
  const text = await page.locator("body").innerText();
  expect(text).not.toContain(entry.token);
  expect(text).not.toContain(entry.id);
  expect(text).not.toContain("今天下午三点开会");
  expect(text).not.toMatch(/[A-Za-z0-9_-]{20,}/);
  expect(text).not.toMatch(/回执|领取码|验证码|receipt/i);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /复制|Copy/ })).toHaveCount(0);
});

test("TC-14 无效或残缺链接显示失效提示", async ({ page }) => {
  const entry = createRequest({ name: uniqueName("demo"), purpose: "提醒开会" });
  const wrong = (entry.token[0] === "A" ? "B" : "A") + entry.token.slice(1);
  await page.goto(`/r#${entry.id}.${wrong}`);
  await expect(page.getByRole("status")).toHaveText(DEAD);
  await page.goto("about:blank");
  await page.goto("/r#broken");
  await expect(page.getByRole("status")).toHaveText("链接不完整，请让机器人重新发起。");
  expect(requestRow(entry.id).attempts).toBe(1);
});
