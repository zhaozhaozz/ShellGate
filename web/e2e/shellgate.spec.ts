import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { agentSections, login, shot, sideHeadings } from "./helpers";

test.beforeEach(async ({ page }) => { await login(page); });

// openLocalSession starts a bash session from the sessions page and returns its id.
async function openLocalSession(page: Page, name: string): Promise<string> {
  await page.goto("/sessions");
  await page.getByRole("button", { name: "新建本地会话" }).click();
  const dlg = page.getByRole("dialog", { name: "新建本地会话" });
  await dlg.getByPlaceholder("例如 dev-box").fill(name);
  await dlg.getByPlaceholder(/留空使用服务进程的 \$SHELL/).fill("/bin/bash");
  await dlg.getByRole("button", { name: "启动" }).click();
  await page.waitForURL(/\/sessions\/ses_/);
  await expect(page.locator(".term-strip")).toContainText("已连接");
  return page.url().split("/sessions/")[1];
}

test("historical sessions retain terminal output and raw input with paged read-only replay", async ({ page }) => {
  const id = await openLocalSession(page, "e2e-history");
  await expect.poll(async () => (await (await page.request.get(`/api/sessions/${id}`)).json()).integration).toBe("prompt");
  const command = "printf 'archive-%s\\n' beginning; printf '%0140000d\\n' 0; printf 'archive-%s\\n' finished\r";
  expect((await page.request.post(`/api/sessions/${id}/input`, { data: { data: command } })).ok()).toBeTruthy();
  await expect.poll(async () => String((await (await page.request.get(`/api/sessions/${id}/output?strip=1&max=1048576`)).json()).data).includes("archive-finished")).toBe(true);
  const tailResponse = await page.request.get(`/api/sessions/${id}/history`);
  expect(tailResponse.headers()["cache-control"]).toContain("no-store");
  const tail = await tailResponse.json();
  expect(tail.has_earlier).toBe(true);
  expect(tail.has_later).toBe(false);
  expect(tail.records.filter((r: { kind: string }) => r.kind === "output").map((r: { data: string }) => Buffer.from(r.data, "base64").toString()).join("")).toContain("archive-finished");
  // A bearer grant cannot retrieve the human's raw input archive.
  const grant = await (await page.request.post("/api/grants", { data: { session_id: id } })).json();
  expect(await page.evaluate(async ({ id, token }) => (await fetch(`/api/sessions/${id}/history`, { credentials: "omit", headers: { Authorization: `Bearer ${token}` } })).status, { id, token: grant.token })).toBe(401);
  expect((await page.request.get(`/api/sessions/${id}/history?after=bad`)).status()).toBe(400);
  expect((await page.request.get(`/api/sessions/${id}/history?before=1&after=0`)).status()).toBe(400);
  await page.request.post(`/api/sessions/${id}/terminate`);
  await page.reload();
  await expect(page.locator(".term-strip")).toContainText("已终止");
  await page.getByRole("button", { name: "会话记录", exact: true }).click();
  const dlg = page.getByRole("dialog", { name: "会话记录：e2e-history" });
  await expect(dlg.getByRole("button", { name: "上一页" })).toBeEnabled();
  await expect(dlg.locator(".history-terminal .xterm-accessibility-tree")).toContainText("archive-finished");
  await dlg.getByRole("button", { name: "最早记录" }).click();
  await expect(dlg.getByRole("button", { name: "上一页" })).toBeDisabled();
  await expect(dlg.getByRole("button", { name: "下一页" })).toBeEnabled();
  await dlg.locator("summary").click();
  await expect(dlg.locator(".history-input pre")).toContainText("printf 'archive-%s");
  await dlg.getByRole("button", { name: "下一页" }).click();
  await expect(dlg.getByRole("button", { name: "上一页" })).toBeEnabled();
  await dlg.getByRole("button", { name: "最新记录" }).click();
  await expect(dlg.locator(".history-terminal .xterm-accessibility-tree")).toContainText("archive-finished");
  await shot(page, "terminal-history");
  await dlg.getByRole("button", { name: "关闭", exact: true }).click();
  expect((await (await page.request.get(`/api/sessions/${id}`)).json()).state).toBe("terminated");
  // Loading a different old session must not show this one's data.
  const other = await openLocalSession(page, "e2e-other-history");
  const otherHistory = await (await page.request.get(`/api/sessions/${other}/history`)).json();
  expect(otherHistory.records.map((r: { data: string }) => Buffer.from(r.data, "base64").toString()).join("")).not.toContain("archive-finished");
  await page.request.post(`/api/sessions/${other}/terminate`);
});

test("sidebar groups the navigation and every page renders", async ({ page }) => {
  await expect(page.locator(".nav-title")).toHaveText(["工作", "访问控制", "系统"]);
  await expect(page.locator(".nav a .zh")).toHaveText(["会话", "待审批", "授权", "策略", "密钥", "审计", "设置"]);
  const pages: [string, string][] = [["/sessions", "会话与连接"], ["/approvals", "待审批"], ["/grants", "共享授权"], ["/policy", "命令策略"], ["/keys", "密钥对"], ["/audit", "审计"], ["/settings", "设置"]];
  for (const [path, title] of pages) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(title);
    await expect(page.locator(".empty", { hasText: "加载中" })).toHaveCount(0);
    await shot(page, `page${path.replace("/", "-")}`);
    // Tables fit the page: long values wrap instead of pushing columns off screen.
    const overflow = await page.locator(".tbl-wrap").evaluateAll((els) => els.filter((el) => el.scrollWidth > el.clientWidth + 1).length);
    expect(overflow, `${path}: a table is wider than the page`).toBe(0);
  }
});

test("session: agent access grouped in one panel, approvals and temporary rules, terminate", async ({ page, context }) => {
  const id = await openLocalSession(page, "e2e-shell");
  // Side panel grouped by who it concerns; everything about the agent in the first panel.
  expect(await sideHeadings(page)).toEqual(["Agent 访问", "人工控制", "操作记录"]);
  expect(await agentSections(page)).toEqual(["授权与能力", "命令审核"]);
  // The human panel only holds the human's own controls; the review mode is agent access.
  await expect(page.locator(".control h3")).toHaveText(["输入控制权", "敏感输入", "停止"]);
  await expect(page.locator(".control .ctl-badge")).toHaveCount(0);
  await expect(page.locator(".term-strip")).toContainText("控制权：人类");

  // One-click grant, then read the token from the ticket.
  const createdGrant = page.waitForResponse((r) => r.url().endsWith("/api/grants") && r.request().method() === "POST");
  await page.getByRole("button", { name: "创建授权" }).click();
  const created = await (await createdGrant).json();
  expect(created).not.toHaveProperty("cli_commands");
  expect(created.notes).not.toHaveProperty("cli");
  expect(created.ticket).not.toMatch(/CLI|sgsh/);
  const ticket = page.getByRole("dialog", { name: /创建授权/ });
  // SSH ingress is disabled in this fixture, so only MCP is offered.
  await expect(ticket.locator(".tabs button")).toHaveText(["MCP"]);
  await expect(ticket.locator(".tabs .on")).toHaveText("MCP");
  await expect(ticket.locator(".snippet")).toHaveText(created.notes.mcp);
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await ticket.getByRole("button", { name: "只复制 MCP 配置" }).click();
  expect(JSON.parse(await page.evaluate(() => navigator.clipboard.readText()))).toEqual(created.mcp_config);
  const token = (await ticket.locator(".ticket-token .token").innerText()).trim();
  expect(token).toMatch(/^sg_/);
  // Input is still the human's: the ticket says so and offers to hand it over.
  await expect(ticket).toContainText("输入控制权在你这里");
  await shot(page, "session-ticket");
  await ticket.getByRole("button", { name: "交还给 Agent 并完成" }).click();
  await expect(page.locator(".term-strip")).toContainText("控制权：Agent");

  // The agent submits a network command: the policy asks, so it waits for the human.
  const r = await page.request.post(`/api/agent/sessions/${id}/exec`, {
    headers: { Authorization: `Bearer ${token}` },
    data: { command: "curl -sS --max-time 1 http://127.0.0.1:9/" },
  });
  expect(r.ok(), `exec: ${r.status()} ${await r.text()}`).toBeTruthy();
  expect((await r.json()).state).toBe("pending_approval");
  await expect.poll(() => agentSections(page)).toEqual(["待审批", "授权与能力", "命令审核"]);
  await expect(page.locator(".ia-bar")).toBeVisible();
  // Long values (the directory) wrap inside the card instead of overflowing it.
  expect(await page.locator("aside.side .approval").evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
  await shot(page, "session-pending");
  // Approving with a temporary rule: the rule shows up under 命令审核 and can be revoked there.
  await page.locator("aside.side .approval").getByRole("button", { name: "批准并临时放行" }).click();
  await expect.poll(() => agentSections(page)).toEqual(["授权与能力", "命令审核"]);
  const rule = page.locator(".temp-rule", { hasText: "curl -sS --max-time 1" });
  await expect(rule).toBeVisible();
  await shot(page, "session-rules");
  await rule.getByRole("button", { name: "撤销" }).click();
  await expect(rule).toHaveCount(0);

  // Interactive mode needs a grant with the 交互模式 capability; then it opens and closes here.
  const open = page.getByRole("button", { name: "开放交互模式" });
  await expect(open).toBeDisabled();
  // The capability checkbox follows the saved grant, so it turns on once the PATCH returns.
  const cap = page.locator(".grant-edit").getByLabel("交互模式");
  await cap.click();
  await expect(cap).toBeChecked();
  await expect(open).toBeEnabled();
  await open.click();
  await expect(page.locator(".term-strip")).toContainText("交互模式（按键直通）");
  await expect(page.locator(".mode-ctl.interactive")).toContainText("剩余");
  await shot(page, "session-interactive");
  await page.getByRole("button", { name: "结束交互模式" }).click();
  await expect(page.locator(".term-strip")).toContainText("命令模式");

  // Terminate: the in-app confirm dialog names the action; cancelling keeps the session.
  await page.locator(".control").getByRole("button", { name: "终止会话" }).click();
  const confirm = page.getByRole("dialog", { name: "终止整个会话？" });
  await expect(confirm).toContainText("授权仍按有效期保留");
  await shot(page, "session-confirm");
  await confirm.getByRole("button", { name: "取消" }).click();
  await expect(confirm).toHaveCount(0);
  await page.locator(".control").getByRole("button", { name: "终止会话" }).click();
  await page.getByRole("dialog", { name: "终止整个会话？" }).getByRole("button", { name: "终止会话" }).click();
  await expect(page.locator(".session-notice")).toContainText("会话已终止");
  await expect(page.locator(".term-strip")).toContainText("会话状态：已终止");
  expect(await sideHeadings(page)).toEqual(["Agent 访问", "操作记录"]);
  await shot(page, "session-terminated");
  // Termination stops automatic reconnect without invalidating the token.
  const headers = { Authorization: `Bearer ${token}` };
  const me = await (await page.request.get("/api/agent/me", { headers })).json();
  expect(me.grant.status).toBe("active");
  expect(me.session.state).toBe("terminated");
  await page.goto("/grants");
  await expect(page.locator(`[data-grant="${me.grant.id}"]`)).toBeVisible();
  await page.goto(`/sessions/${id}`);
  await page.locator(".session-notice").getByRole("button", { name: "重新连接" }).click();
  await expect(page.locator(".term-strip")).toContainText("已连接");
  await expect(page.locator(".term-strip")).toContainText("控制权：人类");
  await page.request.post(`/api/sessions/${id}/terminate`);
});

test("sessions list folds a session into six columns", async ({ page }) => {
  await openLocalSession(page, "e2e-list");
  await page.goto("/sessions");
  const sub = page.locator("table.subtbl").first();
  await expect(sub.locator("thead th")).toHaveText(["名称", "状态", "待审批", "共享与观看", "创建时间", ""]);
  await expect(sub.locator("tbody tr", { hasText: "e2e-list" })).toContainText("人类控制");
  await shot(page, "sessions-list");
});

test("connection action creates a new session each time", async ({ page }) => {
  const created = await page.request.post("/api/connections", { data: { name: "e2e-new-session", kind: "local", local: { shell: "/bin/bash" } } });
  expect(created.ok()).toBeTruthy();
  const connection = await created.json();
  const ids: string[] = [];
  for (let i = 0; i < 2; i++) {
    await page.goto("/sessions");
    const group = page.locator(`[data-item="${connection.id}"]`);
    await expect(group.getByRole("button", { name: "打开会话", exact: true })).toHaveCount(0);
    await group.getByRole("button", { name: "新建会话", exact: true }).click();
    await page.waitForURL(/\/sessions\/ses_/);
    ids.push(page.url().split("/sessions/")[1]);
    await expect(page.locator(".term-strip")).toContainText("已连接");
  }
  expect(ids[0]).not.toBe(ids[1]);
  for (const id of ids) await page.request.post(`/api/sessions/${id}/terminate`);
});

test("saved access details are repeatable from session lists, session details and grant history", async ({ page, context }) => {
  const id = await openLocalSession(page, "e2e-saved-access");
  const created = await (await page.request.post("/api/grants", { data: { session_id: id, agent_name: "saved-access", expires_in: 3600 } })).json();
  const ticketURL = `/api/grants/${created.grant.id}/ticket`;
  const ticketResponse = await page.request.get(ticketURL);
  expect(ticketResponse.headers()["cache-control"]).toBe("no-store");
  expect((await ticketResponse.json()).token).toBe(created.token);
  // Agent credentials do not authorize the human-only credential endpoint.
  const denied = await page.evaluate(async ({ url, token }) => {
    const response = await fetch(url, { credentials: "omit", headers: { Authorization: `Bearer ${token}` } });
    return { status: response.status, text: await response.text() };
  }, { url: ticketURL, token: created.token });
  expect(denied.status).toBe(401);
  expect(denied.text).not.toContain(created.token);
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/sessions");
  await page.locator(`[data-session="${id}"]`).getByRole("button", { name: "查看 e2e-saved-access 的授权" }).click();
  const grants = page.getByRole("dialog", { name: "会话授权：e2e-saved-access", exact: true });
  await expect(grants.locator(".grant-edit")).toHaveCount(1);
  await grants.getByRole("button", { name: "查看接入信息" }).click();
  const access = page.getByRole("dialog", { name: "接入信息：saved-access", exact: true });
  await expect(access.locator(".ticket-token .token")).toHaveText(created.token);
  await access.getByRole("button", { name: "复制密码 / 令牌" }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(created.token);
  await access.getByRole("button", { name: "复制完整说明" }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(created.notes.mcp);
  await shot(page, "saved-grant-access");
  await access.locator(".modal-foot").getByRole("button", { name: "关闭", exact: true }).click();
  await grants.locator(".modal-foot").getByRole("button", { name: "关闭", exact: true }).click();
  // Current grant settings are rendered when the saved ticket is reopened.
  await page.request.patch(`/api/grants/${created.grant.id}`, { data: { execution_mode: "ask" } });
  for (const path of [`/sessions/${id}`, "/grants"]) {
    await page.goto(path);
    await page.locator(`[data-grant="${created.grant.id}"]`).getByRole("button", { name: "查看接入信息" }).click();
    await expect(access.locator(".ticket-token .token")).toHaveText(created.token);
    await expect(access.locator(".snippet")).toContainText("每条命令都需要人工批准");
    await expect(access.locator(".snippet")).not.toContainText("sgsh");
    await access.locator(".modal-foot").getByRole("button", { name: "关闭", exact: true }).click();
  }
  await page.request.post(`/api/grants/${created.grant.id}/revoke`);
  await page.request.post(`/api/sessions/${id}/terminate`);
  await page.goto("/sessions");
  await page.getByLabel("显示已结束").check();
  const local = page.locator('[data-item="local"]');
  await expect(local.locator(".grp-row")).toContainText("已结束");
  if (await local.getAttribute("data-expanded") === "0") await local.locator(".grp-row").click();
  await page.locator(`[data-session="${id}"]`).getByRole("button", { name: "查看 e2e-saved-access 的授权" }).click();
  await grants.getByRole("button", { name: "显示 1 条已失效的授权" }).click();
  await grants.getByRole("button", { name: "查看接入信息" }).click();
  await expect(access.locator(".ticket-token .token")).toHaveText(created.token);
  await expect(access.locator(".warn")).toContainText("这条授权已失效");
  await expect(access.locator(".snippet")).toContainText("授权已撤销");
  expect((await (await page.request.get(`/api/sessions/${id}`)).json()).state).toBe("terminated");
});

test("legacy grants require confirmation to regenerate a password and keep their original scope", async ({ page }) => {
  const id = await openLocalSession(page, "e2e-legacy-access");
  const created = await (await page.request.post("/api/grants", { data: { session_id: id, agent_name: "legacy-access", expires_in: 3600, execution_mode: "ask" } })).json();
  // This throwaway database is owned by the e2e fixture. Clearing only the
  // encrypted copy simulates a pre-upgrade record, retaining its original hash.
  const db = fileURLToPath(new URL("../../temp/e2e/data/shellgate.db", import.meta.url));
  execFileSync("python3", ["-c", "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('UPDATE grants SET token_enc=NULL WHERE id=?',(sys.argv[2],)); c.commit()", db, created.grant.id]);
  await page.goto("/grants");
  await page.locator(`[data-grant="${created.grant.id}"]`).getByRole("button", { name: "查看接入信息" }).click();
  const access = page.getByRole("dialog", { name: "接入信息：legacy-access", exact: true });
  await expect(access).toContainText("无法还原原密码");
  const regenerate = access.getByRole("button", { name: "重新生成接入凭证" });
  await regenerate.click();
  const confirm = page.getByRole("dialog", { name: "重新生成此授权的接入凭证？" });
  await confirm.getByRole("button", { name: "取消", exact: true }).click();
  expect((await page.request.get(`/api/grants/${created.grant.id}/ticket`)).status()).toBe(409);
  await regenerate.click();
  await confirm.getByRole("button", { name: "重新生成", exact: true }).click();
  await expect(access.locator(".ticket-token .token")).toBeVisible();
  const token = (await access.locator(".ticket-token .token").innerText()).trim();
  expect(token).not.toBe(created.token);
  const saved = await (await page.request.get(`/api/grants/${created.grant.id}/ticket`)).json();
  expect(saved.token).toBe(token);
  expect(saved.grant.expires_at).toBe(created.grant.expires_at);
  expect(saved.grant.capabilities).toEqual(created.grant.capabilities);
  expect(saved.grant.execution_mode).toBe("ask");
  const oldStatus = await page.evaluate(async (old) => (await fetch("/api/agent/me", { headers: { Authorization: `Bearer ${old}` } })).status, created.token);
  expect(oldStatus).toBe(401);
  await page.request.post(`/api/sessions/${id}/terminate`);
});

test("session title has a keyboard-accessible rename action", async ({ page }) => {
  const id = await openLocalSession(page, "e2e-rename");
  await page.getByRole("button", { name: "重命名会话" }).click();
  const input = page.getByRole("textbox", { name: "会话名称" });
  await expect(input).toBeFocused();
  await input.fill("e2e-renamed");
  await input.press("Enter");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("e2e-renamed");
  await page.getByRole("button", { name: "重命名会话" }).click();
  await input.fill("discard this name");
  await input.press("Escape");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("e2e-renamed");
  await page.reload();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("e2e-renamed");
  await shot(page, "session-rename");
  await page.request.post(`/api/sessions/${id}/terminate`);
});

test("keys: rename through the prompt dialog, delete through the confirm dialog", async ({ page }) => {
  await page.goto("/keys");
  await page.getByRole("button", { name: "生成密钥对" }).click();
  await page.getByPlaceholder("例如 deploy-key").fill("e2e-key");
  await page.getByRole("dialog", { name: "生成密钥对" }).getByRole("button", { name: "生成" }).click();
  await page.getByRole("dialog", { name: /已生成密钥对/ }).getByRole("button", { name: "完成" }).click();
  const row = page.locator("tbody tr", { hasText: "e2e-key" });
  await row.getByRole("button", { name: "重命名" }).click();
  const rename = page.getByRole("dialog", { name: "重命名密钥对" });
  await rename.getByRole("textbox").fill("e2e-key-2");
  await shot(page, "keys-rename");
  await rename.getByRole("button", { name: "保存" }).click();
  const renamed = page.locator("tbody tr", { hasText: "e2e-key-2" });
  await expect(renamed).toBeVisible();
  await renamed.getByRole("button", { name: "删除" }).click();
  const del = page.getByRole("dialog", { name: "删除密钥对「e2e-key-2」？" });
  await expect(del.getByRole("button", { name: "删除" })).toHaveClass(/danger/);
  await del.getByRole("button", { name: "删除" }).click();
  await expect(page.locator("tbody tr", { hasText: "e2e-key-2" })).toHaveCount(0);
});

test("policy: the command tester is a tab and keeps its input across tabs", async ({ page }) => {
  await page.goto("/policy");
  await page.getByRole("tab", { name: "测试命令" }).click();
  const cmd = page.getByPlaceholder("例如 cd /etc && rm -f passwd");
  await cmd.fill("sudo rm -rf /var/log");
  await page.getByRole("button", { name: "判定" }).click();
  await expect(page.locator(".test-result")).toBeVisible();
  await shot(page, "policy-test");
  await page.getByRole("tab", { name: "简单设置" }).click();
  await expect(cmd).toBeHidden();
  await page.getByRole("tab", { name: "测试命令" }).click();
  await expect(cmd).toHaveValue("sudo rm -rf /var/log");
  await expect(page.locator(".test-result")).toBeVisible();
});

test("audit shows readable event names and filters by group", async ({ page }) => {
  await openLocalSession(page, "e2e-audit");
  await page.goto("/audit");
  await expect(page.locator("tbody tr", { hasText: "创建会话" }).first()).toBeVisible();
  await page.locator('select[title="事件类型"]').selectOption({ label: "会话" });
  await expect(page.locator("tbody tr td:nth-child(2) .mono").first()).toHaveText(/^session\./);
  await shot(page, "audit");
});

test("settings convert buffer byte values while editing and keep saved values", async ({ page }) => {
  await page.goto("/settings");
  const buffer = page.getByLabel("会话输出缓冲（字节）", { exact: true });
  const output = page.getByLabel("单次命令输出上限（字节）", { exact: true });
  await buffer.fill("2097152");
  await expect(buffer.locator("..")).toContainText("= 2.0 MB");
  await output.fill("131072");
  await expect(output.locator("..")).toContainText("= 128 KB");
  await page.getByRole("button", { name: "保存设置", exact: true }).click();
  await expect(page.locator(".toast")).toContainText("已保存");
  await page.reload();
  await expect(buffer).toHaveValue("2097152");
  await expect(output).toHaveValue("131072");
  await shot(page, "settings-buffer-sizes");
});

test("policy: the rule syntax guide opens in the UI and copies", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/policy");
  await page.getByRole("tab", { name: "规则文件" }).click();
  await page.getByRole("button", { name: "语法说明" }).click();
  const guide = page.getByRole("dialog", { name: "规则文件语法" });
  await expect(guide.locator(".md h2").first()).toBeVisible();
  await expect(guide.locator(".md-toc .btn").first()).toBeVisible();
  expect(await guide.locator(".md-code").count()).toBeGreaterThan(3);
  await shot(page, "policy-guide");
  await guide.getByRole("button", { name: "复制全文（Markdown）" }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("rules:");
  await guide.locator(".modal-foot").getByRole("button", { name: "关闭" }).click();
  // The rule file itself copies too.
  await page.getByRole("button", { name: "复制", exact: true }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("actions:");
});

test("policy: a connection gets its own policy, and agents on it are judged by it", async ({ page }) => {
  // A local shell (judged by the "adhoc" policy) shared with an agent through the API.
  const sess = await (await page.request.post("/api/sessions", { data: { kind: "local", name: "e2e-own", local: { shell: "/bin/bash" } } })).json();
  const id = sess.session.id as string;
  const grant = await (await page.request.post("/api/grants", { data: { session_id: id } })).json();
  await expect.poll(async () => (await (await page.request.post(`/api/sessions/${id}/control`, { data: { action: "release" } })).json()).controller).toBe("agent");
  const agentExec = async () => (await (await page.request.post(`/api/agent/sessions/${id}/exec`, {
    headers: { Authorization: `Bearer ${grant.token}` }, data: { command: "curl -sS --max-time 1 http://127.0.0.1:9/" },
  })).json()).state as string;
  const cancelPending = async () => { for (const op of await (await page.request.get("/api/approvals")).json()) await page.request.post(`/api/ops/${op.id}/deny`); };

  expect(await agentExec()).toBe("pending_approval"); // follows the global policy: network asks
  await cancelPending();

  await page.goto("/policy");
  await page.locator(".scope-pick select").selectOption({ label: "本地临时会话 · 跟随全局" });
  await expect(page.locator(".scope-note")).toContainText("跟随全局");
  const net = page.locator("tr", { hasText: "网络访问" });
  await expect(net.locator("input").first()).toBeDisabled();
  await page.getByRole("button", { name: "单独配置（从全局复制）" }).click();
  await expect(page.locator(".scope-note")).toContainText("单独配置");
  await net.getByText("拒绝", { exact: true }).click();
  await expect(net.locator("label.deny input")).toBeChecked();
  await shot(page, "policy-own");

  expect(await agentExec()).toBe("denied"); // judged by the connection's own policy
  // The global policy is untouched.
  await page.locator(".scope-pick select").selectOption({ value: "" });
  await expect(page.locator(".scope-note")).toContainText("本地临时会话");
  await expect(page.locator("tr", { hasText: "网络访问" }).locator("label.ask input")).toBeChecked();

  // Back to the global policy.
  await page.locator(".scope-pick select").selectOption({ value: "adhoc" });
  await page.getByRole("button", { name: "恢复跟随全局" }).click();
  await page.getByRole("dialog", { name: /恢复跟随全局策略/ }).getByRole("button", { name: "恢复跟随全局" }).click();
  await expect(page.locator(".scope-note")).toContainText("跟随全局");
  expect(await agentExec()).toBe("pending_approval");
  await cancelPending();
  await page.request.post(`/api/sessions/${id}/terminate`);
});


test("grant execution modes persist and govern real agent commands", async ({ page }) => {
  const id = await openLocalSession(page, "e2e-execution-modes");
  await page.getByRole("button", { name: "创建授权" }).click();
  const ticket = page.getByRole("dialog", { name: /创建授权/ });
  const token = (await ticket.locator(".ticket-token .token").innerText()).trim();
  await ticket.getByRole("button", { name: "交还给 Agent 并完成" }).click();
  const headers = { Authorization: `Bearer ${token}` };
  const grants = await (await page.request.get(`/api/grants?session_id=${id}`)).json();
  const grant = grants[0];
  const editor = page.locator(`[data-grant="${grant.id}"]`);
  await expect(editor.getByRole("radio", { name: "按策略", exact: true })).toBeChecked();
  const submit = async (command: string) => {
    const r = await page.request.post(`/api/agent/sessions/${id}/exec`, { headers, data: { command } });
    expect(r.ok(), await r.text()).toBeTruthy();
    return r.json();
  };
  const idle = async () => {
    await expect.poll(async () => (await (await page.request.get(`/api/sessions/${id}`)).json()).busy).toBe(false);
  };
  // A harmless command is deliberately denied by this connection's policy.
  const file = "policy:\n  id: e2e-modes\n  defaultAction: reject\nactions:\n  reject: {effectiveAction: deny}\n";
  const own = await page.request.put("/api/policy/connections/adhoc/own", { data: { own: true } });
  expect(own.ok()).toBeTruthy();
  expect((await page.request.put("/api/policy/rule-file?connection_id=adhoc", { data: { rule_file: file } })).ok()).toBeTruthy();
  expect((await submit("pwd")).state).toBe("denied");
  await editor.getByRole("radio", { name: "每条询问", exact: true }).click();
  await expect(editor.getByRole("radio", { name: "每条询问", exact: true })).toBeChecked();
  const ask = await submit("pwd");
  expect(ask.state).toBe("pending_approval");
  expect(ask.decision.source).toBe("grant");
  await page.request.post(`/api/ops/${ask.id}/cancel`);
  await editor.getByRole("radio", { name: "全部放行", exact: true }).click();
  await expect(editor.getByRole("radio", { name: "全部放行", exact: true })).toBeChecked();
  const allowed = await submit("pwd");
  expect(allowed.decision.action).toBe("allow");
  await idle();
  await page.reload();
  await expect(page.locator(`[data-grant="${grant.id}"]`).getByRole("radio", { name: "全部放行", exact: true })).toBeChecked();
  // Even unconditional execution retains command validation and human takeover.
  expect((await page.request.post(`/api/agent/sessions/${id}/exec`, { headers, data: { command: "echo ok\u0015pwd" } })).status()).toBe(400);
  await page.request.post(`/api/sessions/${id}/control`, { data: { action: "take" } });
  expect((await page.request.post(`/api/agent/sessions/${id}/exec`, { headers, data: { command: "pwd" } })).status()).toBe(409);
  await page.request.post(`/api/sessions/${id}/control`, { data: { action: "release" } });
  expect((await page.request.patch(`/api/grants/${grant.id}`, { data: { execution_mode: "invalid" } })).status()).toBe(400);
  const legacy = await page.request.patch(`/api/grants/${grant.id}`, { data: { require_approval: true } });
  expect((await legacy.json()).execution_mode).toBe("ask");
  const explicit = await page.request.patch(`/api/grants/${grant.id}`, { data: { require_approval: true, execution_mode: "policy" } });
  expect((await explicit.json()).require_approval).toBe(false);
  // Restore global inheritance using the supported endpoint.
  await page.request.put("/api/policy/connections/adhoc/own", { data: { own: false } });
  await page.request.post(`/api/sessions/${id}/terminate`);
});


test("session policy entry edits whitelist and danger categories on the same page", async ({ page }) => {
  const id = await openLocalSession(page, "e2e-unified-policy");
  await expect(page.getByRole("button", { name: "编辑白名单" })).toHaveCount(0);
  await page.getByRole("link", { name: "配置执行策略" }).click();
  await expect(page.getByLabel("配置对象")).toHaveValue("adhoc");
  await expect(page.getByRole("heading", { name: "白名单与敏感路径", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "危险操作", exact: true })).toBeVisible();
  await page.getByPlaceholder("/home/me/project").fill("/srv/e2e-whitelist");
  await page.getByRole("button", { name: "添加目录", exact: true }).click();
  await page.getByRole("button", { name: "保存", exact: true }).click();
  await expect.poll(async () => (await (await page.request.get("/api/policy/connections/adhoc")).json()).writable_dirs).toContain("/srv/e2e-whitelist");
  await page.getByRole("button", { name: "单独配置（从全局复制）" }).click();
  const network = page.locator(".policy-table tr", { hasText: "网络访问" });
  await network.getByText("拒绝", { exact: true }).click();
  await expect.poll(async () => (await (await page.request.get("/api/policy?connection_id=adhoc")).json()).categories.find((c: {action: string}) => c.action === "ask_network").effect).toBe("deny");
  await page.getByRole("tab", { name: "规则文件" }).click();
  await expect(page.getByRole("button", { name: "语法说明" })).toBeVisible();
  await page.getByRole("link", { name: "← 返回会话" }).click();
  await expect(page).toHaveURL(new RegExp(`/sessions/${id}$`));
  await expect(page.locator(".rule-kv")).toContainText("/srv/e2e-whitelist");
  await expect(page.locator(".rule-kv")).toContainText("单独配置");
  await page.request.put("/api/policy/connections/adhoc/own", { data: { own: false } });
  await page.request.post(`/api/sessions/${id}/terminate`);
});


test("long agent commands wrap and scroll without hiding approval actions", async ({ page }) => {
  const id = await openLocalSession(page, "e2e-long-command");
  const created = await (await page.request.post("/api/grants", { data: { session_id: id, execution_mode: "ask" } })).json();
  await page.request.post(`/api/sessions/${id}/control`, { data: { action: "release" } });
  const command = `echo ${"unbroken_segment_".repeat(190)} command_end`;
  const op = await (await page.request.post(`/api/agent/sessions/${id}/exec`, {
    headers: { Authorization: `Bearer ${created.token}` }, data: { command },
  })).json();
  expect(op.state).toBe("pending_approval");
  const inline = page.locator(".inline-approval .cmd");
  const card = page.locator("aside.side .approval .cmd");
  const log = page.locator(".op-cmd").first();
  for (const block of [inline, card, log]) {
    await expect(block).toHaveText(command);
    await expect.poll(() => block.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
    const bounds = await block.evaluate((el) => {
      const style = getComputedStyle(el);
      return { height: el.clientHeight, lineHeight: parseFloat(style.lineHeight), padding: parseFloat(style.paddingTop) + parseFloat(style.paddingBottom), fits: el.scrollWidth <= el.clientWidth + 1 };
    });
    expect(bounds.height).toBeLessThanOrEqual(bounds.lineHeight * 6 + bounds.padding + 1);
    expect(bounds.fits).toBe(true);
    expect(await block.evaluate((el) => { el.scrollTop = el.scrollHeight; return el.scrollTop; })).toBeGreaterThan(0);
  }
  // Approval actions remain reachable after wrapping and viewport changes.
  for (const viewport of [{ width: 1440, height: 900 }, { width: 1024, height: 600 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    const approve = page.locator(".ia-bar").getByRole("button", { name: "批准", exact: true });
    // Resizing replaces xterm's decoration; retry until the new anchor settles.
    await expect.poll(() => page.evaluate(() => {
      const button = document.querySelector<HTMLElement>(".ia-bar .btn.primary");
      const terminal = document.querySelector(".term-wrap");
      const screen = document.querySelector(".xterm-screen");
      if (!button || !terminal || !screen) return false;
      const bounds = terminal.getBoundingClientRect();
      if (screen.getBoundingClientRect().width > bounds.width - 8) return false;
      button.scrollIntoView({ block: "nearest" });
      const action = button.getBoundingClientRect();
      return action.height > 0 && action.top >= bounds.top && action.bottom <= bounds.bottom && action.left >= bounds.left && action.right <= bounds.right && terminal.scrollLeft === 0;
    })).toBe(true);
    await expect(approve).toBeInViewport();
    await expect.poll(async () => page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1 && document.documentElement.scrollHeight <= innerHeight + 1)).toBe(true);
    await shot(page, `session-long-command-${viewport.width}`);
  }
  await page.locator(".ia-bar").getByRole("button", { name: "拒绝", exact: true }).click();
  await expect(page.locator(".inline-approval")).toHaveCount(0);
  await page.request.post(`/api/sessions/${id}/terminate`);
});


test("session has a fixed viewport with independent terminal and side scrolling", async ({ page }) => {
  const id = await openLocalSession(page, "e2e-fixed-height");
  const created = await (await page.request.post("/api/grants", { data: { session_id: id, execution_mode: "allow" } })).json();
  await page.request.post(`/api/sessions/${id}/control`, { data: { action: "release" } });
  const op = await (await page.request.post(`/api/agent/sessions/${id}/exec`, {
    headers: { Authorization: `Bearer ${created.token}` }, data: { command: "seq 1 500" },
  })).json();
  await expect.poll(async () => (await (await page.request.get(`/api/ops/${op.id}`)).json()).state).toBe("completed");
  for (const viewport of [{ width: 1440, height: 900 }, { width: 1024, height: 600 }, { width: 390, height: 844 }]) {
    await page.setViewportSize(viewport);
    const side = page.locator("aside.side");
    const terminal = page.locator(".term-wrap");
    await expect.poll(async () => page.evaluate(() => document.documentElement.scrollHeight <= innerHeight + 1 && document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
    await expect.poll(() => side.evaluate((el) => el.scrollHeight > el.clientHeight)).toBe(true);
    const termBefore = await terminal.boundingBox();
    const sideBefore = await side.boundingBox();
    await side.hover({ position: { x: 20, y: 20 } });
    await page.mouse.wheel(0, 700);
    await expect.poll(() => side.evaluate((el) => el.scrollTop)).toBeGreaterThan(0);
    expect(await terminal.boundingBox()).toEqual(termBefore);
    expect(await page.evaluate(() => window.scrollY)).toBe(0);
    const sideScroll = await side.evaluate((el) => el.scrollTop);
    // xterm 6 uses a virtual scrollbar; DOM scrollTop is not its scrollback position.
    const slider = page.locator(".xterm-scrollable-element .scrollbar.vertical .slider");
    const sliderBefore = await slider.evaluate((el) => el.getBoundingClientRect().top);
    await page.locator(".term-box").hover();
    await page.mouse.wheel(0, -800);
    await expect.poll(() => slider.evaluate((el) => el.getBoundingClientRect().top)).toBeLessThan(sliderBefore - 0.1);
    expect(await side.evaluate((el) => el.scrollTop)).toBe(sideScroll);
    expect(await side.boundingBox()).toEqual(sideBefore);
    await side.evaluate((el) => { el.scrollTop = 0; });
    await shot(page, `session-fixed-${viewport.width}`);
    await page.getByRole("button", { name: "隐藏面板", exact: true }).click();
    await expect(side).toHaveCount(0);
    const expanded = await terminal.boundingBox();
    expect(viewport.width <= 900 ? expanded!.height > termBefore!.height : expanded!.width > termBefore!.width).toBe(true);
    await expect.poll(async () => page.evaluate(() => document.documentElement.scrollHeight <= innerHeight + 1)).toBe(true);
    await page.getByRole("button", { name: "显示面板", exact: true }).click();
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post(`/api/sessions/${id}/terminate`);
  await expect(page.locator(".session-notice")).toContainText("会话已终止");
  await expect.poll(async () => page.evaluate(() => document.documentElement.scrollHeight <= innerHeight + 1)).toBe(true);
});
