import { expect, type Page } from "@playwright/test";
import { E2E_PASSWORD, SHOTS } from "./env";

// login signs in through the login form (the remembered password is kept in
// localStorage, so later navigations stay signed in).
export async function login(page: Page) {
  await page.goto("/");
  await page.getByLabel("登录密码").fill(E2E_PASSWORD);
  await page.getByRole("button", { name: "登录" }).click();
  await expect(page.getByRole("navigation")).toBeVisible();
}

// shot saves a full-page screenshot for visual review.
export async function shot(page: Page, name: string) {
  await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
}

// sideHeadings lists the panel titles of the session side panel, top to bottom.
export async function sideHeadings(page: Page): Promise<string[]> {
  return page.locator("aside.side .panel-head h2").allInnerTexts();
}

// agentSections lists the section titles inside the "Agent 访问" panel.
export async function agentSections(page: Page): Promise<string[]> {
  return page.locator("aside.side .panel").first().locator(".side-section-head h3").allInnerTexts();
}
