import { expect, test } from "@playwright/test";

const appUrl="/dist/site/";
const probe=`\"><img src=x onerror=alert(1)> '</script> Line\u2028Paragraph\u2029End`;

test.beforeEach(async ({page})=>{
  await page.addInitScript(()=>{
    localStorage.clear();sessionStorage.clear();
    globalThis.__xssProbeExecutions=0;
    globalThis.alert=()=>{globalThis.__xssProbeExecutions+=1;};
  });
});

test("renders model XSS probe strings as inert text",async({page})=>{
  const probeRequests=[];
  page.on("request",request=>{if(new URL(request.url()).pathname.endsWith("/x"))probeRequests.push(request.url());});
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  const dialog=page.getByRole("dialog");
  await page.locator('[data-action="new-role"]').first().click();
  await page.locator("#roleName").fill(probe);
  await page.locator("#saveRoleBtn").click();
  await expect(page.locator("#roleDrawer")).not.toHaveClass(/open/u);
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill(probe);
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.locator("#saveEditBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await expect(page.locator("#tenantName")).toHaveText(probe);
  await page.locator('[data-view="matrix"]').click();
  await expect(page.locator("#mainContent")).toContainText(probe);
  expect(await page.locator('#mainContent img[src="x"],#mainContent script,#mainContent iframe,#mainContent object,#mainContent embed').count()).toBe(0);
  expect(await page.evaluate(()=>globalThis.__xssProbeExecutions)).toBe(0);
  expect(probeRequests).toEqual([]);
});
