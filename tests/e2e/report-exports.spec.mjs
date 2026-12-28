import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

// Content contract of the document exports (Markdown, HTML/print, XLSX,
// draw.io): they carry the product identity and release, list findings from the
// same merged worklist as the app with the affected object and the review
// decision, and follow the app's light design instead of the retired palette.

const appUrl = "/dist/site/";
const datePattern = "\\d{4}-\\d{2}-\\d{2}";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-report-exports-e2e-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-report-exports-e2e-cleared", "yes");
  });
});

// Every place that counts findings: overview, work step, worklist, and report.
async function findingCounts(page) {
  await page.locator('[data-view="overview"]').first().click();
  await expect(page.locator(".overview-signal-title")).toBeVisible();
  const counts = {
    signal: await page.locator(".overview-signal-title").innerText(),
    first: (await page.locator(".overview-signal-copy").innerText()).match(/^Review “([^”]+)” first/u)?.[1],
    badge: await page.locator("[aria-labelledby=assuranceFindingsTitle] .overview-panel-head .badge").innerText(),
    step: await page.locator('[data-workflow-step="findings"]').getAttribute("data-workflow-status")
  };
  await page.locator('[data-view="io"]').click();
  await expect(page.locator("#ioExports .export-btn").first()).toBeVisible();
  const report = await readFile((await download(page, "export-md")).path, "utf8");
  const [, , , open, high, decided] = report.split("\n").find(line => /^\| \d+ \| \d+ \|/u.test(line)).slice(1, -1).split("|").map(Number);
  return { ...counts, open, high, decided, report };
}

async function download(page, action) {
  const pending = page.waitForEvent("download");
  await page.locator(`#ioExports .export-btn[data-action="${action}"]`).click();
  const file = await pending;
  const path = await file.path();
  expect(path).not.toBeNull();
  return { name: file.suggestedFilename(), path };
}

test("document exports show product identity, affected objects and review decisions", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  const worklist = page.getByRole("region", { name: "Findings worklist" });
  const target = worklist.locator(".overview-finding").filter({ hasText: "Future data sources automatically included" }).filter({ hasText: "Threat hunting › Global threat hunting" });
  await expect(target).toHaveCount(1);
  const findingId = await target.getAttribute("data-finding-id");
  const finding = () => worklist.locator(`[data-finding-id="${findingId}"]`);

  await page.getByRole("button", { name: "Start editing mode" }).click();
  let dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  const expiry = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const due = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const fillIdentity = async () => {
    await dialog.getByLabel("Reviewer identity ID").fill("e2e-report-actor");
    await dialog.getByLabel("ID of the responsible person or group").fill("e2e-report-owner");
    await dialog.getByLabel("Display name of the responsible person or group").fill("E2E Report Owner");
  };
  await finding().getByRole("button", { name: "Decide", exact: true }).click();
  dialog = page.getByRole("dialog");
  await fillIdentity();
  await dialog.getByLabel("Decision and rationale").fill("Triaged for the report export test.");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
  await finding().getByRole("button", { name: "Decide", exact: true }).click();
  await dialog.getByLabel("Action").selectOption("grant-exception");
  await fillIdentity();
  await dialog.getByLabel("Decision and rationale").fill("Hunting must see new workspaces during the migration.");
  await dialog.getByLabel("Evidence note").fill("Ticket E2E-REPORT-7");
  await dialog.getByLabel("Next review no later than").fill(due);
  await dialog.getByLabel("Exception ends").fill(expiry);
  await dialog.getByLabel("Exception reason").fill("Workspace migration window.");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
  await expect(finding().getByText("Exception", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Save draft" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(page.getByRole("button", { name: "Start editing mode" })).toBeVisible();

  await page.locator('[data-view="io"]').click();
  await expect(page.locator("#ioExports .export-btn").first()).toBeVisible();

  // Every export badge carries its own format colour, the evidence bundle included.
  const zipBadge = page.locator('#ioExports .export-btn[data-format="zip"] .export-icon');
  await expect(zipBadge).not.toHaveCSS("background-color", "rgba(0, 0, 0, 0)");

  const markdown = await download(page, "export-md");
  expect(markdown.name).toMatch(new RegExp(`^defender-rbac-report-contoso-demo-${datePattern}\\.md$`, "u"));
  const md = await readFile(markdown.path, "utf8");
  expect(md).toMatch(/^# RBAC review report – Contoso-Demo$/mu);
  expect(md).toContain("Defender XDR Access Assurance Workbench, release 0.5.1");
  const futureRows = md.split("\n").filter(line => line.includes("**Future data sources automatically included**"));
  expect(futureRows).toHaveLength(2);
  expect(futureRows.some(line => line.includes("| Threat hunting › Global threat hunting |"))).toBe(true);
  expect(futureRows.some(line => line.includes("| XDR role management › RBAC management |"))).toBe(true);
  const decided = futureRows.find(line => line.includes("Threat hunting › Global threat hunting"));
  expect(decided).toContain("Exception, owner E2E Report Owner, ends");
  expect(decided).toContain("Hunting must see new workspaces during the migration.");
  expect(md).toMatch(/\| 6 \| 6 \| 5 \| 5 \| 1 \| 1 \|/u);
  expect(md).toContain("Review user identity in the model");
  expect(md).not.toContain("A user is stored directly as an assignment target");
  expect(md).toContain("fixed GET read paths only");

  const report = await download(page, "export-html");
  expect(report.name).toMatch(new RegExp(`^defender-rbac-report-contoso-demo-${datePattern}\\.html$`, "u"));
  const html = await readFile(report.path, "utf8");
  expect(html).toContain("<title>RBAC review report – Contoso-Demo</title>");
  expect(html).toContain("@page{size:A4 landscape");
  expect(html).toContain("release 0.5.1");
  expect(html).toContain('<span class="badge medium">Exception</span>');
  expect(html).not.toContain("Data source activation state");
  expect(html).not.toMatch(/#f0ede8|#f5f5f3|#faece7;border:1px solid #d85a30/u);
  expect(html).not.toMatch(/border-left/u);

  const workbook = await download(page, "export-xlsx");
  expect(workbook.name).toMatch(new RegExp(`^defender-rbac-model-contoso-demo-${datePattern}\\.xlsx$`, "u"));
  // The workbook is stored without compression, so its XML parts are readable as text.
  const xlsx = (await readFile(workbook.path)).toString("latin1");
  expect(xlsx).toContain('<font><b/><sz val="11"/>');
  expect(xlsx).toContain('<fgColor rgb="FFEEF1F4"/>');
  expect(xlsx).toMatch(/<c r="A1" s="1" t="inlineStr">/u);
  expect(xlsx).toMatch(/<cols><col min="1" max="1" width="\d+" customWidth="1"\/>/u);
  expect(xlsx).toMatch(/<autoFilter ref="A1:[A-Z]+\d+"\/>/u);
  expect(xlsx).toContain('<definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">');

  const drawio = await download(page, "export-drawio");
  expect(drawio.name).toMatch(new RegExp(`^defender-rbac-graph-[a-z0-9-]+-${datePattern}\\.drawio$`, "u"));
  const xml = await readFile(drawio.path, "utf8");
  expect(xml).toContain("fillColor=#eef1f4");
  expect(xml).toContain("fontColor=#17212b");
  expect(xml).not.toMatch(/#f0ede8|#888780|#1a1a18|#d1d5db/u);
});

test("a decision counts as decided everywhere only while it is valid", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  const before = await findingCounts(page);
  expect(before).toMatchObject({ signal: "1 high-priority finding", first: "Device scope without access group", badge: "6 findings", step: "0/6 decided", open: 6, high: 1, decided: 0 });

  // An exception for the only high finding, valid for 60 days, with a review after 30 days.
  await page.locator('[data-view="overview"]').first().click();
  const finding = page.locator(".overview-finding").filter({ hasText: "Device scope without access group" });
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(dialog).toBeHidden();
  const day = offset => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
  const decide = async (action, fill = async () => {}) => {
    await finding.getByRole("button", { name: "Decide", exact: true }).click();
    if (action) await dialog.getByLabel("Action").selectOption(action);
    await dialog.getByLabel("Reviewer identity ID").fill("e2e-report-actor");
    await dialog.getByLabel("ID of the responsible person or group").fill("e2e-report-owner");
    await dialog.getByLabel("Display name of the responsible person or group").fill("E2E Report Owner");
    await dialog.getByLabel("Decision and rationale").fill("Accepted for the migration.");
    await fill();
    await dialog.getByRole("button", { name: "Save review record" }).click();
    await expect(dialog).toBeHidden();
  };
  await decide(null);
  await decide("grant-exception", async () => {
    await dialog.getByLabel("Evidence note").fill("Ticket E2E-REPORT-8");
    await dialog.getByLabel("Next review no later than").fill(day(30));
    await dialog.getByLabel("Exception ends").fill(day(60));
    await dialog.getByLabel("Exception reason").fill("Migration window.");
  });
  await page.getByRole("button", { name: "Save draft" }).click();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(page.getByRole("button", { name: "Start editing mode" })).toBeVisible();

  const valid = await findingCounts(page);
  expect(valid).toMatchObject({ signal: "5 open findings without high priority", badge: "5 of 6 findings open", step: "1/6 decided", open: 5, high: 0, decided: 1 });
  expect(valid.first).not.toBe("Device scope without access group");
  expect(valid.report).toMatch(/\| Exception, owner E2E Report Owner, ends /u);

  // The review date has passed, later the exception itself: the finding is open again, and says why.
  for (const [offset, label, date] of [[40, "Exception, review overdue", "review was due"], [70, "Exception expired", "ended"]]) {
    await page.clock.setFixedTime(new Date(Date.now() + offset * 86_400_000));
    await page.reload();
    await expect(page.locator("main h1").first()).toBeVisible();
    const lapsed = await findingCounts(page);
    expect(lapsed).toMatchObject({ signal: "1 high-priority finding", first: "Device scope without access group", badge: "6 findings", step: "0/6 decided", open: 6, high: 1, decided: 0 });
    expect(lapsed.report).toContain(`| ${label}, owner E2E Report Owner, ${date} `);
    await page.locator('[data-view="overview"]').first().click();
    await expect(finding.getByText(label, { exact: true })).toBeVisible();
    await page.locator('[data-view="audit"]').first().click();
    const record = page.locator("[data-audit-finding-review]");
    await expect(record.getByText(label, { exact: true })).toBeVisible();
    await expect(record).toContainText(offset > 60 ? "exception ended" : "review was due");
  }
});
