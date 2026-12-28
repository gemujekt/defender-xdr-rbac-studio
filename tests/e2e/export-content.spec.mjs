import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

import { IMPORT_FILE_MAX_BYTES } from "../../src/application/import-text-assessment.mjs";
import { csvList, EXPECTED_INCLUSIONS, EXPECTED_SCOPES, EXPORT_FIXTURE } from "../export-fixture-project.mjs";
import { exporterShapedSnapshot } from "../exporter-shaped-snapshot.mjs";
import { PERMISSIONS } from "./support/access-oracle.mjs";

// Reads every exported file back and compares it with the project it was made
// from. tests/export-rows.test.mjs checks the same project without a browser;
// here the real catalogs, file formats and buttons are used.

const appUrl = "/dist/site/";
const NOW = new Date("2026-12-28T12:00:00.000Z");
const project = structuredClone(EXPORT_FIXTURE);
const assignments = project.roles.flatMap(role => role.assignments.map(assignment => ({ role, assignment })));
const principal = id => project.principals.find(item => item.id === id);
const label = id => PERMISSIONS.get(id).label;
const included = (role, id, open = "", close = "") => { const item = EXPECTED_INCLUSIONS[role.id]?.[id]; return item && `included in ${open}${label(item.by)}${close}${item.only ? ", only in Microsoft Sentinel" : ""}`; };
const asCell = value => /^[=+\-@]/u.test(value) ? `'${value}` : value;

// The fixture on top of an empty project of the application, so that it carries every other field.
async function fixtureProject(page) {
  await page.goto(`${appUrl}#/io`);
  await expect(page.locator("main h1").first()).toBeVisible();
  const base = JSON.parse(await readFile((await download(page, "export-json")).path, "utf8")).project;
  return { ...base, ...structuredClone(project), workloads: { ...base.workloads, ...project.workloads }, audit: [], findingReviews: [], graphImports: undefined };
}

async function openFixture(page, change = () => {}) {
  await page.clock.install({ time: NOW });
  await page.addInitScript(() => Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true }));
  const seeded = await fixtureProject(page);
  change(seeded);
  await page.evaluate(value => {
    localStorage.clear();
    localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(value));
  }, seeded);
  await page.reload();
  await expect(page.locator("#tenantName")).toHaveText(seeded.meta.tenantName);
  await expect(page.locator("#ioExports")).toBeVisible();
}

async function download(page, action) {
  const pending = page.waitForEvent("download");
  await page.locator(`[data-action="${action}"]`).first().click();
  const file = await pending;
  return { name: file.suggestedFilename(), path: await file.path() };
}

function parseCsv(text) {
  const rows = [[""]];
  for (let index = 0, quoted = false; index < text.length; index += 1) {
    const character = text[index], row = rows.at(-1);
    if (quoted) { if (character !== '"') row[row.length - 1] += character; else if (text[index + 1] === '"') { row[row.length - 1] += '"'; index += 1; } else quoted = false; }
    else if (character === '"') quoted = true;
    else if (character === ",") row.push("");
    else if (character === "\n") rows.push([""]);
    else if (character !== "\r") row[row.length - 1] += character;
  }
  return rows;
}

const unescapeXml = text => text.replace(/&(amp|lt|gt|quot|apos|#(\d+));/gu, (_, name, code) => code ? String.fromCodePoint(Number(code)) : { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" }[name]);
// The workbook is stored without compression.
function parseXlsx(buffer) {
  const files = new Map();
  for (let offset = 0; buffer.readUInt32LE(offset) === 0x04034b50;) {
    const size = buffer.readUInt32LE(offset + 18), nameLength = buffer.readUInt16LE(offset + 26), start = offset + 30 + nameLength + buffer.readUInt16LE(offset + 28);
    files.set(buffer.toString("utf8", offset + 30, offset + 30 + nameLength), buffer.toString("utf8", start, start + size));
    offset = start + size;
  }
  const names = [...files.get("xl/workbook.xml").matchAll(/<sheet name="([^"]+)"/gu)].map(match => unescapeXml(match[1]));
  return new Map(names.map((name, index) => [name, [...files.get(`xl/worksheets/sheet${index + 1}.xml`).matchAll(/<row [^>]*>([\s\S]*?)<\/row>/gu)]
    .map(row => [...row[1].matchAll(/<c [^>]*>(?:<v>([^<]*)<\/v>|<is><t[^>]*>([^<]*)<\/t><\/is>)<\/c>/gu)].map(cell => cell[1] === undefined ? unescapeXml(cell[2]) : Number(cell[1])))]));
}
const records = ([header, ...rows]) => rows.map(row => { expect(row).toHaveLength(header.length); return Object.fromEntries(header.map((name, index) => [name, row[index]])); });

function markdownSections(text) {
  return new Map(text.split(/^## /mu).slice(1).map(section => {
    const [title, ...lines] = section.split("\n"), rows = lines.filter(line => line.startsWith("|")).map(line => line.slice(1, -1).split(/(?<!\\)\|/u).map(cell => cell.trim().replaceAll("\\|", "|").replaceAll("\\\\", "\\")));
    return [title, { text: lines.join("\n"), table: rows.length ? [rows[0], ...rows.slice(2)] : [] }];
  }));
}

// What both reports must say, taken from the project.
function expectReport(sections, targetSeparator, scopeSeparator) {
  const rows = records(sections.get("Assignments").table);
  expect(rows).toHaveLength(assignments.length);
  assignments.forEach(({ role, assignment }, index) => {
    const row = rows[index];
    expect(row.Role.startsWith(role.name)).toBe(true);
    expect(/not currently observed/iu.test(row.Role), `${role.name} is marked when it is gone`).toBe(!!role.sourcePresence);
    expect(row.Assignment).toBe(assignment.name);
    expect(row.Scopes.split(scopeSeparator).filter(line => !line.startsWith("Scope evidence"))).toEqual(EXPECTED_SCOPES[assignment.id]);
    const state = assignment.validTo && new Date(assignment.validTo) < NOW ? " (ended)" : assignment.validFrom && new Date(assignment.validFrom) > NOW ? " (not yet valid)" : "";
    expect(row.Validity).toBe(assignment.validFrom || assignment.validTo ? `${assignment.validFrom || "Open start"} – ${assignment.validTo || "open end"}${state}` : assignment.id === "unread-end" ? "Not known, see scope evidence" : "Not time-limited");
    expect(row.Review).toBe(assignment.reviewRequired ? "Required" : "Not required");
    const targets = row["Assigned to"].split(targetSeparator);
    expect(targets).toHaveLength(assignment.principalIds.length);
    assignment.principalIds.map(principal).forEach((item, position) => {
      expect(targets[position].startsWith(`${item.displayName} (${item.type}`)).toBe(true);
      if (item.upn) expect(targets[position]).toContain(item.upn);
      expect(/not currently observed/u.test(targets[position])).toBe(!!item.sourcePresence);
    });
  });
  const roles = records(sections.get("Unified RBAC roles").table);
  project.roles.forEach((role, index) => {
    const levels = Object.values(role.permissions);
    expect([roles[index]["Granted permissions"], roles[index]["Of which manage"], roles[index]["Also included"], roles[index].Assignments].map(Number)).toEqual([levels.length, levels.filter(level => level !== "read").length, Object.keys(EXPECTED_INCLUSIONS[role.id] || {}).length, role.assignments.length]);
  });
  const holders = records(sections.get("Entra role assignments").table);
  expect(holders.map(row => [row.Holder, row["UPN or ID"], row.Kind])).toEqual([["+Responders", principal("group-plus").externalId, "Direct"], ["John Smith", "john.smith@example.com", "PIM active"], ["John Smith", "john.smith2@example.com", "PIM eligible"]]);
  expect(holders[0]["Directory scope"]).toBe("/administrativeUnits/unit-1");
  const administrator = records(sections.get("Entra roles with Defender effect").table).find(row => row["Template ID"] === project.importedEntraRoles[0].templateId);
  expect(administrator["In the data state"]).toBe("1 active, 1 eligible, 1 ended");
}

test("CSV files carry the content of the project", async ({ page }) => {
  await openFixture(page);
  const file = await download(page, "export-csv");
  expect(file.name).toBe("defender-rbac-roles-export-fixture-2026-12-28.csv");
  const text = await readFile(file.path, "utf8");
  expect(text.startsWith("\ufeff")).toBe(true);
  const rows = records(parseCsv(text.slice(1)));
  expect(rows).toHaveLength(assignments.length + 1);
  assignments.forEach(({ role, assignment }, index) => {
    const row = rows[index];
    expect([row["Role name"], row["Role description"], row["Assignment name"]]).toEqual([role.name, role.description, assignment.name].map(asCell));
    expect([row["Valid from"], row["Valid until"]]).toEqual([assignment.validFrom || "", assignment.validTo || ""]);
    expect([row["Device scopes"], row["Identity scopes"], row["Cloud scopes"], row["Data collections"]]).toEqual([assignment.deviceScopes, assignment.identityScopes, assignment.cloudScopes, assignment.dataCollections].map(csvList));
    expect(row["Review required"]).toBe(assignment.reviewRequired ? "Yes" : "No");
    expect(row["Assigned users or user groups"]).toBe(asCell(csvList(assignment.principalIds.map(id => principal(id).displayName))));
    expect(row["Principal IDs"]).toBe(assignment.principalIds.map(id => principal(id).externalId).join("; "));
    expect(row["Unmapped resource actions"]).toBe(role.unknownResourceActions.join("; "));
    for (const [id, level] of Object.entries(role.permissions)) expect(row["Role permissions"]).toContain(`${PERMISSIONS.get(id).label} (${level})`);
    expect(row["Permission IDs"].split("\n").sort()).toEqual(Object.entries(role.permissions).map(([id, level]) => `${id} (${level})`).sort());
  });
  expect(rows.flatMap(row => Object.values(row)).filter(value => /^[\s]*[=+\-@]/u.test(value))).toEqual([]);

  await page.locator('[data-view="scopes"]').click();
  await expect(page.locator('[data-action="export-scopes-csv"]').first()).toBeVisible();
  const scopes = records(parseCsv((await readFile((await download(page, "export-scopes-csv")).path, "utf8")).slice(1)));
  expect(scopes.map(row => [row.Rank, row.Name, row["Remediation level"], row["Allowed Entra groups"], row["Device count"]])).toEqual(project.deviceGroups.map(group => [String(group.rank), group.name, group.remediation, asCell(principal(group.accessGroupIds[0]).displayName), String(group.deviceCount)]));
});

test("every sheet of the workbook carries the content of the project", async ({ page }) => {
  await openFixture(page);
  const workbook = parseXlsx(await readFile((await download(page, "export-xlsx")).path));
  const sheet = name => records(workbook.get(name));

  const matrix = sheet("Matrix");
  expect(Object.keys(matrix[0])).toHaveLength(PERMISSIONS.size + 2);
  for (const role of project.roles) {
    const row = matrix.find(item => item.Role === asCell(role.name));
    for (const permission of PERMISSIONS.values()) expect(row[`${permission.label} [${permission.levels.join("/")}]`], `${role.name}: ${permission.id}`).toBe(included(role, permission.id) ? `${EXPECTED_INCLUSIONS[role.id][permission.id].level} (${included(role, permission.id)})` : role.permissions[permission.id] || "none");
  }
  expect(sheet("Roles")).toHaveLength(assignments.length + 1);
  expect(sheet("Roles").at(-1)["Permission IDs"]).toBe("sec.alerts (manage)");
  const rows = sheet("Assignments"), targets = sheet("Assignment targets");
  assignments.forEach(({ role, assignment }, index) => {
    const row = rows[index];
    expect([row.Role, row.Assignment, row["Valid from"], row["Valid until"], row["Review required"]]).toEqual([asCell(role.name), asCell(assignment.name), assignment.validFrom || "", assignment.validTo || "", assignment.reviewRequired ? "Yes" : "No"]);
    expect(row.Scopes.split("\n")).toEqual(EXPECTED_SCOPES[assignment.id]);
    expect(targets.filter(item => item.Assignment === asCell(assignment.name)).map(item => [item["Assignment target"], item.ID])).toEqual(assignment.principalIds.map(principal).map(item => [asCell(item.displayName), item.externalId]));
  });
  expect(sheet("Device scopes").map(row => [row.Rank, row.Name, row["Device count"]])).toEqual(project.deviceGroups.map(group => [group.rank, group.name, group.deviceCount]));
  const administrator = sheet("Entra roles").find(row => row["Template ID"] === project.importedEntraRoles[0].templateId);
  expect([administrator["Active assignments"], administrator["Eligible assignments"]]).toEqual([1, 1]);
  expect(sheet("Entra assignments").map(row => [row.Holder, row["UPN or ID"], row.Kind])).toEqual([["'+Responders", principal("group-plus").externalId, "Direct"], ["John Smith", "john.smith@example.com", "PIM active"], ["John Smith", "john.smith2@example.com", "PIM eligible"]]);
  expect(sheet("Permission catalog").map(row => row.ID)).toEqual([...PERMISSIONS.keys()]);
  expect(sheet("Activation")).toHaveLength(9);
  const state = Object.fromEntries(workbook.get("Data state").slice(1));
  expect(state).toMatchObject({ Tenant: "Export fixture", Source: "fixture.json", "Captured (UTC)": project.sync.lastUpdatedAt, Status: "Stale", "Source notices": 7, "Source notice 7": "Notice number 7 of the source." });
  expect(state.Warning).toMatch(/^Data state is stale\. The data state of the collector is no longer current\./u);
});

test("Markdown and HTML reports state scopes, holders, periods, and the age of the data", async ({ page }) => {
  await openFixture(page);
  // The words of the interface.
  await page.locator('[data-view="overview"]').first().click();
  const warning = await page.locator(".overview-signal-title").innerText();
  const advice = await page.locator(".overview-signal-copy").innerText();
  expect(warning).toBe("Data state is stale");
  await page.locator('[data-view="io"]').click();

  const text = await readFile((await download(page, "export-md")).path, "utf8");
  const head = text.slice(0, text.indexOf("## Summary"));
  for (const fact of ["Source: fixture.json", "(161 days ago)", "Status: Stale", "Source notices: 7", `${warning}.** ${advice}`, "Notice number 5 of the source.", "2 more notices in the XLSX file"]) expect(head).toContain(fact);
  expect(head).toMatch(/Captured: Jul 20, 2026/u);
  expect(head).not.toContain("Notice number 6");
  const sections = markdownSections(text);
  expectReport(sections, "; ", "; ");
  const block = sections.get("Permissions per role").text.split("### ").find(part => part.startsWith("Hard actions\n"));
  for (const id of Object.keys(EXPECTED_INCLUSIONS["role-actions"])) expect(block).toMatch(new RegExp(`\\| ${label(id)} \\| (?:Read|Manage), ${included(project.roles[2], id, "“", "”")} \\|`, "u"));
  expect(block).toMatch(/\| Execute hard actions \| Manage \|/u);
  expect(sections.get("Unknown Graph actions").text).toContain("**@Threat response:** `microsoft.xdr/newarea/newaction/manage`");

  const html = await readFile((await download(page, "export-html")).path, "utf8");
  const report = await page.evaluate(source => {
    const document = new DOMParser().parseFromString(source, "text/html"), cellText = cell => { cell.querySelectorAll("br").forEach(node => node.replaceWith("\n")); return cell.textContent.trim(); };
    return {
      head: document.querySelector("header").textContent, notice: document.querySelector(".notice")?.textContent, order: [...document.querySelectorAll(".notice, .metrics")].map(node => node.className),
      tables: [...document.querySelectorAll("table")].map(table => [table.caption.textContent, [...table.rows].map(row => [...row.cells].map(cellText))])
    };
  }, html);
  for (const fact of ["Source: fixture.json", "Captured: Jul 20, 2026", "(161 days ago)", "Status: Stale", "Source notices: 7"]) expect(report.head).toContain(fact);
  expect(report.notice).toBe(`${warning}. ${advice}`);
  expect(report.order, "the warning stands before the summary").toEqual(["notice", "metrics"]);
  const tables = new Map(report.tables.map(([title, table]) => [title, { table }]));
  expectReport(tables, "\n", "\n");
  const levels = Object.fromEntries(records(tables.get("Permissions of Hard actions").table).map(row => [row.Permission, row.Level]));
  expect(levels).toEqual({ [label("sec.actions.hard")]: "Manage", [label("auth.authorization")]: "Read", ...Object.fromEntries(Object.keys(EXPECTED_INCLUSIONS["role-actions"]).map(id => [label(id), `${id === "sec.data.basic" ? "Read" : "Manage"}, ${included(project.roles[2], id, "“", "”")}`])) });
  expect(records(tables.get("Unknown Graph actions").table)).toEqual([{ Role: "@Threat response", "Resource action": "microsoft.xdr/newarea/newaction/manage" }]);
});

for (const status of ["partial", "failed"]) {
  test(`a report of a ${status} data state warns in the words of the overview`, async ({ page }) => {
    await openFixture(page, model => { model.sync.status = status; });
    await page.locator('[data-view="overview"]').first().click();
    const title = await page.locator(".overview-signal-title").innerText(), copy = await page.locator(".overview-signal-copy").innerText();
    await page.locator('[data-view="io"]').click();
    const text = await readFile((await download(page, "export-md")).path, "utf8");
    expect(text.slice(0, text.indexOf("## Summary"))).toContain(`> **${title}.** ${copy}`);
    const state = Object.fromEntries(parseXlsx(await readFile((await download(page, "export-xlsx")).path)).get("Data state").slice(1));
    expect(state.Warning).toBe(`${title}. ${copy}`);
  });
}

test("a local model claims no capture, and a current data state carries no warning", async ({ page }) => {
  await openFixture(page, model => {
    model.meta = { ...model.meta, mode: "design", contextKind: "local" };
    model.sync = { mode: "local", status: "complete", lastUpdatedAt: "2026-12-28T10:00:00.000Z", sourceName: "Local project", issues: [] };
  });
  const text = await readFile((await download(page, "export-md")).path, "utf8");
  expect(text.slice(0, text.indexOf("## Summary"))).not.toMatch(/Captured|Status:|Source notices|^>/mu);
  const state = Object.fromEntries(parseXlsx(await readFile((await download(page, "export-xlsx")).path)).get("Data state").slice(1));
  expect(Object.keys(state)).not.toEqual(expect.arrayContaining(["Captured"]));
  expect(state.Warning).toBeUndefined();
});

test("SVG and draw.io carry the objects of the selected role", async ({ page }) => {
  await openFixture(page);
  await page.goto(`${appUrl}#/graph`);
  await expect(page.locator("#rbacGraphSvg")).toBeVisible();
  // The first role is selected: its assignments, targets, and scopes, and nothing of other roles.
  const role = project.roles[0], own = role.assignments;
  const expected = {
    assignment: own.map(item => item.name), principal: [...new Set(own.flatMap(item => item.principalIds.map(id => principal(id).displayName)))],
    scope: ["Tier 0 systems", "Production servers", "corp.example.com/SOC"]
  };
  const svg = await readFile((await download(page, "export-svg")).path, "utf8");
  const nodes = [...svg.matchAll(/class="graph-node (\w+)[^"]*"[^>]*data-tooltip="([^"]*)"/gu)].map(([, type, label]) => [type, unescapeXml(label).replace("&#39;", "'")]);
  for (const [type, names] of Object.entries(expected)) {
    const labels = nodes.filter(node => node[0] === type).map(node => node[1]);
    // Two people with one name stay two nodes.
    if (type === "principal") expect(labels).toHaveLength(own.flatMap(item => item.principalIds).length);
    else expect(labels).toHaveLength(names.length);
    for (const name of names) expect(labels.some(label => label.startsWith(name)), name).toBe(true);
  }
  const drawio = await readFile((await download(page, "export-drawio")).path, "utf8");
  const labels = [...drawio.matchAll(/fullLabel="([^"]*)"/gu)].map(match => unescapeXml(match[1]));
  for (const name of [role.name, ...Object.values(expected).flat()]) expect(labels).toContain(name);
  for (const name of ["Cloud review", "Production subscriptions", "+Responders", "/NewScope/7"]) expect(labels).not.toContain(name);
});

test.describe("single-file application", () => {
  // A pattern for the whole file would run out of stack on a large tenant.
  const embedded = html => {
    const start = html.indexOf(">", html.lastIndexOf('<script id="defender-rbac-app-seed"')) + 1;
    return { start, end: html.indexOf("</script>", start), text: html.slice(start, html.indexOf("</script>", start)) };
  };
  // Opens an exported application like a recipient does: another page, no shared state.
  async function openFile(browser, html) {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.route("**/received-application.html", route => route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: html }));
    await page.goto(`${test.info().project.use.baseURL}/received-application.html`);
    return page;
  }
  async function enterEditMode(page) {
    await page.locator("#editModeBtn").click();
    await page.locator("#modalConfirmBtn").click();
    await expect(page.getByRole("dialog")).toBeHidden();
  }

  test("opens a large tenant with its own data", async ({ browser, page }) => {
    test.setTimeout(120_000);
    const snapshot = exporterShapedSnapshot({ membershipRows: 14_000, uniqueMembers: 10_000 });
    await page.goto(`${appUrl}#/io`);
    await expect(page.locator("main h1").first()).toBeVisible();
    await enterEditMode(page);
    const dialog = page.getByRole("dialog");
    await page.locator("#fileInput").setInputFiles({ name: "large.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(snapshot)) });
    await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible({ timeout: 30_000 });
    await page.locator("#modalConfirmBtn").click();
    await expect(dialog).toBeHidden({ timeout: 30_000 });
    await page.getByRole("button", { name: "Save draft" }).click();
    await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
    await expect(dialog).toBeHidden({ timeout: 30_000 });
    const facts = async target => ({ tenant: await target.locator("#tenantName").innerText(), roles: await target.locator("#roleCountNav").innerText(), context: await target.locator("#contextBadge").innerText() });
    const own = await facts(page);
    expect(own.tenant).toBe(snapshot.tenant.displayName);

    const html = await readFile((await download(page, "export-app-html")).path, "utf8");
    // Above the former limit, which only the start of the file knew.
    expect(embedded(html).text.length).toBeGreaterThan(12_000_000);
    const received = await openFile(browser, html);
    await expect(received.locator("main h1").first()).toBeVisible({ timeout: 30_000 });
    expect(await facts(received)).toEqual(own);
    await expect(received.locator("#toastRegion .toast")).toHaveCount(0);
    await received.context().close();
  });

  test("shows an error, and never the demo, when the data in the file cannot be loaded", async ({ browser, page }) => {
    await openFixture(page);
    const html = await readFile((await download(page, "export-app-html")).path, "utf8");
    const { start, end, text: content } = embedded(html), seed = JSON.parse(content);
    expect(seed.model.meta.tenantName).toBe("Export fixture");
    for (const [name, damaged] of [
      ["cut off", content.slice(0, -40)],
      ["not a valid model", JSON.stringify({ ...seed, model: { ...seed.model, roles: "none" } }).replaceAll("<", "\\u003c")],
      ["too large", `${content}${" ".repeat(IMPORT_FILE_MAX_BYTES)}`]
    ]) {
      const received = await openFile(browser, `${html.slice(0, start)}${damaged}${html.slice(end)}`);
      await expect(received.getByRole("heading", { level: 1, name: "The application could not be started" }), name).toBeVisible();
      await expect(received.locator("#app")).toContainText("The project in this file could not be loaded");
      await expect(received.locator("body")).not.toContainText("Contoso");
      await received.context().close();
    }
  });

  test("refuses a project that the file could not open, and says what to do instead", async ({ page }) => {
    test.setTimeout(60_000);
    await page.goto(`${appUrl}#/io`);
    await expect(page.locator("main h1").first()).toBeVisible();
    const envelope = JSON.parse(await readFile((await download(page, "export-json")).path, "utf8"));
    // Escaped for the script element, this source text needs six times its size.
    envelope.project.roles[0].raw = { note: "<".repeat(6_000_000) };
    const big = JSON.stringify(envelope);
    expect(big.length).toBeLessThan(IMPORT_FILE_MAX_BYTES);
    await enterEditMode(page);
    const dialog = page.getByRole("dialog");
    await page.locator("#fileInput").setInputFiles({ name: "wide.json", mimeType: "application/json", buffer: Buffer.from(big) });
    await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible({ timeout: 30_000 });
    await dialog.getByLabel("Create new local project from this file").check();
    await page.locator("#modalConfirmBtn").click();
    await expect(dialog).toBeHidden({ timeout: 30_000 });
    await page.getByRole("button", { name: "Save draft" }).click();
    await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
    await expect(dialog).toBeHidden({ timeout: 30_000 });
    let created = false;
    page.on("download", () => { created = true; });
    await page.locator('[data-action="export-app-html"]').click();
    const toast = page.locator("#toastRegion .toast").filter({ hasText: "HTML application not created" });
    await expect(toast).toContainText(/The project needs \d+ MB, but a single file can hold at most 32 MB\. Use the output format “Versioned project” instead/u);
    expect(created).toBe(false);
  });
});
