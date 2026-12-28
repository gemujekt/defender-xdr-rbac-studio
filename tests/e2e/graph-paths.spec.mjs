import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

import { exploreEffectiveAccess } from "../../src/domain/effective-access-explorer.mjs";
import { PERMISSIONS } from "./support/access-oracle.mjs";

// The relationship graph merges data sources that several assignments share.
// These tests hold it to the statement of Effective access: a highlighted path
// shows only the scopes of the selected object, an active assignment is shown
// as active, and the draw.io file carries the same content.

const appUrl = "/dist/site/";
const ACTIVE = ["confirmed", "modeled", "possible"];

async function exportProject(page) {
  await page.goto(`${appUrl}#/io`);
  await expect(page.locator("main h1").first()).toBeVisible();
  const download = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  return JSON.parse(await readFile(await (await download).path(), "utf8")).project;
}

// The demo project, changed and stored the way the application stores it.
async function openProject(page, change = () => {}) {
  await page.addInitScript(() => Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true }));
  const project = await exportProject(page);
  change(project);
  await page.evaluate(value => {
    localStorage.clear();
    localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(value));
  }, project);
  await page.goto(`${appUrl}#/graph`);
  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Relationship graph" })).toBeVisible();
  return project;
}

async function selectRoles(page, names) {
  const picker = page.locator("#graphRolePicker");
  await picker.locator("summary").click();
  await picker.locator("[data-graph-clear-roles]").click();
  for (const name of names) await picker.locator("[data-graph-role-option-row]").filter({ has: page.getByText(name, { exact: true }) }).locator("input").check();
  await picker.locator("[data-graph-apply-roles]").click();
  await expect(picker.locator(".multi-filter-count")).toHaveText(String(names.length));
}

const nodeOf = (page, type, label) => page.locator(`.graph-node.${type}[data-tooltip^=${JSON.stringify(`${label},`)}], .graph-node.${type}[data-tooltip=${JSON.stringify(label)}]`);
const select = async (page, type, label) => {
  await nodeOf(page, type, label).dispatchEvent("click");
  await expect(nodeOf(page, type, label)).toHaveAttribute("aria-pressed", "true");
};
const shown = async (page, state, names) => {
  const tooltips = await page.locator(`.graph-node.scope:is(${state})`).evaluateAll(nodes => nodes.map(node => node.dataset.tooltip));
  return names.filter(name => tooltips.some(tooltip => tooltip === name || tooltip.startsWith(`${name},`))).sort();
};
const onPath = (page, names) => shown(page, ".related, .selected", names);

// Named scopes and device scopes that Effective access gives an identity through the roles.
function effectiveScopes(project, principalId, roleNames) {
  const paths = exploreEffectiveAccess(project, { principalId, asOf: new Date().toISOString() }).paths.filter(path => roleNames.includes(path.role.name));
  return [...new Set(paths.flatMap(path => [
    ...path.distinctScopes.filter(scope => ["device", "identity", "cloud", "data-collection"].includes(scope.kind)).map(scope => scope.name),
    ...path.deviceGroups.map(link => link.deviceGroup.name)
  ]))].sort();
}

const assignment = (id, name, principalIds, deviceScopes) => ({ id, name, principalIds, dataSources: ["endpoint", "vulnerability"], includeFutureSources: false, dataCollections: [], deviceScopes, identityScopes: [], cloudScopes: [], scopeNotes: [], assignmentType: "local", validFrom: null, validTo: null, reviewRequired: false });
const twoTeams = project => {
  const role = id => project.roles.find(item => item.id === id);
  role("role-tier1").assignments = [assignment("team-a", "Tier 0 team", ["grp-soc-tier1"], ["Tier 0 systems"]), assignment("team-b", "Workstation team", ["grp-email"], ["Workstations Europe"])];
  role("role-tier2").assignments = [assignment("team-c", "Server team", ["grp-hunters"], ["Production servers"])];
};
const TIER1 = "SOC analysis (Tier 1)", TIER2 = "SOC response (Tier 2)";

test("a selected group, assignment, or role shows only its own scopes behind a shared data source", async ({ page }) => {
  const project = await openProject(page, twoTeams);
  const names = project.deviceGroups.map(group => group.name);
  const group = id => project.principals.find(item => item.id === id).displayName;
  for (const roles of [[TIER1], [TIER1, TIER2]]) {
    await selectRoles(page, roles);
    for (const [id, team, scope] of [["grp-soc-tier1", "Tier 0 team", "Tier 0 systems"], ["grp-email", "Workstation team", "Workstations Europe"], ...(roles.length > 1 ? [["grp-hunters", "Server team", "Production servers"]] : [])]) {
      expect(effectiveScopes(project, id, roles)).toEqual([scope]);
      await select(page, "principal", group(id));
      expect(await onPath(page, names), `${group(id)} in ${roles.length} roles`).toEqual([scope]);
      // Pointing at the group or its assignment traces the same path, nodes and lines.
      await nodeOf(page, "principal", group(id)).dispatchEvent("pointerover");
      expect(await shown(page, ".traced", names)).toEqual([scope]);
      await select(page, "assignment", team);
      expect(await onPath(page, names), `${team} in ${roles.length} roles`).toEqual([scope]);
      await nodeOf(page, "assignment", team).dispatchEvent("pointerover");
      expect(await shown(page, ".traced", names)).toEqual([scope]);
      const other = await nodeOf(page, "scope", scope === "Tier 0 systems" ? "Workstations Europe" : "Tier 0 systems").getAttribute("data-graph-node");
      const lines = page.locator(`.graph-edge[data-edge-to="${other}"]`);
      expect(await lines.count()).toBeGreaterThan(0);
      await expect(lines.and(page.locator(".traced, .related, .active"))).toHaveCount(0);
    }
    await select(page, "role", TIER1);
    expect(await onPath(page, names)).toEqual(["Tier 0 systems", "Workstations Europe"]);
  }

  // A shared data source shows every assignment through it and names the one behind each scope.
  await select(page, "source", "Endpoint");
  expect(await onPath(page, names)).toEqual(["Production servers", "Tier 0 systems", "Workstations Europe"]);
  await expect(page.locator(".graph-node.assignment.related")).toHaveCount(3);
  const side = page.locator(".graph-detail").first();
  await expect(side.locator(".detail-row").filter({ hasText: "Associated roles" })).toContainText("2");
  await expect(side.locator(".graph-relation-item").filter({ hasText: "Tier 0 systems" })).toContainText("Assignment: Tier 0 team");
  await expect(side.locator(".graph-relation-item").filter({ hasText: "Production servers" })).toContainText("Assignment: Server team");
  await select(page, "scope", "Production servers");
  await expect(page.locator(".graph-node.assignment.related")).toHaveCount(1);
  await expect(side.locator(".detail-row").filter({ hasText: "Associated roles" })).toContainText("1");

  // The SVG file shows the same selection.
  const download = page.waitForEvent("download");
  await page.locator('[data-action="export-svg"]').first().click();
  const svg = await readFile(await (await download).path(), "utf8");
  const dimmed = [...svg.matchAll(/class="graph-node scope (\w+)[^"]*"[^>]*data-tooltip="([^"]+)"/gu)].map(([, state, label]) => [label.split(",")[0], state]);
  expect(Object.fromEntries(dimmed)).toEqual({ "Production servers": "selected", "Tier 0 systems": "dimmed", "Workstations Europe": "dimmed" });
});

test("every group of the demo shows the scopes that Effective access names", async ({ page }) => {
  const project = await openProject(page);
  const roles = project.roles.map(role => role.name);
  await selectRoles(page, roles);
  const names = [...new Set([...project.deviceGroups.map(group => group.name), ...project.roles.flatMap(role => role.assignments.flatMap(item => [...(item.identityScopes || []), ...(item.cloudScopes || []), ...(item.dataCollections || [])]))])];
  const targets = [...new Set(project.roles.flatMap(role => role.assignments.flatMap(item => item.principalIds)))];
  expect(targets.length).toBeGreaterThan(5);
  for (const id of targets) {
    const principal = project.principals.find(item => item.id === id);
    await select(page, "principal", principal.displayName);
    // Without membership data the graph derives nothing from access lists for a single person.
    const expected = effectiveScopes(project, id, roles);
    expect(await onPath(page, names), principal.displayName).toEqual(expected);
  }
});

test("a permission is active in the graph exactly when it is active in Effective access", async ({ page }) => {
  const project = await openProject(page, model => {
    const role = model.roles.find(item => item.id === "role-email");
    role.assignments[0].validTo = "2020-01-01T00:00:00.000Z";
  });
  const activeIn = (role, permissionId) => role.assignments.some(item => item.dataSources.some(id => PERMISSIONS.get(permissionId).sources.includes(id))
    && item.principalIds.some(principalId => exploreEffectiveAccess(project, { principalId, asOf: new Date().toISOString() }).paths.some(path => path.assignment.id === item.id && ACTIVE.includes(path.effect))));
  let checked = 0;
  for (const role of project.roles) {
    await selectRoles(page, [role.name]);
    await select(page, "role", role.name);
    const rows = await page.locator("[data-graph-permission-open]").evaluateAll(items => items.map(item => [item.dataset.graphPermissionOpen, item.querySelector(".badge").textContent]));
    expect(rows.length).toBeGreaterThan(0);
    for (const [permissionId, label] of rows) {
      expect(/\d+ active in the model/u.test(label), `${role.name}, ${permissionId}: ${label}`).toBe(activeIn(role, permissionId));
      checked += 1;
    }
  }
  expect(checked).toBeGreaterThan(30);

  await selectRoles(page, ["Email investigation"]);
  await select(page, "role", "Email investigation");
  await expect(page.locator('[data-graph-permission-open="sec.alerts"]')).toContainText("Manage, not active");

  // The device scope is derived from an access list. That is said about the scope, not about the time.
  await selectRoles(page, [TIER2]);
  const side = page.locator(".graph-detail").filter({ hasText: "Permissions in the path" });
  await expect(side).toContainText("derived from access lists, not named in the assignment");
  await page.locator('[data-graph-permission-open="sec.live.basic"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("1 path active in the model");
  const card = dialog.locator(".permission-evidence-card").filter({ hasText: "Global response (Tier 2)" });
  await expect(card.locator(".badge")).toHaveText("Manage, active in the model");
  await expect(card).toContainText("Device scope derived from the access list, not named in the assignment.");
  await expect(dialog).not.toContainText(/time-active|time-inactive|No active path/u);
});

test("the permission panel marks included permissions and does not count them as granted", async ({ page }) => {
  await openProject(page, model => {
    const role = id => model.roles.find(item => item.id === id), permissions = { "sec.actions.hard": "manage", "auth.authorization": "read" };
    Object.assign(role("role-tier1"), { permissions: { ...permissions }, assignments: [{ ...assignment("devices", "Devices only", ["grp-soc-tier1"], ["Tier 0 systems"]), dataSources: ["endpoint"] }] });
    Object.assign(role("role-tier2"), { permissions: { ...permissions }, assignments: [{ ...assignment("lake", "With Sentinel", ["grp-soc-tier2"], []), dataSources: ["sentinel"] }] });
  });
  const side = page.locator(".graph-detail").filter({ hasText: "Permissions in the path" });
  const rows = () => page.locator("[data-graph-permission-open]").evaluateAll(items => Object.fromEntries(items.map(item => [item.dataset.graphPermissionOpen, [item.querySelector(".badge").textContent, item.querySelector("[data-graph-permission-included]")?.textContent || ""]])));
  const byHard = "Included in “Execute hard actions”", bySettings = "Included in “Authorization”, only in Microsoft Sentinel";
  const granted = { "sec.actions.hard": ["Manage, 1 active in the model", ""], "auth.authorization": ["Read, 1 active in the model", ""], "sec.actions.soft": ["Manage, 1 active in the model", byHard], "sec.actions.query": ["Manage, 1 active in the model", byHard] };

  // The role includes read access in Sentinel, but this assignment does not reach Sentinel.
  await selectRoles(page, [TIER1]);
  await select(page, "role", TIER1);
  expect(await rows()).toEqual({ ...granted, "sec.data.basic": ["Read, no matching data source", bySettings] });
  await expect(side.locator(".detail-title")).toHaveText("2 modeled permissions in this role definition");
  await expect(side.locator(".detail-copy")).toContainText("3 more permissions are included in these and marked.");
  await select(page, "assignment", "Devices only");
  expect(await rows()).toEqual(granted);

  await selectRoles(page, [TIER2]);
  await select(page, "assignment", "With Sentinel");
  expect(await rows()).toEqual({ ...granted, "sec.data.basic": ["Read, 1 active in the model", bySettings] });
  await page.locator('[data-graph-permission-open="sec.actions.soft"]').click();
  await expect(page.getByRole("dialog").locator(".permission-evidence-card")).toContainText(`${byHard}. The role does not name this permission itself.`);
});

test.describe("draw.io", () => {
  const drawio = async page => {
    const download = page.waitForEvent("download");
    await page.locator('[data-action="export-drawio"]').first().click();
    const xml = await readFile(await (await download).path(), "utf8");
    const invalid = await page.evaluate(text => !!new DOMParser().parseFromString(text, "application/xml").querySelector("parsererror"), xml);
    expect(invalid).toBe(false);
    return new Map([...xml.matchAll(/<diagram\b[^>]*name="([^"]+)"[^>]*>([\s\S]*?)<\/diagram>/gu)].map(([, name, body]) => {
      const labels = new Map([...body.matchAll(/<mxCell id="(n\d+)"[^>]*fullLabel="([^"]*)"/gu)].map(([, id, label]) => [id, label]));
      return [name, { labels: [...labels.values()].sort(), links: [...body.matchAll(/source="(n\d+)" target="(n\d+)"/gu)].map(([, from, to]) => `${labels.get(from)} > ${labels.get(to)}`).sort() }];
    }));
  };

  test("exports every demo role, all roles together, and a role with several assignments on one data source", async ({ page }) => {
    test.setTimeout(90_000);
    const project = await openProject(page, model => {
      const role = model.roles.find(item => item.id === "role-tier1");
      role.assignments = [["grp-soc-tier1", "Tier 0 systems"], ["grp-email", "Workstations Europe"], ["grp-hunters", "Production servers"], ["grp-vuln", "Tier 0 systems"]].map(([id, scope], index) => assignment(`team-${index}`, `Team ${index}`, [id], [scope]));
    });
    const single = new Map();
    for (const role of project.roles) {
      await selectRoles(page, [role.name]);
      const pages = await drawio(page);
      expect([...pages.keys()]).toEqual(["Overview"]);
      single.set(role.name, pages.get("Overview"));
    }
    await expect(page.locator("#toastRegion")).not.toContainText(/failed|overlap/u);
    // Different scopes behind one data source: the drawing names the assignment.
    expect(single.get(TIER1).links).toEqual(expect.arrayContaining(["Scopes of Team 0, Team 3 > Tier 0 systems", "Scopes of Team 1 > Workstations Europe", "Scopes of Team 2 > Production servers"]));

    await selectRoles(page, project.roles.map(role => role.name));
    const all = await drawio(page);
    await expect(page.locator("#toastRegion")).not.toContainText(/failed|overlap/u);
    expect(all.size).toBe(project.roles.length + 1);
    expect(all.get("Role index").labels).toHaveLength(project.roles.length);
    for (const [index, role] of project.roles.entries()) {
      const name = [...all.keys()].find(key => key.startsWith(`${index + 1}. `));
      expect(name).toBe(`${index + 1}. ${role.name}`);
      expect(all.get(name), `the page of ${role.name} equals its single export`).toEqual(single.get(role.name));
    }
  });
});
