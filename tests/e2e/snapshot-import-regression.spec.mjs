import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const appUrl = "/dist/site/";
const fixtureUrl = new URL("../../demo-data/05-nordlicht-werke-extended-tenant-snapshot.json", import.meta.url);

const collectiveActionStrings = Object.freeze([
  [
    "microsoft.xdr/secops/securitydata/*/read",
    "microsoft.xdr/configuration/authorization/read",
    "microsoft.xdr/configuration/security/*/read",
    "microsoft.xdr/configuration/system/read",
    "microsoft.xdr/secops/securitydata/alerts/manage",
    "microsoft.xdr/secops/securitydata/*/manage"
  ],
  [
    "microsoft.xdr/secops/*/read",
    "microsoft.xdr/configuration/*/read",
    "microsoft.xdr/configuration/system/read",
    "microsoft.xdr/secops/securitydata/basics/read",
    "microsoft.xdr/configuration/*/manage"
  ],
  [
    "microsoft.xdr/configuration/system/read",
    "microsoft.xdr/configuration/system/manage",
    "microsoft.xdr/securityposture/posturemanagement/read",
    "microsoft.xdr/securityposture/read"
  ],
  [
    "microsoft.xdr/configuration/authorization/read",
    "microsoft.xdr/configuration/authorization/manage",
    "microsoft.xdr/configuration/security/*/read",
    "microsoft.xdr/configuration/system/manage",
    "microsoft.xdr/configuration/*/read"
  ]
]);

async function regressionSnapshot() {
  const snapshot = JSON.parse(await readFile(fixtureUrl, "utf8"));
  snapshot.producer.name = "Production-like snapshot regression";
  snapshot.data.defenderRoleDefinitions.forEach((entity, index) => {
    entity.payload.rolePermissions = [{ allowedResourceActions: [...collectiveActionStrings[index]] }];
  });
  const principalIds = snapshot.data.principals.slice(0, 9).map(entity => entity.payload.id);
  const assignmentPrincipalIds = [principalIds.slice(0, 3), principalIds.slice(3, 5), principalIds.slice(5, 7), principalIds.slice(7, 9)];
  snapshot.data.defenderRoleAssignments.forEach((entity, index) => {
    entity.payload.principalIds = assignmentPrincipalIds[index];
  });
  const assignedGroupIds = new Set(snapshot.data.principals
    .filter(entity => principalIds.includes(entity.payload.id) && entity.payload["@odata.type"] === "#microsoft.graph.group")
    .map(entity => entity.payload.id));
  const coveredGroupIds = new Set(snapshot.data.groupMemberships.map(entity => entity.payload.groupId));
  for (const groupId of assignedGroupIds) {
    if (coveredGroupIds.has(groupId)) continue;
    snapshot.data.groupMemberships.push({
      sourceId: groupId,
      sourceKind: "graph-groups",
      capturedAt: snapshot.capturedAt,
      rawRef: null,
      payload: { id: groupId, groupId, memberIds: [], members: [], relationship: "transitive" }
    });
  }
  return { snapshot: withRecomputedTenantSnapshotContentHash(snapshot), principalIds };
}

async function noisyEntraCatalogSnapshot() {
  const { snapshot } = await regressionSnapshot();
  const firstDefinition = snapshot.data.entraRoleDefinitions[0];
  firstDefinition.sourceId = "aaaaaaaa-0000-4000-8000-000000000001";
  firstDefinition.payload.id = firstDefinition.sourceId;
  for (let index = 1; index <= 150; index += 1) {
    const id = `90000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
    snapshot.data.entraRoleDefinitions.push({
      sourceId:id,
      sourceKind:"graph-entra",
      capturedAt:snapshot.capturedAt,
      rawRef:null,
      payload:{id,templateId:id,displayName:`Unassigned catalog role ${index}`,description:"Unassigned Microsoft Entra role definition.",isBuiltIn:true}
    });
  }
  const principalId = snapshot.data.principals[0].payload.id;
  snapshot.data.entraRoleAssignments.push({
    sourceId:"71000000-0000-4000-8000-000000000099",
    sourceKind:"graph-entra",
    capturedAt:snapshot.capturedAt,
    rawRef:null,
    payload:{id:"71000000-0000-4000-8000-000000000099",roleDefinitionId:"eb1d8c34-acf5-460d-8424-c11fa1fbb85",principalId,directoryScopeId:"/",appScopeId:null}
  });
  return withRecomputedTenantSnapshotContentHash(snapshot);
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Activate editing" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

async function saveDraft(page) {
  await page.getByRole("button", { name: "Save draft" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

async function exportProject(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  return JSON.parse(await readFile(await download.path(), "utf8"));
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(appUrl);
});

test("imports collective action strings without manual repair and produces useful results", async ({ page }) => {
  const { snapshot, principalIds } = await regressionSnapshot();
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();
  // The support profile is an assessment assumption, collapsed by default.
  await page.locator("#tenantImportCloudProfileDetails > summary").click();
  const cloudProfile = page.getByLabel("Cloud environment for the assessment");
  await expect(cloudProfile.locator("option")).toHaveCount(4);
  await cloudProfile.selectOption("usgov");
  await expect(page.locator("#tenantImportCloudProfileStatus")).toContainText("Microsoft US Government L4");
  await expect(page.locator("#tenantImportCloudProfileStatus")).toContainText("Experimental");
  await page.locator("#fileInput").setInputFiles({
    name: "effective-access-regression-snapshot.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(snapshot), "utf8")
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toHaveCount(0);
  await expect(dialog.locator("[data-recovery-action]")).toHaveCount(0);
  await expect(dialog.locator("[data-recovery-principal]")).toHaveCount(0);
  await expect(dialog).toContainText("Feature readiness of this data state");
  await expect(dialog).toContainText("Feature readiness of tenant and connection");
  await expect(dialog).toContainText("Microsoft US Government L4");
  await expect(dialog.locator('[data-capability-preflight="limited"]')).toBeVisible();
  await expect(dialog.locator('[data-feature-readiness="permission-matrix"]')).toContainText("Permission matrix");
  await expect(dialog.locator('[data-feature-readiness="permission-matrix"]')).toContainText("Usable");
  await expect(dialog.locator('[data-feature-readiness="identity-resolution"]')).toContainText("Assignment targets");
  await expect(dialog.locator('[data-feature-readiness="identity-resolution"]')).toContainText("Usable");
  await expect(dialog.locator('[data-feature-readiness="effective-access"]')).toContainText("Effective access");
  await expect(dialog.locator('[data-feature-readiness="effective-access"]')).toContainText("Usable");
  await expect(dialog.locator('[data-feature-readiness="device-scopes"]')).toContainText("Device scopes");
  await expect(dialog.locator('[data-feature-readiness="device-scopes"]')).toContainText("Limited");
  await expect(dialog.locator('[data-capability-preflight-row="device-scope-evidence"]')).toContainText("Limited");
  await expect(dialog.getByLabel("Create new local project from this file")).toBeChecked();

  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await saveDraft(page);

  const exported = await exportProject(page);
  expect(exported.project.roles).toHaveLength(4);
  expect(exported.project.roles.some(role => role.id === "role-tier1")).toBe(false);
  expect(exported.project.roles.flatMap(role => role.unknownResourceActions || [])).toEqual([]);
  expect(exported.project.roles.flatMap(role => role.rawResourceActions || [])).toEqual(collectiveActionStrings.flat());
  expect(exported.project.principals.map(principal => principal.id)).toEqual(expect.arrayContaining(principalIds));
  expect(exported.project.principals.find(principal => principal.id === principalIds[8]).upn).toBe("mara.hoffmann@nordlicht.example");
  expect(new Set(exported.project.roles.flatMap(role => role.assignments.flatMap(assignment => assignment.principalIds)))).toEqual(new Set(principalIds));
  expect(exported.project.roles[0].permissions).toMatchObject({
    "sec.data.basic": "read",
    "sec.alerts": "manage",
    "auth.authorization": "read",
    "auth.core": "read",
    "auth.system": "read"
  });
  const aggregateMapping = exported.project.roles[1].resourceActionMappings.find(item => item.action === "microsoft.xdr/secops/*/read");
  expect(aggregateMapping.grants).toHaveLength(5);
  expect(exported.project.sync.featureReadiness.capabilities.find(item => item.id === "permission-matrix").status).toBe("ready");
  expect(exported.project.sync.featureReadiness.capabilities.find(item => item.id === "effective-access").status).toBe("ready");
  expect(exported.project.sync.capabilityPreflight.safeToAnalyze).toBe(true);
  expect(exported.project.sync.capabilityPreflight.profile.cloud).toBe("usgov");
  expect(exported.project.sync.capabilityPreflight.profile.cloudLabel).toBe("Microsoft US Government L4");
  expect(exported.project.sync.capabilityPreflight.profile.maturity).toBe("experimental");
  expect(exported.project.sync.capabilityPreflight.profile.supportMatrixVersion).toBe("1.0.0");
  expect(exported.project.sync.capabilityPreflight.profile.definitionPackVersion).toBe("3.0.0");

  await page.locator('[data-view="matrix"]').click();
  await page.locator(`[data-edit-role="${exported.project.roles[1].id}"]`).first().click();
  await expect(dialog).toContainText("Show Microsoft actions and catalog derivation");
  await dialog.getByText(/Show Microsoft actions and catalog derivation/).click();
  await expect(dialog).toContainText("microsoft.xdr/secops/*/read");
  await expect(dialog).toContainText("Email & collaboration metadata (Read)");
  await expect(dialog).toContainText("Catalog version 3.0.0");
});

test("keeps a full Entra catalog out of active analysis and retains an orphan assignment", async ({ page }) => {
  const snapshot = await noisyEntraCatalogSnapshot();
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles({
    name:"noisy-entra-catalog-snapshot.json",
    mimeType:"application/json",
    buffer:Buffer.from(JSON.stringify(snapshot), "utf8")
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name:"Prepare data import" })).toBeVisible();
  await expect(dialog).toContainText("Unresolved Entra role: eb1d8c34-acf5-460d-8424-c11fa1fbb85");
  await expect(dialog.getByLabel("Handling")).toHaveValue("placeholder");
  await dialog.getByRole("button", { name:"Apply corrections and continue" }).click();
  await expect(dialog.getByRole("heading", { name:"Review data import" })).toBeVisible();
  await expect(dialog).toContainText("150 unassigned Entra role definitions");
  await expect(dialog).toContainText("missing role definition eb1d8c34-acf5-460d-8424-c11fa1fbb85");
  await expect(dialog).not.toContainText("membership-evidence-empty");

  await dialog.getByRole("button", { name:"Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout:20_000 });
  await saveDraft(page);

  const exported = await exportProject(page);
  expect(exported.project.importedEntraRoles).toHaveLength(3);
  const securityReader = exported.project.importedEntraRoles.find(role => role.templateId === "5d6b6bb7-de71-4623-b4af-96380a352509");
  expect(securityReader.externalId).toBe("aaaaaaaa-0000-4000-8000-000000000001");
  expect(securityReader.assignments).toHaveLength(1);
  expect(exported.project.importedEntraRoles.find(role => role.unresolvedDefinition)?.missingRoleDefinitionId).toBe("eb1d8c34-acf5-460d-8424-c11fa1fbb85");
  expect(exported.project.sync.issues.some(issue => issue.code === "membership-evidence-empty")).toBe(false);

  await page.locator('[data-view="graph"]').click();
  const rolePickerLabel = await page.locator("#graphRolePicker > summary").getAttribute("aria-label");
  const roleCount = Number(rolePickerLabel?.match(/of (\d+) roles/)?.[1]);
  expect(roleCount).toBeLessThan(40);
  await page.getByRole("button", { name:"Migration plan", exact:true }).first().click();
  await expect(dialog.getByText("Sources / explicitly mapped").locator("xpath=ancestor::*[contains(@class,'detail-row')][1]")).toContainText("3 / 0");
});
