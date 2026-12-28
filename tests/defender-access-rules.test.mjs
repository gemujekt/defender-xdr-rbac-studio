import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  ENTRA_ROLES_FOR_ATTACK_SIMULATION,
  ENTRA_ROLES_WITH_MAPPING,
  ENTRA_ROLES_WITH_UNMAPPED_EFFECT,
  ENTRA_ROLES_WITHOUT_DEFENDER_EFFECT,
  entraRoleEffect,
  hasCloudAppsAccess,
  includedPermissions,
  includedRolePermissions,
  PERMISSION_INCLUSIONS,
  reachesEveryDevice
} from "../src/domain/defender-access-rules.mjs";

const template = readFileSync("src/presentation/index.template.html", "utf8");
const section = (from, to) => template.slice(template.indexOf(from), template.indexOf(to, template.indexOf(from)));

// 1. Included permissions, as documented by Microsoft.
{
  const list = permissions => includedPermissions(permissions).map(item => [item.permissionId, item.level, item.impliedBy.permissionId, item.dataSources]);
  assert.deepEqual(list({ "sec.actions.hard": "manage" }), [["sec.actions.soft", "manage", "sec.actions.hard", null], ["sec.actions.query", "manage", "sec.actions.hard", null]]);
  assert.deepEqual(list({ "sec.actions.soft": "manage" }), [["sec.actions.query", "manage", "sec.actions.soft", null]]);
  assert.deepEqual(list({ "sec.approve.hard": "manage" }), [["sec.approve.soft", "manage", "sec.approve.hard", null]]);
  assert.deepEqual(list({ "sec.approve.soft": "manage", "sec.actions.query": "manage" }), [], "the weaker permissions include nothing");
  for (const level of ["read", "manage", "read-manage"]) assert.deepEqual(list({ "auth.authorization": level }), [["sec.data.basic", "read", "auth.authorization", ["sentinel"]]], `Authorization (${level})`);
  assert.deepEqual(list({ "auth.authorization": "manage", "sec.data.basic": "read" }), [], "a permission that the role names itself is not repeated");
  assert.deepEqual(list({ "sec.actions.hard": "owner" }), [], "an unknown level includes nothing");
  assert.deepEqual(includedPermissions(undefined), []);
  const permissions = Object.freeze({ "sec.actions.hard": "manage" });
  includedPermissions(permissions);
  assert.deepEqual(permissions, { "sec.actions.hard": "manage" }, "the stored role never changes");
  const catalog = section("const permissionCatalog = [", "const dataSources = [");
  for (const rule of PERMISSION_INCLUSIONS) for (const id of [rule.permissionId, rule.includes]) assert.ok(catalog.includes(`id:"${id}"`), `${id} is a permission of the catalog`);
}

// The same for a whole role, as exports and the graph need it.
{
  const catalog = { permissionSources: id => id === "sec.actions.query" ? null : ["endpoint", "sentinel"], entraMapping: role => role.templateId ? {} : null };
  const role = Object.freeze({ id: "r", source: "unified", permissions: Object.freeze({ "sec.actions.hard": "manage", "auth.authorization": "read" }) });
  assert.deepEqual(includedRolePermissions(role), [
    { id: "sec.actions.query", level: "manage", impliedBy: { permissionId: "sec.actions.hard", level: "manage" }, dataSources: null },
    { id: "sec.actions.soft", level: "manage", impliedBy: { permissionId: "sec.actions.hard", level: "manage" }, dataSources: null },
    { id: "sec.data.basic", level: "read", impliedBy: { permissionId: "auth.authorization", level: "read" }, dataSources: ["sentinel"] }
  ]);
  assert.deepEqual(includedRolePermissions(role, catalog).map(item => item.id), ["sec.actions.soft", "sec.data.basic"], "a permission outside the catalog is not invented");
  assert.deepEqual([{ ...role, source: "entra" }, { ...role, source: undefined, templateId: "x" }].map(item => includedRolePermissions(item, catalog)), [[], []], "the mapping of an Entra role already lists everything");
  assert.deepEqual([includedRolePermissions({}), includedRolePermissions(null)], [[], []]);
}

// 2. Every Entra role of the catalog belongs to exactly one group, and the mapping agrees.
{
  const groups = [ENTRA_ROLES_WITH_MAPPING, ENTRA_ROLES_WITH_UNMAPPED_EFFECT, ENTRA_ROLES_FOR_ATTACK_SIMULATION, ENTRA_ROLES_WITHOUT_DEFENDER_EFFECT];
  const ids = groups.flatMap(Object.keys);
  assert.equal(new Set(ids).size, ids.length, "no role is in two groups");
  assert.ok(ids.every(id => /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(id)));
  const catalog = [...section("const entraRoleCatalog = [", "const grantLevels =").matchAll(/id:"(entra-[^"]+)", displayName:"([^"]+)", templateId:"([^"]+)".*?permissions:\{([^}]*)\}/gu)];
  assert.ok(catalog.length >= 20);
  for (const [, id, name, templateId, permissions] of catalog) {
    const status = entraRoleEffect({ templateId }).status;
    assert.equal(status === "mapped", permissions.trim().length > 0, `${name}: mapped only if the catalog lists permissions`);
    assert.notEqual(status, "unlisted", `${name} is assessed`);
    assert.ok(id);
  }
}

// 3. What the application knows about an Entra role.
{
  const status = role => entraRoleEffect(role).status;
  assert.equal(status({ templateId: "B0F54661-2D74-4C50-AFA3-1EC803F12EFE" }), "none", "Billing Administrator, whatever the spelling of the ID");
  assert.equal(status({ templateId: "88d8e3e3-8f55-4a1e-953a-9b9898b8876b" }), "none", "Directory Readers");
  assert.deepEqual(entraRoleEffect({ templateId: "c430b396-e693-46cc-96f3-db01bf8bb62a" }), { status: "none", dataSources: [], area: "attack-simulation" });
  assert.deepEqual(entraRoleEffect({ externalId: "892c5842-a9a6-463a-8041-72aa08ca3cf6" }), { status: "unmapped", dataSources: ["cloudApps", "identity"] }, "Cloud App Security Administrator");
  assert.equal(status({ templateId: "own", raw: { isBuiltIn: false } }), "custom");
  assert.equal(status({ templateId: "own", category: "Custom role from Microsoft Graph" }), "custom");
  assert.equal(status({ templateId: "ffffffff-0000-4000-8000-000000000001", raw: { isBuiltIn: true } }), "unlisted");
  assert.equal(status({ templateId: "a92aed5d-d78a-4d16-b381-09adb37eb3b0", raw: { isBuiltIn: true } }), "unlisted", "Microsoft does not document On Premises Directory Sync Account");
  assert.equal(status({ templateId: "ffffffff-0000-4000-8000-000000000001", category: "Built-in role from Microsoft Graph" }), "unlisted");
  assert.equal(status({ displayName: "Security Administrator" }), "unmapped", "a name alone proves nothing");
  assert.equal(status({ unresolvedDefinition: true, templateId: null }), "unresolved");
}

// 4. Only the two administrators reach every device.
{
  const reaching = Object.entries(ENTRA_ROLES_WITH_MAPPING).filter(([templateId]) => reachesEveryDevice({ templateId })).map(([, name]) => name);
  assert.deepEqual(reaching.sort(), ["Global Administrator", "Security Administrator"]);
  assert.equal(reachesEveryDevice({ displayName: "Security Administrator" }), false);
}

// 5. Mapped roles with built-in access in Defender for Cloud Apps (Learn, manage-admins).
{
  const names = Object.entries(ENTRA_ROLES_WITH_MAPPING).filter(([templateId]) => hasCloudAppsAccess({ templateId })).map(([, name]) => name);
  assert.deepEqual(names.sort(), ["Compliance Administrator", "Compliance Data Administrator", "Global Administrator", "Global Reader", "Security Administrator", "Security Operator", "Security Reader"]);
  assert.equal(hasCloudAppsAccess({ templateId: "58f930cc-fcf4-4152-852c-1d7dbf502139" }), false, "Learn does not list the SOC Identity Responder there");
  assert.equal(hasCloudAppsAccess({ displayName: "Security Operator" }), false, "a name alone proves nothing");
}

console.log("defender access rules ok");
