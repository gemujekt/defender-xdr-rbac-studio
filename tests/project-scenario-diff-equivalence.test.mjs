import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

// Output equivalence of buildScenarioDiff.
// The expected digests were produced by the original quadratic implementation
// on the deterministic inputs below. Any change here means the
// visible diff, risk factors or affected sets changed and must be deliberate.
// The digests were re-derived after the user-facing messages were translated to
// English; the structural output was verified to be identical apart from
// the message texts.
// Regenerate with:
//   SCENARIO_DIFF_MODULE=<path to module> node tests/project-scenario-diff-equivalence.test.mjs --print
const modulePath = process.env.SCENARIO_DIFF_MODULE
  ? pathToFileURL(resolve(process.env.SCENARIO_DIFF_MODULE)).href
  : new URL("../src/domain/project-scenario-diff.mjs", import.meta.url).href;
const { buildScenarioDiff } = await import(modulePath);
const printOnly = process.argv.includes("--print");

let seed = 20260927;
const random = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32);
const pickAny = list => list[Math.floor(random() * list.length)];
const pickObject = list => {
  const objects = list.filter(item => item && typeof item === "object" && !Array.isArray(item));
  return objects.length ? pickAny(objects) : null;
};
const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");

const PERMISSION_KEYS = ["sec.alerts", "sec.data.basic", "sec.data.advanced", "auth.core", "config.security", "sec.response"];
const LEVELS = ["read", "manage", "read-manage", "none"];
const DATA_SOURCES = ["mde", "mdi", "mdo", "mda", "mdc"];

function baseProject(size) {
  const principals = Array.from({ length: size.principals }, (_, index) => ({
    id: `principal-${String(index).padStart(5, "0")}`,
    type: index % 3 === 0 ? "user" : "group",
    displayName: `Principal ${index}`
  }));
  const deviceGroups = Array.from({ length: size.deviceGroups }, (_, index) => ({
    id: `dg-${index}`,
    name: `Device group ${index}`,
    rank: index + 1,
    isDefault: index === 0,
    rules: index % 2 ? [{ property: "tag", operator: "contains", values: [`tag-${index}`] }] : [],
    accessGroupIds: principals.length ? [pickAny(principals).id] : []
  }));
  const role = (prefix, index) => ({
    id: `${prefix}-${index}`,
    name: `${prefix} ${index}`,
    permissions: Object.fromEntries(PERMISSION_KEYS.filter(() => random() < 0.5).map(key => [key, pickAny(LEVELS)])),
    assignments: Array.from({ length: 1 + Math.floor(random() * 3) }, (_, assignmentIndex) => ({
      id: `${prefix}-${index}-assignment-${assignmentIndex}`,
      name: `Assignment ${index}.${assignmentIndex}`,
      principalIds: principals.length ? [pickAny(principals).id, pickAny(principals).id] : [],
      dataSources: [pickAny(DATA_SOURCES)],
      deviceScopes: deviceGroups.length && random() < 0.6 ? [pickAny(deviceGroups).id] : [],
      includeFutureSources: random() < 0.3
    }))
  });
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: "Equivalence" },
    principals,
    roles: Array.from({ length: size.roles }, (_, index) => role("role", index)),
    deviceGroups,
    importedEntraRoles: Array.from({ length: size.entraRoles }, (_, index) => role("entra", index))
  };
}

function mutate(project, intensity) {
  const next = structuredClone(project);
  const roles = [...next.roles, ...next.importedEntraRoles];
  const principalIds = next.principals.map(item => item?.id).filter(Boolean);
  for (let step = 0; step < intensity; step += 1) {
    const r = random();
    if (r < 0.1 && next.principals.length) {
      next.principals.splice(Math.floor(random() * next.principals.length), 1);
    } else if (r < 0.2) {
      next.principals.push({ id: `new-principal-${step}-${Math.floor(random() * 1e6)}`, type: pickAny(["user", "group"]), displayName: `Neu ${step}` });
    } else if (r < 0.3 && next.principals.length) {
      const principal = pickObject(next.principals);
      if (!principal) continue;
      principal.displayName = `${principal.displayName || ""}*`;
      if (random() < 0.3) principal.type = principal.type === "group" ? "user" : "group";
      if (random() < 0.2) principal.customField = step;
    } else if (r < 0.45 && roles.length) {
      const role = pickObject(roles);
      role.permissions = role.permissions || {};
      role.permissions[pickAny(PERMISSION_KEYS)] = pickAny(LEVELS);
      if (random() < 0.2) role.unknownResourceActions = [...(role.unknownResourceActions || []), `microsoft.xdr/x/${step}/read`];
    } else if (r < 0.65 && roles.length) {
      const role = pickObject(roles);
      role.assignments = Array.isArray(role.assignments) ? role.assignments : [];
      const assignment = pickObject(role.assignments);
      if (!assignment || random() < 0.4) {
        role.assignments.push({
          id: `new-assignment-${step}-${Math.floor(random() * 1e6)}`,
          name: `New assignment ${step}`,
          principalIds: principalIds.length ? [pickAny(principalIds), pickAny(principalIds)] : [],
          dataSources: [pickAny(DATA_SOURCES)],
          deviceScopes: random() < 0.5 ? [`dg-${Math.floor(random() * 50)}`] : [],
          includeFutureSources: random() < 0.3
        });
      } else {
        const operation = random();
        if (operation < 0.3) assignment.principalIds = [...(assignment.principalIds || []), pickAny(principalIds.length ? principalIds : ["ghost-principal"])];
        else if (operation < 0.5) assignment.deviceScopes = (assignment.deviceScopes || []).slice(1);
        else if (operation < 0.65) assignment.includeFutureSources = !assignment.includeFutureSources;
        else if (operation < 0.8) assignment.scopeRefs = [{ kind: "device-group", id: `dg-${step}` }, { label: `scope ${step}` }];
        else role.assignments.splice(role.assignments.indexOf(assignment), 1);
      }
    } else if (r < 0.8 && next.deviceGroups.length) {
      const group = pickObject(next.deviceGroups);
      const operation = random();
      if (operation < 0.3) group.accessGroupIds = [...(group.accessGroupIds || []), pickAny(principalIds.length ? principalIds : ["ghost-group"])];
      else if (operation < 0.5) group.rank = (group.rank ?? 0) + 1;
      else if (operation < 0.6) group.isDefault = !group.isDefault;
      else if (operation < 0.75) next.deviceGroups.splice(next.deviceGroups.indexOf(group), 1);
      else next.deviceGroups.push({ id: `dg-new-${step}`, name: `Neu ${step}`, rules: [], accessGroupIds: [] });
    } else if (r < 0.87) {
      next.roles.push({ id: `role-new-${step}`, name: `New role ${step}`, permissions: random() < 0.5 ? { "sec.alerts": "manage" } : {}, assignments: [] });
    } else if (r < 0.92 && next.roles.length) {
      next.roles.splice(Math.floor(random() * next.roles.length), 1);
    } else if (r < 0.95 && next.principals.length) {
      next.principals.push(structuredClone(pickObject(next.principals) ?? { id: "duplicate" }));
    } else {
      next.principals.push({ displayName: "without ID" }, "not an object");
    }
  }
  return next;
}

const cases = [];
for (const [label, size, intensities] of [
  ["small", { principals: 12, deviceGroups: 4, roles: 3, entraRoles: 1 }, [1, 3, 8, 20]],
  ["medium", { principals: 250, deviceGroups: 40, roles: 25, entraRoles: 6 }, [5, 40, 150]],
  ["large", { principals: 3000, deviceGroups: 400, roles: 120, entraRoles: 20 }, [60, 900]]
]) {
  const baseline = baseProject(size);
  for (const intensity of intensities) {
    const scenario = mutate(baseline, intensity);
    cases.push([`${label}/${intensity}`, baseline, scenario]);
    cases.push([`${label}/${intensity}/reverse`, scenario, baseline]);
  }
}
// The S7 benchmark shape: thousands of added principals share one risk
// factor, the exact case that was quadratic before.
{
  const scenario = baseProject({ principals: 5000, deviceGroups: 300, roles: 10, entraRoles: 2 });
  cases.push(["bulk-added-principals", { ...scenario, principals: [] }, scenario]);
}

const EXPECTED = {
  "small/1": "c258bc39858525c4b4fcbe0cff0f2cddafb8d98a6c22db088afec9c5f5925640",
  "small/1/reverse": "66ab7c23a13889d0b89183ef7d6032cae17e0942e77b3d9587a9e13cee3594c1",
  "small/3": "167a900a8b639f6cc14aac573c75164d7f718b3817def66ce09a4d3f8f6e82ee",
  "small/3/reverse": "5ea5a3bdc326f5972af697d0c33143e457be5053c9c209af43952b1bbad7b971",
  "small/8": "51ae3dd94c6f25d8d42d343ef939f55edd5e9f8b74149b4cf99c07e5e55f6cac",
  "small/8/reverse": "9e5bad5133bf1c561b93992b8643bbb9c3a9eeb9c362c85d31d1b0c316990b1a",
  "small/20": "21b079f99f7388dec4973b95dc11deb96247990604d018802850f6bbc768e687",
  "small/20/reverse": "a6f6fb2c22110e6588191f5733c2d93bee298c673f54a8c8d9fca7247cacc9ba",
  "medium/5": "15aa942777bfc99c4be0c6f89d48442819d3fa87837662f4cb625a85c2c966d5",
  "medium/5/reverse": "97b85d9069a2a8d223fc25b92999345e40c2e9c39f82c0295ec31fe86daecff3",
  "medium/40": "728bd9138ff0d7cfaa96165337a61032a2cd5018554008bfcddff7403b85aa9d",
  "medium/40/reverse": "13dc74a6db490ee78353084a1679623e467c2e58185abed05f92357088a8bcd5",
  "medium/150": "7dd48079e244b85c8127781a710fcf2182ff48e5fc449f2e4d1c79be19b89629",
  "medium/150/reverse": "df0591511d8efad3e504e9c4a14c7d579769a2c016c4fb7a72eb9668e59ce5dd",
  "large/60": "05094c67e913e1164a2830b5c04ece70f5a1a1468515ec9a09951dd851dcfc99",
  "large/60/reverse": "c379b2959ad0a6c030286f66270fb9ef98baaa522a9344631b78b9ddb1225b46",
  "large/900": "057172902996e2010520d39efc2bb537119d2f0d9a8ea456cde9689080f2781f",
  "large/900/reverse": "a4d535fe66501b1a71c86a435c1981baef4ef6ba886316651d272daa5070d743",
  "bulk-added-principals": "e485e6e7445486d86da39fa18729d5b7400de0298ced78aa37ceb5aa204aeae0"
};

const coverage = { changes: 0, multiResourceFactors: 0, affected: 0, actions: new Set(), groups: new Set() };
const actual = Object.fromEntries(cases.map(([label, baseline, scenario]) => {
  const diff = buildScenarioDiff({ baseline, scenario });
  coverage.changes += diff.summary.total;
  coverage.multiResourceFactors += diff.risk.factors.filter(factor => factor.resources.length > 1).length;
  coverage.affected += Object.values(diff.affected.counts).reduce((sum, count) => sum + count, 0);
  for (const change of diff.changes) {
    coverage.actions.add(change.action);
    coverage.groups.add(change.resourceGroup);
  }
  return [label, digest(diff)];
}));

if (printOnly) {
  console.log(JSON.stringify(actual, null, 2));
} else {
  // The inputs must exercise every code path whose complexity changed.
  assert.ok(coverage.changes > 5_000, `the cases must contain thousands of changes (${coverage.changes})`);
  assert.ok(coverage.multiResourceFactors > 20, `risk factors must aggregate several resources (${coverage.multiResourceFactors})`);
  assert.ok(coverage.affected > 1_000, `the affected traversal must reach many nodes (${coverage.affected})`);
  assert.deepEqual([...coverage.actions].sort(), ["add", "change", "remove"]);
  assert.ok(coverage.groups.size >= 4, `several resource groups must change (${[...coverage.groups]})`);
  assert.deepEqual(actual, EXPECTED, "buildScenarioDiff output must stay byte-identical to the reference implementation");
  console.log(`project scenario diff equivalence ok over ${cases.length} scenario pairs`);
}
