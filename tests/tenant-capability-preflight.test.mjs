import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import {
  TENANT_SUPPORT_MATRIX,
  assessTenantCapabilityPreflight
} from "../src/domain/tenant-capability-preflight.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const fixture = JSON.parse(readFileSync(join(repoRoot, "fixtures/tenant-snapshots/valid/complete-canonical.json"), "utf8"));
const snapshot = withRecomputedTenantSnapshotContentHash(fixture);
const assessment = await assessImportDocument(snapshot, {
  maxAgeMs: 365 * 24 * 60 * 60 * 1000,
  externallyTrusted: false,
  allowDeletionAuthority: false
});

const report = assessTenantCapabilityPreflight({ snapshot, assessment });
assert.equal(report.overall, "limited");
assert.equal(report.safeToAnalyze, true);
assert.equal(report.safeForAuthoritativeBaseline, false, "unchecked files must never become authoritative baselines");
assert.equal(report.capabilities.find(item => item.id === "source-coverage").status, "ready");
assert.equal(report.capabilities.find(item => item.id === "action-compatibility").status, "ready");
assert.equal(report.capabilities.find(item => item.id === "group-membership-evidence").status, "limited");
assert.deepEqual(report.unknownActions, []);
assert.equal(report.profile.supportMatrixVersion, TENANT_SUPPORT_MATRIX.version);

const noAssessment = assessTenantCapabilityPreflight({ snapshot });
assert.equal(noAssessment.capabilities.find(item => item.id === "import-trust").status, "limited");
assert.equal(noAssessment.safeToAnalyze, false, "missing trust proof must fail closed");

const unknownConnector = assessTenantCapabilityPreflight({ snapshot, assessment, connector: "custom-script" });
assert.equal(unknownConnector.capabilities.find(item => item.id === "connector-contract").status, "blocked");
assert.equal(unknownConnector.overall, "blocked");
assert.equal(unknownConnector.safeToAnalyze, false);

const inheritedProfileName = assessTenantCapabilityPreflight({ snapshot, assessment, cloud: "__proto__", connector: "constructor" });
assert.equal(inheritedProfileName.capabilities.find(item => item.id === "cloud-environment").status, "blocked");
assert.equal(inheritedProfileName.capabilities.find(item => item.id === "connector-contract").status, "blocked");
assert.equal(inheritedProfileName.safeToAnalyze, false, "Object prototype keys must fail closed as unknown profiles");

const previewConnector = assessTenantCapabilityPreflight({ snapshot, assessment, connector: "connected-node" });
assert.equal(previewConnector.capabilities.find(item => item.id === "connector-contract").status, "limited");
assert.equal(previewConnector.safeToAnalyze, true);
assert.equal(previewConnector.safeForAuthoritativeBaseline, false);

const unknownActionSnapshot = structuredClone(snapshot);
unknownActionSnapshot.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.push("microsoft.xdr/future/provider/action/read");
const unknownActionReport = assessTenantCapabilityPreflight({ snapshot: unknownActionSnapshot, assessment });
assert.deepEqual(unknownActionReport.unknownActions, ["microsoft.xdr/future/provider/action/read"]);
assert.equal(unknownActionReport.capabilities.find(item => item.id === "action-compatibility").status, "limited");

// A portal export that covers only some of the device groups does not document all of them.
{
  const partlyDocumented = structuredClone(snapshot);
  const [machineRecord] = partlyDocumented.data.deviceGroupObservations;
  const portalSource = { ...partlyDocumented.sources[0], id: "portal", kind: "portal-evidence", apiVersion: null, endpoint: null, collections: ["deviceGroupObservations"] };
  partlyDocumented.sources.push(portalSource);
  const deviceScopes = () => {
    const item = assessTenantCapabilityPreflight({ snapshot: partlyDocumented, assessment }).capabilities.find(entry => entry.id === "device-scope-evidence");
    return [item.status, item.detail];
  };
  partlyDocumented.data.deviceGroupObservations = [
    { ...machineRecord, sourceKind: "mde-machines", sourceId: "7", payload: { id: "7", rbacGroupId: 7, rbacGroupName: "Servers" } },
    { ...machineRecord, sourceKind: "portal-evidence", sourceId: "7", payload: { id: "7", name: "Servers", rank: "1" } }
  ];
  partlyDocumented.data.devices = [];
  assert.deepEqual(deviceScopes(), ["ready", "Device scope values are documented by a complete portal source."]);
  partlyDocumented.data.deviceGroupObservations.push({ ...machineRecord, sourceKind: "mde-machines", sourceId: "8", payload: { id: "8", rbacGroupId: 8, rbacGroupName: "Lab" } });
  assert.deepEqual(deviceScopes(), ["limited", "The portal source does not contain 1 of 2 device scopes. Their rules, rank, remediation level, and access list are not documented."]);
}

const missingCore = structuredClone(snapshot);
missingCore.sources = missingCore.sources.filter(source => !source.collections.includes("principals"));
const missingCoreReport = assessTenantCapabilityPreflight({ snapshot: missingCore, assessment });
assert.equal(missingCoreReport.capabilities.find(item => item.id === "source-coverage").status, "blocked");
assert.equal(missingCoreReport.safeToAnalyze, false);

const failedTrust = assessTenantCapabilityPreflight({
  snapshot,
  assessment: { ...assessment, trust: { ...assessment.trust, semantics: { status: "fail" } } }
});
assert.equal(failedTrust.capabilities.find(item => item.id === "import-trust").status, "blocked");
assert.equal(failedTrust.safeToAnalyze, false);
assert.equal(failedTrust.capabilities.find(item => item.id === "import-trust").detail, "Failed checks: Semantics.");

// The connected Node collector is hard-wired to the global endpoints, and
// custom app scopes (a required core collection) do not exist in national
// clouds. That combination must block instead of merely looking experimental.
for (const cloud of ["usgov", "dod", "china"]) {
  const national = assessTenantCapabilityPreflight({ snapshot, assessment, cloud, connector: "connected-node" });
  const connectorCheck = national.capabilities.find(item => item.id === "connector-contract");
  assert.equal(connectorCheck.status, "blocked", `${cloud} + connected-node must block`);
  assert.deepEqual(connectorCheck.evidence.supportedClouds, ["global"]);
  assert.equal(connectorCheck.evidence.cloudSupported, false);
  assert.match(connectorCheck.detail, /supports only the Microsoft global cloud/u);
  assert.equal(national.overall, "blocked");
  assert.equal(national.safeToAnalyze, false, `${cloud} + connected-node must fail closed`);
  assert.equal(national.safeForAuthoritativeBaseline, false);
  const blockedRecommendation = national.recommendations.find(item => item.code === "connector.cloud-unsupported");
  assert.equal(blockedRecommendation?.severity, "error");
  assert.match(blockedRecommendation.detail, /customAppScopes/u);
  assert.equal(national.recommendations.some(item => item.code === "connector.preview"), false, "a blocked connector needs no preview hint");
}
{
  const globalNode = assessTenantCapabilityPreflight({ snapshot, assessment, cloud: "global", connector: "connected-node" });
  const connectorCheck = globalNode.capabilities.find(item => item.id === "connector-contract");
  assert.equal(connectorCheck.status, "limited", "the global cloud keeps the preview connector usable");
  assert.equal(connectorCheck.evidence.cloudSupported, true);
  assert.equal(globalNode.safeToAnalyze, true);
  const nationalFile = assessTenantCapabilityPreflight({ snapshot, assessment, cloud: "china", connector: "file-snapshot" });
  assert.equal(nationalFile.capabilities.find(item => item.id === "connector-contract").status, "ready", "file snapshots stay independent of the cloud");
  assert.equal(nationalFile.capabilities.find(item => item.id === "connector-contract").evidence.supportedClouds, undefined);
  assert.equal(nationalFile.safeToAnalyze, true);
}

// Visible texts use correct singular and plural forms.
{
  const textOf = (result, id) => result.capabilities.find(item => item.id === id).detail;
  assert.equal(textOf(report, "role-inventory"), "1 role and 1 assignment were observed.");
  assert.equal(textOf(report, "cloud-environment"), "Microsoft Global Cloud: supported.");
  assert.equal(textOf(report, "group-membership-evidence"), "Complete membership evidence is missing for 2 assigned groups.");
  assert.equal(textOf(report, "device-scope-evidence"), "Rules, rank, remediation level, and access list still require portal or CSV evidence.");
  assert.equal(textOf(unknownActionReport, "action-compatibility"), "1 technical action of the Defender roles is unknown in the reviewed action catalog.");

  const twoUnknown = structuredClone(unknownActionSnapshot);
  twoUnknown.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.push("microsoft.xdr/future/provider/other/read");
  assert.equal(textOf(assessTenantCapabilityPreflight({ snapshot: twoUnknown, assessment }), "action-compatibility"), "2 technical actions of the Defender roles are unknown in the reviewed action catalog.");

  // The Entra role catalog is no part of the Defender action catalog, and one
  // active assignment is counted once although Graph lists it twice.
  const withEntra = structuredClone(snapshot), wrap = payload => ({ sourceId: payload.id, payload });
  withEntra.data.entraRoleDefinitions = ["r1", "r2"].map(id => wrap({ id, rolePermissions: [{ allowedResourceActions: [`microsoft.directory/${id}/read`] }] }));
  const active = { id: "active-1", principalId: "p1", roleDefinitionId: "r1" };
  withEntra.data.entraRoleAssignments = [wrap(active)];
  withEntra.data.pimActiveInstances = [wrap({ ...active, assignmentType: "Assigned", roleAssignmentOriginId: "active-1" })];
  const entraReport = assessTenantCapabilityPreflight({ snapshot: withEntra, assessment });
  assert.deepEqual(entraReport.unknownActions, []);
  assert.equal(entraReport.capabilities.find(item => item.id === "action-compatibility").status, "ready");
  assert.equal(textOf(entraReport, "role-inventory"), "1 Defender role, 2 Entra role definitions and 2 assignments were observed.");

  const oneGroup = structuredClone(snapshot);
  const assignedGroups = report.capabilities.find(item => item.id === "group-membership-evidence").evidence.assignedGroupCount;
  assert.equal(assignedGroups, 2);
  const firstGroup = oneGroup.data.principals.find(entity => `${entity.payload?.type || ""} ${entity.payload?.["@odata.type"] || ""}`.toLowerCase().includes("group"));
  firstGroup.payload.type = "user";
  if (firstGroup.payload["@odata.type"]) firstGroup.payload["@odata.type"] = "#microsoft.graph.user";
  assert.equal(textOf(assessTenantCapabilityPreflight({ snapshot: oneGroup, assessment }), "group-membership-evidence"), "Complete membership evidence is missing for 1 assigned group.");

  const visibleTexts = [report, unknownActionReport, failedTrust, missingCoreReport, unknownConnector,
    assessTenantCapabilityPreflight({ snapshot, assessment, cloud: "usgov", connector: "connected-node" })]
    .flatMap(result => [
      ...result.capabilities.flatMap(item => [item.label, item.detail]),
      ...result.recommendations.flatMap(item => [item.title, item.detail])
    ]);
  for (const text of visibleTexts) {
    assert.doesNotMatch(text, /\((?:s|es)\)/u, `plural placeholder in visible text: ${text}`);
  }
}

const workDirectory = mkdtempSync(join(tmpdir(), "tenant-preflight-"));
const inputPath = join(workDirectory, "snapshot.json");
const outputPath = join(workDirectory, "preflight.json");
writeFileSync(inputPath, `${JSON.stringify(snapshot, null, 2)}\n`);
const cli = join(repoRoot, "scripts/check-tenant-capabilities.mjs");

const human = spawnSync(process.execPath, [cli, "--input", inputPath], { encoding: "utf8" });
assert.equal(human.status, 0, human.stderr);
assert.match(human.stdout, /Analysis: approved/u);
assert.match(human.stdout, /Group memberships/u);

const json = spawnSync(process.execPath, [cli, "--input", inputPath, "--json"], { encoding: "utf8" });
assert.equal(json.status, 0, json.stderr);
assert.equal(JSON.parse(json.stdout).profile.definitionPackVersion, report.profile.definitionPackVersion);

const output = spawnSync(process.execPath, [cli, "--input", inputPath, "--output", outputPath], { encoding: "utf8" });
assert.equal(output.status, 0, output.stderr);
assert.equal(JSON.parse(readFileSync(outputPath, "utf8")).safeToAnalyze, true);
assert.equal(statSync(outputPath).mode & 0o777, 0o600);

const corrupt = structuredClone(snapshot);
corrupt.contentHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const corruptPath = join(workDirectory, "corrupt.json");
writeFileSync(corruptPath, JSON.stringify(corrupt));
const blocked = spawnSync(process.execPath, [cli, "--input", corruptPath], { encoding: "utf8" });
assert.equal(blocked.status, 1);
assert.match(blocked.stdout, /Analysis: blocked/u);

const unsupported = spawnSync(process.execPath, [cli, "--input", inputPath, "--cloud", "private"], { encoding: "utf8" });
assert.equal(unsupported.status, 2);

console.log("tenant capability preflight tests ok");
