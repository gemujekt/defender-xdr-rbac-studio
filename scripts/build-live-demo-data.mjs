import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import { mapSnapshotDeviceGroups, mapSnapshotMembershipEvidence } from "../src/domain/tenant-snapshot-project-mapping.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const outputDirectory = join(projectRoot, "demo-data");
const capturedAt = "2026-07-20T09:30:00.000Z";
const publishedAt = "2026-07-20T09:31:00.000Z";
const tenantId = "10000000-0000-4000-8000-000000000001";

const checkMode = process.argv.includes("--check");
const driftedFiles = [];

const emitFile = (fileName, text) => {
  const filePath = join(outputDirectory, fileName);
  if (!checkMode) {
    writeFileSync(filePath, text, "utf8");
    return text;
  }
  let existing = null;
  try {
    existing = readFileSync(filePath, "utf8");
  } catch {
    existing = null;
  }
  if (existing !== text) driftedFiles.push(fileName);
  return text;
};

const writeJson = (fileName, value) => emitFile(fileName, `${JSON.stringify(value, null, 2)}\n`);

const sha256 = value => createHash("sha256").update(value).digest("hex");
const countCsvRecords = value => {
  let records = 0;
  let quoted = false;
  for (let index = 0; index < value.length; index += 1) {
    const character = value[index];
    if (character === '"' && quoted && value[index + 1] === '"') {
      index += 1;
      continue;
    }
    if (character === '"') quoted = !quoted;
    else if (character === "\n" && !quoted) records += 1;
  }
  return records;
};

const principals = [
  { id: "grp-soc-level1", externalId: "41000000-0000-4000-8000-000000000001", type: "group", displayName: "NW-SG-XDR-SOC-Level1", members: 18 },
  { id: "grp-soc-level2", externalId: "41000000-0000-4000-8000-000000000002", type: "group", displayName: "NW-SG-XDR-SOC-Level2", members: 9 },
  { id: "grp-threat-hunting", externalId: "41000000-0000-4000-8000-000000000003", type: "group", displayName: "NW-SG-XDR-Threat-Hunting", members: 6 },
  { id: "grp-vulnerability", externalId: "41000000-0000-4000-8000-000000000004", type: "group", displayName: "NW-SG-XDR-Vulnerability", members: 5 },
  { id: "grp-mail-security", externalId: "41000000-0000-4000-8000-000000000005", type: "group", displayName: "NW-SG-XDR-Mail-Security", members: 7 },
  { id: "grp-rbac-admin", externalId: "41000000-0000-4000-8000-000000000006", type: "group", displayName: "NW-SG-XDR-RBAC administration", members: 3 },
  { id: "grp-tier0-response", externalId: "41000000-0000-4000-8000-000000000007", type: "group", displayName: "NW-SG-XDR-Tier0-Response", members: 4 },
  { id: "grp-security-audit", externalId: "41000000-0000-4000-8000-000000000008", type: "group", displayName: "NW-SG-Security-Audit", members: 4 },
  { id: "usr-mara-hoffmann", externalId: "42000000-0000-4000-8000-000000000001", type: "user", displayName: "Mara Hoffmann", upn: "mara.hoffmann@nordlicht.example" },
  { id: "usr-jonas-weber", externalId: "42000000-0000-4000-8000-000000000002", type: "user", displayName: "Jonas Weber", upn: "jonas.weber@nordlicht.example" }
];

const assignment = ({ id, name, principalIds, dataSources, deviceScopes = [], identityScopes = [], cloudScopes = [], dataCollections = [], includeFutureSources = false, reviewRequired = false }) => ({
  id,
  name,
  principalIds,
  dataSources,
  includeFutureSources,
  dataCollections,
  deviceScopes,
  identityScopes,
  cloudScopes,
  scopeNotes: ["Synthetic demo scope; review before adopting into a tenant"],
  assignmentType: "direct",
  validFrom: null,
  validTo: null,
  reviewRequired
});

const roles = [
  {
    id: "role-soc-level1",
    externalId: "21000000-0000-4000-8000-000000000001",
    source: "unified",
    kind: "custom",
    name: "SOC Level 1 Analyst",
    description: "Triage and management of alerts without active remediation on devices or in email.",
    permissions: { "sec.data.basic": "read", "sec.alerts": "manage", "raw.email.metadata": "read", "posture.vulnerability": "read" },
    assignments: [assignment({ id: "assignment-soc-level1-de", name: "Level 1, Germany", principalIds: ["grp-soc-level1"], dataSources: ["endpoint", "vulnerability", "office", "identity"], deviceScopes: ["Arbeitsplätze Deutschland"] })],
    unknownResourceActions: [],
    createdAt: capturedAt,
    updatedAt: capturedAt
  },
  {
    id: "role-incident-responder",
    externalId: "21000000-0000-4000-8000-000000000002",
    source: "unified",
    kind: "custom",
    name: "Incident Responder",
    description: "Investigation and active response for endpoints, identities and XDR incidents.",
    permissions: { "sec.data.basic": "read", "sec.alerts": "manage", "sec.response": "manage", "sec.live.basic": "manage", "sec.file.collection": "manage", "posture.vulnerability": "read" },
    assignments: [assignment({ id: "assignment-response-production", name: "Response, production", principalIds: ["grp-soc-level2", "grp-tier0-response"], dataSources: ["endpoint", "vulnerability", "identity", "cloud"], deviceScopes: ["Produktionsserver", "Tier 0 Systeme"], identityScopes: ["ad.nordlicht.example/Operations"], cloudScopes: ["/subscriptions/nordlicht-production"] })],
    unknownResourceActions: [],
    createdAt: capturedAt,
    updatedAt: capturedAt
  },
  {
    id: "role-threat-hunter",
    externalId: "21000000-0000-4000-8000-000000000003",
    source: "unified",
    kind: "custom",
    name: "Threat Hunter",
    description: "Broad read access to security and raw data for advanced hunting.",
    permissions: { "sec.data.basic": "read", "raw.email.metadata": "read", "raw.email.alertContent": "read", "posture.vulnerability": "read", "posture.exposure": "read" },
    assignments: [assignment({ id: "assignment-hunting-global", name: "Global threat hunting", principalIds: ["grp-threat-hunting", "usr-mara-hoffmann"], dataSources: ["endpoint", "vulnerability", "office", "identity", "cloudApps", "cloud", "sentinel"], dataCollections: ["sentinel-de", "sentinel-eu"] })],
    unknownResourceActions: [],
    createdAt: capturedAt,
    updatedAt: capturedAt
  },
  {
    id: "role-live-response-pilot",
    externalId: "21000000-0000-4000-8000-000000000004",
    source: "unified",
    kind: "custom",
    name: "Advanced Live Response Pilot",
    description: "Targeted pilot profile that deliberately contains a permission combination that needs review.",
    permissions: { "sec.data.basic": "read", "sec.live.advanced": "manage" },
    assignments: [assignment({ id: "assignment-live-response-lab", name: "Live response, security lab", principalIds: ["usr-jonas-weber"], dataSources: ["endpoint"], deviceScopes: ["Security Labor"] })],
    unknownResourceActions: [],
    createdAt: capturedAt,
    updatedAt: capturedAt
  },
  {
    id: "role-vulnerability-manager",
    externalId: "21000000-0000-4000-8000-000000000005",
    source: "unified",
    kind: "custom",
    name: "Vulnerability Manager",
    description: "Vulnerability management with exceptions, remediation and security baselines.",
    permissions: { "sec.data.basic": "read", "posture.vulnerability": "read", "posture.exception": "manage", "posture.remediation": "manage", "posture.application": "manage", "posture.baseline": "manage", "posture.exposure": "read" },
    assignments: [assignment({ id: "assignment-vulnerability", name: "Vulnerability management", principalIds: ["grp-vulnerability"], dataSources: ["endpoint", "vulnerability", "exposure"], deviceScopes: ["Produktionsserver", "Arbeitsplätze Deutschland"] })],
    unknownResourceActions: [],
    createdAt: capturedAt,
    updatedAt: capturedAt
  },
  {
    id: "role-mail-incident-specialist",
    externalId: "21000000-0000-4000-8000-000000000006",
    source: "unified",
    kind: "custom",
    name: "Mail Incident Specialist",
    description: "Email investigation, quarantine and targeted response actions in Defender for Office 365.",
    permissions: { "sec.data.basic": "read", "sec.alerts": "manage", "sec.response": "manage", "sec.email.quarantine": "manage", "sec.email.advanced": "manage", "raw.email.metadata": "read", "raw.email.content": "read", "raw.email.alertContent": "read", "raw.email.quarantineContent": "read" },
    assignments: [assignment({ id: "assignment-mail-response", name: "Mail Response", principalIds: ["grp-mail-security"], dataSources: ["office"] })],
    unknownResourceActions: [],
    createdAt: capturedAt,
    updatedAt: capturedAt
  },
  {
    id: "role-rbac-administrator",
    externalId: "21000000-0000-4000-8000-000000000007",
    source: "unified",
    kind: "custom",
    name: "XDR RBAC Administrator",
    description: "Delegated maintenance of Unified RBAC roles without operational response permissions.",
    permissions: { "auth.authorization": "manage", "auth.core": "read", "auth.system": "read" },
    assignments: [assignment({ id: "assignment-rbac-administration", name: "RBAC administration", principalIds: ["grp-rbac-admin"], dataSources: ["endpoint", "vulnerability", "office", "identity", "cloudApps", "cloud", "exposure", "sentinel"], dataCollections: ["sentinel-de", "sentinel-eu"], includeFutureSources: true })],
    unknownResourceActions: [],
    createdAt: capturedAt,
    updatedAt: capturedAt
  }
];

const deviceGroups = [
  { id: "device-group-tier0", externalId: "51000000-0000-4000-8000-000000000001", name: "Tier 0 Systeme", description: "Domain controllers and privileged administration systems.", rank: 1, remediation: "Semi - approval required for all folders", rules: [{ property: "tag", operator: "equals", values: ["Tier0"] }, { property: "domain", operator: "endsWith", values: ["priv.nordlicht.example"] }], accessGroupIds: ["grp-tier0-response"], deviceCount: 34, locked: false, isDefault: false },
  { id: "device-group-production", externalId: "51000000-0000-4000-8000-000000000002", name: "Produktionsserver", description: "Production Windows and Linux servers.", rank: 2, remediation: "Semi - approval required for system folders", rules: [{ property: "tag", operator: "equals", values: ["Produktion"] }, { property: "osPlatform", operator: "in", values: ["WindowsServer", "Linux"] }], accessGroupIds: ["grp-soc-level2", "grp-tier0-response"], deviceCount: 412, locked: false, isDefault: false },
  { id: "device-group-workstations-de", externalId: "51000000-0000-4000-8000-000000000003", name: "Arbeitsplätze Deutschland", description: "Managed client devices at the German sites.", rank: 3, remediation: "Full remediation", rules: [{ property: "tag", operator: "startsWith", values: ["DE-"] }, { property: "osPlatform", operator: "in", values: ["Windows10", "Windows11", "macOS"] }], accessGroupIds: ["grp-soc-level1", "grp-soc-level2", "grp-threat-hunting"], deviceCount: 5378, locked: false, isDefault: false },
  { id: "device-group-security-lab", externalId: "51000000-0000-4000-8000-000000000004", name: "Security Labor", description: "Isolated analysis and evaluation systems.", rank: 4, remediation: "No automated response", rules: [{ property: "tag", operator: "equals", values: ["Security-Lab"] }], accessGroupIds: ["grp-threat-hunting", "grp-soc-level2"], deviceCount: 73, locked: false, isDefault: false },
  { id: "device-group-ungrouped", externalId: "51000000-0000-4000-8000-000000000005", name: "Nicht gruppierte Geräte", description: "Catch-all group for devices that match no higher-ranked rule.", rank: null, remediation: "Semi - approval required for all folders", rules: [], accessGroupIds: [], deviceCount: 196, locked: true, isDefault: true }
];

const projectEnvelope = {
  kind: "defender-rbac-project",
  envelopeVersion: 2,
  exportedAt: publishedAt,
  producer: { name: "Defender XDR Access Assurance Workbench Demo Data Builder", release: "0.3.0", schemaVersion: "1.1.0" },
  project: {
    schemaVersion: "1.1.0",
    meta: { tenantId, tenantName: "Nordlicht Werke, Live-Demo", contextKind: "file", mode: "review", catalogDate: "2026-12-05", createdAt: capturedAt, updatedAt: publishedAt },
    appearance: { appName: "RBAC Studio", subtitle: "Nordlicht Werke, synthetic live demo", colorPreset: "enterprise", defaultTheme: "light", lightAction: "#245846", lightInteraction: "#0f6cbd", darkAction: "#7bc8a3", darkInteraction: "#60a5fa", logoDataUrl: "", logoFileName: "" },
    settings: { activeView: "overview", theme: "light", selectedGraphRoleId: "role-incident-responder", selectedGraphRoleIds: ["role-incident-responder"], selectedGraphNodeId: null, effectiveAccessPrincipalId: "usr-mara-hoffmann", effectiveAccessQuery: "", effectiveAccessEffect: "all" },
    workloads: {
      endpoint: { active: true, status: "active" }, vulnerability: { active: true, status: "active" }, office: { active: true, status: "active" }, identity: { active: true, status: "active" }, cloudApps: { active: false, status: "preview" }, cloud: { active: true, status: "always" }, exposure: { active: true, status: "automatic" }, threatIntelligence: { active: false, status: "unknown" }, sentinel: { active: true, status: "active" }
    },
    catalogOverrides: { permissions: {}, dataSources: {} },
    principals,
    roles,
    deviceGroups,
    importedEntraRoles: [
      { id: "entra-security-reader-demo", externalId: "61000000-0000-4000-8000-000000000001", displayName: "Security Reader", templateId: "5d6b6bb7-de71-4623-b4af-96380a352509", category: "Security", effect: "Read-only portal access with documented workload-specific exceptions.", permissions: { "sec.data.basic": "read", "raw.email.metadata": "read", "posture.vulnerability": "read", "posture.exposure": "read", "auth.core": "read", "auth.system": "read" }, assignments: [{ id: "entra-assignment-security-reader", kind: "direct", name: "Security audit, direct", principalIds: ["grp-security-audit"], directoryScopeId: "/", appScopeId: null, startDateTime: null, endDateTime: null }], unknownResourceActions: [], imported: true },
      { id: "entra-security-admin-demo", externalId: "61000000-0000-4000-8000-000000000002", displayName: "Security Administrator", templateId: "194ae4cb-b126-40b2-bd5b-6091b380977d", category: "Privileged", effect: "Privileged security administration; eligible through PIM only in the demo.", permissions: { "sec.data.basic": "read", "sec.alerts": "manage", "sec.response": "manage", "auth.authorization": "manage", "auth.core": "manage", "auth.system": "manage" }, assignments: [{ id: "entra-assignment-security-admin-eligible", kind: "pim-eligible", name: "RBAC administration, PIM eligible", principalIds: ["grp-rbac-admin"], directoryScopeId: "/", appScopeId: null, startDateTime: capturedAt, endDateTime: null }], unknownResourceActions: [], imported: true }
    ],
    communityPolicyPacks: [],
    findingReviews: [],
    evidenceVerifications: [],
    sync: { mode: "file", status: "complete", lastUpdatedAt: publishedAt, sourceName: "Nordlicht Werke demo import", sourceSchemaVersion: "1.1.0", sourceRelease: "0.3.0", snapshotId: null, parentSnapshotId: null, issues: [{ severity: "info", code: "synthetic-demo-data", message: "This data state contains only fictitious demonstration data." }] },
    graphImports: { roleDefinitions: [], roleAssignments: [], importedAt: null, evidence: { transitiveMemberships: [{ memberId: "usr-mara-hoffmann", groupId: "grp-threat-hunting", relationship: "direct", provenance: { source: "Nordlicht demo directory", evidenceId: "demo-membership-mara-hunting" } }] } },
    audit: [{ id: "audit-demo-import-created", at: capturedAt, type: "demo", title: "Live demo data state created", detail: "Synthetic project with seven Unified RBAC roles, ten assignment targets and five device scopes." }]
  }
};

const roleDefinitionPayloads = [
  { id: "22000000-0000-4000-8000-000000000001", displayName: "Nordlicht Incident Responder", description: "Active incident response for approved production areas.", isBuiltIn: false, rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/secops/securitydata/securitydata-basic/read", "microsoft.xdr/secops/securitydata/alerts/manage", "microsoft.xdr/secops/securitydata/response/manage", "microsoft.xdr/secops/securitydata/liveresponse-basic/manage", "microsoft.xdr/secops/securitydata/filecollection/manage"] }] },
  { id: "22000000-0000-4000-8000-000000000002", displayName: "Nordlicht Threat Hunter", description: "Read-only hunting access with a deliberately unknown preview action.", isBuiltIn: false, rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/secops/securitydata/securitydata-basic/read", "microsoft.xdr/secops/rawdata/huntingschema/read", "microsoft.xdr/provider-preview/hunting/not-yet-mapped/read"] }] },
  { id: "22000000-0000-4000-8000-000000000003", displayName: "Nordlicht Vulnerability Manager", description: "Vulnerabilities, exceptions and remediation.", isBuiltIn: false, rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/securityposture/posturemanagement/read", "microsoft.xdr/securityposture/posturemanagement/exceptionhandling/manage", "microsoft.xdr/securityposture/posturemanagement/remediate/manage"] }] },
  { id: "22000000-0000-4000-8000-000000000004", displayName: "Nordlicht RBAC Administrator", description: "Delegated configuration and role management.", isBuiltIn: false, rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/configuration/security/read", "microsoft.xdr/configuration/security/manage"] }] }
];

const scopePayloads = deviceGroups.slice(0, 4).map((group, index) => ({
  id: `/DeviceGroup/52000000-0000-4000-8000-00000000000${index + 1}`,
  displayName: group.name,
  description: group.description,
  type: "DeviceGroup"
}));

const snapshotPrincipalPayloads = principals.map(principal => ({
  id: principal.externalId,
  displayName: principal.displayName,
  ...(principal.type === "user" ? { userPrincipalName: principal.upn, "@odata.type": "#microsoft.graph.user" } : { "@odata.type": "#microsoft.graph.group" })
}));

const principalExternalId = localId => principals.find(principal => principal.id === localId)?.externalId;
const scopeId = index => scopePayloads[index].id;
const assignmentPayloads = [
  { id: "32000000-0000-4000-8000-000000000001", displayName: "Response, production", roleDefinitionId: roleDefinitionPayloads[0].id, principalIds: [principalExternalId("grp-soc-level2"), principalExternalId("grp-tier0-response")], appScopeIds: [scopeId(0), scopeId(1)] },
  { id: "32000000-0000-4000-8000-000000000002", displayName: "Global threat hunting", roleDefinitionId: roleDefinitionPayloads[1].id, principalIds: [principalExternalId("grp-threat-hunting"), principalExternalId("usr-mara-hoffmann")], appScopeIds: [scopeId(1), scopeId(2), scopeId(3)] },
  { id: "32000000-0000-4000-8000-000000000003", displayName: "Vulnerability management", roleDefinitionId: roleDefinitionPayloads[2].id, principalIds: [principalExternalId("grp-vulnerability")], appScopeIds: [scopeId(1), scopeId(2)] },
  { id: "32000000-0000-4000-8000-000000000004", displayName: "RBAC administration", roleDefinitionId: roleDefinitionPayloads[3].id, principalIds: [principalExternalId("grp-rbac-admin")], appScopeIds: ["/"] }
];

const wrap = (sourceKind, payload) => ({ sourceId: payload.id, sourceKind, capturedAt, rawRef: null, payload });
const snapshotWithoutHash = {
  kind: "defender-rbac-tenant-snapshot",
  schemaVersion: "1.0.0",
  snapshotId: "11000000-0000-4000-8000-000000000001",
  capturedAt,
  publishedAt,
  status: "complete",
  producer: { name: "Nordlicht Demo Read-only Collector", release: "1.0.0", normalizerVersion: "defender-beta@1" },
  requiredCollections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes", "principals"],
  tenant: { id: tenantId, displayName: "Nordlicht Werke, Live-Demo", verifiedDomains: ["nordlicht.example"] },
  sources: [
    { id: "defender-rbac", kind: "graph-defender", collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"], apiVersion: "beta", endpoint: "/roleManagement/defender", readOnly: true, status: "complete", startedAt: "2026-07-20T09:29:40.000Z", completedAt: "2026-07-20T09:30:55.000Z", pages: 3, retries: 0, requestIds: ["demo-request-defender-001"], errors: [] },
    { id: "entra-principals", kind: "graph-entra", collections: ["principals"], apiVersion: "v1.0", endpoint: "/directoryObjects/getByIds", readOnly: true, status: "complete", startedAt: "2026-07-20T09:30:05.000Z", completedAt: "2026-07-20T09:30:40.000Z", pages: 1, retries: 0, requestIds: ["demo-request-entra-001"], errors: [] }
  ],
  data: {
    defenderRoleDefinitions: roleDefinitionPayloads.map(payload => wrap("graph-defender", payload)),
    defenderRoleAssignments: assignmentPayloads.map(payload => wrap("graph-defender", payload)),
    defenderCustomAppScopes: scopePayloads.map(payload => wrap("graph-defender", payload)),
    entraRoleDefinitions: [],
    entraRoleAssignments: [],
    pimActiveInstances: [],
    pimEligibleInstances: [],
    principals: snapshotPrincipalPayloads.map(payload => wrap("graph-entra", payload)),
    groupMemberships: [],
    devices: [],
    deviceGroupObservations: []
  }
};

const validSnapshot = withRecomputedTenantSnapshotContentHash(snapshotWithoutHash);

// The extended snapshot demonstrates every optional collector source: Entra
// roles, PIM instances, transitive memberships and the MDE machine inventory
// with its observed device groups.
const entraRoleDefinitionPayloads = [
  { id: "5d6b6bb7-de71-4623-b4af-96380a352509", templateId: "5d6b6bb7-de71-4623-b4af-96380a352509", displayName: "Security Reader", description: "Read-only access to security information and reports.", isBuiltIn: true, rolePermissions: [{ allowedResourceActions: ["microsoft.directory/auditLogs/allProperties/read", "microsoft.directory/signInReports/allProperties/read"] }] },
  { id: "194ae4cb-b126-40b2-bd5b-6091b380977d", templateId: "194ae4cb-b126-40b2-bd5b-6091b380977d", displayName: "Security Administrator", description: "Manages security features and configuration.", isBuiltIn: true, rolePermissions: [{ allowedResourceActions: ["microsoft.directory/applications/policies/update", "microsoft.directory/auditLogs/allProperties/read"] }] }
];
const entraAssignmentPayloads = [
  { id: "71000000-0000-4000-8000-000000000001", roleDefinitionId: entraRoleDefinitionPayloads[0].id, principalId: principalExternalId("grp-security-audit"), directoryScopeId: "/", appScopeId: null }
];
const pimActivePayloads = [
  { id: "72000000-0000-4000-8000-000000000001", roleDefinitionId: entraRoleDefinitionPayloads[1].id, principalId: principalExternalId("grp-rbac-admin"), directoryScopeId: "/", appScopeId: null, startDateTime: "2026-07-20T06:00:00.000Z", endDateTime: "2026-07-20T14:00:00.000Z", assignmentType: "Activated", memberType: "Direct" }
];
const pimEligiblePayloads = [
  { id: "73000000-0000-4000-8000-000000000001", roleDefinitionId: entraRoleDefinitionPayloads[1].id, principalId: principalExternalId("grp-tier0-response"), directoryScopeId: "/", appScopeId: null, startDateTime: "2026-06-01T08:00:00.000Z", endDateTime: null, memberType: "Direct" }
];
const membershipPayloads = [
  { id: principalExternalId("grp-threat-hunting"), groupId: principalExternalId("grp-threat-hunting"), memberIds: [principalExternalId("usr-mara-hoffmann")], relationship: "transitive" },
  { id: principalExternalId("grp-tier0-response"), groupId: principalExternalId("grp-tier0-response"), memberIds: [principalExternalId("usr-jonas-weber")], relationship: "direct" }
];
const machinePayloads = [
  { id: "aabbccdd00112233445566778899aabbccdd0001", computerDnsName: "ws-de-0001.nordlicht.example", osPlatform: "Windows11", healthStatus: "Active", rbacGroupId: 140, rbacGroupName: "Arbeitsplätze Deutschland" },
  { id: "aabbccdd00112233445566778899aabbccdd0002", computerDnsName: "ws-de-0002.nordlicht.example", osPlatform: "Windows11", healthStatus: "Active", rbacGroupId: 140, rbacGroupName: "Arbeitsplätze Deutschland" },
  { id: "aabbccdd00112233445566778899aabbccdd0003", computerDnsName: "dc-priv-0001.priv.nordlicht.example", osPlatform: "WindowsServer2022", healthStatus: "Active", rbacGroupId: 10, rbacGroupName: "Tier 0 Systeme" },
  { id: "aabbccdd00112233445566778899aabbccdd0004", computerDnsName: "lab-0001.nordlicht.example", osPlatform: "Windows11", healthStatus: "Active", rbacGroupId: 0, rbacGroupName: "" }
];
const deviceGroupObservationPayloads = [
  { id: "10", rbacGroupId: 10, rbacGroupName: "Tier 0 Systeme", deviceIds: [machinePayloads[2].id], deviceCount: 1 },
  { id: "140", rbacGroupId: 140, rbacGroupName: "Arbeitsplätze Deutschland", deviceIds: [machinePayloads[0].id, machinePayloads[1].id], deviceCount: 2 }
];
const extendedSource = (id, kind, collections, endpoint, apiVersion = "v1.0") => ({
  id, kind, collections, apiVersion, endpoint, readOnly: true, status: "complete",
  startedAt: "2026-07-20T09:29:45.000Z", completedAt: "2026-07-20T09:30:50.000Z",
  pages: 1, retries: 0, requestIds: [`demo-request-${id}`], errors: []
});
const extendedSnapshotDraft = structuredClone(snapshotWithoutHash);
extendedSnapshotDraft.snapshotId = "11000000-0000-4000-8000-000000000005";
extendedSnapshotDraft.sources = [
  ...extendedSnapshotDraft.sources,
  extendedSource("entra-role-definitions", "graph-entra", ["entraRoleDefinitions"], "/roleManagement/directory/roleDefinitions"),
  extendedSource("entra-role-assignments", "graph-entra", ["entraRoleAssignments"], "/roleManagement/directory/roleAssignments"),
  extendedSource("pim-active-instances", "graph-pim", ["pimActiveInstances"], "/roleManagement/directory/roleAssignmentScheduleInstances"),
  extendedSource("pim-eligible-instances", "graph-pim", ["pimEligibleInstances"], "/roleManagement/directory/roleEligibilityScheduleInstances"),
  extendedSource("entra-groups", "graph-groups", ["groupMemberships"], "/groups"),
  extendedSource("mde-machines", "mde-machines", ["devices", "deviceGroupObservations"], "/api/machines", "v1")
];
extendedSnapshotDraft.data.entraRoleDefinitions = entraRoleDefinitionPayloads.map(payload => wrap("graph-entra", payload));
extendedSnapshotDraft.data.entraRoleAssignments = entraAssignmentPayloads.map(payload => wrap("graph-entra", payload));
extendedSnapshotDraft.data.pimActiveInstances = pimActivePayloads.map(payload => wrap("graph-pim", payload));
extendedSnapshotDraft.data.pimEligibleInstances = pimEligiblePayloads.map(payload => wrap("graph-pim", payload));
extendedSnapshotDraft.data.groupMemberships = membershipPayloads.map(payload => wrap("graph-groups", payload));
extendedSnapshotDraft.data.devices = machinePayloads.map(payload => wrap("mde-machines", payload));
extendedSnapshotDraft.data.deviceGroupObservations = deviceGroupObservationPayloads.map(payload => wrap("mde-machines", payload));
const extendedSnapshot = withRecomputedTenantSnapshotContentHash(extendedSnapshotDraft);

const invalidSnapshotDraft = structuredClone(validSnapshot);
invalidSnapshotDraft.snapshotId = "11000000-0000-4000-8000-000000000090";
invalidSnapshotDraft.data.defenderRoleAssignments[0].payload.principalIds = ["49000000-0000-4000-8000-000000009999"];
const invalidSnapshot = withRecomputedTenantSnapshotContentHash(invalidSnapshotDraft);

const graphBundle = {
  kind: "defender-rbac-graph-bundle",
  schemaVersion: "1.1.0",
  capturedAt,
  importedAt: publishedAt,
  producer: { name: "Nordlicht Demo Graph Export", release: "1.0.0" },
  defender: {
    roleDefinitions: { value: roleDefinitionPayloads },
    roleAssignments: { value: assignmentPayloads },
    customAppScopes: { value: scopePayloads }
  },
  entra: {
    roleDefinitions: { value: [
      { id: "62000000-0000-4000-8000-000000000001", displayName: "Security Reader", templateId: "5d6b6bb7-de71-4623-b4af-96380a352509", isBuiltIn: true, description: "Read-only security review." },
      { id: "62000000-0000-4000-8000-000000000002", displayName: "Security Administrator", templateId: "194ae4cb-b126-40b2-bd5b-6091b380977d", isBuiltIn: true, description: "Privileged security administration." }
    ] },
    roleAssignments: { value: [{ id: "63000000-0000-4000-8000-000000000001", roleDefinitionId: "62000000-0000-4000-8000-000000000001", principalId: principalExternalId("grp-security-audit"), directoryScopeId: "/" }] },
    activePimInstances: { value: [] },
    eligiblePimInstances: { value: [{ id: "63000000-0000-4000-8000-000000000002", roleDefinitionId: "62000000-0000-4000-8000-000000000002", principalId: principalExternalId("grp-rbac-admin"), directoryScopeId: "/", startDateTime: capturedAt, endDateTime: null, displayName: "RBAC administration, PIM eligible" }] },
    principals: { value: snapshotPrincipalPayloads },
    transitiveGroupMemberships: { value: [{ memberId: principalExternalId("usr-mara-hoffmann"), groupId: principalExternalId("grp-threat-hunting"), relationship: "direct" }] }
  }
};

const csv = `Role ID,Role external ID,Role name,Role description,Role kind,Permissions included in the role,Unmapped resource actions,Assignment ID,Assignment name,Assignment type,Principal IDs,Principal names,Data source IDs,Assigned data sources,Include future data sources,Valid from,Valid to,Device scopes,Identity scopes,Cloud scopes,Sentinel scopes,Scope evidence,Review required\n`+
  `role-soc-level1,21000000-0000-4000-8000-000000000001,SOC Level 1 Analyst,"Triage and management of alerts without active remediation",custom,"Security data basics (read)\nAlerts (manage)\nEmail & collaboration metadata (read)\nVulnerability management (read)",,assignment-soc-level1-de,"Level 1, Germany",direct,grp-soc-level1,NW-SG-XDR-SOC-Level1,"endpoint; vulnerability; office; identity","Microsoft Defender for Endpoint; Microsoft Defender Vulnerability Management; Microsoft Defender for Office 365; Microsoft Defender for Identity",No,,,Arbeitsplätze Deutschland,,,,"Synthetic demo scope",No\n`+
  `role-incident-responder,21000000-0000-4000-8000-000000000002,Incident Responder,"Active response for approved production areas",custom,"Security data basics (read)\nAlerts (manage)\nResponse (manage)\nBasic live response (manage)\nFile collection (manage)\nVulnerability management (read)",,assignment-response-production,"Response, production",direct,"grp-soc-level2; grp-tier0-response","NW-SG-XDR-SOC-Level2; NW-SG-XDR-Tier0-Response","endpoint; vulnerability; identity; cloud","Microsoft Defender for Endpoint; Microsoft Defender Vulnerability Management; Microsoft Defender for Identity; Microsoft Defender for Cloud",No,,,"Produktionsserver; Tier 0 Systeme",ad.nordlicht.example/Operations,/subscriptions/nordlicht-production,,"Synthetic demo scope",No\n`+
  `role-threat-hunter,21000000-0000-4000-8000-000000000003,Threat Hunter,"Broad read access for advanced hunting",custom,"Security data basics (read)\nEmail & collaboration metadata (read)\nEmail & collaboration content: Emails associated with alerts (read)\nVulnerability management (read)\nExposure Management (read)",,assignment-hunting-global,Global threat hunting,direct,"grp-threat-hunting; usr-mara-hoffmann","NW-SG-XDR-Threat-Hunting; mara.hoffmann@nordlicht.example","endpoint; vulnerability; office; identity; cloudApps; cloud; sentinel",All,No,,,,,,"sentinel-de; sentinel-eu","Direct user target, deliberately included for review demonstration",Yes\n`;

mkdirSync(outputDirectory, { recursive: true });

const files = {
  "01-nordlicht-werke-demo-project.json": writeJson("01-nordlicht-werke-demo-project.json", projectEnvelope),
  "02-nordlicht-werke-valid-tenant-snapshot.json": writeJson("02-nordlicht-werke-valid-tenant-snapshot.json", validSnapshot),
  "03-nordlicht-werke-graph-bundle.json": writeJson("03-nordlicht-werke-graph-bundle.json", graphBundle),
  "04-nordlicht-werke-portal-export.csv": csv,
  "05-nordlicht-werke-extended-tenant-snapshot.json": writeJson("05-nordlicht-werke-extended-tenant-snapshot.json", extendedSnapshot),
  "90-invalid-semantic-unresolved-assignment.json": writeJson("90-invalid-semantic-unresolved-assignment.json", invalidSnapshot),
  "README.md": readFileSync(join(outputDirectory, "README.md"), "utf8")
};
emitFile("04-nordlicht-werke-portal-export.csv", csv);

const policy = { now: Date.parse("2026-07-20T09:35:00.000Z"), maxAgeMs: 24 * 60 * 60 * 1000, externallyTrusted: true, allowDeletionAuthority: true };
const projectAssessment = await assessImportDocument(projectEnvelope, policy);
const snapshotAssessment = await assessImportDocument(validSnapshot, policy);
const graphAssessment = await assessImportDocument(graphBundle, policy);
const invalidAssessment = await assessImportDocument(invalidSnapshot, policy);
const extendedAssessment = await assessImportDocument(extendedSnapshot, policy);

assert.equal(projectAssessment.contract, "project");
assert.equal(projectAssessment.valid, true, JSON.stringify(projectAssessment.diagnostics, null, 2));
assert.equal(snapshotAssessment.contract, "tenant-snapshot");
assert.equal(snapshotAssessment.valid, true, JSON.stringify(snapshotAssessment.diagnostics, null, 2));
assert.equal(snapshotAssessment.trust.integrity.status, "pass");
assert.equal(snapshotAssessment.authoritative, true);
assert.deepEqual(snapshotAssessment.authoritativeCollections, ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes", "principals"]);
assert.equal(graphAssessment.contract, "graph-bundle");
assert.equal(graphAssessment.valid, true);
assert.equal(extendedAssessment.contract, "tenant-snapshot");
assert.equal(extendedAssessment.valid, true, JSON.stringify(extendedAssessment.diagnostics, null, 2));
assert.equal(extendedAssessment.trust.integrity.status, "pass");
const extendedDeviceGroups = mapSnapshotDeviceGroups({
  deviceGroupObservations: extendedSnapshot.data.deviceGroupObservations,
  devices: extendedSnapshot.data.devices
});
assert.deepEqual(extendedDeviceGroups.deviceGroups.map(group => group.name), ["Tier 0 Systeme", "Arbeitsplätze Deutschland"]);
assert.deepEqual(extendedDeviceGroups.deviceGroups.map(group => group.deviceCount), [1, 2]);
const extendedMemberships = mapSnapshotMembershipEvidence(extendedSnapshot.data.groupMemberships);
assert.equal(extendedMemberships.transitiveMemberships.length, 2);
assert.equal(invalidAssessment.contract, "tenant-snapshot");
assert.equal(invalidAssessment.valid, false);
assert.equal(invalidAssessment.trust.integrity.status, "pass");
assert.ok(invalidAssessment.diagnostics.some(diagnostic => diagnostic.code === "unresolved-reference"));

const csvHeader = csv.slice(0, csv.indexOf("\n")).split(",");
for (const header of ["Role ID", "Role name", "Permissions included in the role", "Principal IDs", "Data source IDs", "Device scopes"]) {
  assert.ok(csvHeader.includes(header), `CSV header missing: ${header}`);
}
assert.equal(countCsvRecords(csv), 4);

const manifest = {
  kind: "defender-rbac-live-demo-manifest",
  schemaVersion: "1.0.0",
  generatedAt: publishedAt,
  classification: "synthetic-demo-data-only",
  tenant: { id: tenantId, displayName: "Nordlicht Werke, Live-Demo", realTenantData: false },
  files: Object.entries(files).map(([path, text]) => ({
    path,
    bytes: Buffer.byteLength(text),
    sha256: sha256(text),
    expected: path.startsWith("90-")
      ? { contract: "tenant-snapshot", valid: false, integrity: "pass", diagnosticCode: "unresolved-reference" }
      : path === "README.md"
        ? { contract: "documentation" }
      : path.endsWith("project.json")
        ? { contract: "project", valid: true }
        : path.endsWith("tenant-snapshot.json")
          ? { contract: "tenant-snapshot", valid: true, integrity: "pass" }
          : path.endsWith("graph-bundle.json")
            ? { contract: "graph-bundle", valid: true, authority: "review-only" }
            : { contract: "portal-csv", rows: 3 }
  }))
};
writeJson("manifest.json", manifest);

if (checkMode) {
  if (driftedFiles.length > 0) {
    console.error(`Live demo data differs from the generator output: ${driftedFiles.join(", ")}`);
    console.error("To renew: npm run demo:build");
    process.exit(1);
  }
  console.log(`Live demo data verified byte-identical: ${outputDirectory}`);
  process.exit(0);
}

console.log(`Live demo data generated: ${outputDirectory}`);
console.log(`Project: ${projectEnvelope.project.roles.length} roles, ${projectEnvelope.project.principals.length} assignment targets, ${projectEnvelope.project.deviceGroups.length} device scopes`);
console.log(`Snapshot: ${snapshotAssessment.valid ? "VALID" : "INVALID"}, Content Hash ${snapshotAssessment.trust.integrity.status}, ${snapshotAssessment.authoritativeCollections.length} authoritative collections with external trust`);
console.log(`Graph-Bundle: ${graphAssessment.valid ? "VALID" : "INVALID"}, review-only`);
console.log(`Failure case: ${invalidAssessment.valid ? "unexpectedly valid" : "expected INVALID"}, Content Hash ${invalidAssessment.trust.integrity.status}`);
console.log(`CSV: ${countCsvRecords(csv) - 1} data rows, required columns present`);
