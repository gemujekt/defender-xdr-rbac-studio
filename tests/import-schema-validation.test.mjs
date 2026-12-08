import assert from "node:assert/strict";

import {
  IMPORT_SCHEMA_VALIDATION_API_VERSION,
  validateProject,
  validateProjectDocument,
  validateProjectEnvelope,
  validateTenantSnapshot
} from "../src/infrastructure/importers/import-schema-validation.mjs";

const project = {
  schemaVersion: "1.1.0",
  meta: { tenantName: "Test" },
  principals: [],
  roles: [],
  deviceGroups: [],
  importedEntraRoles: []
};

const envelope = {
  kind: "defender-rbac-project",
  envelopeVersion: 2,
  exportedAt: "2026-07-17T10:00:00.000Z",
  producer: {
    name: "Defender XDR Access Assurance Workbench",
    release: "0.2.0",
    schemaVersion: "1.1.0"
  },
  project
};

assert.deepEqual(validateProject(project), {
  apiVersion: IMPORT_SCHEMA_VALIDATION_API_VERSION,
  contract: "project",
  schemaId: "https://schemas.defender-rbac-studio.invalid/project-envelope/2",
  valid: true,
  errors: []
});
assert.equal(validateProjectEnvelope(envelope).valid, true);
assert.equal(validateProjectDocument(project).contract, "project");
assert.equal(validateProjectDocument(envelope).contract, "project-envelope");

const representativeProject = {
  schemaVersion: "1.1.0",
  meta: {
    tenantId: "",
    tenantName: "Contoso",
    mode: "design",
    catalogDate: "2026-07-16",
    createdAt: "2026-07-17T10:00:00.000Z",
    updatedAt: "2026-07-17T10:00:00.000Z"
  },
  appearance: {
    appName: "RBAC Studio",
    subtitle: "Defender XDR",
    colorPreset: "enterprise",
    defaultTheme: "light",
    lightAction: "#245846",
    lightInteraction: "#0f6cbd",
    darkAction: "#7bc8a3",
    darkInteraction: "#60a5fa",
    logoDataUrl: "",
    logoFileName: ""
  },
  settings: { activeView: "overview", theme: "light" },
  workloads: { endpoint: { active: true, status: "active" } },
  catalogOverrides: { permissions: {}, dataSources: {} },
  principals: [{ id: "group-soc", type: "group", displayName: "SOC" }],
  roles: [{
    id: "role-soc",
    source: "unified",
    kind: "custom",
    name: "SOC Analyst",
    description: "Read and respond",
    permissions: {
      "sec.alerts": "manage",
      "provider.extension.action": "read"
    },
    assignments: [{
      id: "assignment-soc",
      name: "SOC assignment",
      principalIds: ["group-soc"],
      dataSources: ["endpoint"],
      includeFutureSources: false,
      dataCollections: [],
      deviceScopes: ["Tier 0"],
      identityScopes: [],
      cloudScopes: [],
      scopeNotes: ["provider-evidence"],
      assignmentType: "direct",
      validFrom: null,
      validTo: null,
      reviewRequired: false,
      raw: { providerExtension: true }
    }],
    unknownResourceActions: ["microsoft.xdr/future/action"],
    raw: { allowedResourceActions: ["microsoft.xdr/future/action"] }
  }],
  deviceGroups: [{
    id: "device-tier0",
    name: "Tier 0",
    description: "Protected devices",
    rank: 1,
    remediation: "Semi - approval required for all folders",
    rules: [{ property: "tag", operator: "equals", values: ["Tier0"] }],
    accessGroupIds: ["group-soc"],
    deviceCount: 42,
    locked: false,
    isDefault: false
  }],
  importedEntraRoles: [{
    id: "entra-security-reader",
    externalId: "directory-role-id",
    displayName: "Security Reader",
    templateId: "5d6b6bb7-de71-4623-b4af-96380a352509",
    permissions: { "sec.data.basic": "read" },
    assignments: [{
      id: "entra-assignment",
      name: "Direkte Zuweisung",
      kind: "direct",
      principalIds: ["group-soc"],
      directoryScopeId: "/",
      appScopeId: null,
      startDateTime: null,
      endDateTime: null,
      raw: { providerExtension: true }
    }],
    raw: { providerExtension: true }
  }],
  sync: {
    mode: "file",
    status: "partial",
    lastUpdatedAt: "2026-07-17T10:00:00.000Z",
    sourceName: "Import",
    sourceSchemaVersion: "1.1.0",
    sourceRelease: "0.2.0",
    snapshotId: null,
    parentSnapshotId: null,
    issues: [{ severity: "warning", code: "review", message: "Review required" }]
  },
  graphImports: { roleDefinitions: [], roleAssignments: [], importedAt: null },
  audit: [{
    id: "audit-import",
    at: "2026-07-17T10:00:00.000Z",
    type: "import",
    title: "Imported",
    detail: "Representative project"
  }],
  providerExtension: { preserved: true }
};

assert.equal(validateProject(representativeProject).valid, true, "a normalized full project and provider extensions must remain portable");

const planViewProject = structuredClone(representativeProject);
planViewProject.settings.activeView = "plan";
assert.equal(
  validateProject(planViewProject).valid,
  true,
  "the canonical change-plan route must remain portable through strict project and version validation"
);

const invalidViewProject = structuredClone(representativeProject);
invalidViewProject.settings.activeView = "tenant-apply";
assert.deepEqual(
  validateProject(invalidViewProject).errors.map(error => ({ code: error.code, path: error.path })),
  [{ code: "schema.enum", path: "/settings/activeView" }],
  "unknown or future write routes must fail closed at the project contract"
);

const liveProject = structuredClone(representativeProject);
liveProject.settings.activeView = "manual";
liveProject.principals[0].sourcePresence = {
  status: "absent-non-authoritative",
  observedAt: "2026-07-17T09:00:00.000Z",
  absentAt: "2026-07-17T10:00:00.000Z",
  sourceName: "Live Read-only BFF",
  sourceRevision: 42,
  snapshotId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
};
liveProject.roles[0].sourcePresence = {
  status: "observed",
  observedAt: "2026-07-17T10:00:00.000Z",
  sourceName: "Live Read-only BFF"
};
liveProject.sync = {
  ...liveProject.sync,
  mode: "bff",
  bffTenantId: "11111111-1111-4111-8111-111111111111",
  bffRecordRevision: 42,
  bffSelection: "latest",
  bffApiVersion: "1.0.0",
  publicationAvailable: true,
  publicationBindingMatches: true,
  publicationAuthenticity: "unverified",
  trust: { authority: { deletionAuthoritative: false } }
};
assert.equal(validateProject(liveProject).valid, true, "live BFF metadata and local source-presence evidence must be explicitly portable");

const invalidSourcePresence = structuredClone(liveProject);
invalidSourcePresence.principals[0].sourcePresence.accessToken = "must-never-be-stored";
assert.ok(
  validateProject(invalidSourcePresence).errors.some(error => error.code === "schema.additionalProperties" && error.path === "/principals/0/sourcePresence/accessToken"),
  "source-presence metadata must reject credential-shaped extensions"
);

const invalidEntities = structuredClone(representativeProject);
invalidEntities.principals = [{}];
invalidEntities.roles = [{}];
invalidEntities.deviceGroups = [{}];
invalidEntities.importedEntraRoles = [{}];
const invalidEntityResult = validateProject(invalidEntities);
assert.equal(invalidEntityResult.valid, false, "empty collection objects must not cross the project trust boundary");
for (const path of [
  "/principals/0/id",
  "/principals/0/type",
  "/principals/0/displayName",
  "/roles/0/id",
  "/roles/0/name",
  "/roles/0/permissions",
  "/roles/0/assignments",
  "/deviceGroups/0/id",
  "/deviceGroups/0/name",
  "/deviceGroups/0/rank",
  "/deviceGroups/0/rules",
  "/deviceGroups/0/accessGroupIds",
  "/importedEntraRoles/0/id"
]) {
  assert.ok(invalidEntityResult.errors.some(error => error.path === path), `missing required diagnostic for ${path}`);
}

const invalidGraphImports = structuredClone(representativeProject);
invalidGraphImports.graphImports = { roleDefinitions: [{}], roleAssignments: [{}], importedAt: null };
const invalidGraphImportResult = validateProject(invalidGraphImports);
assert.equal(invalidGraphImportResult.valid, false, "empty raw Graph entities must not cross the project trust boundary");
for (const path of [
  "/graphImports/roleDefinitions/0/id",
  "/graphImports/roleAssignments/0/id",
  "/graphImports/roleAssignments/0/roleDefinitionId"
]) {
  assert.ok(invalidGraphImportResult.errors.some(error => error.path === path), `missing Graph import diagnostic for ${path}`);
}

const validGraphImports = structuredClone(representativeProject);
validGraphImports.graphImports = {
  roleDefinitions: [{ id: "graph-role-1", displayName: "Graph Analyst", futureProviderField: true }],
  roleAssignments: [{ id: "graph-assignment-1", roleDefinitionId: "graph-role-1", principalIds: ["graph-principal-1"], futureProviderField: true }],
  importedAt: "2026-07-17T10:00:00.000Z",
  evidence: { futureEnvelope: true }
};
assert.equal(validateProject(validGraphImports).valid, true, "valid Graph entities and additive provider fields must remain portable");

const invalidPermission = structuredClone(representativeProject);
invalidPermission.roles[0].permissions["sec.alerts"] = "owner";
assert.deepEqual(
  validateProject(invalidPermission).errors.map(({ code, path }) => ({ code, path })),
  [{ code: "schema.enum", path: "/roles/0/permissions/sec.alerts" }]
);

const invalidContextKind = structuredClone(representativeProject);
invalidContextKind.meta.contextKind = "guessed-from-audit";
assert.deepEqual(
  validateProject(invalidContextKind).errors.map(({ code, path }) => ({ code, path })),
  [{ code: "schema.enum", path: "/meta/contextKind" }]
);

const invalidEnvelope = {
  ...envelope,
  envelopeVersion: 1,
  exportedAt: "not-a-date",
  producer: { name: "Studio", schemaVersion: "1.1.0" },
  project: { ...project, principals: {} }
};
const invalidEnvelopeResult = validateProjectEnvelope(invalidEnvelope);
assert.equal(invalidEnvelopeResult.valid, false);
assert.deepEqual(
  invalidEnvelopeResult.errors.map(({ code, path }) => ({ code, path })),
  [
    { code: "schema.const", path: "/envelopeVersion" },
    { code: "schema.format", path: "/exportedAt" },
    { code: "schema.required", path: "/producer/release" },
    { code: "schema.type", path: "/project/principals" }
  ]
);

const emptyData = {
  defenderRoleDefinitions: [],
  defenderRoleAssignments: [],
  defenderCustomAppScopes: [],
  entraRoleDefinitions: [],
  entraRoleAssignments: [],
  pimActiveInstances: [],
  pimEligibleInstances: [],
  principals: [],
  groupMemberships: [],
  devices: [],
  deviceGroupObservations: []
};

const tenantSnapshot = {
  kind: "defender-rbac-tenant-snapshot",
  schemaVersion: "1.0.0",
  snapshotId: "123e4567-e89b-42d3-a456-426614174000",
  capturedAt: "2026-07-17T10:00:00.000Z",
  publishedAt: null,
  status: "complete",
  contentHash: `sha256:${"a".repeat(64)}`,
  producer: {
    name: "Defender RBAC Test Collector",
    release: "1.0.0",
    normalizerVersion: "defender-beta@1"
  },
  tenant: {
    id: "223e4567-e89b-42d3-a456-426614174000",
    displayName: "Contoso",
    verifiedDomains: ["contoso.com"]
  },
  requiredCollections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"],
  sources: [{
    id: "defender-rbac",
    kind: "graph-defender",
    collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"],
    apiVersion: "beta",
    endpoint: "/roleManagement/defender",
    readOnly: true,
    status: "complete",
    startedAt: "2026-07-17T09:59:00.000Z",
    completedAt: "2026-07-17T10:00:00.000Z",
    pages: 3,
    retries: 0,
    requestIds: [],
    errors: []
  }],
  data: emptyData
};

assert.equal(validateTenantSnapshot(tenantSnapshot).valid, true);

const absoluteGraphEndpointShape = structuredClone(tenantSnapshot);
absoluteGraphEndpointShape.sources[0].endpoint = "https://graph.microsoft.com/beta/roleManagement/defender";
assert.equal(validateTenantSnapshot(absoluteGraphEndpointShape).valid, true, "the envelope accepts an absolute Graph endpoint for semantic normalization");

const semanticSourceContractViolationShape = structuredClone(tenantSnapshot);
semanticSourceContractViolationShape.sources[0].apiVersion = "totally-unknown";
semanticSourceContractViolationShape.sources[0].endpoint = "https://example.invalid/beta/roleManagement/defender";
assert.equal(
  validateTenantSnapshot(semanticSourceContractViolationShape).valid,
  true,
  "origin, API-version, and collection/path trust is a semantic source-contract concern"
);

const documentedDefenderRoleShape = structuredClone(tenantSnapshot);
documentedDefenderRoleShape.data.defenderRoleDefinitions = [{
  sourceId: "02cd625a-f26c-426d-8c81-931fc075205f",
  sourceKind: "graph-defender",
  capturedAt: "2026-07-17T10:00:00.000Z",
  rawRef: null,
  payload: {
    id: "02cd625a-f26c-426d-8c81-931fc075205f",
    displayName: "Role Definition 1",
    description: "Documented Defender list response shape without isBuiltIn",
    rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/configuration/security/read"] }]
  }
}];
assert.equal(validateTenantSnapshot(documentedDefenderRoleShape).valid, true, "the current Microsoft Defender list example omits isBuiltIn");

const portalEvidenceShape = structuredClone(documentedDefenderRoleShape);
portalEvidenceShape.status = "partial";
portalEvidenceShape.sources[0] = {
  ...portalEvidenceShape.sources[0],
  kind: "portal-evidence",
  apiVersion: null,
  endpoint: null,
  pages: 0
};
portalEvidenceShape.data.defenderRoleDefinitions[0].sourceKind = "portal-evidence";
assert.equal(validateTenantSnapshot(portalEvidenceShape).valid, true, "portal evidence may carry typed Defender records for non-authoritative review");

const missingSnapshotProducer = structuredClone(tenantSnapshot);
delete missingSnapshotProducer.producer;
assert.deepEqual(
  validateTenantSnapshot(missingSnapshotProducer).errors.map(({ code, path }) => ({ code, path })),
  [{ code: "schema.required", path: "/producer" }]
);

const missingNormalizerVersion = structuredClone(tenantSnapshot);
delete missingNormalizerVersion.producer.normalizerVersion;
assert.deepEqual(
  validateTenantSnapshot(missingNormalizerVersion).errors.map(({ code, path }) => ({ code, path })),
  [{ code: "schema.required", path: "/producer/normalizerVersion" }]
);

const missingPublishedAt = structuredClone(tenantSnapshot);
delete missingPublishedAt.publishedAt;
assert.deepEqual(
  validateTenantSnapshot(missingPublishedAt).errors.map(({ code, path }) => ({ code, path })),
  [{ code: "schema.required", path: "/publishedAt" }]
);

const blankKnownStrings = structuredClone(documentedDefenderRoleShape);
blankKnownStrings.producer = { name: "   ", release: "\t", normalizerVersion: "\n" };
blankKnownStrings.data.defenderRoleDefinitions[0].payload.id = "   ";
blankKnownStrings.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions = ["   "];
const blankKnownStringPaths = validateTenantSnapshot(blankKnownStrings).errors
  .filter(error => error.keyword === "pattern")
  .map(error => error.path);
assert.deepEqual(blankKnownStringPaths, [
  "/data/defenderRoleDefinitions/0/payload/id",
  "/data/defenderRoleDefinitions/0/payload/rolePermissions/0/allowedResourceActions/0",
  "/producer/name",
  "/producer/normalizerVersion",
  "/producer/release"
]);

const invalidSnapshot = {
  ...tenantSnapshot,
  unexpected: true,
  schemaVersion: "1",
  snapshotId: "not-a-uuid",
  tenant: { id: "tenant-id", unexpected: true },
  sources: [{
    id: "defender-rbac",
    kind: "graph-defender",
    collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"],
    readOnly: false,
    status: "complete",
    startedAt: "yesterday",
    pages: -1
  }],
  data: {
    ...emptyData,
    defenderRoleDefinitions: [{
      sourceKind: "graph-defender",
      capturedAt: "2026-07-17T10:00:00.000Z",
      payload: {
        id: "role-id",
        displayName: "Role",
        isBuiltIn: false,
        rolePermissions: []
      }
    }]
  }
};
const invalidSnapshotResult = validateTenantSnapshot(invalidSnapshot);
assert.equal(invalidSnapshotResult.valid, false);
assert.deepEqual(
  invalidSnapshotResult.errors.map(({ code, path }) => ({ code, path })),
  [
    { code: "schema.required", path: "/data/defenderRoleDefinitions/0/sourceId" },
    { code: "schema.const", path: "/schemaVersion" },
    { code: "schema.format", path: "/snapshotId" },
    { code: "schema.required", path: "/sources/0/apiVersion" },
    { code: "schema.required", path: "/sources/0/completedAt" },
    { code: "schema.required", path: "/sources/0/endpoint" },
    { code: "schema.required", path: "/sources/0/errors" },
    { code: "schema.minimum", path: "/sources/0/pages" },
    { code: "schema.const", path: "/sources/0/readOnly" },
    { code: "schema.required", path: "/sources/0/requestIds" },
    { code: "schema.required", path: "/sources/0/retries" },
    { code: "schema.format", path: "/sources/0/startedAt" },
    { code: "schema.required", path: "/tenant/displayName" },
    { code: "schema.format", path: "/tenant/id" },
    { code: "schema.additionalProperties", path: "/tenant/unexpected" },
    { code: "schema.additionalProperties", path: "/unexpected" }
  ]
);

const reorderedInvalidSnapshot = Object.fromEntries(Object.entries(invalidSnapshot).reverse());
assert.deepEqual(
  validateTenantSnapshot(reorderedInvalidSnapshot).errors,
  invalidSnapshotResult.errors,
  "validation errors must not depend on object insertion order"
);

assert.deepEqual(
  validateProject({ schemaVersion: "1.1.0" }).errors.map(error => error.path),
  [
    "/deviceGroups",
    "/importedEntraRoles",
    "/meta",
    "/principals",
    "/roles"
  ]
);

console.log("import schema validation tests ok");
