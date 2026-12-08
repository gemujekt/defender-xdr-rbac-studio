export const PROJECT_IMPORT_KIND = "defender-rbac-project";
export const APP_SEED_IMPORT_KIND = "defender-rbac-app-seed";
export const TENANT_SNAPSHOT_IMPORT_KIND = "defender-rbac-tenant-snapshot";
export const SIGNED_TENANT_SNAPSHOT_IMPORT_KIND = "defender-rbac-signed-tenant-snapshot";
export const GRAPH_BUNDLE_IMPORT_KIND = "defender-rbac-graph-bundle";

export const IMPORT_DOCUMENT_CONTRACTS = Object.freeze({
  PROJECT: "project",
  APP_SEED: "app-seed",
  TENANT_SNAPSHOT: "tenant-snapshot",
  GRAPH_BUNDLE: "graph-bundle",
  SIGNED_SNAPSHOT: "signed-snapshot"
});

const PROJECT_COLLECTIONS = Object.freeze([
  "principals",
  "roles",
  "deviceGroups",
  "importedEntraRoles"
]);

const GRAPH_COLLECTIONS = Object.freeze([
  "defenderRoleDefinitions",
  "defenderRoleAssignments",
  "defenderCustomAppScopes",
  "entraRoleDefinitions",
  "entraRoleAssignments",
  "pimActiveInstances",
  "pimEligibleInstances",
  "groupMemberships",
  "devices",
  "deviceGroupObservations",
  "roleDefinitions",
  "roleAssignments",
  "customAppScopes"
]);

const GRAPH_PROVIDER_KEYS = Object.freeze([
  "defender",
  "entra",
  "directory",
  "pim",
  "groups",
  "mde"
]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const ownsAny = (record, keys) => keys.some(key => Object.hasOwn(record, key));

export function isLegacyTenantSnapshot(document) {
  const record = asRecord(document);
  return Boolean(record
    && record.kind !== TENANT_SNAPSHOT_IMPORT_KIND
    && String(record.schemaVersion || "") === "1.1.0"
    && asRecord(record.tenant)
    && asRecord(record.data)
    && Array.isArray(record.sources)
    && typeof record.snapshotId === "string");
}

export function hasClearProjectMarkers(document) {
  const record = asRecord(document);
  if (!record) return false;
  if (record.kind === PROJECT_IMPORT_KIND) return true;
  if (Object.hasOwn(record, "project")) return true;
  return Boolean(asRecord(record.meta) && ownsAny(record, PROJECT_COLLECTIONS));
}

export function hasClearSnapshotMarkers(document) {
  const record = asRecord(document);
  if (!record) return false;
  const hasSnapshotId = typeof record.snapshotId === "string";
  const hasTenant = Boolean(asRecord(record.tenant));
  const hasSources = Array.isArray(record.sources);
  const hasData = Boolean(asRecord(record.data));
  return (hasSnapshotId && (hasTenant || hasSources || hasData))
    || (hasTenant && hasSources && hasData
      && (Object.hasOwn(record, "capturedAt") || Object.hasOwn(record, "contentHash")));
}

export function hasClearSignedSnapshotMarkers(document) {
  const record = asRecord(document);
  if (!record) return false;
  if (record.kind === SIGNED_TENANT_SNAPSHOT_IMPORT_KIND) return true;
  return Boolean(
    asRecord(record.snapshot)
      && asRecord(record.signature)
      && typeof record.snapshotId === "string"
      && typeof record.tenantId === "string"
      && typeof record.contentHash === "string"
  );
}

function hasGraphCollection(record) {
  if (!record) return false;
  return GRAPH_COLLECTIONS.some(key => {
    if (!Object.hasOwn(record, key)) return false;
    const value = record[key];
    return Array.isArray(value)
      || Array.isArray(asRecord(value)?.value)
      || Boolean(asRecord(value));
  });
}

export function hasClearGraphBundleMarkers(document) {
  const record = asRecord(document);
  if (!record) return false;
  if ([GRAPH_BUNDLE_IMPORT_KIND, "graph-bundle", "microsoft-graph-bundle"].includes(record.kind)) return true;
  if (hasGraphCollection(record)) return true;
  if (GRAPH_PROVIDER_KEYS.some(key => hasGraphCollection(asRecord(record[key])))) return true;
  const provider = String(record.provider || record.source || "").toLocaleLowerCase("en");
  return ["defender", "entra", "directory", "pim", "mde", "microsoft-graph"].includes(provider)
    && (Array.isArray(record.value) || hasGraphCollection(record));
}

/**
 * Classifies parsed import JSON before schema validation. Explicit contract
 * kinds win; marker detection then mirrors the CLI's defensive precedence so
 * malformed snapshots cannot fall through into the project importer.
 */
export function classifyImportDocument(document) {
  const record = asRecord(document);
  if (hasClearSignedSnapshotMarkers(record)) return IMPORT_DOCUMENT_CONTRACTS.SIGNED_SNAPSHOT;
  if (record?.kind === TENANT_SNAPSHOT_IMPORT_KIND) return IMPORT_DOCUMENT_CONTRACTS.TENANT_SNAPSHOT;
  if (record?.kind === APP_SEED_IMPORT_KIND) return IMPORT_DOCUMENT_CONTRACTS.APP_SEED;
  if (hasClearProjectMarkers(record)) return IMPORT_DOCUMENT_CONTRACTS.PROJECT;
  if (isLegacyTenantSnapshot(record) || hasClearSnapshotMarkers(record)) {
    return IMPORT_DOCUMENT_CONTRACTS.TENANT_SNAPSHOT;
  }
  if (hasClearGraphBundleMarkers(record)) return IMPORT_DOCUMENT_CONTRACTS.GRAPH_BUNDLE;
  return IMPORT_DOCUMENT_CONTRACTS.PROJECT;
}
