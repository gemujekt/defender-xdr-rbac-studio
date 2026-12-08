export const TENANT_SNAPSHOT_KIND = "defender-rbac-tenant-snapshot";
export const TENANT_SNAPSHOT_SCHEMA_VERSION = "1.0.0";
export const LEGACY_TENANT_SNAPSHOT_SCHEMA_VERSION = "1.1.0";
export const LEGACY_TENANT_SNAPSHOT_HASH_CONTEXT = "legacy-review-v1";

const collectionHints = Object.freeze({
  "graph-defender": ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"],
  "graph-entra": ["entraRoleDefinitions", "entraRoleAssignments", "principals"],
  "graph-pim": ["pimActiveInstances", "pimEligibleInstances", "principals"],
  "graph-groups": ["principals", "groupMemberships"],
  "mde-machines": ["devices", "deviceGroupObservations"]
});

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (asRecord(value)) {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function inferSourceCollections(source, data) {
  const candidates = collectionHints[source?.kind] || [];
  const endpoint = String(source?.endpoint || "").toLocaleLowerCase("en");
  return candidates.filter(collection => {
    if (Array.isArray(data?.[collection]) && data[collection].length) return true;
    if (source?.kind === "graph-defender") return endpoint.includes("rolemanagement/defender");
    if (collection === "principals") return endpoint.includes("directoryobject") || endpoint.includes("getbyids");
    if (["entraRoleDefinitions", "entraRoleAssignments"].includes(collection)) return endpoint.includes("rolemanagement/directory");
    if (["pimActiveInstances", "pimEligibleInstances"].includes(collection)) return endpoint.includes("scheduleinstance");
    if (collection === "groupMemberships") return endpoint.includes("member");
    if (["devices", "deviceGroupObservations"].includes(collection)) return endpoint.includes("machine");
    return false;
  });
}

function normalizedProducer(producer) {
  const value = asRecord(producer) || {};
  const normalized = {
    name: String(value.name || "Defender RBAC Studio legacy migration"),
    release: String(value.release || "1.0.0"),
    normalizerVersion: "legacy-snapshot-1.1@1"
  };
  if (typeof value.catalogVersion === "string" && value.catalogVersion) normalized.catalogVersion = value.catalogVersion;
  if (typeof value.contractFingerprint === "string" && value.contractFingerprint) normalized.contractFingerprint = value.contractFingerprint;
  return normalized;
}

export function isLegacyTenantSnapshot(document) {
  return Boolean(asRecord(document)
    && document.kind !== TENANT_SNAPSHOT_KIND
    && String(document.schemaVersion || "") === LEGACY_TENANT_SNAPSHOT_SCHEMA_VERSION
    && asRecord(document.tenant)
    && asRecord(document.data)
    && Array.isArray(document.sources)
    && typeof document.snapshotId === "string");
}

/** Prepares the deterministic review-only migration without choosing a crypto runtime. */
export function prepareTenantSnapshotMigration(document) {
  if (!isLegacyTenantSnapshot(document)) {
    return { migrated: false, document, migrations: [], diagnostics: [] };
  }

  const migrated = structuredClone(document);
  const legacyStatus = migrated.status;
  const legacyContentHash = migrated.contentHash;
  migrated.kind = TENANT_SNAPSHOT_KIND;
  migrated.schemaVersion = TENANT_SNAPSHOT_SCHEMA_VERSION;
  migrated.status = "partial";
  migrated.producer = normalizedProducer(migrated.producer);
  migrated.sources = migrated.sources.map(source => ({
    ...source,
    collections: Array.isArray(source?.collections) && source.collections.length
      ? [...new Set(source.collections)]
      : inferSourceCollections(source, migrated.data)
  }));
  migrated.requiredCollections = [...new Set(migrated.sources.flatMap(source => source.collections || []))];
  delete migrated.contentHash;

  return {
    migrated: true,
    document: migrated,
    migrations: [{
      from: LEGACY_TENANT_SNAPSHOT_SCHEMA_VERSION,
      to: TENANT_SNAPSHOT_SCHEMA_VERSION,
      mode: "review-only"
    }],
    diagnostics: [{
      severity: "warning",
      phase: "migration",
      code: "legacy-snapshot-review-only",
      path: "/schemaVersion",
      message: "The earlier project-coupled snapshot was migrated to the 1.0 contract and conservatively marked as partial/non-authoritative.",
      details: {
        legacyStatus: String(legacyStatus ?? "missing"),
        legacyContentHash: String(legacyContentHash ?? "missing")
      }
    }]
  };
}

export function createLegacyTenantSnapshotMigrationHashBytes(preparedDocument) {
  if (!asRecord(preparedDocument)) {
    throw new TypeError("Prepared tenant snapshot migration document must be an object");
  }
  const hashInput = structuredClone(preparedDocument);
  delete hashInput.contentHash;
  return new TextEncoder().encode(`${LEGACY_TENANT_SNAPSHOT_HASH_CONTEXT}\n${canonicalJson(hashInput)}`);
}

export function completeTenantSnapshotMigration(prepared, contentHash) {
  if (!prepared?.migrated) return prepared;
  if (typeof contentHash !== "string" || !/^sha256:[a-f0-9]{64}$/u.test(contentHash)) {
    throw new TypeError("Legacy tenant snapshot migration requires a lowercase SHA-256 content hash");
  }
  return {
    ...prepared,
    document: { ...prepared.document, contentHash }
  };
}
