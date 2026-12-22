export const TENANT_SNAPSHOT_SEMANTICS_API_VERSION = "1.1.0";

export const TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION = "1.0.0";

export const TENANT_SNAPSHOT_DATA_COLLECTIONS = Object.freeze([
  "defenderRoleDefinitions",
  "defenderRoleAssignments",
  "defenderCustomAppScopes",
  "entraRoleDefinitions",
  "entraRoleAssignments",
  "pimActiveInstances",
  "pimEligibleInstances",
  "principals",
  "groupMemberships",
  "devices",
  "deviceGroupObservations"
]);

const EXPECTED_SOURCE_KINDS = Object.freeze({
  defenderRoleDefinitions: new Set(["graph-defender", "portal-evidence"]),
  defenderRoleAssignments: new Set(["graph-defender", "portal-evidence"]),
  defenderCustomAppScopes: new Set(["graph-defender", "portal-evidence"]),
  entraRoleDefinitions: new Set(["graph-entra", "portal-evidence"]),
  entraRoleAssignments: new Set(["graph-entra", "portal-evidence"]),
  pimActiveInstances: new Set(["graph-pim", "graph-entra", "portal-evidence"]),
  pimEligibleInstances: new Set(["graph-pim", "graph-entra", "portal-evidence"]),
  principals: new Set(["graph-entra", "graph-groups", "graph-pim", "portal-evidence"]),
  groupMemberships: new Set(["graph-groups", "graph-entra", "portal-evidence"]),
  devices: new Set(["mde-machines", "portal-evidence"]),
  deviceGroupObservations: new Set(["mde-machines", "portal-evidence"])
});

const deepFreeze = value => {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return value;
  Object.freeze(value);
  for (const nested of Object.values(value)) deepFreeze(nested);
  return value;
};

/**
 * Versioned allowlist for a collector's source attestation. A matching entry
 * says only that the collector declared a supported API version and endpoint
 * for the collection. The snapshot does not capture an HTTP method, so this
 * contract deliberately does not claim to prove that a GET request occurred.
 */
export const TENANT_SNAPSHOT_SOURCE_CONTRACT = deepFreeze({
  version: TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION,
  evidenceModel: "collector-attestation",
  httpMethodEvidence: false,
  sources: {
    "graph-defender": {
      authorityCapable: true,
      transport: "microsoft-graph",
      absoluteOrigin: "https://graph.microsoft.com",
      versionInAbsolutePath: true,
      collections: {
        defenderRoleDefinitions: {
          apiVersions: ["beta"],
          exactPaths: ["/rolemanagement/defender", "/rolemanagement/defender/roledefinitions"]
        },
        defenderRoleAssignments: {
          apiVersions: ["beta"],
          exactPaths: ["/rolemanagement/defender", "/rolemanagement/defender/roleassignments"]
        },
        defenderCustomAppScopes: {
          apiVersions: ["beta"],
          exactPaths: ["/rolemanagement/defender", "/rolemanagement/defender/customappscopes"]
        }
      }
    },
    "graph-entra": {
      authorityCapable: true,
      transport: "microsoft-graph",
      absoluteOrigin: "https://graph.microsoft.com",
      versionInAbsolutePath: true,
      collections: {
        entraRoleDefinitions: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/rolemanagement/directory/roledefinitions"]
        },
        entraRoleAssignments: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/rolemanagement/directory/roleassignments"]
        },
        pimActiveInstances: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/rolemanagement/directory/roleassignmentscheduleinstances"]
        },
        pimEligibleInstances: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/rolemanagement/directory/roleeligibilityscheduleinstances"]
        },
        principals: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/directoryobjects/getbyids", "/groups", "/serviceprincipals", "/users"]
        },
        groupMemberships: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/groups"],
          pathPatterns: ["^/groups/[^/]+/(?:members|transitivemembers)$"]
        }
      }
    },
    "graph-pim": {
      authorityCapable: true,
      transport: "microsoft-graph",
      absoluteOrigin: "https://graph.microsoft.com",
      versionInAbsolutePath: true,
      collections: {
        pimActiveInstances: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/rolemanagement/directory/roleassignmentscheduleinstances"]
        },
        pimEligibleInstances: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/rolemanagement/directory/roleeligibilityscheduleinstances"]
        },
        principals: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/directoryobjects/getbyids", "/groups", "/serviceprincipals", "/users"]
        }
      }
    },
    "graph-groups": {
      authorityCapable: true,
      transport: "microsoft-graph",
      absoluteOrigin: "https://graph.microsoft.com",
      versionInAbsolutePath: true,
      collections: {
        principals: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/directoryobjects/getbyids", "/groups", "/serviceprincipals", "/users"]
        },
        groupMemberships: {
          apiVersions: ["v1.0", "beta"],
          exactPaths: ["/groups"],
          pathPatterns: ["^/groups/[^/]+/(?:members|transitivemembers)$"]
        }
      }
    },
    "mde-machines": {
      authorityCapable: true,
      transport: "defender-for-endpoint",
      absoluteOrigin: "https://api.security.microsoft.com",
      versionInAbsolutePath: false,
      collections: {
        devices: {
          apiVersions: ["v1"],
          exactPaths: ["/api/machines"]
        },
        deviceGroupObservations: {
          apiVersions: ["v1"],
          exactPaths: ["/api/machines"]
        }
      }
    },
    "portal-evidence": {
      authorityCapable: false,
      transport: "portal-evidence",
      collections: Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [collection, {
        apiVersions: [],
        exactPaths: []
      }]))
    }
  }
});

const AUTHORITY_CAPABLE_SOURCE_KINDS = new Set(
  Object.entries(TENANT_SNAPSHOT_SOURCE_CONTRACT.sources)
    .filter(([, contract]) => contract.authorityCapable)
    .map(([sourceKind]) => sourceKind)
);

const COLLECTION_SET_ARRAY_KEYS = Object.freeze({
  defenderRoleAssignments: ["principalIds", "appScopeIds", "directoryScopeIds"],
  entraRoleAssignments: ["principalIds", "appScopeIds", "directoryScopeIds"],
  pimActiveInstances: ["principalIds", "appScopeIds", "directoryScopeIds"],
  pimEligibleInstances: ["principalIds", "appScopeIds", "directoryScopeIds"],
  groupMemberships: ["memberIds", "principalIds", "groupIds"],
  deviceGroupObservations: ["accessGroupIds", "deviceIds"]
});

const DEFAULT_WORKLOAD_APP_SCOPE_IDS = new Set([
  "/",
  "Mde",
  "Mdo",
  "Mdi",
  "Mda",
  "Mdc",
  "SecureScoreExternal"
]);

const STRUCTURED_APP_SCOPE_PATTERN = /^\/(?:(?:MicrosoftDefenderForEndpoint|Mde)\/)?(?:DeviceGroups?|UserGroupIds?|AdDomain|Domain|OrganizationalUnit|CloudSet|DataCollection|Workspace|SentinelWorkspace)\//i;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");
const childPath = (path, key) => `${path}/${pointerToken(key)}`;
const timestamp = value => typeof value === "string" ? Date.parse(value) : Number.NaN;

const GRAPH_API_VERSION_PATTERN = /^(?:beta|v\d+(?:\.\d+)*)$/i;
const ENDPOINT_CONTROL_OR_SPACE_PATTERN = /[\u0000-\u0020\u007f]/;
const ENDPOINT_DOT_SEGMENT_PATTERN = /(?:^|\/)\.{1,2}(?:\/|$)/;

function sourceContractViolation(code, field, message, details = {}) {
  return { code, field, message, details };
}

function normalizeSourceEndpoint(endpoint, sourceContract, declaredApiVersion) {
  const raw = typeof endpoint === "string" ? endpoint : "";
  if (!raw.trim()) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "api-source-endpoint-missing",
        "endpoint",
        "An API source requires the endpoint that was actually read."
      )
    };
  }
  if (raw !== raw.trim() || ENDPOINT_CONTROL_OR_SPACE_PATTERN.test(raw) || raw.includes("\\")) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "source-endpoint-invalid",
        "endpoint",
        "The attested endpoint contains whitespace, control, or backslash characters that cannot be normalized."
      )
    };
  }
  if (raw.includes("?") || raw.includes("#")) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "source-endpoint-query-or-fragment-forbidden",
        "endpoint",
        "Query and fragment are not permitted in the endpoint attestation; the collection must correspond to a fixed base path."
      )
    };
  }
  if (raw.includes("%")) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "source-endpoint-encoding-forbidden",
        "endpoint",
        "Percent-encoding is not permitted in the endpoint attestation so that path and query boundaries cannot be obscured."
      )
    };
  }
  if (raw.startsWith("//") || ENDPOINT_DOT_SEGMENT_PATTERN.test(raw)) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "source-endpoint-invalid",
        "endpoint",
        "Protocol-relative URLs and dot segments are not permitted in the endpoint attestation."
      )
    };
  }

  const absolute = /^[a-z][a-z\d+.-]*:/i.test(raw);
  let endpointApiVersion = null;
  let origin = null;
  let path;

  if (absolute) {
    let url;
    try {
      url = new URL(raw);
    } catch {
      return {
        valid: false,
        violation: sourceContractViolation("source-endpoint-invalid", "endpoint", "The attested absolute endpoint is not a valid URL.")
      };
    }
    origin = url.origin.toLocaleLowerCase("en");
    if (url.protocol !== "https:" || url.username || url.password || url.port || origin !== sourceContract.absoluteOrigin) {
      return {
        valid: false,
        violation: sourceContractViolation(
          "source-endpoint-untrusted-origin",
          "endpoint",
          `The absolute endpoint must use exactly ${sourceContract.absoluteOrigin}.`,
          { expectedOrigin: sourceContract.absoluteOrigin, actualOrigin: origin }
        )
      };
    }
    path = url.pathname;
  } else {
    path = raw.startsWith("/") ? raw : `/${raw}`;
  }

  if (path.includes("//") || ENDPOINT_DOT_SEGMENT_PATTERN.test(path)) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "source-endpoint-invalid",
        "endpoint",
        "The attested endpoint contains empty or relative path segments."
      )
    };
  }

  const segments = path.split("/").filter(Boolean);
  if (sourceContract.versionInAbsolutePath && absolute) {
    endpointApiVersion = String(segments.shift() || "").toLocaleLowerCase("en");
    if (!endpointApiVersion) {
      return {
        valid: false,
        violation: sourceContractViolation(
          "source-endpoint-api-version-missing",
          "endpoint",
          "An absolute Microsoft Graph endpoint must attest the API version as its first path segment."
        )
      };
    }
  } else if (sourceContract.versionInAbsolutePath && segments.length && GRAPH_API_VERSION_PATTERN.test(segments[0])) {
    endpointApiVersion = String(segments.shift()).toLocaleLowerCase("en");
  }

  if (endpointApiVersion && !["v1.0", "beta"].includes(endpointApiVersion)) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "source-endpoint-api-version-unsupported",
        "endpoint",
        `The Microsoft Graph version ${endpointApiVersion} attested in the endpoint is unknown.`,
        { endpointApiVersion }
      )
    };
  }
  if (endpointApiVersion && endpointApiVersion !== declaredApiVersion) {
    return {
      valid: false,
      violation: sourceContractViolation(
        "source-endpoint-api-version-mismatch",
        "endpoint",
        "The API version in the endpoint and sources[].apiVersion contradict each other.",
        { declaredApiVersion, endpointApiVersion }
      )
    };
  }

  const normalizedPath = segments.length ? `/${segments.join("/")}`.toLocaleLowerCase("en") : "/";
  return {
    valid: true,
    normalizedEndpoint: {
      origin,
      path: normalizedPath,
      apiVersion: endpointApiVersion || declaredApiVersion
    }
  };
}

function endpointMatchesCollection(normalizedPath, collectionContract) {
  if (collectionContract.exactPaths.includes(normalizedPath)) return true;
  return (collectionContract.pathPatterns || []).some(pattern => new RegExp(pattern, "u").test(normalizedPath));
}

/**
 * Checks one source's collector attestation against the exported source
 * contract. It performs no network request and cannot attest an HTTP method.
 */
export function validateTenantSnapshotSourceAttestation(source) {
  const sourceKind = typeof source?.kind === "string" ? source.kind : "";
  const sourceContract = TENANT_SNAPSHOT_SOURCE_CONTRACT.sources[sourceKind];
  const violations = [];

  if (!sourceContract) {
    violations.push(sourceContractViolation(
      "source-kind-unsupported",
      "kind",
      `No versioned source contract is registered for ${sourceKind || "the source"}.`,
      { sourceKind }
    ));
    return {
      contractVersion: TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION,
      evidenceModel: TENANT_SNAPSHOT_SOURCE_CONTRACT.evidenceModel,
      valid: false,
      authorityCapable: false,
      normalizedEndpoint: null,
      violations
    };
  }

  if (!sourceContract.authorityCapable) {
    return {
      contractVersion: TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION,
      evidenceModel: TENANT_SNAPSHOT_SOURCE_CONTRACT.evidenceModel,
      valid: true,
      authorityCapable: false,
      normalizedEndpoint: null,
      violations
    };
  }

  const apiVersionRaw = typeof source?.apiVersion === "string" ? source.apiVersion : "";
  const apiVersion = apiVersionRaw.trim().toLocaleLowerCase("en");
  if (!apiVersion) {
    violations.push(sourceContractViolation(
      "api-source-version-missing",
      "apiVersion",
      "An API source requires the API version that was actually used."
    ));
  }

  const collections = Array.isArray(source?.collections) ? source.collections : [];
  const supportedCollectionContracts = collections
    .map(collection => sourceContract.collections[collection])
    .filter(Boolean);
  const allowedVersions = [...new Set(supportedCollectionContracts.flatMap(collection => collection.apiVersions))].sort();
  if (apiVersion && (!allowedVersions.length || !allowedVersions.includes(apiVersion))) {
    violations.push(sourceContractViolation(
      "source-api-version-unsupported",
      "apiVersion",
      `${sourceKind} does not support the API version ${apiVersion} for the declared collections.`,
      { sourceKind, apiVersion, allowedVersions }
    ));
  }

  const endpointResult = normalizeSourceEndpoint(source?.endpoint, sourceContract, apiVersion);
  if (!endpointResult.valid) violations.push(endpointResult.violation);

  collections.forEach((collection, collectionIndex) => {
    const collectionContract = sourceContract.collections[collection];
    if (!collectionContract) {
      violations.push(sourceContractViolation(
        "source-collection-kind-mismatch",
        "collections",
        `${sourceKind} must not declare ${collection} as a collected collection.`,
        { sourceKind, collection, collectionIndex }
      ));
      return;
    }
    if (apiVersion && !collectionContract.apiVersions.includes(apiVersion)) {
      violations.push(sourceContractViolation(
        "source-api-version-collection-mismatch",
        "collections",
        `${apiVersion} is not allowed for ${sourceKind}/${collection}.`,
        { sourceKind, collection, collectionIndex, apiVersion, allowedVersions: collectionContract.apiVersions }
      ));
    }
    if (endpointResult.valid && !endpointMatchesCollection(endpointResult.normalizedEndpoint.path, collectionContract)) {
      violations.push(sourceContractViolation(
        "source-endpoint-collection-mismatch",
        "collections",
        `The endpoint ${endpointResult.normalizedEndpoint.path} is not approved for ${sourceKind}/${collection}.`,
        {
          sourceKind,
          collection,
          collectionIndex,
          normalizedEndpoint: endpointResult.normalizedEndpoint.path
        }
      ));
    }
  });

  return {
    contractVersion: TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION,
    evidenceModel: TENANT_SNAPSHOT_SOURCE_CONTRACT.evidenceModel,
    valid: violations.length === 0,
    authorityCapable: sourceContract.authorityCapable && violations.length === 0,
    normalizedEndpoint: endpointResult.valid ? endpointResult.normalizedEndpoint : null,
    violations
  };
}

const isAuthorityCapableSource = (source, attestation = validateTenantSnapshotSourceAttestation(source)) => source?.status === "complete"
  && source?.readOnly === true
  && AUTHORITY_CAPABLE_SOURCE_KINDS.has(source?.kind)
  && attestation.valid
  && attestation.authorityCapable;

function normalizedId(value) {
  const id = typeof value === "string" || typeof value === "number" ? String(value).trim() : "";
  return UUID_PATTERN.test(id) ? id.toLowerCase() : id;
}

function stableValue(value) {
  if (Array.isArray(value)) return `[${value.map(stableValue).join(",")}]`;
  if (asRecord(value)) {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stableValue(value[key])}`).join(",")}}`;
  }
  if (value === undefined) return "undefined";
  if (typeof value === "number" && Number.isNaN(value)) return "number:NaN";
  return `${typeof value}:${JSON.stringify(value)}`;
}

/**
 * Identity of a record within its collection. The machine inventory and the
 * portal may each describe the same device group once, under the same ID.
 */
export function snapshotRecordKey(collection, entity, id) {
  return collection === "deviceGroupObservations" ? `${entity?.sourceKind}\u0000${id}` : id;
}

/** The stable ID in a key of `snapshotRecordKey`. */
export function snapshotRecordId(key) {
  return key.slice(key.indexOf("\u0000") + 1);
}

function entityBody(entity) {
  return asRecord(entity?.raw) || asRecord(entity?.payload) || entity;
}

function entityBodyPath(entity, path) {
  if (asRecord(entity?.raw)) return childPath(path, "raw");
  if (asRecord(entity?.payload)) return childPath(path, "payload");
  return path;
}

function entityIds(entity, extraFields = []) {
  const body = entityBody(entity);
  const values = [entity?.sourceId, entity?.id, entity?.externalId, body?.id, body?.externalId];
  for (const field of extraFields) values.push(body?.[field]);
  return new Set(values.map(normalizedId).filter(Boolean));
}

function indexCollection(data, collection, extraFields = []) {
  const index = new Set();
  const entities = Array.isArray(data?.[collection]) ? data[collection] : [];
  for (const entity of entities) {
    if (!asRecord(entity)) continue;
    for (const id of entityIds(entity, extraFields)) index.add(id);
  }
  return index;
}

function compareDiagnostics(left, right) {
  const severity = { error: 0, warning: 1, info: 2 };
  const compareText = (a, b) => a < b ? -1 : a > b ? 1 : 0;
  return (severity[left.severity] ?? 9) - (severity[right.severity] ?? 9)
    || compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message);
}

/**
 * Validates cross-object semantics after JSON Schema validation. It deliberately
 * performs no JSON Schema validation and never mutates the supplied snapshot.
 */
export function validateTenantSnapshotSemantics(snapshot, options = {}) {
  const diagnostics = [];
  const add = (severity, code, path, message, details) => {
    const diagnostic = { severity, code, path, message };
    if (details && Object.keys(details).length) diagnostic.details = details;
    diagnostics.push(diagnostic);
  };

  if (!asRecord(snapshot)) {
    add("error", "snapshot-not-object", "", "The semantic check expects a schema-validated snapshot as an object.");
    return finishResult(snapshot, diagnostics, [], new Map(), [], []);
  }

  const data = asRecord(snapshot.data);
  const sources = Array.isArray(snapshot.sources) ? snapshot.sources : [];
  const requiredCollections = Array.isArray(snapshot.requiredCollections)
    ? [...new Set(snapshot.requiredCollections.filter(collection => TENANT_SNAPSHOT_DATA_COLLECTIONS.includes(collection)))]
    : [];
  const declaredSourceKinds = new Set();
  const sourceIds = new Map();
  const sourceAttestations = [];
  const coverageByCollection = new Map(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [collection, []]));

  const capturedAt = timestamp(snapshot.capturedAt);
  const publishedAt = timestamp(snapshot.publishedAt);
  if (!Number.isFinite(capturedAt)) {
    add("error", "timestamp-runtime-unsupported", "/capturedAt", "capturedAt must also be unambiguously processable as a point in time by the runtime; leap seconds are not accepted.");
  }
  if (snapshot.publishedAt != null && !Number.isFinite(publishedAt)) {
    add("error", "timestamp-runtime-unsupported", "/publishedAt", "publishedAt must also be unambiguously processable as a point in time by the runtime; leap seconds are not accepted.");
  }
  if (Number.isFinite(capturedAt) && Number.isFinite(publishedAt) && publishedAt < capturedAt) {
    add("error", "snapshot-published-before-captured", "/publishedAt", "publishedAt must not be earlier than capturedAt.");
  }

  if (!requiredCollections.length) {
    add("error", "required-collections-empty", "/requiredCollections", "The snapshot must explicitly name the collections required for its authority.");
  }

  for (const field of ["name", "release", "normalizerVersion"]) {
    if (typeof snapshot.producer?.[field] !== "string" || !snapshot.producer[field].trim()) {
      add("error", "producer-provenance-empty", `/producer/${field}`, `producer.${field} must contain a non-empty provenance value.`, { field });
    }
  }

  sources.forEach((source, index) => {
    const path = `/sources/${index}`;
    if (!asRecord(source)) return;

    const id = normalizedId(source.id);
    if (!id) {
      add("error", "empty-source-id", childPath(path, "id"), "A source requires a non-empty stable ID.");
    } else if (sourceIds.has(id)) {
      add("error", "duplicate-source-id", childPath(path, "id"), `The source ID ${id} occurs more than once.`, {
        id,
        firstPath: sourceIds.get(id)
      });
    } else {
      sourceIds.set(id, childPath(path, "id"));
    }

    if (typeof source.kind === "string" && source.kind) declaredSourceKinds.add(source.kind);

    const sourceAttestation = validateTenantSnapshotSourceAttestation(source);
    sourceAttestations[index] = sourceAttestation;
    sourceAttestation.violations.forEach(violation => {
      const violationPath = violation.field === "collections" && Number.isInteger(violation.details.collectionIndex)
        ? `${path}/collections/${violation.details.collectionIndex}`
        : childPath(path, violation.field);
      add("error", violation.code, violationPath, violation.message, {
        sourceContractVersion: sourceAttestation.contractVersion,
        evidenceModel: sourceAttestation.evidenceModel,
        ...violation.details
      });
    });

    const sourceCollections = Array.isArray(source.collections) ? source.collections : [];
    if (!sourceCollections.length) {
      add("error", "source-collections-empty", childPath(path, "collections"), "A source must explicitly name the collections it actually read.");
    }
    sourceCollections.forEach(collection => {
      if (!TENANT_SNAPSHOT_DATA_COLLECTIONS.includes(collection)) return;
      coverageByCollection.get(collection).push({ source, sourceIndex: index, sourceAttestation });
    });

    if (source.readOnly !== true) {
      add("error", "source-not-read-only", childPath(path, "readOnly"), "Tenant snapshots may only use sources that the collector attests as read-only.");
    }

    if (source.status === "complete") {
      if (!source.completedAt) {
        add("error", "complete-source-without-completion", childPath(path, "completedAt"), "A complete source requires a completion time.");
      }
      if (Array.isArray(source.errors) && source.errors.length) {
        add("error", "complete-source-with-errors", childPath(path, "errors"), "A source marked as complete must not contain source errors.", {
          errorCount: source.errors.length
        });
      }
      if (source.kind !== "portal-evidence" && (!Number.isInteger(source.pages) || source.pages < 1)) {
        add("error", "complete-source-without-page", childPath(path, "pages"), "A complete API source must demonstrate at least one successfully read page.");
      }
    }

    const startedAt = timestamp(source.startedAt);
    const completedAt = timestamp(source.completedAt);
    if (!Number.isFinite(startedAt)) {
      add("error", "timestamp-runtime-unsupported", childPath(path, "startedAt"), "startedAt must also be unambiguously processable as a point in time by the runtime; leap seconds are not accepted.");
    }
    if (source.completedAt != null && !Number.isFinite(completedAt)) {
      add("error", "timestamp-runtime-unsupported", childPath(path, "completedAt"), "completedAt must also be unambiguously processable as a point in time by the runtime; leap seconds are not accepted.");
    }
    if (Number.isFinite(startedAt) && Number.isFinite(completedAt) && completedAt < startedAt) {
      add("error", "source-completed-before-started", childPath(path, "completedAt"), "completedAt must not be earlier than startedAt.");
    }
    if (Number.isFinite(publishedAt) && Number.isFinite(startedAt) && startedAt > publishedAt) {
      add("error", "source-started-after-published", childPath(path, "startedAt"), "A source must not start only after the snapshot was published.");
    }
    if (Number.isFinite(publishedAt) && Number.isFinite(completedAt) && completedAt > publishedAt) {
      add("error", "source-completed-after-published", childPath(path, "completedAt"), "A source must not be completed after the snapshot was published.");
    }
  });

  if (snapshot.status === "complete") {
    if (snapshot.publishedAt == null) {
      add("error", "complete-snapshot-without-publication", "/publishedAt", "A complete snapshot requires a publication time.");
    }
    if (!sources.length) {
      add("error", "complete-snapshot-without-sources", "/sources", "A complete snapshot requires at least one completely read source.");
    }
    sources.forEach((source, index) => {
      if (source?.status !== "complete") {
        add("error", "complete-snapshot-has-incomplete-source", `/sources/${index}/status`, "A complete snapshot must not contain an incomplete source.", {
          sourceStatus: String(source?.status ?? "missing")
        });
      }
    });
    requiredCollections.forEach(collection => {
      const covered = coverageByCollection.get(collection)?.some(({ source, sourceAttestation }) => isAuthorityCapableSource(source, sourceAttestation));
      if (!covered) {
        add("error", "required-collection-uncovered", "/requiredCollections", `The required collection ${collection} was not covered by any complete read-only source.`, { collection });
      }
    });
  } else {
    add("warning", "snapshot-non-authoritative", "/status", `Snapshot status ${String(snapshot.status)} is not authoritative; missing entities must not be interpreted as deletions.`, {
      status: String(snapshot.status)
    });
  }

  if (!data) {
    add("error", "snapshot-data-unavailable", "/data", "Without a data section, no functional semantics can be checked.");
    return finishResult(snapshot, diagnostics, sources, coverageByCollection, requiredCollections, sourceAttestations);
  }

  for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) {
    const entities = data[collection];
    if (!Array.isArray(entities)) continue;
    const stableIds = new Map();

    entities.forEach((entity, index) => {
      const path = `/data/${collection}/${index}`;
      if (!asRecord(entity)) return;

      const stableId = normalizedId(entity.sourceId);
      const recordKey = snapshotRecordKey(collection, entity, stableId);
      if (!stableId) {
        add("error", "empty-entity-source-id", childPath(path, "sourceId"), "A snapshot entity requires a non-empty stable sourceId.", { collection });
      } else if (stableIds.has(recordKey)) {
        add("error", "duplicate-entity-source-id", childPath(path, "sourceId"), `The stable ID ${stableId} occurs more than once in ${collection}.`, {
          collection,
          id: stableId,
          firstPath: stableIds.get(recordKey)
        });
      } else {
        stableIds.set(recordKey, childPath(path, "sourceId"));
      }

      const body = entityBody(entity);
      const bodyPath = entityBodyPath(entity, path);
      const entityCapturedAt = timestamp(entity.capturedAt);
      if (!Number.isFinite(entityCapturedAt)) {
        add("error", "timestamp-runtime-unsupported", childPath(path, "capturedAt"), "capturedAt must also be unambiguously processable as a point in time by the runtime; leap seconds are not accepted.");
      }
      if (Number.isFinite(capturedAt) && Number.isFinite(entityCapturedAt) && entityCapturedAt < capturedAt) {
        add("error", "entity-captured-before-snapshot", childPath(path, "capturedAt"), "An entity must not lie before the capture window of the snapshot.");
      }
      if (Number.isFinite(publishedAt) && Number.isFinite(entityCapturedAt) && entityCapturedAt > publishedAt) {
        add("error", "entity-captured-after-publication", childPath(path, "capturedAt"), "An entity must not have been captured only after the snapshot was published.");
      }
      const bodyId = normalizedId(body?.id);
      if (Object.hasOwn(body, "id") && !bodyId) {
        add("error", "empty-payload-id", childPath(bodyPath, "id"), "An existing payload ID must not be empty or consist only of whitespace.", { collection });
      }
      if (stableId && bodyId && stableId !== bodyId) {
        add(snapshot.status === "complete" ? "error" : "warning", "source-id-payload-id-mismatch", childPath(bodyPath, "id"), "sourceId and payload ID differ; the stable source identity is ambiguous for backup and restore.", {
          sourceId: stableId,
          payloadId: bodyId
        });
      }

      const sourceKind = typeof entity.sourceKind === "string" ? entity.sourceKind : "";
      if (sourceKind) {
        if (!EXPECTED_SOURCE_KINDS[collection].has(sourceKind)) {
          add("error", "collection-source-kind-mismatch", childPath(path, "sourceKind"), `${sourceKind} is not a permitted origin for ${collection}.`, {
            collection,
            sourceKind
          });
        }
        const collectionCoveredByKind = coverageByCollection.get(collection)?.some(({ source }) => source?.kind === sourceKind);
        if (!declaredSourceKinds.has(sourceKind) || !collectionCoveredByKind) {
          add("error", "undeclared-entity-source-kind", childPath(path, "sourceKind"), `For the entity origin ${sourceKind}, no source run exists that covers ${collection}.`, {
            sourceKind
          });
        }
        if (!AUTHORITY_CAPABLE_SOURCE_KINDS.has(sourceKind)) {
          const requiredCompleteCollection = snapshot.status === "complete" && requiredCollections.includes(collection);
          add(requiredCompleteCollection ? "error" : "warning", "non-authoritative-entity-provenance", childPath(path, "sourceKind"), `${sourceKind} is supporting evidence only and must not receive deletion or baseline authority in ${collection}.`, {
            collection,
            sourceKind
          });
        }
      }

      if (Object.hasOwn(body, "tenantId")) {
        const tenantId = normalizedId(body.tenantId);
        const snapshotTenantId = normalizedId(snapshot.tenant?.id);
        if (tenantId && snapshotTenantId && tenantId !== snapshotTenantId) {
          add("error", "tenant-id-mismatch", childPath(bodyPath, "tenantId"), "An entity refers to a different tenant than the snapshot.", {
            expectedTenantId: snapshotTenantId,
            actualTenantId: tenantId
          });
        }
      }
    });
  }

  validateKnownSetArrays(snapshot, data, add);
  validateReferences(snapshot, data, add, options);

  return finishResult(snapshot, diagnostics, sources, coverageByCollection, requiredCollections, sourceAttestations);
}

function validateSetArray(values, path, field, add) {
  if (!Array.isArray(values)) return;
  const seen = new Map();
  values.forEach((item, index) => {
    const normalizedItem = typeof item === "string" ? item.trim() : item;
    if (typeof item === "string" && !normalizedItem) {
      add("error", "empty-set-value", childPath(path, index), `${field} contains an empty set value.`, { field });
      return;
    }
    const canonical = stableValue(typeof normalizedItem === "string" ? normalizedItem.toLocaleLowerCase("en") : normalizedItem);
    if (seen.has(canonical)) {
      add("error", "duplicate-set-value", childPath(path, index), `${field} contains the same set value more than once.`, {
        field,
        firstPath: seen.get(canonical)
      });
    } else {
      seen.set(canonical, childPath(path, index));
    }
  });
}

function validateKnownSetArrays(snapshot, data, add) {
  validateSetArray(snapshot.tenant?.verifiedDomains, "/tenant/verifiedDomains", "verifiedDomains", add);
  (snapshot.sources || []).forEach((source, index) => {
    validateSetArray(source?.requestIds, `/sources/${index}/requestIds`, "requestIds", add);
    validateSetArray(source?.collections, `/sources/${index}/collections`, "collections", add);
  });
  validateSetArray(snapshot.requiredCollections, "/requiredCollections", "requiredCollections", add);

  forEachBody(data, "defenderRoleDefinitions", (body, bodyPath) => {
    if (!Array.isArray(body.rolePermissions)) return;
    body.rolePermissions.forEach((permission, index) => {
      if (!asRecord(permission)) return;
      for (const field of ["allowedResourceActions", "excludedResourceActions"]) {
        validateSetArray(permission[field], `${bodyPath}/rolePermissions/${index}/${field}`, field, add);
      }
    });
  });

  for (const [collection, fields] of Object.entries(COLLECTION_SET_ARRAY_KEYS)) {
    forEachBody(data, collection, (body, bodyPath) => {
      for (const field of fields) validateSetArray(body[field], childPath(bodyPath, field), field, add);
    });
  }
}

function validateReferences(snapshot, data, add, options) {
  const referenceSeverity = snapshot.status === "complete" ? "error" : "warning";
  const defenderRoles = indexCollection(data, "defenderRoleDefinitions");
  const entraRoles = indexCollection(data, "entraRoleDefinitions", ["templateId"]);
  const principals = indexCollection(data, "principals", ["userPrincipalName"]);
  const customScopes = indexCollection(data, "defenderCustomAppScopes", ["appScopeId", "scopeId"]);
  const deviceGroups = indexCollection(data, "deviceGroupObservations", ["rbacGroupId", "groupId"]);
  const knownWorkloadScopes = new Set([
    ...DEFAULT_WORKLOAD_APP_SCOPE_IDS,
    ...(Array.isArray(options.knownWorkloadAppScopeIds) ? options.knownWorkloadAppScopeIds.map(String) : [])
  ]);

  const validateOne = ({ value, path, target, relation, required = true, severity = referenceSeverity }) => {
    const id = normalizedId(value);
    if (!id) {
      if (required) add("error", "missing-reference-value", path, `${relation} requires a non-empty reference.`, { relation });
      return;
    }
    if (!target.has(id)) {
      add(severity, "unresolved-reference", path, `${relation} refers to the unknown ID ${id}.`, {
        relation,
        referencedId: id
      });
    }
  };

  const validatePrincipalFields = (body, bodyPath, relation, required) => {
    const references = [];
    if (Object.hasOwn(body, "principalId")) references.push({ value: body.principalId, path: childPath(bodyPath, "principalId") });
    if (Object.hasOwn(body, "principalIds")) {
      if (!Array.isArray(body.principalIds)) {
        add("error", "reference-list-not-array", childPath(bodyPath, "principalIds"), `${relation} expects principalIds as an array.`, { relation });
      } else {
        body.principalIds.forEach((value, index) => references.push({ value, path: childPath(childPath(bodyPath, "principalIds"), index) }));
      }
    }
    if (required && !references.length) {
      add("error", "missing-reference-value", childPath(bodyPath, "principalIds"), `${relation} requires at least one assignment target.`, { relation });
      return;
    }
    references.forEach(reference => validateOne({ ...reference, target: principals, relation }));
  };

  const validateAssignments = (collection, roleIndex, relation) => {
    forEachBody(data, collection, (body, bodyPath) => {
      validateOne({
        value: body.roleDefinitionId,
        path: childPath(bodyPath, "roleDefinitionId"),
        target: roleIndex,
        relation: `${relation}.roleDefinition`,
        // A missing role definition does not destroy the assignment evidence.
        // The importer retains it in a review-required placeholder role whose
        // permissions remain unknown. Principals and scopes stay strict.
        severity: "warning"
      });
      validatePrincipalFields(body, bodyPath, `${relation}.principal`, true);
    });
  };

  validateAssignments("defenderRoleAssignments", defenderRoles, "defenderRoleAssignment");
  validateAssignments("entraRoleAssignments", entraRoles, "entraRoleAssignment");
  validateAssignments("pimActiveInstances", entraRoles, "pimActiveInstance");
  validateAssignments("pimEligibleInstances", entraRoles, "pimEligibleInstance");

  forEachBody(data, "defenderRoleAssignments", (body, bodyPath) => {
    if (!Object.hasOwn(body, "appScopeIds")) return;
    if (!Array.isArray(body.appScopeIds)) {
      add("error", "reference-list-not-array", childPath(bodyPath, "appScopeIds"), "Defender appScopeIds must be an array.", { relation: "defenderRoleAssignment.appScope" });
      return;
    }
    if (!body.appScopeIds.length) {
      add(referenceSeverity, "empty-app-scope-set", childPath(bodyPath, "appScopeIds"), "A Defender role assignment requires at least one custom app scope; tenant-wide is represented explicitly as '/'.", {
        relation: "defenderRoleAssignment.appScope"
      });
    }
    body.appScopeIds.forEach((value, index) => {
      const id = normalizedId(value);
      const path = childPath(childPath(bodyPath, "appScopeIds"), index);
      if (!id || customScopes.has(id) || knownWorkloadScopes.has(id)) return;
      if (STRUCTURED_APP_SCOPE_PATTERN.test(id)) {
        add(referenceSeverity, "unresolved-reference", path, `defenderRoleAssignment.appScope refers to the unknown ID ${id}.`, {
          relation: "defenderRoleAssignment.appScope",
          referencedId: id
        });
        return;
      }
      add("warning", "unknown-app-scope", path, `The custom app scope ${id} is neither explicitly imported nor documented as a known workload scope.`, {
        referencedId: id
      });
    });
  });

  forEachBody(data, "groupMemberships", (body, bodyPath) => {
    for (const field of ["groupId", "memberId", "principalId", "parentGroupId", "childGroupId"]) {
      if (!Object.hasOwn(body, field)) continue;
      validateOne({
        value: body[field],
        path: childPath(bodyPath, field),
        target: principals,
        relation: `groupMembership.${field}`,
        required: false
      });
    }
    for (const field of ["memberIds", "principalIds", "groupIds"]) {
      if (!Object.hasOwn(body, field)) continue;
      if (!Array.isArray(body[field])) {
        add("error", "reference-list-not-array", childPath(bodyPath, field), `groupMembership.${field} must be an array.`, { relation: `groupMembership.${field}` });
        continue;
      }
      body[field].forEach((value, index) => validateOne({
        value,
        path: childPath(childPath(bodyPath, field), index),
        target: principals,
        relation: `groupMembership.${field}`,
        required: false
      }));
    }
  });

  forEachBody(data, "deviceGroupObservations", (body, bodyPath) => {
    if (!Object.hasOwn(body, "accessGroupIds")) return;
    if (!Array.isArray(body.accessGroupIds)) {
      add("error", "reference-list-not-array", childPath(bodyPath, "accessGroupIds"), "deviceGroupObservation.accessGroupIds must be an array.", { relation: "deviceGroupObservation.accessGroup" });
      return;
    }
    body.accessGroupIds.forEach((value, index) => validateOne({
      value,
      path: childPath(childPath(bodyPath, "accessGroupIds"), index),
      target: principals,
      relation: "deviceGroupObservation.accessGroup",
      required: false
    }));
  });

  forEachBody(data, "devices", (body, bodyPath) => {
    for (const field of ["rbacGroupId", "machineGroupId", "deviceGroupId"]) {
      if (!Object.hasOwn(body, field)) continue;
      const id = normalizedId(body[field]);
      if (!id || id === "0") continue;
      validateOne({
        value: body[field],
        path: childPath(bodyPath, field),
        target: deviceGroups,
        relation: `device.${field}`,
        required: false
      });
    }
  });
}

function forEachBody(data, collection, visit) {
  const entities = Array.isArray(data?.[collection]) ? data[collection] : [];
  entities.forEach((entity, index) => {
    if (!asRecord(entity)) return;
    const path = `/data/${collection}/${index}`;
    visit(entityBody(entity), entityBodyPath(entity, path), entity, index);
  });
}

function finishResult(snapshot, diagnostics, sources, coverageByCollection, requiredCollections, sourceAttestations) {
  diagnostics.sort(compareDiagnostics);
  const counts = diagnostics.reduce((result, diagnostic) => {
    result[diagnostic.severity] = (result[diagnostic.severity] || 0) + 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  const valid = counts.error === 0;
  const status = asRecord(snapshot) ? snapshot.status : undefined;
  const reasonCodes = [];
  if (status !== "complete") reasonCodes.push("snapshot-not-complete");
  if (!sources.length) reasonCodes.push("sources-unavailable");
  if (sources.some(source => source?.status !== "complete")) reasonCodes.push("sources-incomplete");
  if (sources.some(source => source?.readOnly !== true)) reasonCodes.push("source-write-capable");
  if (sources.some((source, index) => AUTHORITY_CAPABLE_SOURCE_KINDS.has(source?.kind) && !sourceAttestations[index]?.valid)) {
    reasonCodes.push("source-contract-untrusted");
  }
  if (!valid) reasonCodes.push("semantic-errors");
  const baseEligible = status === "complete" && valid && sources.length > 0
    && sources.every(source => source?.status === "complete" && source?.readOnly === true);
  const requiredCollectionSet = new Set(requiredCollections);
  const data = asRecord(snapshot)?.data;
  const authoritativeCollections = baseEligible
    ? TENANT_SNAPSHOT_DATA_COLLECTIONS.filter(collection => requiredCollectionSet.has(collection)
      && coverageByCollection.get(collection)?.some(({ source, sourceAttestation }) => isAuthorityCapableSource(source, sourceAttestation))
      && (Array.isArray(data?.[collection])
        ? data[collection].every(entity => AUTHORITY_CAPABLE_SOURCE_KINDS.has(entity?.sourceKind))
        : false))
    : [];
  const authoritativeSet = new Set(authoritativeCollections);
  const requiredCovered = requiredCollections.length > 0 && requiredCollections.every(collection => authoritativeSet.has(collection));
  if (!requiredCovered) reasonCodes.push("required-collections-uncovered");
  const authoritative = baseEligible && requiredCovered;

  return {
    apiVersion: TENANT_SNAPSHOT_SEMANTICS_API_VERSION,
    sourceContractVersion: TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION,
    valid,
    authoritative,
    authoritativeCollections: authoritative ? authoritativeCollections : [],
    authority: {
      eligible: authoritative,
      reasonCodes: [...new Set(reasonCodes)].sort()
    },
    counts,
    diagnostics
  };
}
