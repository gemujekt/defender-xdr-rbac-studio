import { TENANT_SNAPSHOT_DATA_COLLECTIONS, snapshotRecordId, snapshotRecordKey } from "./tenant-snapshot-semantics.mjs";

export const TENANT_SNAPSHOT_DRIFT_API_VERSION = "1.1.0";

const clone = value => value == null ? value : structuredClone(value);
const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SNAPSHOT_SET_ARRAY_PATHS = new Set([
  "/requiredCollections",
  "/tenant/verifiedDomains",
  "/sources/*/collections",
  "/sources/*/requestIds"
]);
const ENTITY_SET_ARRAY_PATHS = Object.freeze({
  defenderRoleDefinitions: new Set([
    "/rolePermissions",
    "/rolePermissions/*/allowedResourceActions",
    "/rolePermissions/*/excludedResourceActions",
    "/inheritsPermissionsFrom"
  ]),
  entraRoleDefinitions: new Set([
    "/rolePermissions",
    "/rolePermissions/*/allowedResourceActions",
    "/rolePermissions/*/excludedResourceActions",
    "/inheritsPermissionsFrom"
  ]),
  defenderRoleAssignments: new Set(["/principalIds", "/appScopeIds", "/directoryScopeIds"]),
  entraRoleAssignments: new Set(["/principalIds", "/appScopeIds", "/directoryScopeIds"]),
  pimActiveInstances: new Set(["/principalIds", "/appScopeIds", "/directoryScopeIds"]),
  pimEligibleInstances: new Set(["/principalIds", "/appScopeIds", "/directoryScopeIds"]),
  groupMemberships: new Set(["/memberIds", "/principalIds", "/groupIds"]),
  deviceGroupObservations: new Set(["/accessGroupIds", "/deviceIds"])
});

function normalizedId(value) {
  const id = String(value ?? "").trim();
  return UUID_PATTERN.test(id) ? id.toLowerCase() : id;
}

function appendPointer(path, token) {
  return `${path}/${pointerToken(token)}`;
}

function normalizedSnapshotPath(path) {
  return path.replace(/^\/sources\/[^/]+\//, "/sources/*/");
}

function isKnownSetArray({ scope = "unknown", collection = null, path = "" } = {}) {
  if (scope === "snapshot") return SNAPSHOT_SET_ARRAY_PATHS.has(normalizedSnapshotPath(path));
  if (scope === "entity") return ENTITY_SET_ARRAY_PATHS[collection]?.has(path) === true;
  return false;
}

function canonicalValue(value, context = {}) {
  const { path = "" } = context;
  if (Array.isArray(value)) {
    const items = value.map(item => canonicalValue(item, { ...context, path: appendPointer(path, "*") }));
    return isKnownSetArray(context)
      ? items.sort((left, right) => stableString(left).localeCompare(stableString(right), "en"))
      : items;
  }
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort().map(key => [
      key,
      canonicalValue(value[key], { ...context, path: appendPointer(path, key) })
    ]));
  }
  return value;
}

function stableString(value, context = {}) {
  if (value === undefined) return "undefined";
  return JSON.stringify(canonicalValue(value, context));
}

function rawEntityPayload(entity) {
  if (asRecord(entity?.payload)) return entity.payload;
  if (asRecord(entity?.raw)) return entity.raw;
  const body = { ...(asRecord(entity) || {}) };
  for (const field of ["sourceId", "sourceKind", "capturedAt", "rawRef"]) delete body[field];
  return body;
}

function indexEntities(snapshot, collection) {
  const entities = Array.isArray(snapshot?.data?.[collection]) ? snapshot.data[collection] : [];
  const result = new Map();
  for (const entity of entities) {
    const id = normalizedId(entity?.sourceId ?? entity?.payload?.id ?? entity?.raw?.id);
    if (!id) throw new TypeError(`${collection} contains an entity without a stable sourceId.`);
    const key = snapshotRecordKey(collection, entity, id);
    if (result.has(key)) throw new TypeError(`${collection} contains the sourceId ${id} more than once.`);
    result.set(key, entity);
  }
  return result;
}

function changedPaths(before, after, path = "", context = {}, semanticPath = path) {
  if (stableString(before, { ...context, path: semanticPath }) === stableString(after, { ...context, path: semanticPath })) return [];
  if (Array.isArray(before) || Array.isArray(after) || !asRecord(before) || !asRecord(after)) {
    return [path || "/"];
  }
  const paths = [];
  const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
  for (const key of keys) {
    paths.push(...changedPaths(
      before[key],
      after[key],
      appendPointer(path, key),
      context,
      appendPointer(semanticPath, key)
    ));
  }
  return paths;
}

function scalarChange(classification, type, path, beforeValue, afterValue, extra = {}) {
  return {
    classification,
    type,
    path,
    beforeValue: beforeValue ?? null,
    afterValue: afterValue ?? null,
    ...extra
  };
}

function compareFields(before, after, fields, classification, prefix, extra = {}) {
  const changes = [];
  for (const field of fields) {
    const beforeValue = before?.[field];
    const afterValue = after?.[field];
    const path = appendPointer(prefix, field);
    const context = { scope: "snapshot", path };
    if (stableString(beforeValue, context) === stableString(afterValue, context)) continue;
    changes.push(scalarChange(classification, "updated", path, beforeValue, afterValue, extra));
  }
  return changes;
}

function sourceDescriptor(source) {
  if (!source) return null;
  return canonicalValue({
    id: source.id,
    kind: source.kind,
    collections: source.collections || [],
    apiVersion: source.apiVersion,
    endpoint: source.endpoint
  }, { scope: "snapshot", path: "/sources/*" });
}

function compareSources(previous, current) {
  const before = new Map((previous?.sources || []).map(source => [String(source.id), source]));
  const after = new Map((current?.sources || []).map(source => [String(source.id), source]));
  const changes = [];
  const ids = [...new Set([...before.keys(), ...after.keys()])].sort();
  for (const id of ids) {
    const oldSource = before.get(id);
    const newSource = after.get(id);
    if (!oldSource) {
      changes.push({
        classification: "api-contract",
        type: "source-added",
        path: `/sources/${pointerToken(id)}`,
        sourceId: id,
        beforeValue: null,
        afterValue: sourceDescriptor(newSource)
      });
      continue;
    }
    if (!newSource) {
      changes.push({
        classification: "api-contract",
        type: "source-removed",
        path: `/sources/${pointerToken(id)}`,
        sourceId: id,
        beforeValue: sourceDescriptor(oldSource),
        afterValue: null
      });
      continue;
    }
    changes.push(...compareFields(
      sourceDescriptor(oldSource),
      sourceDescriptor(newSource),
      ["kind", "collections", "apiVersion", "endpoint"],
      "api-contract",
      `/sources/${pointerToken(id)}`,
      { sourceId: id }
    ));
  }
  return changes;
}

function jsonType(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

function collectShape(value, path, shape) {
  const type = jsonType(value);
  const entry = shape.get(path) || { types: new Set(), typeCounts: new Map() };
  entry.types.add(type);
  entry.typeCounts.set(type, (entry.typeCounts.get(type) || 0) + 1);
  shape.set(path, entry);
  if (Array.isArray(value)) {
    for (const item of value) collectShape(item, `${path}/*`, shape);
  } else if (asRecord(value)) {
    for (const key of Object.keys(value).sort()) {
      collectShape(value[key], appendPointer(path, key), shape);
    }
  }
}

function entityShape(entity) {
  const shape = new Map();
  collectShape(rawEntityPayload(entity), "", shape);
  return shape;
}

function greatestCommonDivisor(left, right) {
  let a = Math.abs(left);
  let b = Math.abs(right);
  while (b) [a, b] = [b, a % b];
  return a || 1;
}

function parentPointer(path) {
  const separator = path.lastIndexOf("/");
  return separator <= 0 ? "" : path.slice(0, separator);
}

function shapeDescriptor(shape, path) {
  const entry = shape.get(path);
  if (!entry) return null;
  const observations = [...entry.typeCounts.values()].reduce((sum, count) => sum + count, 0);
  const lastToken = path.slice(path.lastIndexOf("/") + 1);
  const parentObjects = lastToken === "*"
    ? 0
    : shape.get(parentPointer(path))?.typeCounts.get("object") || 0;
  const divisor = parentObjects ? greatestCommonDivisor(observations, parentObjects) : 1;
  return {
    types: [...entry.types].sort(),
    typeCounts: Object.fromEntries([...entry.typeCounts.entries()].sort(([left], [right]) => left.localeCompare(right, "en"))),
    observations,
    presence: parentObjects
      ? {
          observed: observations,
          opportunities: parentObjects,
          ratio: `${observations / divisor}/${parentObjects / divisor}`,
          mode: observations === parentObjects ? "always" : "sometimes"
        }
      : null
  };
}

function compareProviderShapes(previous, current) {
  const changes = [];
  for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) {
    const beforeEntities = indexEntities(previous, collection);
    const afterEntities = indexEntities(current, collection);
    const matchedKeys = [...beforeEntities.keys()]
      .filter(key => afterEntities.has(key))
      .sort((left, right) => left.localeCompare(right, "en"));

    for (const key of matchedKeys) {
      const entityId = snapshotRecordId(key);
      const before = entityShape(beforeEntities.get(key));
      const after = entityShape(afterEntities.get(key));
      const pointers = [...new Set([...before.keys(), ...after.keys()])].sort();
      for (const pointer of pointers) {
        if (pointer === "") continue;
        const beforeValue = shapeDescriptor(before, pointer);
        const afterValue = shapeDescriptor(after, pointer);
        const path = `/data/${collection}/${pointerToken(entityId)}/payload${pointer}`;
        const evidence = { collection, entityId, evidenceBasis: "matched-stable-entity" };
        if (!beforeValue) {
          changes.push({
            classification: "provider-shape",
            type: "shape-added",
            path,
            ...evidence,
            beforeValue: null,
            afterValue
          });
        } else if (!afterValue) {
          changes.push({
            classification: "provider-shape",
            type: "shape-removed",
            path,
            ...evidence,
            beforeValue,
            afterValue: null
          });
        } else if (stableString(beforeValue.types) !== stableString(afterValue.types)) {
          changes.push({
            classification: "provider-shape",
            type: "shape-type-changed",
            path,
            ...evidence,
            beforeValue,
            afterValue
          });
        } else if (beforeValue.presence?.ratio !== afterValue.presence?.ratio) {
          changes.push({
            classification: "provider-shape",
            type: "shape-presence-changed",
            path,
            ...evidence,
            beforeValue,
            afterValue
          });
        }
      }
    }
  }
  return changes;
}

function minimumCostAssignment(costs) {
  const size = costs.length;
  const rowPotential = Array(size + 1).fill(0);
  const columnPotential = Array(size + 1).fill(0);
  const matchedRow = Array(size + 1).fill(0);
  const predecessor = Array(size + 1).fill(0);

  for (let row = 1; row <= size; row += 1) {
    matchedRow[0] = row;
    let column = 0;
    const minimum = Array(size + 1).fill(Number.POSITIVE_INFINITY);
    const used = Array(size + 1).fill(false);
    do {
      used[column] = true;
      const activeRow = matchedRow[column];
      let delta = Number.POSITIVE_INFINITY;
      let nextColumn = 0;
      for (let candidate = 1; candidate <= size; candidate += 1) {
        if (used[candidate]) continue;
        const cost = costs[activeRow - 1][candidate - 1] - rowPotential[activeRow] - columnPotential[candidate];
        if (cost < minimum[candidate]) {
          minimum[candidate] = cost;
          predecessor[candidate] = column;
        }
        if (minimum[candidate] < delta) {
          delta = minimum[candidate];
          nextColumn = candidate;
        }
      }
      for (let candidate = 0; candidate <= size; candidate += 1) {
        if (used[candidate]) {
          rowPotential[matchedRow[candidate]] += delta;
          columnPotential[candidate] -= delta;
        } else {
          minimum[candidate] -= delta;
        }
      }
      column = nextColumn;
    } while (matchedRow[column] !== 0);

    do {
      const previousColumn = predecessor[column];
      matchedRow[column] = matchedRow[previousColumn];
      column = previousColumn;
    } while (column !== 0);
  }

  const assignment = Array(size).fill(0);
  for (let column = 1; column <= size; column += 1) assignment[matchedRow[column] - 1] = column - 1;
  return assignment;
}

function alignKnownStructuredSetItems(before, after, context, semanticPath) {
  const childPath = appendPointer(semanticPath, "*");
  const itemContext = { ...context, path: childPath };
  const beforeItems = before
    .map(item => canonicalValue(item, itemContext))
    .sort((left, right) => stableString(left).localeCompare(stableString(right), "en"));
  const afterItems = after
    .map(item => canonicalValue(item, itemContext))
    .sort((left, right) => stableString(left).localeCompare(stableString(right), "en"));
  const costs = beforeItems.map(beforeItem => afterItems.map(afterItem =>
    changedValuePathsIgnoringShape(beforeItem, afterItem, "", context, childPath).length
  ));
  const assignment = minimumCostAssignment(costs);
  return beforeItems.map((beforeItem, index) => [beforeItem, afterItems[assignment[index]]]);
}

function changedValuePathsIgnoringShape(before, after, path = "", context = {}, semanticPath = path) {
  const valueContext = { ...context, path: semanticPath };
  if (stableString(before, valueContext) === stableString(after, valueContext)) return [];

  const beforeType = jsonType(before);
  const afterType = jsonType(after);
  if (beforeType !== afterType) return [];

  if (Array.isArray(before) && Array.isArray(after)) {
    if (before.length !== after.length) return [path || "/"];
    const knownSet = isKnownSetArray(valueContext);
    const normalizedBefore = canonicalValue(before, valueContext);
    const normalizedAfter = canonicalValue(after, valueContext);
    const structuredItems = normalizedBefore.every(item => asRecord(item) || Array.isArray(item))
      && normalizedAfter.every(item => asRecord(item) || Array.isArray(item));
    if (!knownSet && !structuredItems) return [path || "/"];
    const pairs = knownSet && structuredItems
      ? alignKnownStructuredSetItems(before, after, context, semanticPath)
      : normalizedBefore.map((item, index) => [item, normalizedAfter[index]]);
    return pairs.flatMap(([beforeItem, afterItem], index) =>
      changedValuePathsIgnoringShape(
        beforeItem,
        afterItem,
        appendPointer(path, index),
        context,
        appendPointer(semanticPath, "*")
      )
    );
  }

  if (asRecord(before) && asRecord(after)) {
    const paths = [];
    const commonKeys = Object.keys(before)
      .filter(key => Object.hasOwn(after, key))
      .sort();
    for (const key of commonKeys) {
      paths.push(...changedValuePathsIgnoringShape(
        before[key],
        after[key],
        appendPointer(path, key),
        context,
        appendPointer(semanticPath, key)
      ));
    }
    return paths;
  }

  return [path || "/"];
}

function compareTenantEntities(previous, current, authoritativeCollections) {
  const changes = [];
  const suppressed = [];
  const authority = new Set(authoritativeCollections);

  for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) {
    const before = indexEntities(previous, collection);
    const after = indexEntities(current, collection);
    const keys = [...new Set([...before.keys(), ...after.keys()])].sort();
    for (const key of keys) {
      const entityId = snapshotRecordId(key);
      const oldEntity = before.get(key);
      const newEntity = after.get(key);
      const path = `/data/${collection}/${pointerToken(entityId)}`;
      if (!oldEntity) {
        changes.push({ classification: "tenant-entity", type: "added", path, collection, entityId, changedPaths: ["/"] });
        continue;
      }
      if (!newEntity) {
        const removal = { classification: "tenant-entity", type: "removed", path, collection, entityId, changedPaths: ["/"] };
        if (authority.has(collection)) changes.push(removal);
        else suppressed.push({ ...removal, type: "removal-suppressed", reason: "collection-not-authoritative" });
        continue;
      }
      const beforePayload = rawEntityPayload(oldEntity);
      const afterPayload = rawEntityPayload(newEntity);
      const paths = [...new Set(changedValuePathsIgnoringShape(
        beforePayload,
        afterPayload,
        "",
        { scope: "entity", collection },
        ""
      ))].sort();
      if (paths.length) {
        changes.push({ classification: "tenant-entity", type: "updated", path, collection, entityId, changedPaths: paths });
      }
    }
  }

  return { changes, suppressed };
}

function emptyResult(current, observedAt, authoritativeCollections) {
  return {
    apiVersion: TENANT_SNAPSHOT_DRIFT_API_VERSION,
    observedAt,
    baseline: true,
    baselineSnapshotId: null,
    snapshotId: current?.snapshotId ?? null,
    authoritativeCollections: [...new Set(authoritativeCollections)].sort(),
    categories: { tenant: [], collector: [], api: [], schema: [] },
    suppressed: [],
    summary: {
      tenant: { added: 0, updated: 0, removed: 0 },
      collector: 0,
      api: 0,
      schema: 0,
      suppressedRemovals: 0,
      total: 0
    },
    hasTenantDrift: false,
    hasContractDrift: false
  };
}

/**
 * Produces a deterministic drift record. Entity capture timestamps, rawRef and
 * envelope hashes are intentionally ignored. A missing entity is a registered
 * removal only when the candidate validation explicitly grants authority for
 * that collection.
 */
export function registerTenantSnapshotDrift({
  previousSnapshot,
  currentSnapshot,
  authoritativeCollections = [],
  observedAt
}) {
  if (!asRecord(currentSnapshot)) throw new TypeError("currentSnapshot must be an object.");
  const at = new Date(observedAt ?? currentSnapshot.publishedAt ?? currentSnapshot.capturedAt).toISOString();
  if (!previousSnapshot) return emptyResult(currentSnapshot, at, authoritativeCollections);

  const tenant = compareTenantEntities(previousSnapshot, currentSnapshot, authoritativeCollections);
  const collector = compareFields(
    previousSnapshot.producer,
    currentSnapshot.producer,
    ["name", "release", "normalizerVersion", "catalogVersion"],
    "collector-contract",
    "/producer"
  );
  const api = [...compareSources(previousSnapshot, currentSnapshot), ...compareProviderShapes(previousSnapshot, currentSnapshot)];
  const schema = [
    ...compareFields(previousSnapshot, currentSnapshot, ["kind", "schemaVersion", "requiredCollections"], "schema-contract", ""),
    ...compareFields(
      previousSnapshot.producer,
      currentSnapshot.producer,
      ["contractFingerprint"],
      "schema-contract",
      "/producer"
    )
  ];

  const beforeTenant = previousSnapshot.tenant || {};
  const afterTenant = currentSnapshot.tenant || {};
  const tenantMetadataPaths = changedPaths(beforeTenant, afterTenant, "", { scope: "snapshot" }, "/tenant");
  if (tenantMetadataPaths.length) {
    tenant.changes.unshift({
      classification: "tenant-metadata",
      type: "updated",
      path: "/tenant",
      collection: null,
      entityId: normalizedId(currentSnapshot.tenant?.id),
      changedPaths: tenantMetadataPaths
    });
  }

  const order = (left, right) => `${left.path}\0${left.type}`.localeCompare(`${right.path}\0${right.type}`, "en");
  for (const category of [tenant.changes, tenant.suppressed, collector, api, schema]) category.sort(order);
  const tenantCounts = tenant.changes.reduce((counts, change) => {
    if (Object.hasOwn(counts, change.type)) counts[change.type] += 1;
    return counts;
  }, { added: 0, updated: 0, removed: 0 });
  const total = tenant.changes.length + collector.length + api.length + schema.length;

  return {
    apiVersion: TENANT_SNAPSHOT_DRIFT_API_VERSION,
    observedAt: at,
    baseline: false,
    baselineSnapshotId: previousSnapshot.snapshotId ?? null,
    snapshotId: currentSnapshot.snapshotId ?? null,
    authoritativeCollections: [...new Set(authoritativeCollections)].sort(),
    categories: { tenant: tenant.changes, collector, api, schema },
    suppressed: tenant.suppressed,
    summary: {
      tenant: tenantCounts,
      collector: collector.length,
      api: api.length,
      schema: schema.length,
      suppressedRemovals: tenant.suppressed.length,
      total
    },
    hasTenantDrift: tenant.changes.length > 0,
    hasContractDrift: collector.length + api.length + schema.length > 0
  };
}

/** Registers fail-closed validation evidence without trusting or diffing payload data. */
export function registerQuarantinedContractDrift({
  previousSnapshot,
  candidateSnapshot,
  observedAt,
  reason = "snapshot-validation-failed",
  diagnostics = []
}) {
  const at = new Date(observedAt).toISOString();
  const diagnosticCodes = [...new Set(diagnostics.map(item => String(item?.code || "unknown-diagnostic")))].sort();
  const result = emptyResult(candidateSnapshot, at, []);
  const change = {
    classification: "snapshot-contract",
    type: "validation-failed",
    path: "/",
    reason,
    diagnosticCodes,
    diagnosticCount: diagnostics.length
  };
  result.baseline = !previousSnapshot;
  result.baselineSnapshotId = previousSnapshot?.snapshotId ?? null;
  result.categories.schema = [change];
  result.summary.schema = 1;
  result.summary.total = 1;
  result.hasContractDrift = true;
  result.quarantined = true;
  return result;
}

/**
 * Builds the next internal observation baseline. Non-authoritative collections
 * are overlayed (upserts only), so a partial run cannot erase the last known
 * complete state. The returned value is internal state, not a signed snapshot.
 */
export function materializeObservedSnapshot(previousSnapshot, currentSnapshot, authoritativeCollections = []) {
  if (!asRecord(currentSnapshot)) throw new TypeError("currentSnapshot must be an object.");
  if (!previousSnapshot) return clone(currentSnapshot);

  const result = clone(currentSnapshot);
  result.data = asRecord(result.data) || {};
  const authority = new Set(authoritativeCollections);
  for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) {
    const current = indexEntities(currentSnapshot, collection);
    if (!authority.has(collection)) {
      const retained = indexEntities(previousSnapshot, collection);
      for (const [id, entity] of current) retained.set(id, clone(entity));
      result.data[collection] = [...retained.entries()]
        .sort(([left], [right]) => left.localeCompare(right, "en"))
        .map(([, entity]) => clone(entity));
    } else {
      result.data[collection] = [...current.entries()]
        .sort(([left], [right]) => left.localeCompare(right, "en"))
        .map(([, entity]) => clone(entity));
    }
  }
  return result;
}
