import { canonicalizeJson } from "../integrity/canonical-json.mjs";
import { parseJsonRejectingDuplicateKeys } from "../importers/strict-json.mjs";
import {
  BrowserProjectRepositoryError
} from "./browser-project-repository.mjs";
import { openBrowserProjectRepository } from "./indexeddb-project-storage.mjs";

export const BROWSER_VERSION_STORE_KIND = "defender-rbac-browser-version-store";
export const BROWSER_VERSION_STORE_SCHEMA_VERSION = "1.0.0";
export const BROWSER_VERSION_RECOVERY_KIND = "defender-rbac-browser-version-recovery";
export const DEFAULT_BROWSER_VERSION_NAMESPACE = "defender-xdr-rbac-studio:versions";
export const DEFAULT_BROWSER_VERSION_LIMIT = 10;
// The version store lives in IndexedDB. Its budget is bounded by what one
// browser tab can parse, validate and hash comfortably, not by the former
// LocalStorage quota: 32 MiB of canonical UTF-8 bytes and at most 990,000 JSON
// values. The value budget stays below the 1,000,000-value default of the
// RFC 8785 canonicalizer, which also serializes the A/B record wrapper.
export const DEFAULT_BROWSER_VERSION_MAX_BYTES = 32 * 1024 * 1024;
export const DEFAULT_BROWSER_VERSION_MAX_NODES = 990_000;

const DOCUMENT_KEYS = Object.freeze(["kind", "schemaVersion", "snapshots"]);
const SNAPSHOT_KEYS = Object.freeze(["at", "data", "id", "name"]);
const CANONICAL_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");
const childPath = (path, key) => `${path}/${pointerToken(key)}`;
const sameKeys = (value, expected) => {
  const record = asRecord(value);
  if (!record) return false;
  const keys = Object.keys(record).sort();
  return keys.length === expected.length && keys.every((key, index) => key === expected[index]);
};
const diagnostic = (code, path, message, details = null) => ({
  severity: "error",
  code,
  path,
  message,
  ...(details ? { details } : {})
});
const clone = value => JSON.parse(canonicalizeJson(value));
const emptyDocument = () => ({
  kind: BROWSER_VERSION_STORE_KIND,
  schemaVersion: BROWSER_VERSION_STORE_SCHEMA_VERSION,
  snapshots: []
});
const utf8Length = value => new TextEncoder().encode(value).byteLength;
const BUDGET_DIAGNOSTIC_CODES = new Set(["document-size-exceeded", "document-node-limit-exceeded", "canonical.node-limit"]);

/**
 * Counts JSON values exactly like the RFC 8785 canonicalizer: every object,
 * array and primitive is one value; object keys are not counted separately.
 * Only called on already canonicalized (acyclic) data.
 */
function countJsonValues(value) {
  let count = 0;
  const stack = [value];
  while (stack.length) {
    const current = stack.pop();
    count += 1;
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
    } else if (current && typeof current === "object") {
      for (const key of Object.keys(current)) stack.push(current[key]);
    }
  }
  return count;
}

// Canonical size of the store envelope without snapshots. Each snapshot adds
// its own canonical bytes plus one separating comma; the envelope contributes
// four JSON values (object, kind, schemaVersion, snapshots array).
const EMPTY_DOCUMENT_BYTES = utf8Length(canonicalizeJson(emptyDocument()));
if (!canonicalizeJson(emptyDocument()).endsWith("[]}")) throw new Error("Version store envelope must end with its snapshots array");
const EMPTY_DOCUMENT_NODES = 4;

function measureSnapshot(snapshot) {
  const serialized = canonicalizeJson(snapshot);
  const value = JSON.parse(serialized);
  return { snapshot: value, serialized, id: typeof value?.id === "string" ? value.id : null, bytes: utf8Length(serialized), nodes: countJsonValues(value) };
}

// Measures a snapshot that exceeds the canonicalizer's default value limit so
// the rejection can name its real size. Only the byte and value counts are
// kept; the snapshot is never stored. Returns null for non-canonical input.
function measureOversizedSnapshot(snapshot) {
  try {
    const serialized = canonicalizeJson(snapshot, { maxNodes: Number.MAX_SAFE_INTEGER });
    return { bytes: utf8Length(serialized), nodes: countJsonValues(snapshot) };
  } catch {
    return null;
  }
}

/**
 * Counts JSON values like countJsonValues and reports whether every object
 * already enumerates its keys in RFC 8785 order (UTF-16 code unit order, as
 * the canonicalizer's sort()). JSON.parse keeps source order except for
 * array-index keys such as "9" and "10", which JavaScript always enumerates
 * first and numerically; such objects are not in canonical order.
 */
function countOrderedJsonValues(value) {
  let count = 0;
  let ordered = true;
  const stack = [value];
  while (stack.length) {
    const current = stack.pop();
    count += 1;
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
    } else if (current && typeof current === "object") {
      const keys = Object.keys(current);
      for (let index = 0; index < keys.length; index += 1) {
        if (ordered && index > 0 && !(keys[index - 1] < keys[index])) ordered = false;
        stack.push(current[keys[index]]);
      }
    }
  }
  return { count, ordered };
}

// Snapshots of a validated store document are parsed from its canonical
// serialization, so strings and numbers already have their canonical form and
// JSON.stringify reproduces the canonical bytes exactly whenever every object
// enumerates its keys in canonical order. Objects with array-index keys break
// that assumption, so those snapshots are canonicalized properly instead.
function measureCanonicalSnapshot(snapshot) {
  const { count, ordered } = countOrderedJsonValues(snapshot);
  if (!ordered) return measureSnapshot(snapshot);
  const serialized = JSON.stringify(snapshot);
  return { snapshot, serialized, id: typeof snapshot?.id === "string" ? snapshot.id : null, bytes: utf8Length(serialized), nodes: count };
}

const EMPTY_DOCUMENT_SERIALIZATION = canonicalizeJson(emptyDocument());

function documentSerialization(measured, count) {
  const parts = [];
  for (let index = 0; index < count; index += 1) parts.push(measured[index].serialized);
  return `${EMPTY_DOCUMENT_SERIALIZATION.slice(0, -2)}${parts.join(",")}]}`;
}

function documentTotals(measured, count) {
  let bytes = EMPTY_DOCUMENT_BYTES + Math.max(0, count - 1);
  let nodes = EMPTY_DOCUMENT_NODES;
  for (let index = 0; index < count; index += 1) {
    bytes += measured[index].bytes;
    nodes += measured[index].nodes;
  }
  return { bytes, nodes };
}

function withinBudget(totals, limits) {
  return totals.bytes <= limits.maxBytes && totals.nodes <= limits.maxNodes;
}

/**
 * Describes how full the version store is. Snapshot slots and the storage
 * budget are reported separately; `utilization` is the larger share of the
 * byte and value budgets, so it reaches 1 exactly when the next save must
 * evict older versions for space.
 */
export function browserVersionStoreCapacity({ snapshotCount, bytes, nodes }, limits) {
  const byteShare = limits.maxBytes > 0 ? bytes / limits.maxBytes : 1;
  const nodeShare = limits.maxNodes > 0 ? nodes / limits.maxNodes : 1;
  const utilization = Math.min(1, Math.max(byteShare, nodeShare));
  return Object.freeze({
    snapshots: Object.freeze({
      used: snapshotCount,
      max: limits.maxSnapshots,
      remaining: Math.max(0, limits.maxSnapshots - snapshotCount)
    }),
    bytes: Object.freeze({ used: bytes, max: limits.maxBytes, remaining: Math.max(0, limits.maxBytes - bytes) }),
    nodes: Object.freeze({ used: nodes, max: limits.maxNodes, remaining: Math.max(0, limits.maxNodes - nodes) }),
    utilization,
    percentUsed: Math.round(utilization * 100),
    limitingFactor: nodeShare > byteShare ? "nodes" : "bytes"
  });
}

/**
 * Plans adding one snapshot as the newest version. Older versions are evicted
 * first by the snapshot limit and then, oldest first, until the canonical
 * document fits the byte and value budget; the new snapshot itself is never
 * evicted. A snapshot that alone exceeds the budget does not fit at all.
 */
function planSnapshotAddition(document, snapshot, limits) {
  const existing = document.snapshots.map(measureCanonicalSnapshot);
  const id = typeof snapshot?.id === "string" ? snapshot.id : null;
  if (id && existing.some(item => item.id === id)) {
    return { fits: false, reason: "snapshot-id-conflict", id };
  }
  let candidate = null;
  try {
    candidate = measureSnapshot(snapshot);
  } catch (error) {
    // A snapshot beyond the canonicalizer's default value limit is valid JSON
    // data that is simply too large; it must be reported as such, never as
    // "fits" with an unmeasured size. Any other non-canonical input is left to
    // the strict document validation, which reports the exact JSON path.
    if (error?.code === "canonical.node-limit") {
      const oversized = measureOversizedSnapshot(snapshot);
      if (oversized) {
        return {
          fits: false,
          reason: "snapshot-too-large",
          id,
          snapshot: { bytes: oversized.bytes, nodes: oversized.nodes },
          required: documentTotals([oversized], 1)
        };
      }
    }
  }
  if (!candidate) {
    const ordered = [{ snapshot, id }, ...existing];
    const kept = Math.min(ordered.length, limits.maxSnapshots);
    const snapshotLimit = ordered.slice(kept).map(item => item.id).filter(Boolean);
    return {
      fits: true,
      reason: "snapshot-unmeasured",
      id,
      snapshot: null,
      snapshots: ordered.slice(0, kept).map(item => item.snapshot),
      eviction: { snapshotLimit, storageBudget: [] },
      removedSnapshotIds: snapshotLimit,
      after: null
    };
  }
  const ordered = [candidate, ...existing];
  const single = documentTotals(ordered, 1);
  if (!withinBudget(single, limits)) {
    return {
      fits: false,
      reason: "snapshot-too-large",
      id,
      snapshot: { bytes: candidate.bytes, nodes: candidate.nodes },
      required: single
    };
  }
  const countKept = Math.min(ordered.length, limits.maxSnapshots);
  let kept = countKept;
  while (kept > 1 && !withinBudget(documentTotals(ordered, kept), limits)) kept -= 1;
  const snapshotLimit = ordered.slice(countKept).map(item => item.id).filter(Boolean);
  const storageBudget = ordered.slice(kept, countKept).map(item => item.id).filter(Boolean);
  return {
    fits: true,
    reason: null,
    id,
    snapshot: { bytes: candidate.bytes, nodes: candidate.nodes },
    snapshots: ordered.slice(0, kept).map(item => item.snapshot),
    serialized: documentSerialization(ordered, kept),
    eviction: { snapshotLimit, storageBudget },
    removedSnapshotIds: [...storageBudget, ...snapshotLimit],
    after: { snapshotCount: kept, ...documentTotals(ordered, kept) }
  };
}

function assertPositiveLimit(name, value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(`${name} must be a positive safe integer`);
  }
}

function canonicalUtc(value) {
  if (typeof value !== "string" || !CANONICAL_UTC.test(value)) return false;
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString() === value;
}

function nestedProjectDiagnostics(result, path) {
  const items = Array.isArray(result?.diagnostics)
    ? result.diagnostics
    : Array.isArray(result?.errors)
      ? result.errors
      : [];
  if (!items.length) {
    return [diagnostic(
      "snapshot-data-invalid",
      path,
      "The saved version does not satisfy the project contract."
    )];
  }
  const errors = items
    .filter(item => item?.severity === undefined || item.severity === "error")
    .map(item => diagnostic(
      `snapshot-data.${String(item?.code || "invalid")}`,
      `${path}${typeof item?.path === "string" ? item.path : ""}`,
      String(item?.message || "The saved version does not satisfy the project contract.")
    ));
  return errors.length
    ? errors
    : [diagnostic(
        "snapshot-data-invalid",
        path,
        "The saved version does not satisfy the project contract."
      )];
}

/**
 * Strictly validates the internal version-store document. Provider extensions
 * remain available inside snapshot.data, but the store and snapshot record
 * envelopes themselves are closed so ambiguous or partially written records
 * never cross the persistence boundary.
 */
export function validateBrowserVersionStoreDocument(document, options = {}) {
  return validateVersionStoreDocument(document, options, undefined);
}

// `trustedSerialization` is the exact RFC 8785 serialization of `document`,
// available when the document was just cut from a verified canonical slot.
// It replaces only the canonicalization pass; every envelope, snapshot and
// budget check still runs on the document itself.
function validateVersionStoreDocument(document, options, trustedSerialization) {
  const validateSnapshotData = options.validateSnapshotData;
  const maxSnapshots = options.maxSnapshots ?? DEFAULT_BROWSER_VERSION_LIMIT;
  const maxBytes = options.maxBytes ?? DEFAULT_BROWSER_VERSION_MAX_BYTES;
  const maxNodes = options.maxNodes ?? DEFAULT_BROWSER_VERSION_MAX_NODES;
  if (typeof validateSnapshotData !== "function") {
    throw new TypeError("validateSnapshotData must be a function");
  }
  assertPositiveLimit("maxSnapshots", maxSnapshots);
  assertPositiveLimit("maxBytes", maxBytes);
  assertPositiveLimit("maxNodes", maxNodes);

  const diagnostics = [];
  const record = asRecord(document);
  if (!record) {
    diagnostics.push(diagnostic("document-not-object", "", "The version store must be a JSON object."));
  } else {
    if (!sameKeys(record, DOCUMENT_KEYS)) {
      diagnostics.push(diagnostic(
        "document-fields-invalid",
        "",
        `The version store must contain exactly: ${DOCUMENT_KEYS.join(", ")}.`
      ));
    }
    if (record.kind !== BROWSER_VERSION_STORE_KIND) {
      diagnostics.push(diagnostic("document-kind-invalid", "/kind", "The version store kind is not supported."));
    }
    if (record.schemaVersion !== BROWSER_VERSION_STORE_SCHEMA_VERSION) {
      diagnostics.push(diagnostic(
        "document-schema-version-invalid",
        "/schemaVersion",
        `The version store schemaVersion must be ${BROWSER_VERSION_STORE_SCHEMA_VERSION}.`
      ));
    }
    if (!Array.isArray(record.snapshots)) {
      diagnostics.push(diagnostic("snapshots-not-array", "/snapshots", "snapshots must be an array."));
    } else {
      if (record.snapshots.length > maxSnapshots) {
        diagnostics.push(diagnostic(
          "snapshot-limit-exceeded",
          "/snapshots",
          `The version store may contain at most ${maxSnapshots} snapshots.`
        ));
      }
      const identifiers = new Map();
      record.snapshots.forEach((snapshotValue, index) => {
        const path = `/snapshots/${index}`;
        const snapshot = asRecord(snapshotValue);
        if (!snapshot) {
          diagnostics.push(diagnostic("snapshot-not-object", path, "A saved version must be a JSON object."));
          return;
        }
        if (!sameKeys(snapshot, SNAPSHOT_KEYS)) {
          diagnostics.push(diagnostic(
            "snapshot-fields-invalid",
            path,
            `A saved version must contain exactly: ${SNAPSHOT_KEYS.join(", ")}.`
          ));
        }
        if (typeof snapshot.id !== "string"
            || snapshot.id !== snapshot.id.trim()
            || snapshot.id.length < 1
            || snapshot.id.length > 256) {
          diagnostics.push(diagnostic("snapshot-id-invalid", childPath(path, "id"), "Snapshot id must be a trimmed string of 1 to 256 characters."));
        } else if (identifiers.has(snapshot.id)) {
          diagnostics.push(diagnostic(
            "snapshot-id-duplicate",
            childPath(path, "id"),
            `Snapshot id ${JSON.stringify(snapshot.id)} is already used at ${identifiers.get(snapshot.id)}.`
          ));
        } else {
          identifiers.set(snapshot.id, childPath(path, "id"));
        }
        if (typeof snapshot.name !== "string"
            || snapshot.name !== snapshot.name.trim()
            || snapshot.name.length < 1
            || snapshot.name.length > 100) {
          diagnostics.push(diagnostic("snapshot-name-invalid", childPath(path, "name"), "Snapshot name must be a trimmed string of 1 to 100 characters."));
        }
        if (!canonicalUtc(snapshot.at)) {
          diagnostics.push(diagnostic("snapshot-time-invalid", childPath(path, "at"), "Snapshot at must be a canonical UTC timestamp."));
        }
        const dataPath = childPath(path, "data");
        if (!asRecord(snapshot.data)) {
          diagnostics.push(diagnostic("snapshot-data-not-object", dataPath, "Snapshot data must be a JSON object."));
        } else {
          try {
            const result = validateSnapshotData(snapshot.data);
            if (!result || result.valid !== true) diagnostics.push(...nestedProjectDiagnostics(result, dataPath));
          } catch (error) {
            diagnostics.push(diagnostic(
              "snapshot-data-validator-failed",
              dataPath,
              "Snapshot project validation failed unexpectedly.",
              { name: String(error?.name || "Error"), message: String(error?.message || error) }
            ));
          }
        }
      });
    }
  }

  let serialized = null;
  let parsed = null;
  let bytes = 0;
  let nodes = 0;
  if (!diagnostics.length) {
    try {
      serialized = typeof trustedSerialization === "string" ? trustedSerialization : canonicalizeJson(record);
      bytes = utf8Length(serialized);
      parsed = JSON.parse(serialized);
      nodes = countJsonValues(parsed);
      if (bytes > maxBytes) {
        diagnostics.push(diagnostic(
          "document-size-exceeded",
          "",
          `The version store exceeds its ${maxBytes} byte budget.`,
          { bytes, maxBytes }
        ));
      }
      if (nodes > maxNodes) {
        diagnostics.push(diagnostic(
          "document-node-limit-exceeded",
          "",
          `The version store exceeds its ${maxNodes} JSON value budget.`,
          { nodes, maxNodes }
        ));
      }
    } catch (error) {
      diagnostics.push(diagnostic(
        error?.code || "document-not-canonical-json",
        error?.path || "",
        String(error?.message || "The version store is not canonical JSON data.")
      ));
    }
  }

  diagnostics.sort((left, right) => left.path.localeCompare(right.path, "en")
    || left.code.localeCompare(right.code, "en"));
  return {
    valid: diagnostics.length === 0,
    diagnostics,
    bytes,
    nodes,
    serialized: diagnostics.length === 0 ? serialized : null,
    document: diagnostics.length === 0 ? parsed : null
  };
}

export class BrowserVersionRepositoryError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined);
    this.name = "BrowserVersionRepositoryError";
    this.code = code;
    this.details = options.details ?? null;
  }
}

function wrapRepositoryError(error) {
  if (error instanceof BrowserVersionRepositoryError) return error;
  if (error instanceof BrowserProjectRepositoryError || typeof error?.code === "string") {
    return new BrowserVersionRepositoryError(
      String(error.code),
      String(error.message || "Version repository operation failed."),
      { cause: error, details: error.details ?? null }
    );
  }
  return new BrowserVersionRepositoryError(
    "storage-operation-failed",
    String(error?.message || "Version repository operation failed."),
    { cause: error }
  );
}

function saveExpectation(options) {
  if (!options || typeof options !== "object" || Array.isArray(options)
      || !Object.hasOwn(options, "expectedRevision")
      || !Object.hasOwn(options, "expectedChecksum")) {
    throw new BrowserVersionRepositoryError(
      "save-expectation-required",
      "Version saves require expectedRevision and expectedChecksum from load()."
    );
  }
  if (!Number.isSafeInteger(options.expectedRevision) || options.expectedRevision < 0) {
    throw new TypeError("expectedRevision must be a non-negative safe integer");
  }
  if (options.expectedChecksum !== null
      && (typeof options.expectedChecksum !== "string"
        || options.expectedChecksum.length < 1
        || options.expectedChecksum.length > 256)) {
    throw new TypeError("expectedChecksum must be null or a non-empty checksum string of at most 256 characters");
  }
  return {
    expectedRevision: options.expectedRevision,
    expectedChecksum: options.expectedChecksum
  };
}

function resetExpectation(options) {
  try {
    return saveExpectation(options);
  } catch (error) {
    if (error instanceof BrowserVersionRepositoryError
        && error.code === "save-expectation-required") {
      throw new BrowserVersionRepositoryError(
        "reset-expectation-required",
        "A normal version reset requires expectedRevision and expectedChecksum from load()."
      );
    }
    throw error;
  }
}

function assertWritableBasis(loaded, expectation) {
  if (!new Set(["empty", "ok"]).has(loaded.status)) {
    throw new BrowserVersionRepositoryError(
      "recovery-required",
      "Version recovery must be resolved before saving."
    );
  }
  if (loaded.revision !== expectation.expectedRevision
      || loaded.checksum !== expectation.expectedChecksum) {
    throw new BrowserVersionRepositoryError(
      "revision-conflict",
      "The version store changed since the caller loaded its basis.",
      {
        details: {
          expectedRevision: expectation.expectedRevision,
          actualRevision: loaded.revision,
          expectedChecksum: expectation.expectedChecksum,
          actualChecksum: loaded.checksum,
          phase: "version-preflight"
        }
      }
    );
  }
}

function snapshotTooLargeError(plan, limits) {
  return new BrowserVersionRepositoryError(
    "snapshot-too-large",
    `The version alone needs ${plan.required.bytes} bytes and ${plan.required.nodes} JSON values; the version store budget is ${limits.maxBytes} bytes and ${limits.maxNodes} JSON values.`,
    {
      details: {
        id: plan.id,
        bytes: plan.required.bytes,
        maxBytes: limits.maxBytes,
        nodes: plan.required.nodes,
        maxNodes: limits.maxNodes,
        snapshotBytes: plan.snapshot.bytes,
        snapshotNodes: plan.snapshot.nodes
      }
    }
  );
}

function mutationDocument(document, operation, limits) {
  if (!asRecord(operation) || typeof operation.type !== "string") {
    throw new BrowserVersionRepositoryError("mutation-invalid", "A version mutation requires a type.");
  }
  if (operation.type === "add") {
    if (!asRecord(operation.snapshot)) {
      throw new BrowserVersionRepositoryError(
        "mutation-invalid",
        "An add mutation requires a snapshot object."
      );
    }
    const plan = planSnapshotAddition(document, operation.snapshot, limits);
    if (plan.reason === "snapshot-id-conflict") {
      throw new BrowserVersionRepositoryError("snapshot-id-conflict", `Snapshot id ${JSON.stringify(plan.id)} already exists.`, { details: { id: plan.id } });
    }
    if (plan.reason === "snapshot-too-large") throw snapshotTooLargeError(plan, limits);
    return {
      document: { ...document, snapshots: plan.snapshots },
      ...(typeof plan.serialized === "string" ? { serialized: plan.serialized } : {}),
      mutation: {
        type: operation.type,
        id: plan.id,
        removedSnapshotIds: plan.removedSnapshotIds,
        eviction: plan.eviction
      }
    };
  }

  const snapshots = document.snapshots.map(snapshot => clone(snapshot));
  let id = null;
  let removedSnapshotIds = [];

  if (operation.type === "rename") {
    id = String(operation.id || "");
    const index = snapshots.findIndex(snapshot => snapshot.id === id);
    if (index < 0) throw new BrowserVersionRepositoryError("snapshot-not-found", `Snapshot id ${JSON.stringify(id)} does not exist.`, { details: { id } });
    if (!Object.hasOwn(operation, "expectedName") || typeof operation.expectedName !== "string") {
      throw new BrowserVersionRepositoryError(
        "mutation-precondition-required",
        "A rename mutation requires the snapshot name observed by the caller.",
        { details: { id, precondition: "expectedName" } }
      );
    }
    if (snapshots[index].name !== operation.expectedName) {
      throw new BrowserVersionRepositoryError(
        "snapshot-precondition-failed",
        `Snapshot ${JSON.stringify(id)} changed before it could be renamed.`,
        { details: { id, expectedName: operation.expectedName, actualName: snapshots[index].name } }
      );
    }
    snapshots[index] = { ...snapshots[index], name: operation.name };
  } else if (operation.type === "remove") {
    id = String(operation.id || "");
    const index = snapshots.findIndex(snapshot => snapshot.id === id);
    if (index < 0) throw new BrowserVersionRepositoryError("snapshot-not-found", `Snapshot id ${JSON.stringify(id)} does not exist.`, { details: { id } });
    if (!Object.hasOwn(operation, "expectedName") || typeof operation.expectedName !== "string") {
      throw new BrowserVersionRepositoryError(
        "mutation-precondition-required",
        "A remove mutation requires the snapshot name observed by the caller.",
        { details: { id, precondition: "expectedName" } }
      );
    }
    if (snapshots[index].name !== operation.expectedName) {
      throw new BrowserVersionRepositoryError(
        "snapshot-precondition-failed",
        `Snapshot ${JSON.stringify(id)} changed before it could be removed.`,
        { details: { id, expectedName: operation.expectedName, actualName: snapshots[index].name } }
      );
    }
    snapshots.splice(index, 1);
    removedSnapshotIds = [id];
  } else if (operation.type === "clear") {
    if (!Array.isArray(operation.expectedSnapshotIds)
        || operation.expectedSnapshotIds.some(item => typeof item !== "string")) {
      throw new BrowserVersionRepositoryError(
        "mutation-precondition-required",
        "A clear mutation requires the ordered snapshot IDs observed by the caller.",
        { details: { precondition: "expectedSnapshotIds" } }
      );
    }
    const actualSnapshotIds = snapshots.map(snapshot => snapshot.id);
    if (canonicalizeJson(actualSnapshotIds) !== canonicalizeJson(operation.expectedSnapshotIds)) {
      throw new BrowserVersionRepositoryError(
        "snapshot-precondition-failed",
        "The version list changed before it could be cleared.",
        { details: { expectedSnapshotIds: [...operation.expectedSnapshotIds], actualSnapshotIds } }
      );
    }
    removedSnapshotIds = snapshots.map(snapshot => snapshot.id);
    snapshots.length = 0;
  } else {
    throw new BrowserVersionRepositoryError("mutation-unsupported", `Version mutation ${JSON.stringify(operation.type)} is not supported.`);
  }

  return {
    document: { ...document, snapshots },
    mutation: { type: operation.type, id, removedSnapshotIds }
  };
}

async function persistValidatedDocument(versionRepository, document, expectation, trustedSerialization = undefined) {
  const validation = versionRepository.validate(document, trustedSerialization);
  if (!validation.valid) {
    if (validation.diagnostics.every(item => BUDGET_DIAGNOSTIC_CODES.has(item.code))) {
      const limits = versionRepository.limits;
      // A document that could not even be serialized (canonical value limit)
      // has no measured size; it is reported as unknown instead of as zero.
      const measured = validation.bytes > 0;
      throw new BrowserVersionRepositoryError(
        "version-budget-exceeded",
        measured
          ? `The version store would need ${validation.bytes} bytes and ${validation.nodes} JSON values; its budget is ${limits.maxBytes} bytes and ${limits.maxNodes} JSON values.`
          : `The version store would exceed its budget of ${limits.maxBytes} bytes and ${limits.maxNodes} JSON values.`,
        {
          details: {
            bytes: measured ? validation.bytes : null,
            maxBytes: limits.maxBytes,
            nodes: measured ? validation.nodes : null,
            maxNodes: limits.maxNodes,
            diagnostics: validation.diagnostics
          }
        }
      );
    }
    throw new BrowserVersionRepositoryError(
      "document-invalid",
      "The version-store document is invalid.",
      { details: { diagnostics: validation.diagnostics } }
    );
  }
  let saved;
  try {
    saved = await versionRepository.repository.save(validation.document, {
      ...expectation,
      serializedProject: validation.serialized
    });
  } catch (error) {
    const errorCode = typeof error?.code === "string" ? error.code : null;
    const ambiguousAtomicOutcome = typeof versionRepository.repository.storage?.compareAndSetItems === "function"
      && (errorCode === null
        || errorCode === "atomic-readback-mismatch"
        || errorCode === "slot-verification-failed"
        || errorCode === "head-readback-failed"
        || errorCode === "head-readback-mismatch"
        || (errorCode === "storage-write-failed" && error?.details?.phase === "atomic-publish"));
    if (ambiguousAtomicOutcome) {
      try {
        const reconciled = await versionRepository.load();
        const intendedRevision = Number.isSafeInteger(error?.details?.revision)
          ? error.details.revision
          : null;
        if (reconciled.status === "ok"
            && reconciled.revision > expectation.expectedRevision
            && (intendedRevision === null || reconciled.revision === intendedRevision)
            && canonicalizeJson(reconciled.document) === canonicalizeJson(validation.document)) {
          return {
            status: "saved",
            document: reconciled.document,
            snapshots: reconciled.snapshots,
            revision: reconciled.revision,
            checksum: reconciled.checksum,
            slot: reconciled.slot,
            capacity: reconciled.capacity,
            commitOutcome: "reconciled-after-readback",
            readbackErrorCode: errorCode ?? String(error?.name || "Error")
          };
        }
      } catch {
        // Preserve the original persistence failure when the committed outcome
        // cannot be proved by a fresh, fully validated repository load.
      }
    }
    throw wrapRepositoryError(error);
  }
  return {
    status: "saved",
    document: validation.document,
    snapshots: validation.document.snapshots,
    revision: saved.revision,
    checksum: saved.checksum,
    slot: saved.slot,
    capacity: versionRepository.capacityFor(validation)
  };
}

export class BrowserVersionRepository {
  constructor(options = {}) {
    if (!options.repository
        || typeof options.repository.load !== "function"
        || typeof options.repository.save !== "function") {
      throw new TypeError("BrowserVersionRepository requires an A/B repository with load() and save()");
    }
    if (typeof options.validateSnapshotData !== "function") {
      throw new TypeError("BrowserVersionRepository requires validateSnapshotData");
    }
    this.repository = options.repository;
    this.validateSnapshotData = options.validateSnapshotData;
    this.maxSnapshots = options.maxSnapshots ?? DEFAULT_BROWSER_VERSION_LIMIT;
    this.maxBytes = options.maxBytes ?? DEFAULT_BROWSER_VERSION_MAX_BYTES;
    this.maxNodes = options.maxNodes ?? DEFAULT_BROWSER_VERSION_MAX_NODES;
    Object.defineProperty(this, "recoveryOnly", {
      value: options.recoveryOnly === true,
      configurable: false,
      enumerable: true,
      writable: false
    });
    assertPositiveLimit("maxSnapshots", this.maxSnapshots);
    assertPositiveLimit("maxBytes", this.maxBytes);
    assertPositiveLimit("maxNodes", this.maxNodes);
    this.documentRecovery = null;
  }

  get limits() {
    return Object.freeze({ maxSnapshots: this.maxSnapshots, maxBytes: this.maxBytes, maxNodes: this.maxNodes });
  }

  capacityFor(validation) {
    return browserVersionStoreCapacity({
      snapshotCount: validation.document.snapshots.length,
      bytes: validation.bytes,
      nodes: validation.nodes
    }, this.limits);
  }

  get namespace() {
    return this.repository.namespace;
  }

  get storageBackend() {
    return this.repository.storageBackend ?? null;
  }

  get storageSelection() {
    return this.repository.storageSelection ?? null;
  }

  get isRecoveryOnly() {
    return this.recoveryOnly;
  }

  validate(document, trustedSerialization = undefined) {
    return validateVersionStoreDocument(document, {
      validateSnapshotData: this.validateSnapshotData,
      maxSnapshots: this.maxSnapshots,
      maxBytes: this.maxBytes,
      maxNodes: this.maxNodes
    }, trustedSerialization);
  }

  recoveryResult() {
    const recovery = this.documentRecovery;
    return {
      status: "recovery-required",
      document: recovery?.document ?? null,
      snapshots: recovery?.document?.snapshots ?? [],
      revision: recovery?.revision ?? 0,
      slot: recovery?.slot ?? null,
      checksum: recovery?.checksum ?? null,
      diagnostics: (recovery?.diagnostics ?? []).map(item => ({ ...item })),
      raw: recovery?.raw ? clone(recovery.raw) : null
    };
  }

  async load() {
    if (this.documentRecovery) return this.recoveryResult();
    let loaded;
    try {
      loaded = await this.repository.load({ includeSerializedProject: true });
    } catch (error) {
      throw wrapRepositoryError(error);
    }
    if (loaded.status === "empty") {
      const document = emptyDocument();
      return {
        status: "empty",
        document,
        snapshots: [],
        revision: 0,
        slot: null,
        checksum: null,
        capacity: browserVersionStoreCapacity({
          snapshotCount: 0,
          bytes: EMPTY_DOCUMENT_BYTES,
          nodes: EMPTY_DOCUMENT_NODES
        }, this.limits),
        diagnostics: []
      };
    }
    if (loaded.status === "recovery-required") {
      const validation = loaded.project ? this.validate(loaded.project) : { valid: false, diagnostics: [] };
      return {
        status: "recovery-required",
        document: validation.valid ? validation.document : null,
        snapshots: validation.valid ? validation.document.snapshots : [],
        revision: loaded.revision ?? 0,
        slot: loaded.slot ?? null,
        checksum: loaded.checksum ?? null,
        diagnostics: [...(loaded.diagnostics ?? []), ...(validation.diagnostics ?? [])],
        raw: loaded.raw ?? null
      };
    }

    const validation = this.validate(loaded.project, loaded.serializedProject);
    if (!validation.valid) {
      let raw = null;
      try {
        raw = (await this.repository.inspect()).raw;
      } catch {
        // The invalid canonical candidate remains blocked even if raw export
        // cannot be enriched by a second storage read.
      }
      this.documentRecovery = {
        document: null,
        revision: loaded.revision ?? 0,
        slot: loaded.slot ?? null,
        checksum: loaded.checksum ?? null,
        diagnostics: validation.diagnostics,
        raw
      };
      return this.recoveryResult();
    }
    return {
      status: "ok",
      document: validation.document,
      snapshots: validation.document.snapshots,
      revision: loaded.revision,
      slot: loaded.slot ?? null,
      checksum: loaded.checksum,
      capacity: this.capacityFor(validation),
      diagnostics: loaded.diagnostics ?? []
    };
  }

  /**
   * Dry run for adding `snapshot` as the newest version against the current
   * store: reports whether it fits, which older versions a save would evict
   * (by snapshot limit or storage budget) and the resulting capacity. Nothing
   * is written; the snapshot data itself is validated only by the real save.
   */
  async planAdd(snapshot) {
    if (this.recoveryOnly) {
      throw new BrowserVersionRepositoryError(
        "atomic-storage-required",
        "This non-atomic repository is available for raw recovery only; reset it explicitly and reopen IndexedDB before saving.",
        { details: { backend: this.storageBackend, recoveryOnly: true } }
      );
    }
    if (!asRecord(snapshot)) throw new BrowserVersionRepositoryError("mutation-invalid", "An add plan requires a snapshot object.");
    const loaded = await this.load();
    if (!new Set(["empty", "ok"]).has(loaded.status)) {
      throw new BrowserVersionRepositoryError("recovery-required", "Version recovery must be resolved before saving.");
    }
    const plan = planSnapshotAddition(loaded.document, snapshot, this.limits);
    const base = {
      fits: plan.fits,
      reason: plan.reason,
      id: plan.id,
      snapshot: plan.snapshot ?? null,
      revision: loaded.revision,
      checksum: loaded.checksum,
      capacity: loaded.capacity
    };
    if (!plan.fits) {
      return {
        ...base,
        removedSnapshotIds: [],
        eviction: { snapshotLimit: [], storageBudget: [] },
        ...(plan.required ? { required: plan.required } : {}),
        capacityAfter: null
      };
    }
    return {
      ...base,
      removedSnapshotIds: plan.removedSnapshotIds,
      eviction: plan.eviction,
      capacityAfter: plan.after ? browserVersionStoreCapacity(plan.after, this.limits) : null
    };
  }

  async save(document, options) {
    if (this.recoveryOnly) {
      throw new BrowserVersionRepositoryError(
        "atomic-storage-required",
        "This non-atomic repository is available for raw recovery only; reset it explicitly and reopen IndexedDB before saving.",
        { details: { backend: this.storageBackend, recoveryOnly: true } }
      );
    }
    if (this.documentRecovery) {
      throw new BrowserVersionRepositoryError("recovery-required", "Invalid version-store bytes must be exported or reset before saving.");
    }
    const expectation = saveExpectation(options);
    const loaded = await this.load();
    assertWritableBasis(loaded, expectation);
    return persistValidatedDocument(this, document, expectation);
  }

  async applyMutation(operation, options) {
    if (this.recoveryOnly) {
      throw new BrowserVersionRepositoryError(
        "atomic-storage-required",
        "This non-atomic repository is available for raw recovery only; reset it explicitly and reopen IndexedDB before mutating.",
        { details: { backend: this.storageBackend, recoveryOnly: true } }
      );
    }
    const expectation = saveExpectation(options);
    const loaded = await this.load();
    assertWritableBasis(loaded, expectation);
    const changed = mutationDocument(loaded.document, operation, this.limits);
    const saved = await persistValidatedDocument(this, changed.document, expectation, changed.serialized);
    return { ...saved, mutation: changed.mutation };
  }

  async migrateLegacyRaw(raw) {
    if (raw === null || raw === undefined) return { status: "absent", legacyRaw: null };
    if (typeof raw !== "string") throw new TypeError("Legacy version-store input must be a string or null");
    let snapshots;
    try {
      snapshots = parseJsonRejectingDuplicateKeys(raw);
    } catch (error) {
      throw new BrowserVersionRepositoryError(
        "legacy-invalid",
        "Legacy version-store JSON is invalid.",
        { cause: error, details: { code: error?.code || "json.parse", path: error?.path || "" } }
      );
    }
    const document = {
      kind: BROWSER_VERSION_STORE_KIND,
      schemaVersion: BROWSER_VERSION_STORE_SCHEMA_VERSION,
      snapshots
    };
    const validation = this.validate(document);
    if (!validation.valid) {
      throw new BrowserVersionRepositoryError(
        "legacy-invalid",
        "Legacy version-store records do not satisfy the current contract.",
        { details: { diagnostics: validation.diagnostics } }
      );
    }
    const loaded = await this.load();
    if (loaded.status !== "empty") {
      throw new BrowserVersionRepositoryError(
        "migration-target-not-empty",
        "Legacy versions can only be migrated into an empty version repository.",
        { details: { revision: loaded.revision, status: loaded.status } }
      );
    }
    const saved = await this.save(validation.document, { expectedRevision: 0, expectedChecksum: null });
    const verified = await this.load();
    if (verified.status !== "ok"
        || verified.revision !== saved.revision
        || verified.checksum !== saved.checksum
        || canonicalizeJson(verified.document) !== canonicalizeJson(validation.document)) {
      throw new BrowserVersionRepositoryError(
        "legacy-migration-verification-failed",
        "Migrated legacy versions did not round-trip exactly."
      );
    }
    return {
      status: "migrated",
      legacyRaw: raw,
      document: verified.document,
      snapshots: verified.snapshots,
      revision: verified.revision,
      checksum: verified.checksum
    };
  }

  exportRecovery() {
    if (this.documentRecovery) {
      return {
        kind: BROWSER_VERSION_RECOVERY_KIND,
        schemaVersion: BROWSER_VERSION_STORE_SCHEMA_VERSION,
        status: "recovery-required",
        namespace: this.namespace,
        raw: this.documentRecovery.raw ? clone(this.documentRecovery.raw) : null,
        diagnostics: this.documentRecovery.diagnostics.map(item => ({ ...item }))
      };
    }
    const underlying = typeof this.repository.exportRecovery === "function"
      ? this.repository.exportRecovery()
      : null;
    return {
      kind: BROWSER_VERSION_RECOVERY_KIND,
      schemaVersion: BROWSER_VERSION_STORE_SCHEMA_VERSION,
      status: underlying?.status ?? "not-required",
      namespace: this.namespace,
      raw: underlying?.raw ?? null,
      diagnostics: underlying?.diagnostics ?? []
    };
  }

  async reset(options) {
    if (typeof this.repository.reset !== "function") {
      throw new BrowserVersionRepositoryError("reset-unavailable", "The underlying version repository cannot be reset.");
    }
    const force = asRecord(options)?.force === true;
    try {
      if (force) {
        const loaded = await this.load();
        if (loaded.status !== "recovery-required") {
          throw new BrowserVersionRepositoryError(
            "force-reset-not-required",
            "A force reset is only available while version recovery is required."
          );
        }
        const wrapperDocumentRecovery = this.documentRecovery !== null;
        const result = await this.repository.reset(wrapperDocumentRecovery
          ? {
            expectedRevision: loaded.revision,
            expectedChecksum: loaded.checksum
          }
          : { force: true });
        this.documentRecovery = null;
        return {
          ...result,
          resetMode: wrapperDocumentRecovery ? "force-cas" : result.resetMode
        };
      }
      if (this.recoveryOnly) {
        throw new BrowserVersionRepositoryError(
          "force-reset-required",
          "A recovery-only LocalStorage repository can only be cleared with reset({ force: true })."
        );
      }
      const expectation = resetExpectation(options);
      const loaded = await this.load();
      assertWritableBasis(loaded, expectation);
      const result = await this.repository.reset(expectation);
      this.documentRecovery = null;
      return result;
    } catch (error) {
      if (error?.code === "reset-raced"
          || (error?.code === "storage-reset-failed" && error?.details?.phase === "atomic-reset")) {
        this.documentRecovery = null;
      }
      throw wrapRepositoryError(error);
    }
  }
}

/**
 * Opens an isolated version repository. Atomic CAS is mandatory by default;
 * callers may opt into a non-atomic adapter only for controlled migration or
 * tests, never as an implicit browser fallback.
 */
export async function openBrowserVersionRepository(options = {}) {
  const {
    validateSnapshotData,
    maxSnapshots,
    maxBytes,
    maxNodes,
    requireAtomic = true,
    namespace = DEFAULT_BROWSER_VERSION_NAMESPACE,
    ...repositoryOptions
  } = options;
  if (typeof validateSnapshotData !== "function") {
    throw new TypeError("openBrowserVersionRepository requires validateSnapshotData");
  }
  let repository;
  try {
    repository = await openBrowserProjectRepository({ ...repositoryOptions, namespace });
  } catch (error) {
    throw wrapRepositoryError(error);
  }
  const recoveryOnly = repository.storageSelection?.migrationDeferred === true;
  if (requireAtomic
      && (typeof repository.storage?.compareAndSetItems !== "function"
        || typeof repository.storage?.compareAndRemoveItems !== "function")
      && !recoveryOnly) {
    repository.storage?.close?.();
    throw new BrowserVersionRepositoryError(
      "atomic-storage-required",
      "The version repository requires IndexedDB with atomic publication and guarded reset.",
      { details: { backend: repository.storageBackend ?? null } }
    );
  }
  return new BrowserVersionRepository({
    repository,
    validateSnapshotData,
    recoveryOnly,
    ...(maxSnapshots === undefined ? {} : { maxSnapshots }),
    ...(maxBytes === undefined ? {} : { maxBytes }),
    ...(maxNodes === undefined ? {} : { maxNodes })
  });
}

export default Object.freeze({
  BrowserVersionRepository,
  BrowserVersionRepositoryError,
  browserVersionStoreCapacity,
  openBrowserVersionRepository,
  validateBrowserVersionStoreDocument
});
