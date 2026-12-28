import { TENANT_SNAPSHOT_DATA_COLLECTIONS } from "../../domain/tenant-snapshot-semantics.mjs";
import { describeEntraTokenFailure } from "../auth/entra-client-credentials-token-provider.mjs";
import { computeTenantSnapshotContentHash } from "../integrity/tenant-snapshot-content-hash.mjs";

export const GRAPH_TENANT_SNAPSHOT_COLLECTOR_API_VERSION = "1.1.0";

export const GRAPH_COLLECTOR_PRODUCER = Object.freeze({
  name: "graph-tenant-snapshot-collector.mjs",
  release: "1.1.0",
  normalizerVersion: "defender-beta@1"
});

const GRAPH_ORIGIN = "https://graph.microsoft.com";
const MDE_ORIGIN = "https://api.security.microsoft.com";
const SNAPSHOT_KIND = "defender-rbac-tenant-snapshot";
const SNAPSHOT_SCHEMA_VERSION = "1.0.0";
const CONTENT_HASH_PLACEHOLDER = `sha256:${"0".repeat(64)}`;
const DIRECTORY_OBJECT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const DIRECTORY_OBJECT_BATCH_SIZE = 1_000;
const MIB = 1024 * 1024;
const MAX_SOURCE_REQUEST_IDS = 50;

/** Mirrors the PowerShell collector: these four collections carry authority. */
export const GRAPH_COLLECTOR_REQUIRED_COLLECTIONS = Object.freeze([
  "defenderRoleDefinitions",
  "defenderRoleAssignments",
  "defenderCustomAppScopes",
  "principals"
]);

/**
 * Upper bound for the serialized snapshot. The read-only BFF browser client
 * accepts at most 32 MiB per response (DEFAULT_READ_ONLY_BFF_BROWSER_MAX_
 * RESPONSE_BYTES); the snapshot must leave room for the assessment envelope.
 */
export const DEFAULT_GRAPH_COLLECTOR_MAX_SNAPSHOT_BYTES = 28 * MIB;

const DEFAULT_RETRY = Object.freeze({ maxAttempts: 5, baseDelayMs: 1_000, maxDelayMs: 60_000 });
const RETRYABLE_STATUSES = new Set([429, 503, 504]);
const RETRYABLE_TRANSPORT_CODES = new Set(["network-failed", "request-timeout", "response-read-failed"]);
const ASSIGNMENT_SOURCE_IDS = new Set([
  "defender-rbac",
  "entra-role-assignments",
  "pim-active-instances",
  "pim-eligible-instances"
]);

const PERMISSIONS = Object.freeze({
  defender: "RoleManagement.Read.Defender",
  directory: "Directory.Read.All",
  entraRoles: "RoleManagement.Read.Directory",
  groups: "Directory.Read.All (or GroupMember.Read.All); additionally Member.Read.Hidden for groups with hidden membership",
  mde: "Machine.Read.All of the WindowsDefenderATP API (token audience https://api.securitycenter.microsoft.com)"
});

/**
 * Machine fields kept in the snapshot. The list covers every field the
 * application and the support bundle evaluate (device-group mapping, device
 * status) and drops network addresses and VM metadata: they are irrelevant
 * for RBAC, personal-data adjacent and would double the snapshot size of a
 * large tenant (Microsoft Learn, machine resource type).
 */
export const MDE_MACHINE_SNAPSHOT_FIELDS = Object.freeze([
  "id",
  "computerDnsName",
  "firstSeen",
  "lastSeen",
  "osPlatform",
  "osVersion",
  "osBuild",
  "osArchitecture",
  "version",
  "onboardingStatus",
  "healthStatus",
  "riskScore",
  "exposureLevel",
  "deviceValue",
  "rbacGroupId",
  "rbacGroupName",
  "machineTags",
  "isAadJoined",
  "aadDeviceId",
  "managedBy"
]);

function projectMachine(payload) {
  const projected = {};
  for (const field of MDE_MACHINE_SNAPSHOT_FIELDS) {
    if (Object.hasOwn(payload, field)) projected[field] = payload[field];
  }
  return projected;
}

/**
 * Fields kept of a service principal, wherever it occurs. This is a deliberate
 * exception to the rule that unknown source fields are preserved: Graph also
 * returns credential metadata, Azure resource paths and free text, which no
 * analysis needs. The PowerShell exporter keeps the same fields.
 */
export const SERVICE_PRINCIPAL_SNAPSHOT_FIELDS = Object.freeze([
  "@odata.type",
  "id",
  "appId",
  "displayName",
  "servicePrincipalType",
  "accountEnabled",
  "appOwnerOrganizationId",
  "tags"
]);

// The two agent identity types inherit from servicePrincipal.
const isServicePrincipalPayload = payload => (
  /\.(?:servicePrincipal|agentIdentity|agentIdentityBlueprintPrincipal)$/iu.test(String(payload["@odata.type"] ?? ""))
  || Object.hasOwn(payload, "servicePrincipalType")
);

function projectDirectoryObject(payload) {
  if (!isServicePrincipalPayload(payload)) return payload;
  return Object.fromEntries(SERVICE_PRINCIPAL_SNAPSHOT_FIELDS
    .filter(field => Object.hasOwn(payload, field))
    .map(field => [field, payload[field]]));
}

const isGroupPayload = payload => /\.group$/iu.test(String(payload?.["@odata.type"] ?? ""));
const hasHiddenMembership = payload => String(payload?.visibility ?? "").toLowerCase() === "hiddenmembership";

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

/**
 * Mirrors ConvertTo-NormalizedDefenderRoleDefinition of the PowerShell
 * exporter (normalizer defender-beta@1): empty and repeated resource actions
 * (compared trimmed and case-insensitively, like the snapshot set-array rule)
 * are removed from a copy of the payload, and every removal is documented in
 * _defenderRbacCollector.repairs. Without it one quirky Graph role definition
 * would make the whole snapshot fail validation with duplicate-set-value.
 * Unknown provider fields are preserved; the Graph payload is not mutated.
 */
export function normalizeDefenderRoleDefinition(payload) {
  const permissions = Array.isArray(payload?.rolePermissions) ? payload.rolePermissions : null;
  if (!permissions) return payload;
  const repairs = [];
  const normalizedPermissions = permissions.map((permission, permissionIndex) => {
    if (!asRecord(permission)) return permission;
    let copy = permission;
    for (const field of ["allowedResourceActions", "excludedResourceActions"]) {
      const values = permission[field];
      if (!Array.isArray(values)) continue;
      const seen = new Set();
      const kept = [];
      values.forEach((value, valueIndex) => {
        if (typeof value !== "string") {
          kept.push(value);
          return;
        }
        const canonical = value.trim();
        const path = `/rolePermissions/${permissionIndex}/${field}/${valueIndex}`;
        const key = canonical.toLocaleLowerCase("en");
        if (!canonical) repairs.push({ code: "empty-set-value-removed", path, value });
        else if (seen.has(key)) repairs.push({ code: "duplicate-set-value-removed", path, value });
        else {
          seen.add(key);
          kept.push(value);
        }
      });
      if (kept.length !== values.length) copy = { ...copy, [field]: kept };
    }
    return copy;
  });
  if (!repairs.length) return payload;
  return {
    ...payload,
    rolePermissions: normalizedPermissions,
    _defenderRbacCollector: { normalizationVersion: "1.0.0", repairs }
  };
}
const safeCount = value => Number.isSafeInteger(value) && value > 0 ? value : 0;
const formatNumber = value => new Intl.NumberFormat("en-US").format(value);

function nowIsoFrom(clock) {
  const value = typeof clock === "function" ? clock() : clock.now();
  const milliseconds = value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
  if (!Number.isFinite(milliseconds)) throw new TypeError("The injected clock returned no valid point in time.");
  return new Date(milliseconds).toISOString();
}

function fatalError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

const abortedError = () => fatalError("collection-aborted", "The collection run was aborted.");

const defaultSleep = (ms, signal) => new Promise((resolve, reject) => {
  const timer = setTimeout(() => {
    if (signal) signal.removeEventListener("abort", onAbort);
    resolve();
  }, ms);
  const onAbort = () => {
    clearTimeout(timer);
    reject(abortedError());
  };
  if (signal) {
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
});

function statusOf(error) {
  return Number.isSafeInteger(error?.status) && error.status >= 100 && error.status <= 599 ? error.status : null;
}

function upstreamOf(error) {
  const upstream = asRecord(error?.upstream);
  return upstream && typeof upstream.code === "string" ? upstream : null;
}

function isTokenFailure(error) {
  return error?.code === "authorization-failed" || error?.code === "authorization-invalid";
}

function isTransient(error) {
  const status = statusOf(error);
  if (status !== null) return RETRYABLE_STATUSES.has(status);
  return RETRYABLE_TRANSPORT_CODES.has(error?.code);
}

function isDeadlineError(entry) {
  return entry?.code === "collection-deadline-exceeded" || String(entry?.code ?? "").endsWith(".deadline-exceeded");
}

/**
 * Parenthesised diagnostics; lead (for example "HTTP 403") shares the same
 * parenthesis so messages never stack two bracket groups.
 */
function diagnosticsSuffix(error, lead = null) {
  const parts = lead ? [lead] : [];
  if (typeof error?.serviceCode === "string") parts.push(`error code ${error.serviceCode}`);
  if (typeof error?.requestId === "string") parts.push(`request-id ${error.requestId}`);
  if (safeCount(error?.retries)) parts.push(`after ${error.retries} ${error.retries === 1 ? "retry" : "retries"}`);
  return parts.length ? ` (${parts.join(", ")})` : "";
}

function errorCode(prefix, error) {
  const status = statusOf(error);
  if (status !== null) return `${prefix}.http-${status}`;
  const upstream = upstreamOf(error);
  if (isTokenFailure(error) && upstream) return `${prefix}.${upstream.code}`;
  return `${prefix}.${typeof error?.code === "string" && error.code ? error.code : "request-failed"}`;
}

/**
 * Turns a sanitized transport failure into an operator-facing source
 * error. Only allowlisted diagnostics (status, service error code, request-id,
 * retries, Retry-After, AADSTS number) are used; the transport never hands
 * over response bodies or messages.
 */
function describeFailure(prefix, error, { label, permission, pim = false, subject = null }) {
  const status = statusOf(error);
  const suffix = diagnosticsSuffix(error, status !== null ? `HTTP ${status}` : null);
  const target = subject ? `${label} (${subject})` : label;
  const code = errorCode(prefix, error);
  let message;
  let retryable = false;
  if (status === 401) {
    message = `The service rejected the access token for ${target}${suffix}. Check the token audience and admin consent of the app registration.`;
  } else if (status === 403) {
    message = `Read access to ${target} was denied${suffix}. The application permission ${permission} with admin consent is required.`;
  } else if (status === 404) {
    message = `${target} is not available in the tenant${suffix}.`;
  } else if (status === 429) {
    retryable = true;
    const wait = safeCount(error?.retryAfterMs) ? ` The service requested a wait of ${Math.ceil(error.retryAfterMs / 1000)} seconds.` : "";
    message = `The service throttled requests for ${target}${suffix}.${wait} The next run tries again.`;
  } else if (status !== null && status >= 500) {
    retryable = true;
    message = `The service reported a transient error for ${target}${suffix}. The next run tries again.`;
  } else if (status === 400 && pim) {
    message = `${target} rejected the request${suffix}. PIM schedules require a Microsoft Entra ID P2 or Governance license and ${permission}.`;
  } else if (status !== null) {
    message = `${target} rejected the request${suffix}.`;
  } else if (isTokenFailure(error)) {
    const upstream = upstreamOf(error);
    retryable = ["token-request-failed", "token-request-timeout"].includes(upstream?.code);
    message = upstream
      ? `No access token could be obtained for ${target}: ${describeEntraTokenFailure(upstream)}`
      : `No valid access token could be obtained for ${target}.`;
  } else {
    switch (error?.code) {
      case "deadline-exceeded":
        retryable = true;
        message = `The maximum run duration was not sufficient to read ${target} completely${suffix}. Increase --max-run-duration-ms or check throttling and network latency.`;
        break;
      case "request-timeout":
        retryable = true;
        message = `A request to ${target} exceeded its time limit${suffix}. Increase --transport-timeout-ms if necessary.`;
        break;
      case "network-failed":
      case "response-read-failed":
        retryable = true;
        message = `Network error while retrieving ${target}${suffix}. Check DNS, proxy, firewall, and TLS inspection.`;
        break;
      case "response-body-too-large":
        message = `The response from ${target} exceeds the configured size budget${suffix}. Increase --max-total-response-bytes if needed.`;
        break;
      case "pagination-limit":
        message = `${target} spans more pages than allowed${suffix}; the pages already read for this request were discarded.`;
        break;
      case "pagination-link-invalid":
      case "pagination-cycle":
      case "redirect-rejected":
        message = `The response from ${target} violated the safety limits of read access (${error.code}); the pages already read for this request were discarded.`;
        break;
      case "content-type-invalid":
      case "response-json-invalid":
      case "response-contract-invalid":
      case "semantic-response-invalid":
        message = `The response from ${target} did not match the expected format (${error.code}); the pages already read for this request were discarded.`;
        break;
      case "request-aborted":
        message = `The request for ${target} was aborted.`;
        break;
      default:
        message = `The request for ${target} failed (${error?.code || "request-failed"}).`;
    }
  }
  return { code, message, retryable };
}

/**
 * Read-only Microsoft Graph / MDE collector for the polling-sync port
 * `collector.collect(context) -> tenant snapshot document`.
 *
 * The produced envelope follows the normalization contract of
 * Export-DefenderRbacSnapshot.ps1 (schemas/tenant-snapshot.schema.json,
 * normalizer defender-beta@1) with deliberate, documented differences:
 * principals are resolved in bounded batches through the fixed semantic read
 * operation directoryObjects/getByIds (only principals referenced by
 * assignments or group memberships), group membership payloads keep only
 * { "@odata.type", id } per member (the full member payload already lives in
 * principals), machine payloads keep only MDE_MACHINE_SNAPSHOT_FIELDS (no
 * network addresses or VM metadata), and entities are sorted by id for
 * deterministic output. Defender role definitions are normalized exactly like
 * the PowerShell exporter (normalizeDefenderRoleDefinition, repairs recorded in
 * _defenderRbacCollector).
 *
 * Failure model (shared with the PowerShell exporter):
 * - Transient failures (HTTP 429/503/504, network errors, timeouts) are
 *   retried with bounded, deadline-aware backoff that honours Retry-After.
 *   Transports advertising capabilities.transientRetries retry per page
 *   themselves; the collector then does not retry a second time.
 * - A rejected Graph token or HTTP 401 aborts the run: every later call would
 *   fail the same way.
 * - HTTP 403 on a mandatory source aborts the run with the missing
 *   permission named: principal resolution on its first 403 (except the
 *   additional check for partner references, which may fail), Defender RBAC
 *   only when all three collections answer 403. A 403 on a single Defender
 *   collection keeps the other two and makes the source `partial`.
 * - HTTP 403 on an optional source (Entra roles, PIM, groups, MDE) marks that
 *   source `forbidden` (groups: only when every group answers 403, otherwise
 *   `partial`); every other source error is recorded in `sources[].errors`
 *   and yields an honest `partial` snapshot.
 * - MDE failures, including token rejection and HTTP 401, never abort the
 *   Graph part. MDE HTTP 404 on the first page is the documented "no recent
 *   machines" answer and counts as an authoritative empty inventory.
 * - /organization is read into the entra-directory source (like PowerShell);
 *   its failure is cosmetic unless no principal is referenced at all, and a
 *   response that does not name the requested tenant aborts the run.
 * - A deadline reserve keeps room for validation and publication. Work that
 *   no longer fits is recorded as `collection-deadline-exceeded`; a source
 *   without any read page then becomes `unavailable`.
 * - If the snapshot exceeds the canonical-JSON node limit or maxSnapshotBytes,
 *   optional detail is shed in the order MDE devices, group memberships,
 *   Entra/PIM, each shed source becoming `partial`. Only when the mandatory
 *   data alone is too large does the run fail with `snapshot-too-large`.
 */
export function createGraphTenantSnapshotCollector({
  transport,
  clock = () => new Date(),
  snapshotIdFactory = () => globalThis.crypto.randomUUID(),
  sleep = defaultSleep,
  random = Math.random,
  includeEntraRoles = false,
  includePim = false,
  includeMdeMachines = false,
  maxSnapshotBytes = DEFAULT_GRAPH_COLLECTOR_MAX_SNAPSHOT_BYTES,
  producer = {},
  retry = {}
} = {}) {
  if (
    typeof transport?.getJsonPages !== "function"
    || typeof transport?.getDirectoryObjectsByIds !== "function"
  ) {
    throw new TypeError("transport.getJsonPages and transport.getDirectoryObjectsByIds are required.");
  }
  const retryPolicy = { ...DEFAULT_RETRY, ...retry };
  if (!Number.isSafeInteger(retryPolicy.maxAttempts) || retryPolicy.maxAttempts < 1) {
    throw new RangeError("retry.maxAttempts must be at least 1.");
  }
  if (!Number.isSafeInteger(retryPolicy.baseDelayMs) || retryPolicy.baseDelayMs < 0
    || !Number.isSafeInteger(retryPolicy.maxDelayMs) || retryPolicy.maxDelayMs < retryPolicy.baseDelayMs) {
    throw new RangeError("retry.baseDelayMs and retry.maxDelayMs must be non-negative integers with maxDelayMs >= baseDelayMs.");
  }
  if (typeof random !== "function") throw new TypeError("random must be a function.");
  if (!Number.isSafeInteger(maxSnapshotBytes) || maxSnapshotBytes < 1024) {
    throw new RangeError("maxSnapshotBytes must be an integer of at least 1024.");
  }
  const transportRetriesItself = transport.capabilities?.transientRetries === true;
  const producerInfo = Object.freeze({ ...GRAPH_COLLECTOR_PRODUCER, ...producer });
  const loadEntraRoleDefinitions = includeEntraRoles || includePim;

  function backoffDelayMs(error, attempt) {
    if (Number.isSafeInteger(error?.retryAfterMs) && error.retryAfterMs >= 0) return error.retryAfterMs;
    const exponential = Math.min(retryPolicy.maxDelayMs, retryPolicy.baseDelayMs * (2 ** Math.min(attempt - 1, 20)));
    const value = random();
    const jitter = typeof value === "number" && value >= 0 && value < 1 ? value : 0;
    // Jitter only shortens the wait (never below half), so retries spread out.
    return Math.round(exponential - (exponential / 2) * jitter);
  }

  async function collect(context = {}) {
    const tenantId = String(context.tenantId ?? "").trim().toLowerCase();
    if (!tenantId) throw new TypeError("tenantId must not be empty.");
    const capturedAt = context.collectedAt ?? nowIsoFrom(clock);
    const parsedDeadline = context.deadlineAt ? Date.parse(context.deadlineAt) : Number.NaN;
    const hardDeadlineMs = Number.isFinite(parsedDeadline) ? parsedDeadline : Number.POSITIVE_INFINITY;
    // Keep a reserve for hashing, validation and the atomic publication that
    // the orchestrator performs within the same run budget.
    const reserveMs = Number.isFinite(hardDeadlineMs)
      ? Math.min(60_000, Math.max(1_000, Math.floor((hardDeadlineMs - Date.now()) * 0.1)))
      : 0;
    const softDeadlineMs = hardDeadlineMs - reserveMs;
    const signal = context.signal ?? null;
    const nowIso = () => nowIsoFrom(clock);

    const sources = [];
    const data = {};
    for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) data[collection] = [];

    function createSource(definition) {
      return {
        id: definition.id,
        kind: definition.kind,
        collections: [...definition.collections],
        apiVersion: definition.apiVersion,
        endpoint: definition.endpoint,
        readOnly: true,
        status: "partial",
        startedAt: nowIso(),
        completedAt: null,
        pages: 0,
        retries: 0,
        requestIds: [],
        errors: []
      };
    }

    function declareSource(definition) {
      const source = createSource(definition);
      sources.push(source);
      return source;
    }

    function finishSource(source, { forbidden = false } = {}) {
      source.completedAt = nowIso();
      if (forbidden) source.status = "forbidden";
      else if (source.errors.length === 0 && source.pages > 0) source.status = "complete";
      else if (source.pages > 0) source.status = "partial";
      else if (source.errors.length > 0 && source.errors.every(isDeadlineError)) source.status = "unavailable";
      else source.status = "failed";
    }

    // Once any call has ended on the deadline, later work must not start even
    // if the wall clock still reads the deadline instant itself; timers and
    // Date.now() share no common tick, so a pure clock comparison is racy.
    let deadlineLatched = false;
    function deadlineExceeded() {
      if (!deadlineLatched && Date.now() >= softDeadlineMs) deadlineLatched = true;
      return deadlineLatched;
    }

    function transportDeadline() {
      return Number.isFinite(softDeadlineMs) ? softDeadlineMs : undefined;
    }

    function deadlineEntry(what) {
      return {
        code: "collection-deadline-exceeded",
        message: `The maximum run duration was reached before ${what}; this part was not read. Increase --max-run-duration-ms or check throttling and network latency.`,
        retryable: true
      };
    }

    function markUnavailable(source, what) {
      source.errors.push(deadlineEntry(what));
      finishSource(source);
    }

    function addRequestIds(source, values) {
      for (const value of Array.isArray(values) ? values : [values]) {
        if (typeof value !== "string" || !value || source.requestIds.includes(value)) continue;
        if (source.requestIds.length >= MAX_SOURCE_REQUEST_IDS) return;
        source.requestIds.push(value);
      }
    }

    /**
     * One logical transport call with retry bookkeeping. Transports without
     * their own transient retries (test doubles, older adapters) are retried
     * here with the same deadline-aware policy.
     */
    async function invoke(source, operation) {
      for (let attempt = 1; ; attempt += 1) {
        if (signal?.aborted) throw abortedError();
        try {
          const result = await operation(transportDeadline());
          source.retries += safeCount(result?.retries);
          addRequestIds(source, result?.requestIds);
          return { ok: true, result };
        } catch (error) {
          if (signal?.aborted) throw abortedError();
          source.retries += safeCount(error?.retries);
          addRequestIds(source, error?.requestId);
          if (!transportRetriesItself && isTransient(error) && attempt < retryPolicy.maxAttempts) {
            const delay = backoffDelayMs(error, attempt);
            if (Date.now() + delay <= softDeadlineMs) {
              source.retries += 1;
              await sleep(delay, signal ?? undefined);
              continue;
            }
          }
          return { ok: false, error };
        }
      }
    }

    /**
     * Applies the shared failure model to a failed call. Returns the error
     * entry for optional sources; throws for failures that invalidate the
     * whole run.
     */
    function classifyFailure(error, { prefix, label, permission, mandatory, pim, subject }) {
      const status = statusOf(error);
      if (prefix === "graph" && (status === 401 || isTokenFailure(error))) {
        const upstream = upstreamOf(error);
        if (status === 401) {
          throw fatalError(
            "graph.http-401",
            `Microsoft Graph rejected the access token for ${label}${diagnosticsSuffix(error, "HTTP 401")}. The run was stopped because all further calls would fail in the same way. Check the tenant ID, client ID, and admin consent.`
          );
        }
        throw fatalError(
          upstream ? `graph.${upstream.code}` : `graph.${error.code}`,
          `${upstream ? describeEntraTokenFailure(upstream) : "No valid access token could be obtained for Microsoft Graph."} The run was stopped; no data was collected.`
        );
      }
      if (status === 403 && mandatory) {
        throw fatalError(
          `${prefix}.http-403`,
          `Microsoft Graph denied read access to ${label}${diagnosticsSuffix(error, "HTTP 403")}. Grant the app registration the application permission ${permission} with admin consent; without this mandatory source no reliable data state can be produced.`
        );
      }
      return describeFailure(prefix, error, { label, permission, pim, subject });
    }

    async function fetchPages(source, url, {
      prefix = "graph",
      label,
      permission,
      mandatory = false,
      pim = false,
      subject = null,
      emptyOnInitial404 = false,
      recordErrors = true
    }) {
      const outcome = await invoke(source, deadlineAt => transport.getJsonPages({
        url,
        tenantId,
        ...(signal ? { signal } : {}),
        ...(deadlineAt !== undefined ? { deadlineAt } : {})
      }));
      if (outcome.ok) {
        const result = outcome.result;
        const pages = Array.isArray(result?.pages) ? result.pages : [];
        source.pages += Number.isSafeInteger(result?.pageCount) ? result.pageCount : pages.length;
        const items = [];
        for (const page of pages) {
          if (Array.isArray(page?.value)) items.push(...page.value);
          else if (asRecord(page) && page.value === undefined) items.push(page);
        }
        return { ok: true, items };
      }
      const { error } = outcome;
      const status = statusOf(error);
      if (status === 404 && emptyOnInitial404 && error?.pagesRead === 0) {
        // Documented empty answer: the 404 itself is the authoritative page.
        source.pages += 1;
        return { ok: true, items: [], emptyBy404: true };
      }
      if (error?.code === "deadline-exceeded") deadlineLatched = true;
      const entry = classifyFailure(error, { prefix, label, permission, mandatory, pim, subject });
      if (recordErrors) source.errors.push(entry);
      return {
        ok: false,
        status,
        error,
        entry,
        forbidden: status === 403 || (prefix !== "graph" && status === 401),
        items: []
      };
    }

    async function fetchDirectoryObjects(source, ids, { types, optional = false } = {}) {
      const outcome = await invoke(source, async deadlineAt => {
        const result = await transport.getDirectoryObjectsByIds({
          ids,
          ...(types ? { types } : {}),
          tenantId,
          ...(signal ? { signal } : {}),
          ...(deadlineAt !== undefined ? { deadlineAt } : {})
        });
        if (!Array.isArray(result?.items)) {
          const error = new Error("The transport response contains no principal list.");
          error.code = "response-contract-invalid";
          throw error;
        }
        return result;
      });
      if (outcome.ok) {
        source.pages += 1;
        return { ok: true, items: outcome.result.items };
      }
      if (outcome.error?.code === "deadline-exceeded") deadlineLatched = true;
      const entry = classifyFailure(outcome.error, {
        prefix: "graph",
        label: "/v1.0/directoryObjects/getByIds",
        permission: PERMISSIONS.directory,
        mandatory: !optional
      });
      const tolerated = optional && !isDeadlineError(entry);
      if (!tolerated) source.errors.push(entry);
      return { ok: false, items: [], entry, tolerated };
    }

    function pushEntities(collection, items, sourceKind, source, { defaultODataType = null, project = null } = {}) {
      const seen = new Set();
      for (const item of items) {
        const payload = asRecord(item);
        const id = typeof payload?.id === "string" || typeof payload?.id === "number" ? String(payload.id) : "";
        if (!payload || !id) {
          source.errors.push({
            code: "graph.entity-id-missing",
            message: `An item of the collection ${collection} has no usable identifier.`,
            retryable: false
          });
          continue;
        }
        const key = id.toLowerCase();
        if (seen.has(key)) {
          source.errors.push({
            code: "graph.duplicate-id",
            message: `The collection ${collection} returned the identifier ${id} more than once.`,
            retryable: false
          });
          continue;
        }
        seen.add(key);
        const typedPayload = defaultODataType && !Object.hasOwn(payload, "@odata.type")
          ? { "@odata.type": defaultODataType, ...payload }
          : payload;
        const normalizedPayload = project ? project(typedPayload) : typedPayload;
        data[collection].push({
          sourceId: id,
          sourceKind,
          capturedAt: nowIso(),
          rawRef: null,
          payload: normalizedPayload
        });
      }
    }

    // --- Tenant metadata and tenant binding. Like the PowerShell exporter,
    // the /organization page is attributed to the entra-directory source. ---
    const directorySource = createSource({
      id: "entra-directory",
      kind: "graph-entra",
      collections: ["principals"],
      apiVersion: "v1.0",
      endpoint: "/directoryObjects/getByIds"
    });
    // verifiedDomains is always present (matching the PowerShell exporter), also when /organization fails.
    let tenant = { id: tenantId, displayName: tenantId, verifiedDomains: [] };
    let organizationFailure = null;
    {
      const result = await fetchPages(
        directorySource,
        `${GRAPH_ORIGIN}/v1.0/organization?$select=id,displayName,verifiedDomains`,
        { label: "/v1.0/organization", permission: PERMISSIONS.directory, recordErrors: false }
      );
      if (result.ok) {
        const organization = result.items.find(item => String(item?.id ?? "").toLowerCase() === tenantId);
        if (!asRecord(organization)) {
          throw fatalError(
            "graph.tenant-binding-failed",
            `Microsoft Graph did not return the requested tenant ${tenantId} for the access token. Check the tenant ID; no data was collected.`
          );
        }
        // Domain names compare case-insensitively (like Sort-Object -Unique in
        // the PowerShell exporter and the snapshot set-array rule), so
        // spelling variants must not produce a duplicate-set-value error.
        const domainsByKey = new Map();
        for (const domain of Array.isArray(organization.verifiedDomains) ? organization.verifiedDomains : []) {
          const name = typeof domain?.name === "string" ? domain.name.trim() : "";
          const key = name.toLocaleLowerCase("en");
          if (name && !domainsByKey.has(key)) domainsByKey.set(key, name);
        }
        const verifiedDomains = [...domainsByKey.keys()].sort().map(key => domainsByKey.get(key));
        const displayName = typeof organization.displayName === "string" ? organization.displayName.trim() : "";
        tenant = {
          id: tenantId,
          displayName: displayName || tenantId,
          // Always present, possibly empty, like the PowerShell exporter.
          verifiedDomains
        };
      } else {
        organizationFailure = result.entry;
      }
    }

    // --- Defender Unified RBAC (Graph beta), one bundled source like PS. ---
    const defenderSource = declareSource({
      id: "defender-rbac",
      kind: "graph-defender",
      collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"],
      apiVersion: "beta",
      endpoint: "/roleManagement/defender"
    });
    // A 403 on a single Defender collection keeps the others and makes the
    // source partial; only when every collection answers 403 is the mandatory
    // source missing entirely, which aborts the run like the PowerShell
    // exporter. The assignment collection is tracked separately because it
    // alone decides whether the principal references are complete.
    const defenderCollections = [
      ["defenderRoleDefinitions", "roleDefinitions"],
      ["defenderRoleAssignments", "roleAssignments"],
      ["defenderCustomAppScopes", "customAppScopes"]
    ];
    let defenderForbidden = 0;
    let defenderForbiddenFailure = null;
    let defenderAssignmentsComplete = false;
    for (const [collection, segment] of defenderCollections) {
      const label = `/beta/roleManagement/defender/${segment}`;
      if (deadlineExceeded()) {
        defenderSource.errors.push(deadlineEntry(`retrieving ${label}`));
        continue;
      }
      const result = await fetchPages(defenderSource, `${GRAPH_ORIGIN}${label}`, {
        label,
        permission: PERMISSIONS.defender
      });
      if (result.ok) {
        const errorsBefore = defenderSource.errors.length;
        pushEntities(collection, result.items, "graph-defender", defenderSource, collection === "defenderRoleDefinitions"
          ? { project: normalizeDefenderRoleDefinition }
          : {});
        if (collection === "defenderRoleAssignments") {
          defenderAssignmentsComplete = defenderSource.errors.length === errorsBefore;
        }
      } else if (result.status === 403) {
        defenderForbidden += 1;
        defenderForbiddenFailure ??= result.error;
      }
    }
    if (defenderForbidden === defenderCollections.length) {
      throw fatalError(
        "graph.http-403",
        `Microsoft Graph denied read access to all three endpoints under /beta/roleManagement/defender${diagnosticsSuffix(defenderForbiddenFailure, "HTTP 403")}. Grant the app registration the application permission ${PERMISSIONS.defender} with admin consent; without this mandatory source no reliable data state can be produced.`
      );
    }
    finishSource(defenderSource);

    // --- Entra directory roles and PIM (Graph v1.0), one source each.
    // Assignments embed their role definition like the PowerShell exporter. ---
    const simpleGraphSources = [];
    if (loadEntraRoleDefinitions) {
      simpleGraphSources.push(["entra-role-definitions", "graph-entra", "entraRoleDefinitions",
        "/roleManagement/directory/roleDefinitions", false]);
    }
    if (includeEntraRoles) {
      simpleGraphSources.push(["entra-role-assignments", "graph-entra", "entraRoleAssignments",
        "/roleManagement/directory/roleAssignments", true]);
    }
    if (includePim) {
      simpleGraphSources.push(["pim-active-instances", "graph-pim", "pimActiveInstances",
        "/roleManagement/directory/roleAssignmentScheduleInstances", true]);
      simpleGraphSources.push(["pim-eligible-instances", "graph-pim", "pimEligibleInstances",
        "/roleManagement/directory/roleEligibilityScheduleInstances", true]);
    }
    for (const [id, kind, collection, endpoint, expandRoleDefinition] of simpleGraphSources) {
      const source = declareSource({ id, kind, collections: [collection], apiVersion: "v1.0", endpoint });
      const label = `/v1.0${endpoint}`;
      if (deadlineExceeded()) {
        markUnavailable(source, `retrieving ${label}`);
        continue;
      }
      const options = { label, permission: PERMISSIONS.entraRoles, pim: kind === "graph-pim", recordErrors: false };
      let result = await fetchPages(
        source,
        `${GRAPH_ORIGIN}${label}${expandRoleDefinition ? "?$expand=roleDefinition" : ""}`,
        options
      );
      if (!result.ok && expandRoleDefinition && result.status === 400 && !deadlineExceeded()) {
        // The embedded definition is a safety net; a service that rejects the
        // expansion is asked for the plain collection instead.
        result = await fetchPages(source, `${GRAPH_ORIGIN}${label}`, options);
      }
      if (result.ok) pushEntities(collection, result.items, kind, source);
      else source.errors.push(result.entry);
      finishSource(source, { forbidden: result.forbidden === true });
    }

    // --- Referenced principal ids from every assignment-shaped payload. ---
    const referencedIds = new Set();
    const referencePrincipal = value => {
      if (typeof value === "string" && value.trim()) referencedIds.add(value.trim().toLowerCase());
    };
    for (const entity of data.defenderRoleAssignments) {
      for (const id of Array.isArray(entity.payload.principalIds) ? entity.payload.principalIds : []) {
        referencePrincipal(id);
      }
    }
    for (const collection of ["entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances"]) {
      for (const entity of data[collection]) {
        referencePrincipal(entity.payload.principalId);
        for (const id of Array.isArray(entity.payload.principalIds) ? entity.payload.principalIds : []) {
          referencePrincipal(id);
        }
      }
    }

    // --- Principal resolution via the fixed semantic read POST
    // /directoryObjects/getByIds. Only referenced GUIDs cross the boundary. ---
    sources.push(directorySource);
    // Only the assignment collections feed the principal references; a failed
    // role definition or app scope read does not make them incomplete.
    const incompleteAssignmentSources = sources
      .filter(source => ASSIGNMENT_SOURCE_IDS.has(source.id))
      .filter(source => (source.id === "defender-rbac" ? !defenderAssignmentsComplete : source.status !== "complete"))
      .map(source => source.id);
    if (incompleteAssignmentSources.length) {
      directorySource.errors.push({
        code: "graph.principal-references-incomplete",
        message: `The list of assignment targets is incomplete because ${incompleteAssignmentSources.join(", ")} could not be read completely; missing principals are not treated as removed.`,
        retryable: true
      });
    }
    const principalIds = new Set();
    const addPrincipalEntity = (directoryObject, sourceKind, defaultODataType) => {
      const id = String(directoryObject.id);
      const key = id.toLowerCase();
      if (principalIds.has(key)) return;
      principalIds.add(key);
      const payload = projectDirectoryObject(directoryObject);
      const normalizedPayload = Object.hasOwn(payload, "@odata.type")
        ? payload
        : { "@odata.type": defaultODataType, ...payload };
      data.principals.push({
        sourceId: id,
        sourceKind,
        capturedAt: nowIso(),
        rawRef: null,
        payload: normalizedPayload
      });
    };

    const validReferencedIds = [];
    for (const id of [...referencedIds].sort()) {
      if (DIRECTORY_OBJECT_ID.test(id)) validReferencedIds.push(id);
      else {
        directorySource.errors.push({
          code: "graph.principal-id-invalid",
          message: `The referenced principal ID ${id} is not a GUID and was not sent to Microsoft Graph.`,
          retryable: false
        });
      }
    }

    const resolvedPrincipalIds = new Set();
    const checkedPrincipalIds = new Set();
    const partnerCheckedIds = new Set();
    let partnerCheckFailureCode = null;
    let principalRequestFailures = 0;

    const addResolvedItems = (items, requestedBatch) => {
      const requested = new Set(requestedBatch);
      for (const value of items) {
        const payload = asRecord(value);
        const id = typeof payload?.id === "string" ? payload.id.toLowerCase() : "";
        if (!payload || !DIRECTORY_OBJECT_ID.test(id) || !requested.has(id)) {
          directorySource.errors.push({
            code: "graph.principal-response-invalid",
            message: "getByIds returned a principal outside the requested, GUID-bound batch.",
            retryable: false
          });
          continue;
        }
        if (resolvedPrincipalIds.has(id)) continue;
        resolvedPrincipalIds.add(id);
        addPrincipalEntity(payload, "graph-entra", "#microsoft.graph.directoryObject");
      }
    };

    async function resolveBatches(ids, { types, phase, partnerCheck = false }) {
      for (let offset = 0; offset < ids.length; offset += DIRECTORY_OBJECT_BATCH_SIZE) {
        const batch = ids.slice(offset, offset + DIRECTORY_OBJECT_BATCH_SIZE);
        if (deadlineExceeded()) {
          directorySource.errors.push(deadlineEntry(`completing the ${phase}`));
          principalRequestFailures += 1;
          return;
        }
        const result = await fetchDirectoryObjects(directorySource, batch, { types, optional: partnerCheck });
        if (result.tolerated) {
          // A tenant that rejects the check once rejects every batch.
          partnerCheckFailureCode = result.entry.code;
          return;
        }
        if (!result.ok) {
          principalRequestFailures += 1;
          continue;
        }
        for (const id of batch) (partnerCheck ? partnerCheckedIds : checkedPrincipalIds).add(id);
        addResolvedItems(result.items, batch);
      }
    }

    await resolveBatches(validReferencedIds, { phase: "principal resolution" });
    // Some Graph tenants return certain principal types only when the
    // documented types are named explicitly. Retry only unresolved ids.
    await resolveBatches(validReferencedIds.filter(id => !resolvedPrincipalIds.has(id)), {
      types: ["user", "group", "servicePrincipal"],
      phase: "typed principal resolution"
    });
    // Graph excludes references to partner organizations (CSP, GDAP) from every
    // search that does not name their type. The check only refines a not-found
    // answer, so its failure does not make the source less complete.
    await resolveBatches(validReferencedIds.filter(id => checkedPrincipalIds.has(id) && !resolvedPrincipalIds.has(id)), {
      types: ["directoryObjectPartnerReference"],
      phase: "partner reference check",
      partnerCheck: true
    });

    for (const id of validReferencedIds) {
      if (resolvedPrincipalIds.has(id)) continue;
      const partnerCheckNote = partnerCheckFailureCode && !partnerCheckedIds.has(id)
        ? ` The additional check for partner-organization objects was not possible (${partnerCheckFailureCode}).`
        : "";
      directorySource.errors.push({
        code: checkedPrincipalIds.has(id) ? "graph.principal-not-found" : "graph.principal-unchecked",
        message: checkedPrincipalIds.has(id)
          ? `Microsoft Graph returned no directory object for the checked principal ${id}. The assignment is retained for review.${partnerCheckNote}`
          : `The referenced principal ${id} could not be checked because of failed calls.`,
        retryable: !checkedPrincipalIds.has(id)
      });
    }
    if (validReferencedIds.length > 0 && resolvedPrincipalIds.size === 0 && principalRequestFailures > 0) {
      directorySource.errors.push({
        code: "graph.principal-resolution-systemic-failure",
        message: `None of the ${validReferencedIds.length} referenced principals could be resolved after call failures.`,
        retryable: true
      });
    }
    if (validReferencedIds.length === 0 && directorySource.pages === 0) {
      // Without references only the /organization read proves directory
      // access; a complete source must evidence at least one read page.
      directorySource.errors.push({
        code: "graph.directory-read-unverified",
        message: `No assignment targets are referenced, and the organization query, the only read evidence of the directory source, failed${organizationFailure ? `: ${organizationFailure.message}` : "."}`,
        retryable: organizationFailure?.retryable ?? true
      });
    }
    finishSource(directorySource);

    const groupsToRead = data.principals
      .filter(entity => referencedIds.has(entity.sourceId.toLowerCase()))
      .filter(entity => isGroupPayload(entity.payload))
      .map(entity => ({
        groupId: entity.sourceId.toLowerCase(),
        displayName: entity.payload.displayName,
        hidden: hasHiddenMembership(entity.payload),
        nested: false
      }))
      .sort((left, right) => (left.groupId < right.groupId ? -1 : 1));

    // --- Transitive memberships for referenced groups (attributed to the
    // groups source, exactly like the PowerShell collector). ---
    if (groupsToRead.length > 0) {
      const groupsSource = declareSource({
        id: "entra-groups",
        kind: "graph-groups",
        collections: ["principals", "groupMemberships"],
        apiVersion: "v1.0",
        endpoint: "/groups"
      });
      let usePageSize = true;
      let attempted = 0;
      let forbidden = 0;
      let succeeded = 0;
      const queuedGroupIds = new Set(groupsToRead.map(group => group.groupId));
      // Without Member.Read.Hidden, Graph can answer with an empty list instead
      // of an error. Such a group is unknown and must not count as empty.
      const recordHiddenGroup = ({ groupId, displayName }) => groupsSource.errors.push({
        code: "graph.group-members-hidden",
        message: `Group ${groupId} "${displayName ?? ""}" has hidden membership and Microsoft Graph returned no members. Without Member.Read.Hidden its members stay unknown, so no membership is recorded.`,
        retryable: false
      });
      // A nested group with hidden membership joins the list while it is read:
      // the members that its parent group reports can lack its own.
      for (const [index, group] of groupsToRead.entries()) {
        const { groupId } = group;
        if (deadlineExceeded()) {
          const remaining = groupsToRead.length - index;
          groupsSource.errors.push(deadlineEntry(`reading the memberships of ${remaining} ${remaining === 1 ? "group" : "groups"}`));
          break;
        }
        attempted += 1;
        const base = `${GRAPH_ORIGIN}/v1.0/groups/${groupId}/transitiveMembers`;
        const options = {
          label: "/v1.0/groups/{id}/transitiveMembers",
          permission: PERMISSIONS.groups,
          subject: `Group ${groupId}`,
          recordErrors: false
        };
        // The documented maximum page size of 999 reduces the page count by
        // an order of magnitude; a service rejecting it is asked without.
        let result = await fetchPages(groupsSource, usePageSize ? `${base}?$top=999` : base, options);
        if (!result.ok && usePageSize && result.status === 400 && !deadlineExceeded()) {
          usePageSize = false;
          result = await fetchPages(groupsSource, base, options);
        }
        if (group.nested && result.status === 403) {
          // The assigned parent group was read; only this detail is hidden.
          recordHiddenGroup(group);
          continue;
        }
        if (!result.ok) {
          if (result.status === 403) forbidden += 1;
          groupsSource.errors.push(result.entry);
          continue;
        }
        succeeded += 1;
        if (group.hidden && result.items.length === 0) {
          recordHiddenGroup(group);
          continue;
        }
        const memberIds = new Set();
        const members = [];
        for (const item of result.items) {
          const payload = asRecord(item);
          const id = typeof payload?.id === "string" ? payload.id : "";
          if (!id) {
            groupsSource.errors.push({
              code: "graph.entity-id-missing",
              message: `A member of the group ${groupId} has no usable identifier.`,
              retryable: false
            });
            continue;
          }
          if (memberIds.has(id)) continue;
          memberIds.add(id);
          members.push({
            "@odata.type": typeof payload["@odata.type"] === "string" ? payload["@odata.type"] : "#microsoft.graph.directoryObject",
            id
          });
          addPrincipalEntity(payload, "graph-groups", "#microsoft.graph.directoryObject");
          const nestedGroupId = id.toLowerCase();
          if (isGroupPayload(payload) && hasHiddenMembership(payload)
            && DIRECTORY_OBJECT_ID.test(nestedGroupId) && !queuedGroupIds.has(nestedGroupId)) {
            queuedGroupIds.add(nestedGroupId);
            groupsToRead.push({ groupId: nestedGroupId, displayName: payload.displayName, hidden: true, nested: true });
          }
        }
        members.sort((left, right) => left.id.localeCompare(right.id, "en"));
        data.groupMemberships.push({
          sourceId: groupId,
          sourceKind: "graph-groups",
          capturedAt: nowIso(),
          rawRef: null,
          payload: {
            id: groupId,
            groupId,
            memberIds: [...memberIds].sort(),
            members,
            relationship: "transitive"
          }
        });
      }
      finishSource(groupsSource, { forbidden: attempted > 0 && succeeded === 0 && forbidden === attempted });
    }

    // --- MDE machines (own audience); failures never abort the Graph part. ---
    if (includeMdeMachines) {
      const mdeSource = declareSource({
        id: "mde-machines",
        kind: "mde-machines",
        collections: ["devices", "deviceGroupObservations"],
        apiVersion: "v1",
        endpoint: "/api/machines"
      });
      if (deadlineExceeded()) {
        markUnavailable(mdeSource, "retrieving /api/machines");
      } else {
        const result = await fetchPages(mdeSource, `${MDE_ORIGIN}/api/machines`, {
          prefix: "mde",
          label: "/api/machines (Defender for Endpoint)",
          permission: PERMISSIONS.mde,
          emptyOnInitial404: true
        });
        if (result.ok) {
          pushEntities("devices", result.items, "mde-machines", mdeSource, { project: projectMachine });
          const observations = new Map();
          for (const entity of data.devices) {
            const machine = entity.payload;
            const groupKey = String(machine.rbacGroupId ?? "").trim();
            if (!groupKey || groupKey === "0") continue;
            let observation = observations.get(groupKey);
            if (!observation) {
              observation = {
                id: groupKey,
                rbacGroupId: machine.rbacGroupId,
                rbacGroupName: typeof machine.rbacGroupName === "string" ? machine.rbacGroupName : null,
                deviceIds: new Set()
              };
              observations.set(groupKey, observation);
            }
            const deviceId = typeof machine.id === "string" || typeof machine.id === "number" ? String(machine.id) : "";
            if (deviceId) observation.deviceIds.add(deviceId);
          }
          for (const groupKey of [...observations.keys()].sort()) {
            const observation = observations.get(groupKey);
            const deviceIds = [...observation.deviceIds].sort();
            data.deviceGroupObservations.push({
              sourceId: observation.id,
              sourceKind: "mde-machines",
              capturedAt: nowIso(),
              rawRef: null,
              payload: {
                id: observation.id,
                rbacGroupId: observation.rbacGroupId,
                rbacGroupName: observation.rbacGroupName,
                deviceIds,
                deviceCount: deviceIds.length
              }
            });
          }
        }
        finishSource(mdeSource, { forbidden: result.forbidden === true });
      }
    }

    sortCollections(data);
    const snapshot = {
      kind: SNAPSHOT_KIND,
      schemaVersion: SNAPSHOT_SCHEMA_VERSION,
      snapshotId: String(snapshotIdFactory()).toLowerCase(),
      capturedAt,
      publishedAt: nowIso(),
      status: "partial",
      contentHash: CONTENT_HASH_PLACEHOLDER,
      producer: { ...producerInfo },
      tenant,
      requiredCollections: [...GRAPH_COLLECTOR_REQUIRED_COLLECTIONS],
      sources,
      data
    };
    return finalizeWithinSizeBudget(snapshot, { maxSnapshotBytes });
  }

  return Object.freeze({
    apiVersion: GRAPH_TENANT_SNAPSHOT_COLLECTOR_API_VERSION,
    includeEntraRoles,
    includePim,
    includeMdeMachines,
    collect
  });
}

function sortKey(entity) {
  const id = String(entity?.sourceId ?? "").trim();
  return DIRECTORY_OBJECT_ID.test(id) ? id.toLowerCase() : id;
}

/** Deterministic entity order; it also matches the drift materialization. */
function sortCollections(data) {
  for (const collection of Object.keys(data)) {
    data[collection].sort((left, right) => sortKey(left).localeCompare(sortKey(right), "en"));
  }
}

function markShed(source, entry) {
  if (!source) return;
  source.errors.push(entry);
  if (source.status === "complete") source.status = "partial";
}

/**
 * Optional detail that may be dropped, in order, when the snapshot exceeds
 * its size budget. Every step records why the data is missing.
 */
const SHEDDING_STEPS = Object.freeze([
  (snapshot, limit) => {
    const devices = snapshot.data.devices.length;
    if (!devices && !snapshot.data.deviceGroupObservations.length) return false;
    snapshot.data.devices = [];
    snapshot.data.deviceGroupObservations = [];
    markShed(snapshot.sources.find(source => source.id === "mde-machines"), {
      code: "mde.snapshot-size-limit",
      message: `The device inventory (${formatNumber(devices)} devices) would have pushed the data state over the size limit (${limit}) and was not included.`,
      retryable: false
    });
    return true;
  },
  (snapshot, limit) => {
    const memberships = snapshot.data.groupMemberships.length;
    if (!memberships) return false;
    snapshot.data.groupMemberships = [];
    snapshot.data.principals = snapshot.data.principals.filter(entity => entity.sourceKind !== "graph-groups");
    markShed(snapshot.sources.find(source => source.id === "entra-groups"), {
      code: "graph.snapshot-size-limit",
      message: `The transitive memberships of ${formatNumber(memberships)} ${memberships === 1 ? "group" : "groups"} would have pushed the data state over the size limit (${limit}) and were not included.`,
      retryable: false
    });
    return true;
  },
  (snapshot, limit) => {
    const collections = ["entraRoleDefinitions", "entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances"];
    if (!collections.some(collection => snapshot.data[collection].length)) return false;
    for (const collection of collections) snapshot.data[collection] = [];
    for (const source of snapshot.sources) {
      if (!["entra-role-definitions", "entra-role-assignments", "pim-active-instances", "pim-eligible-instances"].includes(source.id)) continue;
      markShed(source, {
        code: "graph.snapshot-size-limit",
        message: `The Entra role and PIM data would have pushed the data state over the size limit (${limit}) and were not included.`,
        retryable: false
      });
    }
    return true;
  }
]);

function sizeVerdict(snapshot, maxSnapshotBytes) {
  snapshot.status = snapshot.sources.every(source => source.status === "complete" && source.errors.length === 0)
    ? "complete"
    : "partial";
  snapshot.contentHash = CONTENT_HASH_PLACEHOLDER;
  let contentHash;
  try {
    contentHash = computeTenantSnapshotContentHash(snapshot);
  } catch (error) {
    if (error?.code === "canonical.node-limit") return { ok: false, limit: "1,000,000 JSON nodes" };
    throw error;
  }
  snapshot.contentHash = contentHash;
  const bytes = Buffer.byteLength(JSON.stringify(snapshot), "utf8");
  if (bytes > maxSnapshotBytes) {
    return { ok: false, limit: `${formatNumber(Math.floor(maxSnapshotBytes / MIB))} MiB` };
  }
  return { ok: true };
}

function finalizeWithinSizeBudget(snapshot, { maxSnapshotBytes }) {
  let step = 0;
  while (true) {
    const verdict = sizeVerdict(snapshot, maxSnapshotBytes);
    if (verdict.ok) return snapshot;
    let shed = false;
    while (!shed && step < SHEDDING_STEPS.length) {
      shed = SHEDDING_STEPS[step](snapshot, verdict.limit);
      step += 1;
    }
    if (!shed) {
      throw fatalError(
        "snapshot-too-large",
        `The mandatory data alone (Defender RBAC and assignment targets) exceeds the size limit of the data state (${verdict.limit}); a reliable partial state is not possible.`
      );
    }
  }
}

export default createGraphTenantSnapshotCollector;
