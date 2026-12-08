import { canonicalizeJson } from "../integrity/canonical-json.mjs";

export const BROWSER_PROJECT_REPOSITORY_VERSION = 1;
export const BROWSER_PROJECT_RECORD_KIND = "defender-rbac-browser-project-record";
export const BROWSER_PROJECT_HEAD_KIND = "defender-rbac-browser-project-head";
export const BROWSER_PROJECT_RECOVERY_KIND = "defender-rbac-browser-project-recovery";
export const BROWSER_PROJECT_RESET_LOCK_KIND = "defender-rbac-browser-project-reset-lock";
export const DEFAULT_BROWSER_PROJECT_NAMESPACE = "defender-xdr-rbac-studio:project";

const SLOT_NAMES = Object.freeze(["A", "B"]);
const RECORD_KEYS = Object.freeze(["checksum", "kind", "project", "revision", "version"]);
const HEAD_KEYS = Object.freeze(["checksum", "kind", "revision", "slot", "version"]);

export class BrowserProjectRepositoryError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined);
    this.name = "BrowserProjectRepositoryError";
    this.code = code;
    this.details = options.details ?? null;
  }
}

export class BrowserProjectRecoveryRequiredError extends BrowserProjectRepositoryError {
  constructor(message = "Recovery must be accepted or reset before saving", options = {}) {
    super("recovery-required", message, options);
    this.name = "BrowserProjectRecoveryRequiredError";
  }
}

export function browserProjectRepositoryKeys(namespace = DEFAULT_BROWSER_PROJECT_NAMESPACE) {
  if (typeof namespace !== "string" || namespace.trim() === "") {
    throw new TypeError("Browser project repository namespace must be a non-empty string");
  }
  const prefix = namespace.trim();
  return Object.freeze({
    head: `${prefix}:head`,
    staging: `${prefix}:staging`,
    slots: Object.freeze({
      A: `${prefix}:slot:A`,
      B: `${prefix}:slot:B`
    })
  });
}

export async function sha256Text(value, cryptoApi = globalThis.crypto) {
  if (typeof value !== "string") throw new TypeError("SHA-256 input must be a string");
  if (!cryptoApi?.subtle || typeof cryptoApi.subtle.digest !== "function" || typeof TextEncoder !== "function") {
    throw new BrowserProjectRepositoryError(
      "hash-unavailable",
      "Web Crypto SHA-256 is unavailable; provide a browser-compatible hash function"
    );
  }
  const digest = await cryptoApi.subtle.digest("SHA-256", new TextEncoder().encode(value));
  const hex = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
  return `sha256:${hex}`;
}

function resolveDefaultStorage() {
  try {
    return globalThis.localStorage;
  } catch (cause) {
    throw new BrowserProjectRepositoryError("storage-unavailable", "Browser storage is unavailable", { cause });
  }
}

function assertStorage(storage) {
  if (!storage
      || typeof storage.getItem !== "function"
      || typeof storage.setItem !== "function"
      || typeof storage.removeItem !== "function") {
    throw new TypeError("Browser project repository requires the string-storage getItem/setItem/removeItem contract");
  }
}

function canonicalProject(project, serializedProject = undefined) {
  // A caller that has just canonicalized the very same value (the version
  // store validates every document before saving) may hand over that exact
  // RFC 8785 serialization instead of paying for a second pass.
  const serialized = typeof serializedProject === "string" ? serializedProject : canonicalizeJson(project);
  return { serialized, value: JSON.parse(serialized) };
}

// Every project value held by the repository is already canonical JSON data
// (parsed from a verified canonical string), so a plain JSON round trip is an
// exact deep copy and several times cheaper than re-canonicalizing it.
function cloneProject(project) {
  return project === null || project === undefined ? null : JSON.parse(JSON.stringify(project));
}

// Splices an already canonical project serialization into the canonical form
// of a small wrapper object. RFC 8785 serializes a member value independently
// of its position, so the result equals canonicalizing the full object while
// the large project is serialized only once.
function canonicalWithProject(wrapper, serializedProject) {
  const placeholder = "\"project\":null";
  const serializedWrapper = canonicalizeJson({ ...wrapper, project: null });
  const index = serializedWrapper.indexOf(placeholder);
  if (index < 0 || serializedWrapper.indexOf(placeholder, index + 1) >= 0) {
    throw new BrowserProjectRepositoryError("record-serialization-failed", "Project record wrapper could not be serialized canonically");
  }
  return `${serializedWrapper.slice(0, index)}"project":${serializedProject}${serializedWrapper.slice(index + placeholder.length)}`;
}

// Inverse of canonicalWithProject for a verified canonical slot record: the
// project member is cut out by exact prefix and suffix, never by searching.
function projectSerializationFromRecord(raw, value) {
  if (typeof raw !== "string" || !value) return undefined;
  const placeholder = "\"project\":null";
  const wrapper = canonicalizeJson({
    checksum: value.checksum,
    kind: value.kind ?? BROWSER_PROJECT_RECORD_KIND,
    project: null,
    revision: value.revision,
    version: value.version ?? BROWSER_PROJECT_REPOSITORY_VERSION
  });
  const index = wrapper.indexOf(placeholder);
  if (index < 0) return undefined;
  const prefix = `${wrapper.slice(0, index)}"project":`;
  const suffix = wrapper.slice(index + placeholder.length);
  if (raw.length < prefix.length + suffix.length || !raw.startsWith(prefix) || !raw.endsWith(suffix)) return undefined;
  return raw.slice(prefix.length, raw.length - suffix.length);
}

function sameKeys(value, expected) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const keys = Object.keys(value).sort();
  return keys.length === expected.length && keys.every((key, index) => key === expected[index]);
}

function isRevision(value) {
  return Number.isSafeInteger(value) && value > 0;
}

function isChecksum(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 256;
}

function normalizeSaveExpectation(options) {
  if (options === undefined) return { hasRevision: false, hasChecksum: false };
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("Browser project save options must be an object");
  }
  const hasRevision = Object.hasOwn(options, "expectedRevision");
  const hasChecksum = Object.hasOwn(options, "expectedChecksum");
  if (hasRevision && (!Number.isSafeInteger(options.expectedRevision) || options.expectedRevision < 0)) {
    throw new TypeError("expectedRevision must be a non-negative safe integer");
  }
  if (hasChecksum && options.expectedChecksum !== null && !isChecksum(options.expectedChecksum)) {
    throw new TypeError("expectedChecksum must be null or a non-empty checksum string of at most 256 characters");
  }
  return {
    hasRevision,
    hasChecksum,
    expectedRevision: hasRevision ? options.expectedRevision : null,
    expectedChecksum: hasChecksum ? options.expectedChecksum : null
  };
}

function normalizeResetOptions(options) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new BrowserProjectRepositoryError(
      "reset-expectation-required",
      "A normal browser project reset requires expectedRevision and expectedChecksum; recovery reset requires force: true"
    );
  }
  if (options.force === true) return { force: true };
  if (!Object.hasOwn(options, "expectedRevision") || !Object.hasOwn(options, "expectedChecksum")) {
    throw new BrowserProjectRepositoryError(
      "reset-expectation-required",
      "A normal browser project reset requires expectedRevision and expectedChecksum from load()"
    );
  }
  const expectation = normalizeSaveExpectation(options);
  return {
    force: false,
    expectedRevision: expectation.expectedRevision,
    expectedChecksum: expectation.expectedChecksum
  };
}

function diagnostic(severity, code, location, message, error = null) {
  const item = { severity, code, location, message };
  if (error) {
    item.error = {
      name: String(error.name || "Error"),
      message: String(error.message || error)
    };
  }
  return item;
}

function cloneDiagnostics(items) {
  return items.map(item => ({
    ...item,
    ...(item.error ? { error: { ...item.error } } : {})
  }));
}

function cloneRaw(raw) {
  return {
    head: raw.head,
    slots: {
      A: raw.slots.A,
      B: raw.slots.B
    }
  };
}

function hasReadFailure(snapshot) {
  return snapshot.diagnostics.some(item => item.code === "storage.read-failed");
}

function sameRaw(left, right) {
  return left.head === right.head
    && left.slots.A === right.slots.A
    && left.slots.B === right.slots.B;
}

function publicCandidate(candidate) {
  if (!candidate) return null;
  return {
    project: cloneProject(candidate.project),
    revision: candidate.revision,
    slot: candidate.slot,
    checksum: candidate.checksum,
    source: candidate.source
  };
}

// The last known good candidate stays inside the repository: its project is
// a private parse of verified bytes and every path that hands it out (load,
// recovery reports) clones it first, so it is kept without another copy.
function privateCandidate(candidate) {
  return {
    project: candidate.project ?? null,
    revision: candidate.revision,
    slot: candidate.slot,
    checksum: candidate.checksum,
    source: candidate.source
  };
}

function publicRecoveryReport(report, status = report?.status ?? "not-required") {
  if (!report) {
    return {
      kind: BROWSER_PROJECT_RECOVERY_KIND,
      version: BROWSER_PROJECT_REPOSITORY_VERSION,
      status: "not-required",
      namespace: null,
      raw: null,
      diagnostics: [],
      candidate: null
    };
  }
  return {
    kind: BROWSER_PROJECT_RECOVERY_KIND,
    version: BROWSER_PROJECT_REPOSITORY_VERSION,
    status,
    namespace: report.namespace,
    raw: cloneRaw(report.raw),
    diagnostics: cloneDiagnostics(report.diagnostics),
    candidate: publicCandidate(report.candidate)
  };
}

export class BrowserProjectRepository {
  constructor(options = {}) {
    const storage = options.storage ?? resolveDefaultStorage();
    const hash = options.hash ?? sha256Text;
    assertStorage(storage);
    if (typeof hash !== "function") throw new TypeError("Browser project repository hash must be a function");

    this.storage = storage;
    this.hash = hash;
    this.namespace = options.namespace?.trim() || DEFAULT_BROWSER_PROJECT_NAMESPACE;
    this.storageKeys = browserProjectRepositoryKeys(this.namespace);
    this.lastKnownGood = null;
    this.recoveryLatch = null;
    this.acceptedRecovery = null;
    this.lastRecoveryReport = null;
    // Slot verification is a pure function of the exact raw bytes and this
    // instance's hash function, so an unchanged slot need not be
    // re-canonicalized and re-hashed. Only successful verifications are kept.
    this.verifiedSlots = new Map();
  }

  get keys() {
    return this.storageKeys;
  }

  async computeChecksum(serialized) {
    let checksum;
    try {
      checksum = await this.hash(serialized);
    } catch (cause) {
      if (cause instanceof BrowserProjectRepositoryError) throw cause;
      throw new BrowserProjectRepositoryError("hash-failed", "Could not calculate project checksum", { cause });
    }
    if (!isChecksum(checksum)) {
      throw new BrowserProjectRepositoryError(
        "hash-invalid",
        "Hash function must return a non-empty checksum string of at most 256 characters"
      );
    }
    return checksum;
  }

  async readRawSnapshot() {
    const raw = { head: null, slots: { A: null, B: null } };
    const diagnostics = [];
    const entries = [
      ["head", this.storageKeys.head],
      ["slot:A", this.storageKeys.slots.A],
      ["slot:B", this.storageKeys.slots.B]
    ];
    let values = null;
    if (typeof this.storage.getItems === "function") {
      try {
        const result = await this.storage.getItems(entries.map(([, key]) => key));
        if (!Array.isArray(result) || result.length !== entries.length) {
          throw new TypeError("Atomic string-storage getItems must return one value per requested key");
        }
        values = result;
      } catch (error) {
        diagnostics.push(diagnostic("error", "storage.read-failed", "storage", "Could not atomically read browser storage", error));
      }
    }
    for (let index = 0; index < entries.length; index += 1) {
      const [location, key] = entries[index];
      try {
        const value = values ? values[index] : await this.storage.getItem(key);
        if (value !== null && typeof value !== "string") {
          diagnostics.push(diagnostic("error", "storage.non-string-value", location, "Browser storage returned a non-string value"));
        }
        if (location === "head") raw.head = value;
        else raw.slots[location.slice(-1)] = value;
      } catch (error) {
        if (!values && !diagnostics.some(item => item.location === "storage" && item.code === "storage.read-failed")) {
          diagnostics.push(diagnostic("error", "storage.read-failed", location, "Could not read browser storage", error));
        }
      }
    }
    return { raw, diagnostics };
  }

  parseHead(raw) {
    if (raw === null) return { state: "missing", value: null, diagnostics: [] };
    if (typeof raw !== "string") {
      return {
        state: "invalid",
        value: null,
        diagnostics: [diagnostic("error", "head.non-string", "head", "Head pointer is not a string")]
      };
    }

    let value;
    try {
      value = JSON.parse(raw);
    } catch (error) {
      return {
        state: "invalid",
        value: null,
        diagnostics: [diagnostic("error", "head.invalid-json", "head", "Head pointer is not valid JSON", error)]
      };
    }

    if (!sameKeys(value, HEAD_KEYS)
        || value.kind !== BROWSER_PROJECT_HEAD_KIND
        || value.version !== BROWSER_PROJECT_REPOSITORY_VERSION
        || !SLOT_NAMES.includes(value.slot)
        || !isRevision(value.revision)
        || !isChecksum(value.checksum)) {
      return {
        state: "invalid",
        value: null,
        diagnostics: [diagnostic("error", "head.invalid-contract", "head", "Head pointer does not match the repository contract")]
      };
    }

    try {
      if (canonicalizeJson(value) !== raw) {
        return {
          state: "invalid",
          value: null,
          diagnostics: [diagnostic("error", "head.not-canonical", "head", "Head pointer is not canonically serialized")]
        };
      }
    } catch (error) {
      return {
        state: "invalid",
        value: null,
        diagnostics: [diagnostic("error", "head.not-canonical", "head", "Head pointer cannot be canonically serialized", error)]
      };
    }
    return { state: "valid", value, diagnostics: [] };
  }

  async validateSlot(slot, raw) {
    const location = `slot:${slot}`;
    if (raw === null) return { state: "missing", slot, value: null, diagnostics: [] };
    const verified = this.verifiedSlots.get(slot);
    if (verified && typeof raw === "string" && verified.raw === raw) {
      return {
        state: "valid",
        slot,
        value: {
          project: JSON.parse(raw).project,
          revision: verified.revision,
          checksum: verified.checksum,
          slot,
          raw
        },
        diagnostics: []
      };
    }
    if (typeof raw !== "string") {
      return {
        state: "invalid",
        slot,
        value: null,
        diagnostics: [diagnostic("error", "slot.non-string", location, "Slot value is not a string")]
      };
    }

    let value;
    try {
      value = JSON.parse(raw);
    } catch (error) {
      return {
        state: "invalid",
        slot,
        value: null,
        diagnostics: [diagnostic("error", "slot.invalid-json", location, "Slot is not valid JSON", error)]
      };
    }

    if (!sameKeys(value, RECORD_KEYS)
        || value.kind !== BROWSER_PROJECT_RECORD_KIND
        || value.version !== BROWSER_PROJECT_REPOSITORY_VERSION
        || !isRevision(value.revision)
        || !isChecksum(value.checksum)) {
      return {
        state: "invalid",
        slot,
        value: null,
        diagnostics: [diagnostic("error", "slot.invalid-contract", location, "Slot does not match the repository record contract")]
      };
    }

    let canonicalRecord;
    let canonicalContent;
    try {
      canonicalRecord = canonicalizeJson(value);
      // "checksum" is the first key of the canonical record, so the canonical
      // content (the record without its checksum) is the verified record with
      // that first member removed; the project is not serialized twice.
      const checksumMember = `{"checksum":${canonicalizeJson(value.checksum)},`;
      canonicalContent = canonicalRecord.startsWith(checksumMember)
        ? `{${canonicalRecord.slice(checksumMember.length)}`
        : canonicalizeJson({
          kind: value.kind,
          version: value.version,
          revision: value.revision,
          project: value.project
        });
    } catch (error) {
      return {
        state: "invalid",
        slot,
        value: null,
        diagnostics: [diagnostic("error", "slot.non-canonical-data", location, "Slot contains data outside the canonical JSON contract", error)]
      };
    }

    if (canonicalRecord !== raw) {
      return {
        state: "invalid",
        slot,
        value: null,
        diagnostics: [diagnostic("error", "slot.not-canonical", location, "Slot is not canonically serialized")]
      };
    }

    let expectedChecksum;
    try {
      expectedChecksum = await this.computeChecksum(canonicalContent);
    } catch (error) {
      return {
        state: "invalid",
        slot,
        value: null,
        diagnostics: [diagnostic("error", "slot.hash-failed", location, "Slot checksum could not be verified", error)]
      };
    }
    if (expectedChecksum !== value.checksum) {
      return {
        state: "invalid",
        slot,
        value: null,
        diagnostics: [diagnostic("error", "slot.checksum-mismatch", location, "Slot checksum does not match its canonical content")]
      };
    }

    this.verifiedSlots.set(slot, { raw, revision: value.revision, checksum: value.checksum });
    return {
      state: "valid",
      slot,
      value: {
        // A fresh parse of the verified raw bytes is private to this call.
        project: value.project,
        revision: value.revision,
        checksum: value.checksum,
        slot,
        raw
      },
      diagnostics: []
    };
  }

  createRecoveryReport(raw, diagnostics, candidate, validSlots) {
    const report = {
      status: "recovery-required",
      namespace: this.namespace,
      raw: cloneRaw(raw),
      diagnostics: cloneDiagnostics(diagnostics),
      candidate: candidate ? {
        ...publicCandidate(candidate),
        source: candidate.source
      } : null,
      maxRevision: validSlots.reduce((maximum, item) => Math.max(maximum, item.revision), 0)
    };
    this.recoveryLatch = report;
    this.acceptedRecovery = null;
    this.lastRecoveryReport = report;
    return report;
  }

  /**
   * Reads the raw A/B snapshot for a decision. A storage read fault is not
   * evidence of corrupt data: it is retried once and otherwise raised as a
   * typed, retryable `storage-read-failed` error without latching recovery,
   * so callers can continue with a notice and re-open later without any byte
   * having been touched.
   */
  async readDecisionSnapshot() {
    let snapshot = await this.readRawSnapshot();
    if (!hasReadFailure(snapshot)) return snapshot;
    snapshot = await this.readRawSnapshot();
    if (!hasReadFailure(snapshot)) return snapshot;
    throw new BrowserProjectRepositoryError(
      "storage-read-failed",
      "Browser storage could not be read; stored data was left unchanged",
      {
        details: {
          retryable: true,
          phase: "storage-read",
          diagnostics: cloneDiagnostics(snapshot.diagnostics.filter(item => item.code === "storage.read-failed"))
        }
      }
    );
  }

  async inspect() {
    const snapshot = await this.readDecisionSnapshot();
    const head = this.parseHead(snapshot.raw.head);
    const slotResults = {};
    for (const slot of SLOT_NAMES) {
      slotResults[slot] = await this.validateSlot(slot, snapshot.raw.slots[slot]);
    }

    const diagnostics = [
      ...snapshot.diagnostics,
      ...head.diagnostics
    ];
    const validSlots = SLOT_NAMES
      .map(slot => slotResults[slot])
      .filter(result => result.state === "valid")
      .map(result => result.value);

    const storageIsEmpty = snapshot.raw.head === null
      && snapshot.raw.slots.A === null
      && snapshot.raw.slots.B === null;
    if (storageIsEmpty && diagnostics.length === 0) {
      return {
        status: "empty",
        raw: snapshot.raw,
        diagnostics: [],
        candidate: null,
        validSlots,
        maxRevision: this.lastKnownGood?.revision ?? 0
      };
    }

    if (head.state === "valid" && snapshot.diagnostics.length === 0) {
      const activeResult = slotResults[head.value.slot];
      if (activeResult.state === "valid"
          && activeResult.value.revision === head.value.revision
          && activeResult.value.checksum === head.value.checksum) {
        const inactiveSlot = head.value.slot === "A" ? "B" : "A";
        const inactiveResult = slotResults[inactiveSlot];
        if (inactiveResult.state === "invalid") {
          diagnostics.push(...inactiveResult.diagnostics);
          diagnostics.push(diagnostic(
            "error",
            "inactive.corrupt",
            `slot:${inactiveSlot}`,
            "Inactive slot is corrupt and requires an explicit recovery decision before it may be overwritten"
          ));
          const candidate = {
            ...activeResult.value,
            source: "head"
          };
          this.lastKnownGood = privateCandidate(candidate);
          const report = this.createRecoveryReport(snapshot.raw, diagnostics, candidate, validSlots);
          return {
            status: "recovery-required",
            raw: snapshot.raw,
            diagnostics,
            candidate,
            validSlots,
            maxRevision: Math.max(report.maxRevision, candidate.revision)
          };
        } else if (inactiveResult.state === "valid" && inactiveResult.value.revision > activeResult.value.revision) {
          diagnostics.push(diagnostic(
            "warning",
            "inactive.uncommitted-newer-revision",
            `slot:${inactiveSlot}`,
            "Inactive slot contains a newer revision that is not committed by the head pointer"
          ));
        }

        const candidate = {
          ...activeResult.value,
          source: "head"
        };
        this.lastKnownGood = privateCandidate(candidate);
        return {
          status: "ok",
          raw: snapshot.raw,
          diagnostics,
          candidate,
          validSlots,
          maxRevision: validSlots.reduce(
            (maximum, item) => Math.max(maximum, item.revision),
            this.lastKnownGood.revision
          )
        };
      }

      if (activeResult.state === "invalid") diagnostics.push(...activeResult.diagnostics);
      diagnostics.push(diagnostic(
        "error",
        activeResult.state === "missing" ? "head.target-missing" : "head.target-invalid",
        "head",
        "Head pointer does not reference a valid slot record"
      ));
      if (activeResult.state === "valid") {
        diagnostics.push(diagnostic(
          "error",
          "head.record-mismatch",
          "head",
          "Head revision or checksum does not match the referenced slot"
        ));
      }
    } else if (head.state === "missing") {
      diagnostics.push(diagnostic("error", "head.missing", "head", "Stored slot data exists without a head pointer"));
    }

    for (const slot of SLOT_NAMES) {
      if (slotResults[slot].state === "invalid"
          && !diagnostics.some(item => item.location === `slot:${slot}` && item.code === slotResults[slot].diagnostics[0]?.code)) {
        diagnostics.push(...slotResults[slot].diagnostics);
      }
    }

    const fallback = [...validSlots]
      .sort((left, right) => right.revision - left.revision || left.slot.localeCompare(right.slot))[0];
    const candidate = fallback
      ? { ...fallback, source: "slot-fallback" }
      : this.lastKnownGood
        ? { ...this.lastKnownGood, source: "last-known-good" }
        : null;
    const report = this.createRecoveryReport(snapshot.raw, diagnostics, candidate, validSlots);
    return {
      status: "recovery-required",
      raw: snapshot.raw,
      diagnostics,
      candidate,
      validSlots,
      maxRevision: Math.max(report.maxRevision, this.lastKnownGood?.revision ?? 0)
    };
  }

  /**
   * Loads the committed project. With `includeSerializedProject: true` an
   * `ok` result additionally carries `serializedProject`, the exact canonical
   * serialization cut from the verified slot bytes, so callers that validate
   * the project again can skip a redundant canonicalization pass.
   */
  async load(options = undefined) {
    const includeSerializedProject = options?.includeSerializedProject === true;
    if (this.recoveryLatch) {
      const candidate = this.recoveryLatch.candidate;
      return {
        status: "recovery-required",
        project: cloneProject(candidate?.project),
        revision: candidate?.revision ?? 0,
        slot: candidate?.slot ?? null,
        checksum: candidate?.checksum ?? null,
        source: candidate?.source ?? null,
        diagnostics: cloneDiagnostics(this.recoveryLatch.diagnostics),
        raw: cloneRaw(this.recoveryLatch.raw)
      };
    }
    const result = await this.inspect();
    if (result.status === "empty") {
      return {
        status: "empty",
        project: null,
        revision: 0,
        slot: null,
        checksum: null,
        source: null,
        diagnostics: []
      };
    }
    const serializedProject = includeSerializedProject && result.status === "ok" && result.candidate?.source === "head"
      ? projectSerializationFromRecord(result.candidate.raw, {
        checksum: result.candidate.checksum,
        revision: result.candidate.revision
      })
      : undefined;
    return {
      status: result.status,
      project: cloneProject(result.candidate?.project),
      ...(typeof serializedProject === "string" ? { serializedProject } : {}),
      revision: result.candidate?.revision ?? 0,
      slot: result.candidate?.slot ?? null,
      checksum: result.candidate?.checksum ?? null,
      source: result.candidate?.source ?? null,
      diagnostics: cloneDiagnostics(result.diagnostics),
      ...(result.status === "recovery-required" ? { raw: cloneRaw(result.raw) } : {})
    };
  }

  async save(project, options) {
    if (this.recoveryLatch) {
      throw new BrowserProjectRecoveryRequiredError(undefined, {
        details: publicRecoveryReport(this.recoveryLatch)
      });
    }

    const expectation = normalizeSaveExpectation(options);
    const normalizedProject = canonicalProject(project, options?.serializedProject);
    let activeSlot = null;
    let maxRevision = this.lastKnownGood?.revision ?? 0;
    let baseHeadRaw = null;
    let baseRevision = 0;
    let baseChecksum = null;

    if (this.acceptedRecovery) {
      const current = await this.readRawSnapshot();
      if (current.diagnostics.length > 0 || !sameRaw(current.raw, this.acceptedRecovery.raw)) {
        const diagnostics = [
          ...current.diagnostics,
          diagnostic(
            "error",
            "recovery.storage-changed",
            "storage",
            "Browser storage changed after recovery was accepted"
          )
        ];
        this.createRecoveryReport(
          current.raw,
          diagnostics,
          this.acceptedRecovery.candidate,
          []
        );
        throw new BrowserProjectRecoveryRequiredError(undefined, {
          details: publicRecoveryReport(this.recoveryLatch)
        });
      }
      if (normalizedProject.serialized !== this.acceptedRecovery.projectSerialized) {
        throw new BrowserProjectRepositoryError(
          "recovery-project-mismatch",
          "Save payload differs from the explicitly accepted recovery project"
        );
      }
      activeSlot = this.acceptedRecovery.candidate?.slot ?? null;
      maxRevision = Math.max(maxRevision, this.acceptedRecovery.maxRevision);
      baseHeadRaw = current.raw.head;
      baseRevision = this.acceptedRecovery.candidate?.revision ?? 0;
      baseChecksum = this.acceptedRecovery.candidate?.checksum ?? null;
    } else {
      const current = await this.inspect();
      if (current.status === "recovery-required") {
        throw new BrowserProjectRecoveryRequiredError(undefined, {
          details: publicRecoveryReport(this.recoveryLatch)
        });
      }
      activeSlot = current.candidate?.slot ?? null;
      maxRevision = Math.max(maxRevision, current.maxRevision);
      baseHeadRaw = current.raw.head;
      baseRevision = current.candidate?.revision ?? 0;
      baseChecksum = current.candidate?.checksum ?? null;
    }

    if ((expectation.hasRevision && expectation.expectedRevision !== baseRevision)
        || (expectation.hasChecksum && expectation.expectedChecksum !== baseChecksum)) {
      throw new BrowserProjectRepositoryError(
        "revision-conflict",
        "Browser project changed since the caller loaded its editing basis",
        {
          details: {
            expectedRevision: expectation.hasRevision ? expectation.expectedRevision : null,
            actualRevision: baseRevision,
            expectedChecksum: expectation.hasChecksum ? expectation.expectedChecksum : null,
            actualChecksum: baseChecksum,
            phase: "preflight"
          }
        }
      );
    }

    if (maxRevision >= Number.MAX_SAFE_INTEGER) {
      throw new BrowserProjectRepositoryError("revision-exhausted", "Browser project revision cannot be incremented safely");
    }
    const revision = maxRevision + 1;
    const targetSlot = activeSlot === "A" ? "B" : "A";
    const contentWrapper = {
      kind: BROWSER_PROJECT_RECORD_KIND,
      version: BROWSER_PROJECT_REPOSITORY_VERSION,
      revision
    };
    const checksum = await this.computeChecksum(canonicalWithProject(contentWrapper, normalizedProject.serialized));
    const recordRaw = canonicalWithProject({ ...contentWrapper, checksum }, normalizedProject.serialized);
    const slotKey = this.storageKeys.slots[targetSlot];
    const supportsAtomicPublication = typeof this.storage.compareAndSetItems === "function";
    const preparationKey = supportsAtomicPublication ? this.storageKeys.staging : slotKey;

    try {
      await this.storage.setItem(preparationKey, recordRaw);
    } catch (cause) {
      throw new BrowserProjectRepositoryError(
        "storage-write-failed",
        supportsAtomicPublication
          ? `Could not stage browser project revision ${revision}`
          : `Could not write inactive slot ${targetSlot}`,
        {
          cause,
          details: {
            phase: supportsAtomicPublication ? "staging-write" : "inactive-slot-write",
            slot: targetSlot,
            revision
          }
        }
      );
    }

    let preparedRecordRaw;
    try {
      preparedRecordRaw = await this.storage.getItem(preparationKey);
    } catch (cause) {
      throw new BrowserProjectRepositoryError(
        "slot-readback-failed",
        supportsAtomicPublication
          ? `Could not read back staged browser project revision ${revision}`
          : `Could not read back inactive slot ${targetSlot}`,
        {
          cause,
          details: {
            phase: supportsAtomicPublication ? "staging-readback" : "inactive-slot-readback",
            slot: targetSlot,
            revision
          }
        }
      );
    }
    if (preparedRecordRaw !== recordRaw) {
      if (supportsAtomicPublication) {
        const competingPreparation = await this.validateSlot(targetSlot, preparedRecordRaw);
        if (competingPreparation.state === "valid"
            && competingPreparation.value.revision === revision
            && competingPreparation.value.checksum !== checksum) {
          throw new BrowserProjectRepositoryError(
            "revision-conflict",
            "Another browser project writer replaced the staged revision before publication",
            {
              details: {
                expectedRevision: baseRevision,
                actualRevision: baseRevision,
                expectedChecksum: baseChecksum,
                actualChecksum: baseChecksum,
                phase: "staging-readback"
              }
            }
          );
        }
      }
      throw new BrowserProjectRepositoryError(
        "slot-readback-mismatch",
        supportsAtomicPublication
          ? `Staged browser project revision ${revision} did not round-trip exactly`
          : `Inactive slot ${targetSlot} did not round-trip exactly`,
        {
          details: {
            phase: supportsAtomicPublication ? "staging-readback" : "inactive-slot-readback",
            slot: targetSlot,
            revision
          }
        }
      );
    }
    const verifiedRecord = await this.validateSlot(targetSlot, preparedRecordRaw);
    if (verifiedRecord.state !== "valid"
        || verifiedRecord.value.revision !== revision
        || verifiedRecord.value.checksum !== checksum) {
      throw new BrowserProjectRepositoryError(
        "slot-verification-failed",
        supportsAtomicPublication
          ? `Staged browser project revision ${revision} failed checksum verification`
          : `Inactive slot ${targetSlot} failed checksum verification`,
        {
          details: {
            phase: supportsAtomicPublication ? "staging-validation" : "inactive-slot-validation",
            slot: targetSlot,
            revision,
            diagnostics: verifiedRecord.diagnostics
          }
        }
      );
    }

    const head = {
      kind: BROWSER_PROJECT_HEAD_KIND,
      version: BROWSER_PROJECT_REPOSITORY_VERSION,
      slot: targetSlot,
      revision,
      checksum
    };
    const headRaw = canonicalizeJson(head);

    if (supportsAtomicPublication) {
      let committed;
      try {
        committed = await this.storage.compareAndSetItems({
          guardKey: this.storageKeys.head,
          expectedValue: baseHeadRaw,
          entries: [
            [slotKey, recordRaw],
            [this.storageKeys.head, headRaw]
          ]
        });
      } catch (cause) {
        throw new BrowserProjectRepositoryError(
          "storage-write-failed",
          `Could not atomically publish browser project revision ${revision}`,
          { cause, details: { phase: "atomic-publish", slot: targetSlot, revision } }
        );
      }
      if (!committed) {
        throw new BrowserProjectRepositoryError(
          "revision-conflict",
          "Browser project head changed before the new revision could be published",
          {
            details: {
              expectedRevision: baseRevision,
              actualRevision: null,
              expectedChecksum: baseChecksum,
              actualChecksum: null,
              phase: "atomic-publish"
            }
          }
        );
      }

      const [atomicSlotRaw, atomicHeadRaw] = await Promise.all([
        this.storage.getItem(slotKey),
        this.storage.getItem(this.storageKeys.head)
      ]);
      if (atomicSlotRaw !== recordRaw || atomicHeadRaw !== headRaw) {
        throw new BrowserProjectRepositoryError(
          "atomic-readback-mismatch",
          "Atomic browser project publication did not round-trip exactly",
          { details: { slot: targetSlot, revision } }
        );
      }
      const atomicRecord = await this.validateSlot(targetSlot, atomicSlotRaw);
      if (atomicRecord.state !== "valid"
          || atomicRecord.value.revision !== revision
          || atomicRecord.value.checksum !== checksum) {
        throw new BrowserProjectRepositoryError(
          "slot-verification-failed",
          `Atomic inactive slot ${targetSlot} failed checksum verification`,
          { details: { slot: targetSlot, revision, diagnostics: atomicRecord.diagnostics } }
        );
      }
    } else {
      let currentHeadRaw;
      try {
        currentHeadRaw = await this.storage.getItem(this.storageKeys.head);
      } catch (cause) {
        throw new BrowserProjectRepositoryError(
          "head-read-failed",
          "Could not re-read the browser project head before publication",
          { cause, details: { slot: targetSlot, revision } }
        );
      }
      if (currentHeadRaw !== baseHeadRaw) {
        throw new BrowserProjectRepositoryError(
          "revision-conflict",
          "Browser project head changed before the new revision could be published",
          {
            details: {
              expectedRevision: baseRevision,
              actualRevision: null,
              expectedChecksum: baseChecksum,
              actualChecksum: null,
              phase: "head-publish"
            }
          }
        );
      }
    try {
      await this.storage.setItem(this.storageKeys.head, headRaw);
    } catch (cause) {
      let committed = false;
      try {
        committed = await this.storage.getItem(this.storageKeys.head) === headRaw;
      } catch {
        // The caller receives an error unless the completed head write can be proven.
      }
      if (!committed) {
        throw new BrowserProjectRepositoryError(
          "head-write-failed",
          "Could not atomically switch the browser project head pointer",
          { cause, details: { slot: targetSlot, revision } }
        );
      }
    }
    }

    let storedHeadRaw;
    try {
      storedHeadRaw = await this.storage.getItem(this.storageKeys.head);
    } catch (cause) {
      throw new BrowserProjectRepositoryError(
        "head-readback-failed",
        "Could not verify the switched browser project head pointer",
        { cause, details: { slot: targetSlot, revision } }
      );
    }
    if (storedHeadRaw !== headRaw) {
      throw new BrowserProjectRepositoryError(
        "head-readback-mismatch",
        "Browser project head pointer did not round-trip exactly",
        { details: { slot: targetSlot, revision } }
      );
    }

    const candidate = {
      project: normalizedProject.value,
      revision,
      slot: targetSlot,
      checksum,
      source: "head"
    };
    this.lastKnownGood = privateCandidate(candidate);
    this.recoveryLatch = null;
    this.acceptedRecovery = null;
    let stagingCleanupPending = false;
    if (supportsAtomicPublication) {
      try {
        if (typeof this.storage.compareAndRemoveItems === "function") {
          const removed = await this.storage.compareAndRemoveItems({
            guardKey: this.storageKeys.staging,
            expectedValue: recordRaw,
            keys: [this.storageKeys.staging]
          });
          stagingCleanupPending = removed !== true
            && await this.storage.getItem(this.storageKeys.staging) === recordRaw;
        } else if (await this.storage.getItem(this.storageKeys.staging) === recordRaw) {
          await this.storage.removeItem(this.storageKeys.staging);
          stagingCleanupPending = await this.storage.getItem(this.storageKeys.staging) === recordRaw;
        }
      } catch {
        // Staging is never authoritative. A later save overwrites it and reset
        // removes it; a cleanup failure must not turn a proven commit into a
        // false save failure.
        stagingCleanupPending = true;
      }
    }
    return {
      status: "saved",
      project: cloneProject(normalizedProject.value),
      revision,
      slot: targetSlot,
      checksum,
      ...(stagingCleanupPending ? { stagingCleanupPending: true } : {})
    };
  }

  exportRecovery() {
    const report = publicRecoveryReport(this.recoveryLatch ?? this.lastRecoveryReport);
    return report.namespace === null ? { ...report, namespace: this.namespace } : report;
  }

  acceptRecovery(options = {}) {
    if (!this.recoveryLatch) {
      throw new BrowserProjectRepositoryError("recovery-not-pending", "No browser project recovery is pending");
    }
    const project = options.project ?? this.recoveryLatch.candidate?.project;
    if (project === null || project === undefined) {
      throw new BrowserProjectRepositoryError(
        "recovery-project-required",
        "Recovery has no valid candidate; provide an explicit replacement project or reset"
      );
    }
    const normalized = canonicalProject(project);
    const report = this.recoveryLatch;
    const candidateMatchesStored = report.candidate
      ? canonicalProject(report.candidate.project).serialized === normalized.serialized
      : false;
    const candidate = report.candidate
      ? {
        ...report.candidate,
        project: normalized.value,
        checksum: candidateMatchesStored ? report.candidate.checksum : null,
        source: "accepted-recovery"
      }
      : { project: normalized.value, revision: 0, slot: null, checksum: null, source: "accepted-recovery" };
    this.acceptedRecovery = {
      raw: cloneRaw(report.raw),
      candidate,
      maxRevision: Math.max(report.maxRevision, this.lastKnownGood?.revision ?? 0),
      projectSerialized: normalized.serialized
    };
    this.recoveryLatch = null;
    this.lastRecoveryReport = { ...report, status: "accepted", candidate };
    return {
      status: "recovery-accepted",
      project: cloneProject(normalized.value),
      revision: candidate.revision,
      slot: candidate.slot,
      source: candidate.source
    };
  }

  async reset(options) {
    const reset = normalizeResetOptions(options);
    let before;
    let candidate = null;
    let expectation;

    if (reset.force) {
      if (this.recoveryLatch) {
        const current = await this.readRawSnapshot();
        if (current.diagnostics.length > 0 || !sameRaw(current.raw, this.recoveryLatch.raw)) {
          throw new BrowserProjectRepositoryError(
            "revision-conflict",
            "Browser project storage changed after recovery was shown and will not be force-reset",
            { details: { phase: "force-reset-preflight" } }
          );
        }
        before = {
          raw: current.raw,
          diagnostics: cloneDiagnostics(this.recoveryLatch.diagnostics)
        };
        candidate = this.recoveryLatch.candidate;
      } else {
        const inspected = await this.inspect();
        if (inspected.status !== "recovery-required") {
          throw new BrowserProjectRepositoryError(
            "force-reset-not-required",
            "A force reset is only available while browser project recovery is required"
          );
        }
        before = { raw: inspected.raw, diagnostics: inspected.diagnostics };
        candidate = inspected.candidate;
      }
      expectation = {
        expectedRevision: candidate?.revision ?? 0,
        expectedChecksum: candidate?.checksum ?? null
      };
    } else {
      if (this.recoveryLatch) {
        throw new BrowserProjectRecoveryRequiredError("Recovery must be force-reset or resolved before normal reset");
      }
      const inspected = await this.inspect();
      if (inspected.status === "recovery-required") {
        throw new BrowserProjectRecoveryRequiredError("Recovery must be force-reset or resolved before normal reset", {
          details: publicRecoveryReport(this.recoveryLatch)
        });
      }
      const actualRevision = inspected.candidate?.revision ?? 0;
      const actualChecksum = inspected.candidate?.checksum ?? null;
      if (actualRevision !== reset.expectedRevision || actualChecksum !== reset.expectedChecksum) {
        throw new BrowserProjectRepositoryError(
          "revision-conflict",
          "Browser project changed since the caller loaded its reset basis",
          {
            details: {
              expectedRevision: reset.expectedRevision,
              actualRevision,
              expectedChecksum: reset.expectedChecksum,
              actualChecksum,
              phase: "reset-preflight"
            }
          }
        );
      }
      before = { raw: inspected.raw, diagnostics: inspected.diagnostics };
      candidate = inspected.candidate;
      expectation = {
        expectedRevision: reset.expectedRevision,
        expectedChecksum: reset.expectedChecksum
      };
    }

    const supportsAtomicReset = typeof this.storage.compareAndSetItems === "function"
      && typeof this.storage.compareAndRemoveItems === "function";
    if (!supportsAtomicReset && !reset.force) {
      throw new BrowserProjectRepositoryError(
        "atomic-reset-unavailable",
        "Normal browser project reset requires atomic compare-and-set and compare-and-remove storage"
      );
    }

    if (supportsAtomicReset) {
      const lockRaw = canonicalizeJson({
        expectedChecksum: expectation.expectedChecksum,
        expectedRevision: expectation.expectedRevision,
        force: reset.force,
        kind: BROWSER_PROJECT_RESET_LOCK_KIND,
        version: BROWSER_PROJECT_REPOSITORY_VERSION
      });
      let acquired = false;
      try {
        acquired = await this.storage.compareAndSetItems({
          guardKey: this.storageKeys.head,
          expectedValue: before.raw.head,
          entries: [[this.storageKeys.head, lockRaw]]
        });
      } catch (cause) {
        try {
          acquired = await this.storage.getItem(this.storageKeys.head) === lockRaw;
        } catch {
          // A lock is only accepted after an exact readback proves publication.
        }
        if (!acquired) {
          throw new BrowserProjectRepositoryError(
            "reset-lock-failed",
            "Browser project reset lock could not be published atomically",
            { cause, details: { phase: "reset-lock" } }
          );
        }
      }
      if (!acquired) {
        throw new BrowserProjectRepositoryError(
          "revision-conflict",
          "Browser project head changed before the reset lock could be acquired",
          {
            details: {
              expectedRevision: expectation.expectedRevision,
              actualRevision: null,
              expectedChecksum: expectation.expectedChecksum,
              actualChecksum: null,
              phase: "reset-lock"
            }
          }
        );
      }

      this.recoveryLatch = null;
      this.acceptedRecovery = null;
      let removed;
      try {
        removed = await this.storage.compareAndRemoveItems({
          guardKey: this.storageKeys.head,
          expectedValue: lockRaw,
          keys: [
            this.storageKeys.head,
            this.storageKeys.slots.A,
            this.storageKeys.slots.B,
            this.storageKeys.staging
          ]
        });
      } catch (cause) {
        let afterAttempt = null;
        try {
          afterAttempt = await this.readRawSnapshot();
          const emptyRaw = { head: null, slots: { A: null, B: null } };
          if (afterAttempt.diagnostics.length === 0 && sameRaw(afterAttempt.raw, emptyRaw)) {
            removed = true;
          }
        } catch {
          // The original atomic removal error remains authoritative unless an
          // exact empty readback proves that the transaction committed.
        }
        if (removed !== true) {
          if (afterAttempt
              && afterAttempt.diagnostics.length === 0
              && afterAttempt.raw.head !== lockRaw) {
            throw new BrowserProjectRepositoryError(
              "reset-raced",
              "Browser project storage changed while atomic reset outcome was being reconciled",
              {
                cause,
                details: {
                  phase: "atomic-reset-reconcile",
                  raw: cloneRaw(afterAttempt.raw),
                  recoveryRaw: cloneRaw(before.raw)
                }
              }
            );
          }
          throw new BrowserProjectRepositoryError(
            "storage-reset-failed",
            "Browser project storage could not be removed atomically",
            { cause, details: { phase: "atomic-reset", recoveryRaw: cloneRaw(before.raw) } }
          );
        }
      }
      if (!removed) {
        throw new BrowserProjectRepositoryError(
          "reset-raced",
          "Browser project reset lock changed before atomic removal",
          { details: { phase: "atomic-reset", recoveryRaw: cloneRaw(before.raw) } }
        );
      }
      const after = await this.readRawSnapshot();
      const emptyRaw = { head: null, slots: { A: null, B: null } };
      let stagingAfter = null;
      try {
        stagingAfter = await this.storage.getItem(this.storageKeys.staging);
      } catch (error) {
        after.diagnostics.push(diagnostic(
          "error",
          "storage.read-failed",
          "staging",
          "Could not verify removal of browser project staging data",
          error
        ));
      }
      if (after.diagnostics.length > 0 || !sameRaw(after.raw, emptyRaw) || stagingAfter !== null) {
        this.lastKnownGood = null;
        this.lastRecoveryReport = {
          status: "reset-raced",
          namespace: this.namespace,
          raw: cloneRaw(after.raw),
          diagnostics: cloneDiagnostics(after.diagnostics),
          candidate: null,
          maxRevision: 0
        };
        throw new BrowserProjectRepositoryError(
          "reset-raced",
          "Browser project storage changed again before reset completion could be verified",
          {
            details: {
              phase: "atomic-reset-readback",
              raw: cloneRaw(after.raw),
              recoveryRaw: cloneRaw(before.raw),
              stagingRetained: stagingAfter !== null,
              diagnostics: cloneDiagnostics(after.diagnostics)
            }
          }
        );
      }
    } else {
      const failures = [];
      for (const [location, key] of [
        ["head", this.storageKeys.head],
        ["slot:A", this.storageKeys.slots.A],
        ["slot:B", this.storageKeys.slots.B],
        ["staging", this.storageKeys.staging]
      ]) {
        try {
          await this.storage.removeItem(key);
          if (await this.storage.getItem(key) !== null) {
            throw new BrowserProjectRepositoryError(
              "storage-reset-readback-mismatch",
              `Removed browser project value ${location} is still readable`
            );
          }
        } catch (error) {
          failures.push(diagnostic("error", "storage.reset-failed", location, "Could not remove browser project storage key", error));
        }
      }
      if (failures.length) {
        const failedReport = {
          status: "reset-failed",
          namespace: this.namespace,
          raw: cloneRaw(before.raw),
          diagnostics: [...before.diagnostics, ...failures],
          candidate,
          maxRevision: candidate?.revision ?? 0
        };
        this.lastRecoveryReport = failedReport;
        this.acceptedRecovery = null;
        this.recoveryLatch = failedReport;
        throw new BrowserProjectRepositoryError(
          "reset-failed",
          "Browser project storage could not be reset completely",
          { details: publicRecoveryReport(failedReport, "reset-failed") }
        );
      }
    }

    const report = {
      status: "reset",
      namespace: this.namespace,
      raw: cloneRaw(before.raw),
      diagnostics: cloneDiagnostics(before.diagnostics),
      candidate: candidate ? { ...candidate, source: candidate.source || "last-known-good" } : null,
      maxRevision: candidate?.revision ?? 0
    };
    this.lastRecoveryReport = report;
    this.acceptedRecovery = null;
    this.recoveryLatch = null;
    this.lastKnownGood = null;
    return {
      status: "reset",
      atomic: supportsAtomicReset,
      resetMode: reset.force ? (supportsAtomicReset ? "force-cas" : "force") : "cas",
      recovery: publicRecoveryReport(report, "reset")
    };
  }
}

export function createBrowserProjectRepository(options) {
  return new BrowserProjectRepository(options);
}
