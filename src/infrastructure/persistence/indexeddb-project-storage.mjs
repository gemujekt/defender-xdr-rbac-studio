import { canonicalizeJson } from "../integrity/canonical-json.mjs";
import {
  BrowserProjectRepository,
  BrowserProjectRepositoryError,
  browserProjectRepositoryKeys
} from "./browser-project-repository.mjs";

export const INDEXEDDB_PROJECT_STORAGE_VERSION = 1;
export const INDEXEDDB_PROJECT_DATABASE = "defender-xdr-rbac-studio-projects";
export const INDEXEDDB_PROJECT_STORE = "project-records-v1";
export const BROWSER_STORAGE_AUTHORITY_KIND = "defender-rbac-browser-storage-authority";

function repositoryError(code, message, cause = null, details = null) {
  return new BrowserProjectRepositoryError(code, message, {
    ...(cause ? { cause } : {}),
    ...(details ? { details } : {})
  });
}

function assertStringStorage(storage, label) {
  if (!storage
      || typeof storage.getItem !== "function"
      || typeof storage.setItem !== "function"
      || typeof storage.removeItem !== "function") {
    throw new TypeError(`${label} must implement getItem/setItem/removeItem`);
  }
}

function defaultLocalStorage() {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

function defaultIndexedDb() {
  try {
    return globalThis.indexedDB ?? null;
  } catch {
    return null;
  }
}

function authorityKey(namespace) {
  return `${namespace}:storage-authority`;
}

function authorityDocument(namespace, databaseName, storeName) {
  return {
    backend: "indexeddb",
    database: databaseName,
    kind: BROWSER_STORAGE_AUTHORITY_KIND,
    namespace,
    store: storeName,
    version: INDEXEDDB_PROJECT_STORAGE_VERSION
  };
}

function parseAuthority(raw, namespace) {
  if (raw === null) return null;
  let value;
  try {
    value = JSON.parse(raw);
  } catch (cause) {
    throw repositoryError(
      "storage-authority-invalid",
      "Browser storage authority marker is not valid JSON",
      cause
    );
  }
  const expectedKeys = ["backend", "database", "kind", "namespace", "store", "version"];
  const keys = value && typeof value === "object" && !Array.isArray(value)
    ? Object.keys(value).sort()
    : [];
  if (keys.length !== expectedKeys.length
      || !keys.every((key, index) => key === expectedKeys[index])
      || value.backend !== "indexeddb"
      || value.kind !== BROWSER_STORAGE_AUTHORITY_KIND
      || value.namespace !== namespace
      || value.version !== INDEXEDDB_PROJECT_STORAGE_VERSION
      || typeof value.database !== "string"
      || value.database.length === 0
      || typeof value.store !== "string"
      || value.store.length === 0
      || canonicalizeJson(value) !== raw) {
    throw repositoryError(
      "storage-authority-invalid",
      "Browser storage authority marker does not match the canonical contract"
    );
  }
  return value;
}

function requestFailure(request, fallbackMessage) {
  return request?.error ?? new Error(fallbackMessage);
}

function transactionPromise(transaction, label) {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error ?? new Error(`${label} transaction failed`));
    transaction.onabort = () => reject(transaction.error ?? new Error(`${label} transaction was aborted`));
  });
}

function readRequestPromise(request, fallbackMessage) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result === undefined ? null : String(request.result));
    request.onerror = () => reject(requestFailure(request, fallbackMessage));
  });
}

// A failed IndexedDB request rejects its request promise and then aborts the
// surrounding transaction. Every promise that can reject must therefore have a
// handler before the first await; otherwise the second rejection escapes as an
// unhandled rejection and trips the browser startup guard.
function drainQuietly(promises) {
  for (const promise of promises) promise.catch(() => {});
}

function abortQuietly(transaction) {
  try {
    transaction.abort();
  } catch {
    // The transaction may already have finished or aborted itself.
  }
}

async function readInTransaction(transaction, storeName, keys, label) {
  const completed = transactionPromise(transaction, label);
  const requests = [];
  try {
    const store = transaction.objectStore(storeName);
    for (const key of keys) {
      requests.push(readRequestPromise(store.get(String(key)), `${label} failed`));
    }
  } catch (error) {
    drainQuietly([completed, ...requests]);
    abortQuietly(transaction);
    throw error;
  }
  // Request results and transaction completion are awaited together, so the
  // first failure wins and every other rejection is already observed.
  const [values] = await Promise.all([Promise.all(requests), completed]);
  return values;
}

export class IndexedDbStringStorage {
  constructor(database, storeName = INDEXEDDB_PROJECT_STORE) {
    if (!database || typeof database.transaction !== "function") {
      throw new TypeError("IndexedDbStringStorage requires an open IDBDatabase");
    }
    if (typeof storeName !== "string" || storeName.length === 0) {
      throw new TypeError("IndexedDbStringStorage storeName must be a non-empty string");
    }
    this.database = database;
    this.storeName = storeName;
  }

  async getItem(key) {
    const transaction = this.database.transaction(this.storeName, "readonly");
    const [value] = await readInTransaction(transaction, this.storeName, [key], "IndexedDB read");
    return value;
  }

  async getItems(keys) {
    if (!Array.isArray(keys)) throw new TypeError("IndexedDB getItems keys must be an array");
    const transaction = this.database.transaction(this.storeName, "readonly");
    return readInTransaction(transaction, this.storeName, keys, "IndexedDB snapshot read");
  }

  async setItem(key, value) {
    const transaction = this.database.transaction(this.storeName, "readwrite");
    const completed = transactionPromise(transaction, "IndexedDB write");
    try {
      transaction.objectStore(this.storeName).put(String(value), String(key));
    } catch (error) {
      drainQuietly([completed]);
      abortQuietly(transaction);
      throw error;
    }
    await completed;
  }

  async compareAndSetItems({ guardKey, expectedValue, entries }) {
    if (!Array.isArray(entries) || entries.length === 0) {
      throw new TypeError("IndexedDB compareAndSetItems entries must be a non-empty array");
    }
    const normalizedEntries = entries.map(entry => {
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new TypeError("IndexedDB compareAndSetItems entries must contain [key, value] pairs");
      }
      return [String(entry[0]), String(entry[1])];
    });
    const transaction = this.database.transaction(this.storeName, "readwrite");
    const completed = transactionPromise(transaction, "IndexedDB compare-and-set");
    let store;
    let request;
    try {
      store = transaction.objectStore(this.storeName);
      request = store.get(String(guardKey));
    } catch (error) {
      drainQuietly([completed]);
      abortQuietly(transaction);
      throw error;
    }
    let matched = false;
    try {
      await new Promise((resolve, reject) => {
        request.onsuccess = () => {
          try {
            const current = request.result === undefined ? null : String(request.result);
            if (current !== expectedValue) {
              resolve();
              return;
            }
            for (const [key, value] of normalizedEntries) store.put(value, key);
            matched = true;
            resolve();
          } catch (error) {
            try {
              transaction.abort();
            } catch {
              // The scheduling error remains authoritative if abort itself is
              // no longer available for this transaction.
            }
            reject(error);
          }
        };
        request.onerror = () => reject(requestFailure(request, "IndexedDB compare-and-set guard read failed"));
      });
    } catch (error) {
      try {
        await completed;
      } catch {
        // Drain the transaction rejection; keep the precise scheduling/request
        // failure as the public cause.
      }
      throw error;
    }
    await completed;
    return matched;
  }

  async compareAndRemoveItems({ guardKey, expectedValue, keys }) {
    if (!Array.isArray(keys) || keys.length === 0) {
      throw new TypeError("IndexedDB compareAndRemoveItems keys must be a non-empty array");
    }
    const normalizedKeys = [...new Set(keys.map(key => String(key)))];
    const transaction = this.database.transaction(this.storeName, "readwrite");
    const completed = transactionPromise(transaction, "IndexedDB compare-and-remove");
    let store;
    let request;
    try {
      store = transaction.objectStore(this.storeName);
      request = store.get(String(guardKey));
    } catch (error) {
      drainQuietly([completed]);
      abortQuietly(transaction);
      throw error;
    }
    let matched = false;
    try {
      await new Promise((resolve, reject) => {
        request.onsuccess = () => {
          try {
            const current = request.result === undefined ? null : String(request.result);
            if (current !== expectedValue) {
              resolve();
              return;
            }
            for (const key of normalizedKeys) store.delete(key);
            matched = true;
            resolve();
          } catch (error) {
            try {
              transaction.abort();
            } catch {
              // The scheduling error remains authoritative if abort itself is
              // no longer available for this transaction.
            }
            reject(error);
          }
        };
        request.onerror = () => reject(requestFailure(request, "IndexedDB compare-and-remove guard read failed"));
      });
    } catch (error) {
      try {
        await completed;
      } catch {
        // Drain the transaction rejection; keep the precise scheduling/request
        // failure as the public cause.
      }
      throw error;
    }
    await completed;
    return matched;
  }

  async removeItem(key) {
    const transaction = this.database.transaction(this.storeName, "readwrite");
    const completed = transactionPromise(transaction, "IndexedDB delete");
    try {
      transaction.objectStore(this.storeName).delete(String(key));
    } catch (error) {
      drainQuietly([completed]);
      abortQuietly(transaction);
      throw error;
    }
    await completed;
  }

  close() {
    this.database.close();
  }
}

export async function openIndexedDbStringStorage(options = {}) {
  const indexedDBApi = options.indexedDB === undefined ? defaultIndexedDb() : options.indexedDB;
  const databaseName = options.databaseName ?? INDEXEDDB_PROJECT_DATABASE;
  const storeName = options.storeName ?? INDEXEDDB_PROJECT_STORE;
  if (!indexedDBApi || typeof indexedDBApi.open !== "function") {
    throw repositoryError("indexeddb-unavailable", "IndexedDB is unavailable in this browser context");
  }
  const database = await new Promise((resolve, reject) => {
    let request;
    let settled = false;
    const rejectOnce = error => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    try {
      request = indexedDBApi.open(databaseName, INDEXEDDB_PROJECT_STORAGE_VERSION);
    } catch (cause) {
      const unavailableInContext = ["SecurityError", "InvalidStateError", "NotAllowedError"].includes(cause?.name);
      rejectOnce(repositoryError(
        unavailableInContext ? "indexeddb-unavailable-context" : "indexeddb-open-failed",
        unavailableInContext ? "IndexedDB is unavailable in this browser context" : "IndexedDB could not be opened",
        cause
      ));
      return;
    }
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(storeName)) db.createObjectStore(storeName);
    };
    request.onsuccess = () => {
      if (settled) {
        request.result.close();
        return;
      }
      settled = true;
      resolve(request.result);
    };
    request.onerror = () => {
      const cause = requestFailure(request, "IndexedDB open failed");
      const unavailableInContext = ["SecurityError", "InvalidStateError", "NotAllowedError"].includes(cause?.name);
      rejectOnce(repositoryError(
        unavailableInContext ? "indexeddb-unavailable-context" : "indexeddb-open-failed",
        unavailableInContext ? "IndexedDB is unavailable in this browser context" : "IndexedDB could not be opened",
        cause
      ));
    };
    request.onblocked = () => rejectOnce(repositoryError(
      "indexeddb-open-blocked",
      "IndexedDB upgrade is blocked by another open app instance"
    ));
  });
  if (!database.objectStoreNames.contains(storeName)) {
    database.close();
    throw repositoryError(
      "indexeddb-store-missing",
      `IndexedDB store ${storeName} is missing; stored data will not be replaced automatically`
    );
  }
  database.onversionchange = () => database.close();
  return new IndexedDbStringStorage(database, storeName);
}

async function readRepositoryRaw(storage, namespace) {
  const keys = browserProjectRepositoryKeys(namespace);
  const storageKeys = [keys.head, keys.slots.A, keys.slots.B];
  const [head, slotA, slotB] = typeof storage.getItems === "function"
    ? await storage.getItems(storageKeys)
    : await Promise.all(storageKeys.map(key => storage.getItem(key)));
  return { head, slots: { A: slotA, B: slotB } };
}

// Storage selection must never mistake an unreadable backend for an empty one.
// A read fault therefore surfaces as one typed, retryable error that leaves
// every stored byte untouched.
async function readRepositoryRawForSelection(storage, namespace, backend) {
  try {
    return await readRepositoryRaw(storage, namespace);
  } catch (cause) {
    throw repositoryError(
      "storage-read-failed",
      `${backend === "indexeddb" ? "IndexedDB" : "LocalStorage"} could not be read while selecting the project storage; stored data was left unchanged`,
      cause,
      { backend, phase: "storage-selection", retryable: true }
    );
  }
}

function hasRepositoryRaw(raw) {
  return raw.head !== null || raw.slots.A !== null || raw.slots.B !== null;
}

function rawEquals(left, right) {
  return left.head === right.head
    && left.slots.A === right.slots.A
    && left.slots.B === right.slots.B;
}

async function writeRepositoryRaw(storage, namespace, raw) {
  const keys = browserProjectRepositoryKeys(namespace);
  if (typeof storage.compareAndSetItems !== "function") {
    throw repositoryError(
      "storage-migration-atomic-unavailable",
      "LocalStorage migration requires atomic IndexedDB compare-and-set publication"
    );
  }
  const sourceEntries = [
    [keys.slots.A, raw.slots.A],
    [keys.slots.B, raw.slots.B],
    [keys.head, raw.head]
  ];
  const stagingRaw = canonicalizeJson(raw);
  try {
    await storage.setItem(keys.staging, stagingRaw);
  } catch (cause) {
    throw repositoryError(
      "storage-migration-write-failed",
      "IndexedDB migration staging could not be written",
      cause,
      { phase: "migration-staging-write" }
    );
  }
  let stagingReadback;
  try {
    stagingReadback = await storage.getItem(keys.staging);
  } catch (cause) {
    throw repositoryError(
      "storage-migration-readback-failed",
      "IndexedDB migration staging could not be read back",
      cause,
      { phase: "migration-staging-readback" }
    );
  }
  if (stagingReadback !== stagingRaw) {
    throw repositoryError(
      "storage-migration-readback-mismatch",
      "IndexedDB migration staging did not round-trip exactly",
      null,
      { phase: "migration-staging-readback" }
    );
  }

  let committed;
  try {
    committed = await storage.compareAndSetItems({
      guardKey: keys.head,
      expectedValue: null,
      entries: sourceEntries.filter(([, value]) => value !== null)
    });
  } catch (cause) {
    throw repositoryError(
      "storage-migration-write-failed",
      "IndexedDB migration could not be published atomically",
      cause,
      { phase: "migration-atomic-publish" }
    );
  }
  if (!committed) {
    throw repositoryError(
      "storage-migration-conflict",
      "IndexedDB changed before the verified LocalStorage migration could be published",
      null,
      { phase: "migration-atomic-publish" }
    );
  }
  let readback;
  try {
    readback = await readRepositoryRaw(storage, namespace);
  } catch (cause) {
    throw repositoryError(
      "storage-migration-readback-failed",
      "IndexedDB migration could not be read back after publication",
      cause,
      { phase: "migration-readback" }
    );
  }
  if (!rawEquals(readback, raw)) {
    throw repositoryError(
      "storage-migration-readback-mismatch",
      "IndexedDB migration did not round-trip all A/B repository bytes exactly"
    );
  }
  try {
    if (typeof storage.compareAndRemoveItems === "function") {
      await storage.compareAndRemoveItems({
        guardKey: keys.staging,
        expectedValue: stagingRaw,
        keys: [keys.staging]
      });
    } else if (await storage.getItem(keys.staging) === stagingRaw) {
      await storage.removeItem(keys.staging);
    }
  } catch {
    // The staging value is non-authoritative and is removed by a later save or
    // reset. A cleanup fault cannot invalidate the verified A/B publication.
  }
}

async function readAuthority(localStorage, namespace) {
  if (!localStorage) return { raw: null, value: null };
  let raw;
  try {
    raw = await localStorage.getItem(authorityKey(namespace));
  } catch (cause) {
    throw repositoryError("storage-authority-read-failed", "Browser storage authority marker could not be read", cause);
  }
  return { raw, value: parseAuthority(raw, namespace) };
}

async function writeAuthority(localStorage, namespace, databaseName, storeName) {
  if (!localStorage) return false;
  const raw = canonicalizeJson(authorityDocument(namespace, databaseName, storeName));
  try {
    await localStorage.setItem(authorityKey(namespace), raw);
    const readback = await localStorage.getItem(authorityKey(namespace));
    if (readback !== raw) {
      throw repositoryError(
        "storage-authority-readback-mismatch",
        "Browser storage authority marker did not round-trip exactly"
      );
    }
    return true;
  } catch (cause) {
    if (cause instanceof BrowserProjectRepositoryError) throw cause;
    throw repositoryError("storage-authority-write-failed", "Browser storage authority marker could not be written", cause);
  }
}

function isQuotaExceeded(error) {
  return error?.name === "QuotaExceededError"
    || error?.name === "NS_ERROR_DOM_QUOTA_REACHED"
    || error?.code === 22
    || error?.code === 1014;
}

async function removeLocalRepositoryCopy(localStorage, namespace, expectedRaw) {
  const current = await readRepositoryRaw(localStorage, namespace);
  if (!rawEquals(current, expectedRaw)) return { removed: false, reason: "changed" };
  const keys = browserProjectRepositoryKeys(namespace);
  // The head pointer goes first: an interrupted cleanup leaves at most
  // uncommitted slot bytes, never a head that points at a removed slot. Any
  // remainder still differs from IndexedDB and is reported as a conflict on
  // the next start instead of being selected silently.
  for (const key of [keys.head, keys.slots.A, keys.slots.B, keys.staging]) {
    await localStorage.removeItem(key);
    if (await localStorage.getItem(key) !== null) return { removed: false, reason: "still-readable" };
  }
  return { removed: true, reason: null };
}

/**
 * Publishes the IndexedDB authority marker. A full LocalStorage quota must not
 * disable a healthy IndexedDB repository: the retained LocalStorage copy is
 * removed only when it is byte-identical to the verified IndexedDB bytes, and
 * persistence continues without the marker only once LocalStorage holds no
 * repository bytes that a later fallback could mistake for current data.
 */
async function ensureAuthorityMarker(localStorage, namespace, databaseName, storeName, verifiedRaw) {
  if (!localStorage) return { authorityMarker: "not-applicable" };
  let firstError;
  try {
    await writeAuthority(localStorage, namespace, databaseName, storeName);
    return { authorityMarker: "written" };
  } catch (error) {
    if (error?.code !== "storage-authority-write-failed") throw error;
    firstError = error;
  }

  let localRaw;
  try {
    localRaw = await readRepositoryRaw(localStorage, namespace);
  } catch {
    throw firstError;
  }
  let localStorageCopyRemoved = false;
  if (hasRepositoryRaw(localRaw)) {
    if (!rawEquals(localRaw, verifiedRaw)) throw firstError;
    try {
      localStorageCopyRemoved = (await removeLocalRepositoryCopy(localStorage, namespace, verifiedRaw)).removed;
    } catch {
      localStorageCopyRemoved = false;
    }
    if (!localStorageCopyRemoved) throw firstError;
    try {
      await writeAuthority(localStorage, namespace, databaseName, storeName);
      return { authorityMarker: "written", localStorageCopyRemoved: true };
    } catch (error) {
      if (error?.code !== "storage-authority-write-failed") throw error;
    }
  }

  const cause = firstError.cause;
  return {
    authorityMarker: "write-failed",
    authorityMarkerError: Object.freeze({
      code: firstError.code,
      causeName: String(cause?.name || "Error"),
      quotaExceeded: isQuotaExceeded(cause)
    }),
    ...(localStorageCopyRemoved ? { localStorageCopyRemoved: true } : {})
  };
}

function tagRepository(repository, backend, details = {}) {
  Object.defineProperties(repository, {
    storageBackend: { value: backend, enumerable: true },
    storageSelection: {
      value: Object.freeze({ backend, ...details }),
      enumerable: true
    }
  });
  return repository;
}

function createRepository(storage, namespace, hash, backend, details = {}) {
  return tagRepository(
    new BrowserProjectRepository({ storage, namespace, ...(hash ? { hash } : {}) }),
    backend,
    details
  );
}

function createIndexedRepository(storage, localStorage, namespace, hash, details = {}) {
  const repository = createRepository(storage, namespace, hash, "indexeddb", details);
  if (!localStorage) return repository;
  const resetIndexedRepository = repository.reset.bind(repository);
  Object.defineProperty(repository, "reset", {
    configurable: false,
    enumerable: false,
    writable: false,
    value: async options => {
      const result = await resetIndexedRepository(options);
      const failures = [];
      let legacyRaw = null;
      try {
        legacyRaw = await readRepositoryRaw(localStorage, namespace);
      } catch (error) {
        failures.push({ location: "read", name: error?.name ?? "Error", message: error?.message ?? String(error) });
      }
      const keys = browserProjectRepositoryKeys(namespace);
      for (const [location, key] of [
        ["head", keys.head],
        ["slot:A", keys.slots.A],
        ["slot:B", keys.slots.B],
        ["staging", keys.staging]
      ]) {
        try {
          await localStorage.removeItem(key);
          if (await localStorage.getItem(key) !== null) {
            throw new Error("Removed LocalStorage recovery copy is still readable");
          }
        } catch (error) {
          failures.push({ location, name: error?.name ?? "Error", message: error?.message ?? String(error) });
        }
      }
      if (failures.length) {
        throw repositoryError(
          "storage-reset-incomplete",
          "IndexedDB was reset, but a retained LocalStorage migration copy could not be removed completely",
          null,
          {
            authoritativeReset: result,
            failures,
            retainedLocalStorageRecovery: legacyRaw
          }
        );
      }
      return {
        ...result,
        retainedLocalStorageRecovery: legacyRaw
      };
    }
  });
  return repository;
}

/**
 * Selects one authoritative browser backend without ever silently regressing to
 * a stale LocalStorage copy. Existing valid LocalStorage A/B bytes are copied to
 * IndexedDB, verified byte-for-byte, and left intact as a non-authoritative
 * recovery copy. Corrupt legacy repositories remain on LocalStorage so their
 * existing recovery latch and raw export stay available.
 */
export async function openBrowserProjectRepository(options = {}) {
  const namespace = options.namespace?.trim();
  if (!namespace) throw new TypeError("Browser project repository namespace must be a non-empty string");
  const localStorage = options.localStorage === undefined ? defaultLocalStorage() : options.localStorage;
  if (localStorage) assertStringStorage(localStorage, "LocalStorage fallback");
  const authority = await readAuthority(localStorage, namespace);
  const configuredDatabase = authority.value?.database ?? options.databaseName ?? INDEXEDDB_PROJECT_DATABASE;
  const configuredStore = authority.value?.store ?? options.storeName ?? INDEXEDDB_PROJECT_STORE;

  let indexedStorage = options.indexedDbStorage ?? null;
  let indexedOpenError = null;
  if (indexedStorage) {
    assertStringStorage(indexedStorage, "IndexedDB storage");
  } else {
    try {
      indexedStorage = await openIndexedDbStringStorage({
        indexedDB: options.indexedDB === undefined ? defaultIndexedDb() : options.indexedDB,
        databaseName: configuredDatabase,
        storeName: configuredStore
      });
    } catch (error) {
      indexedOpenError = error;
    }
  }

  if (authority.value) {
    if (!indexedStorage) {
      throw repositoryError(
        "authoritative-storage-unavailable",
        "IndexedDB is authoritative for this project and is currently unavailable; refusing a stale LocalStorage fallback",
        indexedOpenError,
        { backend: "indexeddb", database: configuredDatabase, store: configuredStore }
      );
    }
    return createIndexedRepository(indexedStorage, localStorage, namespace, options.hash, {
      authority: "marker",
      authorityMarker: "present",
      database: configuredDatabase,
      store: configuredStore
    });
  }

  if (!indexedStorage) {
    const fallbackAllowed = ["indexeddb-unavailable", "indexeddb-unavailable-context"].includes(indexedOpenError?.code);
    if (!fallbackAllowed) {
      throw repositoryError(
        "indexeddb-probe-failed",
        "IndexedDB could not be checked safely; refusing to select a potentially stale LocalStorage repository",
        indexedOpenError
      );
    }
    if (!localStorage) {
      throw repositoryError(
        "storage-unavailable",
        "Neither IndexedDB nor LocalStorage is available for verified project persistence",
        indexedOpenError
      );
    }
    return createRepository(localStorage, namespace, options.hash, "localstorage", {
      authority: "fallback",
      indexedDbError: indexedOpenError?.code ?? indexedOpenError?.name ?? null
    });
  }

  const indexedRaw = await readRepositoryRawForSelection(indexedStorage, namespace, "indexeddb");
  const localRaw = localStorage
    ? await readRepositoryRawForSelection(localStorage, namespace, "localstorage")
    : { head: null, slots: { A: null, B: null } };
  const indexedHasData = hasRepositoryRaw(indexedRaw);
  const localHasData = hasRepositoryRaw(localRaw);

  if (indexedHasData && localHasData && !rawEquals(indexedRaw, localRaw)) {
    throw repositoryError(
      "storage-authority-conflict",
      "IndexedDB and LocalStorage contain different unmarked project repositories; explicit recovery is required",
      null,
      { indexedDbHasData: true, localStorageHasData: true }
    );
  }

  if (localHasData && !indexedHasData) {
    const localRepository = new BrowserProjectRepository({
      storage: localStorage,
      namespace,
      ...(options.hash ? { hash: options.hash } : {})
    });
    const loaded = await localRepository.load();
    if (loaded.status === "recovery-required") {
      return tagRepository(localRepository, "localstorage", {
        authority: "recovery-deferred-migration",
        migrationDeferred: true
      });
    }
    await writeRepositoryRaw(indexedStorage, namespace, localRaw);
    const verifier = new BrowserProjectRepository({
      storage: indexedStorage,
      namespace,
      ...(options.hash ? { hash: options.hash } : {})
    });
    const verified = await verifier.load();
    if (verified.status !== "ok"
        || verified.revision !== loaded.revision
        || verified.checksum !== loaded.checksum) {
      throw repositoryError(
        "storage-migration-verification-failed",
        "Migrated IndexedDB repository did not validate to the same committed revision"
      );
    }
    const marker = await ensureAuthorityMarker(localStorage, namespace, configuredDatabase, configuredStore, localRaw);
    return createIndexedRepository(indexedStorage, localStorage, namespace, options.hash, {
      authority: "verified-migration",
      migratedFrom: "localstorage",
      ...marker,
      database: configuredDatabase,
      store: configuredStore
    });
  }

  const marker = await ensureAuthorityMarker(localStorage, namespace, configuredDatabase, configuredStore, indexedRaw);
  return createIndexedRepository(indexedStorage, localStorage, namespace, options.hash, {
    authority: indexedHasData ? "existing-data" : "new",
    ...marker,
    database: configuredDatabase,
    store: configuredStore
  });
}

export default Object.freeze({
  openBrowserProjectRepository,
  openIndexedDbStringStorage,
  IndexedDbStringStorage
});
