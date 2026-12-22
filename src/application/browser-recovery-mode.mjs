const PROJECT_RECOVERY_EXPORT_ACTION = "export-project-recovery";
const PROJECT_RECOVERY_DECISION_ACTIONS = Object.freeze([
  "accept-project-recovery",
  "reset-project-recovery"
]);
const VERSION_RECOVERY_EXPORT_ACTION = "export-snapshot-recovery";
const VERSION_RECOVERY_DECISION_ACTIONS = Object.freeze([
  "reset-snapshot-recovery"
]);

const boolean = value => value === true;

export function createBrowserRecoveryMode({
  projectRecovery = false,
  versionRecovery = false,
  projectRawExported = false,
  versionRawExported = false
} = {}) {
  const project = boolean(projectRecovery);
  const versions = boolean(versionRecovery);
  const active = project || versions;

  return Object.freeze({
    status: active ? "recovery-only" : "inactive",
    active,
    projectRecovery: project,
    versionRecovery: versions,
    projectRawExported: project && boolean(projectRawExported),
    versionRawExported: versions && boolean(versionRawExported),
    blocksNormalViews: active,
    blocksWrites: active,
    blocksRegularExports: active
  });
}

export function browserRecoveryActionAllowed(mode, action) {
  if (!mode?.active) return true;
  if (typeof action !== "string" || !action) return false;

  if (action === PROJECT_RECOVERY_EXPORT_ACTION) {
    return mode.projectRecovery === true;
  }
  if (PROJECT_RECOVERY_DECISION_ACTIONS.includes(action)) {
    return mode.projectRecovery === true && mode.projectRawExported === true;
  }
  if (action === VERSION_RECOVERY_EXPORT_ACTION) {
    return mode.versionRecovery === true;
  }
  if (VERSION_RECOVERY_DECISION_ACTIONS.includes(action)) {
    return mode.versionRecovery === true && mode.versionRawExported === true;
  }
  return false;
}

// Browsers report blocked site data (private windows with a storage policy,
// "block all cookies", enterprise policies, sandboxed documents) as a
// SecurityError or NotAllowedError when localStorage or IndexedDB is touched.
// That situation means "no persistent storage at all", which is different
// from a readable store holding unreadable or invalid safety records.
const BLOCKED_STORAGE_ERROR_NAMES = new Set(["SecurityError", "NotAllowedError"]);
const QUOTA_STORAGE_ERROR_NAMES = new Set(["QuotaExceededError", "NS_ERROR_DOM_QUOTA_REACHED"]);

function classifySingleStorageFailure(error) {
  if (!error || typeof error !== "object") return null;
  if (error.code === "canonical.node-limit") return "too-large";
  const name = typeof error.name === "string" ? error.name : "";
  const causeName = typeof error.details?.causeName === "string" ? error.details.causeName : "";
  if (BLOCKED_STORAGE_ERROR_NAMES.has(name) || BLOCKED_STORAGE_ERROR_NAMES.has(causeName)) return "blocked";
  if (QUOTA_STORAGE_ERROR_NAMES.has(name) || QUOTA_STORAGE_ERROR_NAMES.has(causeName) || error.details?.quotaExceeded === true || error.code === 22 || error.code === 1014) return "quota";
  return null;
}

// Repository errors wrap the browser exception (`cause`); the classification
// follows that chain a few levels deep and falls back to "unavailable".
export function classifyBrowserStorageFailure(error) {
  let current = error;
  for (let depth = 0; depth < 5 && current && typeof current === "object"; depth += 1) {
    const kind = classifySingleStorageFailure(current);
    if (kind) return kind;
    current = current.cause;
  }
  return "unavailable";
}

export const browserRecoveryActions = Object.freeze({
  projectExport: PROJECT_RECOVERY_EXPORT_ACTION,
  projectDecisions: PROJECT_RECOVERY_DECISION_ACTIONS,
  versionExport: VERSION_RECOVERY_EXPORT_ACTION,
  versionDecisions: VERSION_RECOVERY_DECISION_ACTIONS
});
