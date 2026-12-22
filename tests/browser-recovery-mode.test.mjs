import assert from "node:assert/strict";
import test from "node:test";

import {
  browserRecoveryActionAllowed,
  classifyBrowserStorageFailure,
  createBrowserRecoveryMode
} from "../src/application/browser-recovery-mode.mjs";

test("keeps the normal application unrestricted without quarantined data", () => {
  const mode = createBrowserRecoveryMode();

  assert.equal(mode.status, "inactive");
  assert.equal(mode.active, false);
  assert.equal(mode.blocksNormalViews, false);
  assert.equal(mode.blocksWrites, false);
  assert.equal(mode.blocksRegularExports, false);
  assert.equal(browserRecoveryActionAllowed(mode, "export-json"), true);
});

test("fails closed for corrupt project data until raw export unlocks an explicit decision", () => {
  const quarantined = createBrowserRecoveryMode({ projectRecovery: true });

  assert.equal(quarantined.status, "recovery-only");
  assert.equal(quarantined.blocksNormalViews, true);
  assert.equal(quarantined.blocksWrites, true);
  assert.equal(quarantined.blocksRegularExports, true);
  assert.equal(browserRecoveryActionAllowed(quarantined, "export-project-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(quarantined, "accept-project-recovery"), false);
  assert.equal(browserRecoveryActionAllowed(quarantined, "reset-project-recovery"), false);
  assert.equal(browserRecoveryActionAllowed(quarantined, "export-json"), false);
  assert.equal(browserRecoveryActionAllowed(quarantined, ""), false);

  const exported = createBrowserRecoveryMode({
    projectRecovery: true,
    projectRawExported: true
  });
  assert.equal(browserRecoveryActionAllowed(exported, "accept-project-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(exported, "reset-project-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(exported, "export-snapshot-recovery"), false);
});

test("never exposes a corrupt version store as a normal empty version list", () => {
  const quarantined = createBrowserRecoveryMode({ versionRecovery: true });

  assert.equal(quarantined.versionRecovery, true);
  assert.equal(quarantined.blocksNormalViews, true);
  assert.equal(browserRecoveryActionAllowed(quarantined, "export-snapshot-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(quarantined, "reset-snapshot-recovery"), false);
  assert.equal(browserRecoveryActionAllowed(quarantined, "save-snapshot"), false);

  const exported = createBrowserRecoveryMode({
    versionRecovery: true,
    versionRawExported: true
  });
  assert.equal(browserRecoveryActionAllowed(exported, "reset-snapshot-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(exported, "export-project-recovery"), false);
});

test("allows only the matching export and already-exported decisions when both stores are corrupt", () => {
  const mode = createBrowserRecoveryMode({
    projectRecovery: true,
    versionRecovery: true,
    projectRawExported: true
  });

  assert.equal(browserRecoveryActionAllowed(mode, "export-project-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(mode, "accept-project-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(mode, "reset-project-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(mode, "export-snapshot-recovery"), true);
  assert.equal(browserRecoveryActionAllowed(mode, "reset-snapshot-recovery"), false);
  assert.equal(browserRecoveryActionAllowed(mode, "print-report"), false);
});

test("distinguishes blocked site data from quota and generic storage failures", () => {
  const domError = (message, name) => Object.assign(new Error(message), { name });
  // Chrome ("Sites can't save data"), Firefox (cookies blocked) and Safari
  // (storage policy) throw these names from the localStorage getter itself.
  assert.equal(classifyBrowserStorageFailure(domError("The operation is insecure.", "SecurityError")), "blocked");
  assert.equal(classifyBrowserStorageFailure(domError("Access denied", "NotAllowedError")), "blocked");
  assert.equal(classifyBrowserStorageFailure(domError("Quota", "QuotaExceededError")), "quota");
  assert.equal(classifyBrowserStorageFailure({ name: "Error", code: 22 }), "quota");
  assert.equal(classifyBrowserStorageFailure(domError("Transaction aborted", "InvalidStateError")), "unavailable");
  assert.equal(classifyBrowserStorageFailure(new TypeError("boom")), "unavailable");
  assert.equal(classifyBrowserStorageFailure(null), "unavailable");
  assert.equal(classifyBrowserStorageFailure("SecurityError"), "unavailable", "only real error objects may unlock the session-only start");
  // Repository errors wrap the browser exception.
  const wrapped = Object.assign(new Error("Could not atomically publish", { cause: domError("Quota exceeded", "QuotaExceededError") }), { code: "storage-write-failed" });
  assert.equal(classifyBrowserStorageFailure(wrapped), "quota");
  assert.equal(classifyBrowserStorageFailure(Object.assign(new Error("outer"), { cause: wrapped })), "quota");
  assert.equal(classifyBrowserStorageFailure(Object.assign(new Error("marker"), { details: { causeName: "QuotaExceededError" } })), "quota");
  assert.equal(classifyBrowserStorageFailure(Object.assign(new Error("marker"), { details: { quotaExceeded: true } })), "quota");
  assert.equal(classifyBrowserStorageFailure(Object.assign(new Error("open"), { cause: domError("denied", "SecurityError") })), "blocked");
  const tooLarge = Object.assign(new TypeError("Canonical JSON input exceeds the 1000000 node limit"), { code: "canonical.node-limit" });
  assert.equal(classifyBrowserStorageFailure(tooLarge), "too-large");
  assert.equal(classifyBrowserStorageFailure(Object.assign(new Error("outer"), { cause: tooLarge })), "too-large");
  const cyclic = new Error("cyclic");
  cyclic.cause = cyclic;
  assert.equal(classifyBrowserStorageFailure(cyclic), "unavailable", "a cyclic cause chain must terminate");
});
