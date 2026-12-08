import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  COMMUNITY_POLICY_PACK_COMPATIBILITY_API_VERSION,
  assessCommunityPolicyPackUpgrade,
  validateCommunityPolicyPackPublication
} from "../src/domain/community-policy-pack-compatibility.mjs";
import { validateCommunityPolicyPack } from "../src/domain/community-policy-pack.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";
import {
  COMMUNITY_POLICY_PACK_STARTER_NAMESPACE,
  verifyCommunityPolicyPackStarterKit
} from "../scripts/verify-community-policy-packs.mjs";

const loadPack = fileName => parseJsonRejectingDuplicateKeys(readFileSync(
  new URL(`../community/policy-packs/packs/${fileName}`, import.meta.url),
  "utf8"
));
const clone = value => structuredClone(value);

assert.equal(COMMUNITY_POLICY_PACK_COMPATIBILITY_API_VERSION, "1.0.0");

const firstRun = verifyCommunityPolicyPackStarterKit();
const secondRun = verifyCommunityPolicyPackStarterKit();
assert.deepEqual(secondRun, firstRun, "starter verification must be deterministic");
assert.equal(firstRun.schemaVersion, "1.0.0");
assert.equal(firstRun.packCount, 3);
assert.deepEqual(firstRun.packs.map(pack => [pack.file, pack.id, pack.version, pack.ruleCount]), [
  ["change-evidence-hygiene.json", "community.defender-xdr.change-evidence-hygiene", "1.0.0", 5],
  ["device-scope-hygiene.json", "community.defender-xdr.device-scope-hygiene", "1.0.0", 3],
  ["identity-least-privilege.json", "community.defender-xdr.identity-least-privilege", "1.0.0", 4]
]);
assert.deepEqual(firstRun.packs.map(pack => pack.findingIds), [
  [
    "community-policy/community.defender-xdr.change-evidence-hygiene@1.0.0/source-status-not-complete/project/project",
    "community-policy/community.defender-xdr.change-evidence-hygiene@1.0.0/audit-trail-empty/project/project",
    "community-policy/community.defender-xdr.change-evidence-hygiene@1.0.0/source-timestamp-missing/project/project",
    "community-policy/community.defender-xdr.change-evidence-hygiene@1.0.0/demo-context-review/project/project",
    "community-policy/community.defender-xdr.change-evidence-hygiene@1.0.0/finding-decisions-empty/project/project"
  ],
  [
    "community-policy/community.defender-xdr.device-scope-hygiene@1.0.0/device-group-without-access-group/deviceGroups/device-group-fallback",
    "community-policy/community.defender-xdr.device-scope-hygiene@1.0.0/device-group-without-membership-rules/deviceGroups/device-group-fallback",
    "community-policy/community.defender-xdr.device-scope-hygiene@1.0.0/large-device-group-review/deviceGroups/device-group-fallback"
  ],
  [
    "community-policy/community.defender-xdr.identity-least-privilege@1.0.0/unknown-resource-actions/roles/role-review",
    "community-policy/community.defender-xdr.identity-least-privilege@1.0.0/assignment-fanout-review/roles/role-review",
    "community-policy/community.defender-xdr.identity-least-privilege@1.0.0/direct-user-principal/principals/user-direct",
    "community-policy/community.defender-xdr.identity-least-privilege@1.0.0/privileged-entra-role-review/importedEntraRoles/entra-global-admin"
  ]
]);
assert.deepEqual(firstRun.compatibility, {
  downgrade: "downgrade-rejected",
  idMismatch: "id-incompatible",
  insufficientRuleChange: "version-bump-insufficient",
  majorRuleChange: "major-upgrade-review-required",
  metadataPatch: "compatible-upgrade",
  additiveMinor: "compatible-upgrade",
  sameVersion: "same-version",
  sameVersionChanged: "same-version-content-changed",
  schemaMismatch: "schema-incompatible"
});

const reference = loadPack("identity-least-privilege.json");
const referenceBefore = clone(reference);
assert.equal(validateCommunityPolicyPackPublication(reference, { idPrefix: COMMUNITY_POLICY_PACK_STARTER_NAMESPACE }).valid, true);

const harmlessExtension = clone(reference);
harmlessExtension.xCommunityMetadata = { ownerTeam: "synthetic", retained: true };
harmlessExtension.publisher.xCommunityMetadata = { retained: true };
harmlessExtension.rules[0].xCommunityMetadata = ["retained"];
harmlessExtension.rules[0].condition.xCommunityMetadata = { retained: true };
const harmlessDomain = validateCommunityPolicyPack(harmlessExtension);
const harmlessPublication = validateCommunityPolicyPackPublication(harmlessExtension, { idPrefix: COMMUNITY_POLICY_PACK_STARTER_NAMESPACE });
assert.equal(harmlessDomain.valid, true);
assert.equal(harmlessPublication.valid, true);
assert.deepEqual(harmlessDomain.document.xCommunityMetadata, harmlessExtension.xCommunityMetadata);
assert.deepEqual(harmlessDomain.document.publisher.xCommunityMetadata, harmlessExtension.publisher.xCommunityMetadata);
assert.deepEqual(harmlessDomain.document.rules[0].xCommunityMetadata, harmlessExtension.rules[0].xCommunityMetadata);
assert.deepEqual(harmlessDomain.document.rules[0].condition.xCommunityMetadata, harmlessExtension.rules[0].condition.xCommunityMetadata);

const executableExtension = clone(reference);
executableExtension.rules[0].script = "return true";
const executablePublication = validateCommunityPolicyPackPublication(executableExtension, { idPrefix: COMMUNITY_POLICY_PACK_STARTER_NAMESPACE });
assert.equal(executablePublication.valid, false);
assert.ok(executablePublication.diagnostics.some(item => (
  item.code === "policy-pack-executable-field-forbidden" && item.path === "/rules/0/script"
)));

for (const [mutate, expectedCode] of [
  [pack => { pack.version = "01.0.0"; }, "policy-pack-version-not-strict-semver"],
  [pack => { delete pack.publisher; }, "policy-pack-publisher-required"],
  [pack => { pack.publisher.url = "http://example.invalid/packs"; }, "policy-pack-publisher-url-not-https"],
  [pack => { pack.id = "unnamespaced"; }, "policy-pack-id-not-namespaced"],
  [pack => { pack.id = "org.example.different-pack"; }, "policy-pack-id-prefix-mismatch"]
]) {
  const invalid = clone(reference);
  mutate(invalid);
  const result = validateCommunityPolicyPackPublication(invalid, { idPrefix: COMMUNITY_POLICY_PACK_STARTER_NAMESPACE });
  assert.equal(result.valid, false);
  assert.ok(result.diagnostics.some(item => item.code === expectedCode), `missing diagnostic ${expectedCode}`);
}

const same = assessCommunityPolicyPackUpgrade(reference, clone(reference));
assert.deepEqual({
  compatible: same.compatible,
  installable: same.installable,
  decision: same.decision,
  direction: same.direction,
  versionDelta: same.versionDelta
}, {
  compatible: true,
  installable: true,
  decision: "same-version",
  direction: "same",
  versionDelta: "none"
});

const reordered = Object.fromEntries(Object.entries(clone(reference)).reverse());
reordered.rules.reverse();
reordered.rules.forEach(rule => {
  if (Array.isArray(rule.tags)) rule.tags.reverse();
  if (Array.isArray(rule.evidencePaths)) rule.evidencePaths.reverse();
});
assert.equal(
  assessCommunityPolicyPackUpgrade(reference, reordered).decision,
  "same-version",
  "non-semantic key, rule, tag, and evidence-path ordering must not create an upgrade"
);

const sameVersionMutation = clone(reference);
sameVersionMutation.rules[0].message += " Changed.";
const immutableResult = assessCommunityPolicyPackUpgrade(reference, sameVersionMutation);
assert.equal(immutableResult.compatible, false);
assert.equal(immutableResult.decision, "same-version-content-changed");
assert.deepEqual(immutableResult.changes.map(change => [change.classification, change.kind, change.field]), [
  ["metadata", "rule-metadata-changed", "message"]
]);

const metadataPatch = clone(reference);
metadataPatch.version = "1.0.1";
metadataPatch.rules[0].recommendation += " Document the decision.";
const metadataPatchResult = assessCommunityPolicyPackUpgrade(reference, metadataPatch);
assert.equal(metadataPatchResult.compatible, true);
assert.equal(metadataPatchResult.decision, "compatible-upgrade");
assert.equal(metadataPatchResult.versionDelta, "patch");

const additivePatch = clone(reference);
additivePatch.version = "1.0.1";
additivePatch.rules.push({
  id: "new-additive-rule",
  title: "Additive test rule",
  severity: "info",
  target: "project",
  condition: { path: "/schemaVersion", operator: "exists" },
  message: "Additive test rule."
});
const additivePatchResult = assessCommunityPolicyPackUpgrade(reference, additivePatch);
assert.equal(additivePatchResult.compatible, false);
assert.equal(additivePatchResult.decision, "version-bump-insufficient");

const additiveMinor = clone(additivePatch);
additiveMinor.version = "1.1.0";
const additiveMinorResult = assessCommunityPolicyPackUpgrade(reference, additiveMinor);
assert.equal(additiveMinorResult.compatible, true);
assert.equal(additiveMinorResult.decision, "compatible-upgrade");
assert.deepEqual(additiveMinorResult.changes, [{ classification: "additive", kind: "rule-added", ruleId: "new-additive-rule" }]);

const breakingMinor = clone(reference);
breakingMinor.version = "1.1.0";
breakingMinor.rules[0].condition = { path: "/type", operator: "equals", value: "group" };
const breakingMinorResult = assessCommunityPolicyPackUpgrade(reference, breakingMinor);
assert.equal(breakingMinorResult.compatible, false);
assert.equal(breakingMinorResult.installable, false);
assert.equal(breakingMinorResult.decision, "version-bump-insufficient");
assert.ok(breakingMinorResult.changes.some(change => (
  change.classification === "breaking" && change.kind === "rule-behavior-changed" && change.field === "condition"
)));

const opaqueMinor = clone(reference);
opaqueMinor.version = "1.1.0";
opaqueMinor.rules[0].xProviderContract = { revision: 2 };
const opaqueMinorResult = assessCommunityPolicyPackUpgrade(reference, opaqueMinor);
assert.equal(opaqueMinorResult.decision, "version-bump-insufficient");
assert.ok(opaqueMinorResult.changes.some(change => change.kind === "opaque-rule-extension-changed"));

const breakingMajor = clone(breakingMinor);
breakingMajor.version = "2.0.0";
const breakingMajorResult = assessCommunityPolicyPackUpgrade(reference, breakingMajor);
assert.equal(breakingMajorResult.compatible, false);
assert.equal(breakingMajorResult.installable, true);
assert.equal(breakingMajorResult.requiresExplicitReview, true);
assert.equal(breakingMajorResult.decision, "major-upgrade-review-required");

const prerelease = clone(reference);
prerelease.version = "1.1.0-rc.1";
const prereleaseResult = assessCommunityPolicyPackUpgrade(reference, prerelease);
assert.equal(prereleaseResult.compatible, false);
assert.equal(prereleaseResult.installable, true);
assert.equal(prereleaseResult.requiresExplicitReview, true);
assert.equal(prereleaseResult.decision, "prerelease-review-required");

const downgradeCurrent = clone(reference);
downgradeCurrent.version = "1.1.0";
const downgradeResult = assessCommunityPolicyPackUpgrade(downgradeCurrent, reference);
assert.equal(downgradeResult.compatible, false);
assert.equal(downgradeResult.decision, "downgrade-rejected");
assert.equal(downgradeResult.direction, "downgrade");

const idMismatch = clone(reference);
idMismatch.id = `${reference.id}-new`;
idMismatch.version = "2.0.0";
assert.equal(assessCommunityPolicyPackUpgrade(reference, idMismatch).decision, "id-incompatible");

const schemaMismatch = clone(reference);
schemaMismatch.schemaVersion = "2.0.0";
schemaMismatch.version = "2.0.0";
assert.equal(assessCommunityPolicyPackUpgrade(reference, schemaMismatch).decision, "schema-incompatible");

const publisherMismatch = clone(reference);
publisherMismatch.version = "1.0.1";
publisherMismatch.publisher.name = "Different unverified publisher";
assert.equal(assessCommunityPolicyPackUpgrade(reference, publisherMismatch).decision, "publisher-incompatible");

const equalPrecedence = clone(reference);
equalPrecedence.version = "1.0.0+rebuilt";
assert.equal(assessCommunityPolicyPackUpgrade(reference, equalPrecedence).decision, "version-precedence-ambiguous");

assert.deepEqual(reference, referenceBefore, "validation and compatibility assessment must not mutate source packs");

console.log("community policy pack starter kit tests ok");
