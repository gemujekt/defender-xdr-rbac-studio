import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import {
  COMMUNITY_POLICY_PACK_API_VERSION,
  COMMUNITY_POLICY_PACK_KIND,
  COMMUNITY_POLICY_PACK_SCHEMA_VERSION,
  evaluateCommunityPolicyPack,
  validateCommunityPolicyPack
} from "../src/domain/community-policy-pack.mjs";

const schema = JSON.parse(readFileSync(new URL("../schemas/community-policy-pack.schema.json", import.meta.url), "utf8"));
const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv);
const validateSchema = ajv.compile(schema);

function validPolicyPack() {
  return {
    kind: COMMUNITY_POLICY_PACK_KIND,
    schemaVersion: COMMUNITY_POLICY_PACK_SCHEMA_VERSION,
    id: "community.baseline",
    version: "1.2.3",
    name: "Community baseline",
    publisher: {
      name: "RBAC community",
      url: "https://example.invalid/policies",
      signatureHint: { algorithm: "future" }
    },
    communityExtension: { channel: "preview", retained: true },
    rules: [
      {
        id: "user-principal-enabled",
        title: "Enabled user principal",
        severity: "medium",
        target: "principals",
        condition: {
          all: [
            { path: "/type", operator: "equals", value: "user" },
            { path: "/enabled", operator: "not-equals", value: false }
          ],
          futureExpressionMetadata: { rationale: "kept" }
        },
        message: "Enabled user principals require review.",
        recommendation: "Prefer managed groups.",
        evidencePaths: ["/displayName"],
        tags: ["identity", "community"],
        providerRuleMetadata: { control: "C-001" }
      },
      {
        id: "empty-device-acl",
        title: "Empty device ACL",
        severity: "high",
        target: "deviceGroups",
        condition: { path: "/accessGroupIds", operator: "empty" },
        message: "The device group has no access group.",
        evidencePaths: ["/name"]
      }
    ]
  };
}

function validProject() {
  return {
    schemaVersion: "1.1.0",
    principals: [
      { id: "group-1", type: "group", displayName: "SOC" },
      { id: "user-1", type: "user", displayName: "Analyst", enabled: true }
    ],
    roles: [],
    deviceGroups: [
      { id: "dg-scoped", name: "Scoped", accessGroupIds: ["group-1"] },
      { id: "dg-empty", name: "Unassigned", accessGroupIds: [] }
    ],
    importedEntraRoles: []
  };
}

assert.equal(COMMUNITY_POLICY_PACK_API_VERSION, "1.0.0");

const policyPack = validPolicyPack();
const policyPackBefore = structuredClone(policyPack);
assert.equal(validateSchema(policyPack), true, JSON.stringify(validateSchema.errors));

const validation = validateCommunityPolicyPack(policyPack);
assert.equal(validation.valid, true);
assert.deepEqual(validation.counts, { error: 0, warning: 0, info: 0 });
assert.deepEqual(validation.diagnostics, []);
assert.deepEqual(policyPack, policyPackBefore, "policy validation must not mutate the pack");
assert.deepEqual(validation.document.communityExtension, policyPack.communityExtension, "unknown pack fields must survive validation");
assert.deepEqual(validation.document.rules[0].providerRuleMetadata, policyPack.rules[0].providerRuleMetadata, "unknown rule fields must survive validation");
assert.deepEqual(
  validation.document.rules[0].condition.futureExpressionMetadata,
  policyPack.rules[0].condition.futureExpressionMetadata,
  "unknown expression fields must survive validation"
);

const project = validProject();
const projectBefore = structuredClone(project);
const evaluation = evaluateCommunityPolicyPack(policyPack, project);
assert.equal(evaluation.evaluated, true);
assert.deepEqual(evaluation.counts, { total: 2, critical: 0, high: 1, medium: 1, low: 0, info: 0 });
assert.deepEqual(evaluation.diagnostics, []);
assert.deepEqual(project, projectBefore, "policy evaluation must not mutate the project");
assert.deepEqual(policyPack, policyPackBefore, "policy evaluation must not mutate the pack");
assert.deepEqual(evaluation.policyPack.communityExtension, policyPack.communityExtension);
assert.deepEqual(evaluation.findings.map(finding => finding.id), [
  "community-policy/community.baseline@1.2.3/empty-device-acl/deviceGroups/dg-empty",
  "community-policy/community.baseline@1.2.3/user-principal-enabled/principals/user-1"
]);
assert.deepEqual(evaluation.findings[0].subject, {
  target: "deviceGroups",
  id: "dg-empty",
  label: "Unassigned",
  sourcePath: "/deviceGroups/1"
});
assert.deepEqual(evaluation.findings[0].evidence, {
  type: "policy-evaluation",
  policyPack: { id: "community.baseline", version: "1.2.3" },
  ruleId: "empty-device-acl",
  subject: { target: "deviceGroups", id: "dg-empty", sourcePath: "/deviceGroups/1" },
  observations: [
    { path: "/accessGroupIds", exists: true, value: [] },
    { path: "/name", exists: true, value: "Unassigned" }
  ]
});
assert.deepEqual(evaluation.findings[1].tags, ["community", "identity"]);
assert.deepEqual(evaluation.findings[1].evidence.observations, [
  { path: "/displayName", exists: true, value: "Analyst" },
  { path: "/enabled", exists: true, value: true },
  { path: "/type", exists: true, value: "user" }
]);

const reorderedPack = { ...validPolicyPack(), rules: [...validPolicyPack().rules].reverse() };
const reorderedProject = validProject();
reorderedProject.principals.reverse();
reorderedProject.deviceGroups.reverse();
assert.deepEqual(
  evaluateCommunityPolicyPack(reorderedPack, reorderedProject).findings.map(finding => finding.id),
  evaluation.findings.map(finding => finding.id),
  "finding identity and order must not depend on pack or project collection order"
);

const invalidPack = validPolicyPack();
invalidPack.rules.push({
  ...structuredClone(invalidPack.rules[0]),
  condition: {
    all: [{ path: "/type", operator: "equals", value: "user" }],
    path: "/type",
    operator: "future-operator"
  }
});
const invalidBefore = structuredClone(invalidPack);
assert.equal(validateSchema(invalidPack), false, "the versioned JSON Schema must reject ambiguous conditions and duplicate-unaware domain-invalid content");
const invalidValidation = validateCommunityPolicyPack(invalidPack);
assert.equal(invalidValidation.valid, false);
assert.deepEqual(
  invalidValidation.diagnostics.map(({ code, path }) => ({ code, path })),
  [
    { code: "expression-form-ambiguous", path: "/rules/2/condition" },
    { code: "policy-rule-id-duplicate", path: "/rules/2/id" }
  ]
);
assert.deepEqual(invalidPack, invalidBefore);
assert.deepEqual(
  validateCommunityPolicyPack(Object.fromEntries(Object.entries(invalidPack).reverse())),
  invalidValidation,
  "validation diagnostics must be independent of object insertion order"
);
const skippedEvaluation = evaluateCommunityPolicyPack(invalidPack, validProject());
assert.equal(skippedEvaluation.evaluated, false);
assert.deepEqual(skippedEvaluation.findings, []);
assert.deepEqual(skippedEvaluation.diagnostics, invalidValidation.diagnostics);

const badPredicates = validPolicyPack();
badPredicates.rules = [{
  id: "bad-predicate",
  title: "Bad predicate",
  severity: "info",
  target: "principals",
  condition: { path: "not-a-pointer", operator: "in", value: "not-an-array" },
  message: "Invalid"
}];
assert.deepEqual(
  validateCommunityPolicyPack(badPredicates).diagnostics.map(({ code, path }) => ({ code, path })),
  [
    { code: "invalid-json-pointer", path: "/rules/0/condition/path" },
    { code: "predicate-value-not-array", path: "/rules/0/condition/value" }
  ]
);

const badNumericPredicate = validPolicyPack();
badNumericPredicate.rules = [{
  id: "bad-number",
  title: "Bad numeric predicate",
  severity: "low",
  target: "roles",
  condition: { path: "/assignments", operator: "greater-than", value: "5" },
  message: "Invalid numeric comparison"
}];
assert.equal(validateSchema(badNumericPredicate), false, "numeric comparison operators must be typed by the schema");
assert.deepEqual(
  validateCommunityPolicyPack(badNumericPredicate).diagnostics.map(({ code, path }) => ({ code, path })),
  [{ code: "predicate-number-invalid", path: "/rules/0/condition/value" }]
);

// A device group known only from the machine inventory has unknown settings; a
// rule about these settings can neither pass nor fail.
{
  const pack = validPolicyPack();
  const rule = (id, path, operator) => ({ ...pack.rules[0], id, target: "deviceGroups", condition: { path, operator }, evidencePaths: ["/name"] });
  pack.rules = [rule("no-access-group", "/accessGroupIds", "empty"), rule("named", "/name", "not-empty")];
  const project = validProject();
  const group = { id: "7", name: "Servers 7", rank: null, rules: [], accessGroupIds: [] };
  const ruleIds = evidenceKind => {
    const result = evaluateCommunityPolicyPack(pack, { ...project, deviceGroups: [{ ...group, evidenceKind }] });
    assert.equal(result.evaluated, true, JSON.stringify(result.diagnostics));
    return result.findings.map(finding => finding.ruleId).sort();
  };
  assert.deepEqual(ruleIds("device-observation"), ["named"]);
  assert.deepEqual(ruleIds("portal-evidence"), ["named", "no-access-group"]);
}

const malformedProject = validProject();
malformedProject.principals = [
  { id: "duplicate", type: "user" },
  { id: "duplicate", type: "user" },
  { type: "user" },
  null
];
const principalOnlyPack = validPolicyPack();
principalOnlyPack.rules = [principalOnlyPack.rules[0]];
const malformedEvaluation = evaluateCommunityPolicyPack(principalOnlyPack, malformedProject);
assert.equal(malformedEvaluation.evaluated, true);
assert.deepEqual(malformedEvaluation.findings, []);
assert.deepEqual(malformedEvaluation.diagnostics.map(({ code, path }) => ({ code, path })), [
  { code: "policy-subject-id-duplicate", path: "/principals/0/id" },
  { code: "policy-subject-id-duplicate", path: "/principals/1/id" },
  { code: "policy-subject-id-missing", path: "/principals/2/id" },
  { code: "policy-subject-not-object", path: "/principals/3" }
]);

console.log("community policy pack tests ok");
