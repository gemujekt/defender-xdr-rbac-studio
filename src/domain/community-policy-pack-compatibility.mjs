import {
  COMMUNITY_POLICY_PACK_SCHEMA_VERSION,
  validateCommunityPolicyPack
} from "./community-policy-pack.mjs";

export const COMMUNITY_POLICY_PACK_COMPATIBILITY_API_VERSION = "1.0.0";

const DECISION_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });
const PACK_KNOWN_FIELDS = new Set([
  "kind",
  "schemaVersion",
  "id",
  "version",
  "name",
  "description",
  "publisher",
  "rules"
]);
const RULE_KNOWN_FIELDS = new Set([
  "id",
  "title",
  "description",
  "severity",
  "target",
  "condition",
  "message",
  "recommendation",
  "evidencePaths",
  "tags"
]);
const RULE_BEHAVIOR_FIELDS = Object.freeze(["severity", "target", "condition", "evidencePaths"]);
const RULE_METADATA_FIELDS = Object.freeze(["title", "description", "message", "recommendation", "tags"]);
const FORBIDDEN_EXECUTABLE_FIELDS = new Set([
  "code",
  "eval",
  "executable",
  "function",
  "javascript",
  "module",
  "script",
  "sourcecode"
]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;

function pointerToken(value) {
  return String(value).replaceAll("~", "~0").replaceAll("/", "~1");
}

function cloneCanonical(value) {
  if (Array.isArray(value)) return value.map(cloneCanonical);
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort(compareText).map(key => [key, cloneCanonical(value[key])]));
  }
  return value;
}

function canonicalString(value) {
  return JSON.stringify(cloneCanonical(value));
}

function normalizeRuleForComparison(rule) {
  const normalized = cloneCanonical(rule);
  if (Array.isArray(normalized.tags)) normalized.tags.sort(compareText);
  if (Array.isArray(normalized.evidencePaths)) normalized.evidencePaths.sort(compareText);
  return normalized;
}

function normalizePackForComparison(pack) {
  const normalized = cloneCanonical(pack);
  if (Array.isArray(normalized.rules)) {
    normalized.rules = normalized.rules
      .map(normalizeRuleForComparison)
      .sort((left, right) => compareText(left.id, right.id));
  }
  return normalized;
}

function diagnostic(severity, code, path, message) {
  return { severity, code, path, message };
}

function compareDiagnostics(left, right) {
  return (DECISION_ORDER[left.severity] ?? 9) - (DECISION_ORDER[right.severity] ?? 9)
    || compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message);
}

function strictSemanticVersion(value) {
  if (typeof value !== "string") return null;
  const match = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/u.exec(value);
  if (!match) return null;
  const prerelease = match[4] ? match[4].split(".") : [];
  if (prerelease.some(identifier => /^[0-9]+$/u.test(identifier) && identifier.length > 1 && identifier.startsWith("0"))) return null;
  return {
    raw: value,
    major: BigInt(match[1]),
    minor: BigInt(match[2]),
    patch: BigInt(match[3]),
    prerelease,
    build: match[5] ? match[5].split(".") : []
  };
}

function comparePrerelease(left, right) {
  if (!left.length && !right.length) return 0;
  if (!left.length) return 1;
  if (!right.length) return -1;
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    if (left[index] === undefined) return -1;
    if (right[index] === undefined) return 1;
    if (left[index] === right[index]) continue;
    const leftNumeric = /^[0-9]+$/u.test(left[index]);
    const rightNumeric = /^[0-9]+$/u.test(right[index]);
    if (leftNumeric && rightNumeric) return Number(left[index]) < Number(right[index]) ? -1 : 1;
    if (leftNumeric !== rightNumeric) return leftNumeric ? -1 : 1;
    return compareText(left[index], right[index]);
  }
  return 0;
}

function compareSemanticVersions(left, right) {
  for (const field of ["major", "minor", "patch"]) {
    if (left[field] !== right[field]) return left[field] < right[field] ? -1 : 1;
  }
  return comparePrerelease(left.prerelease, right.prerelease);
}

function versionChange(current, candidate) {
  if (candidate.major !== current.major) return "major";
  if (candidate.minor !== current.minor) return "minor";
  if (candidate.patch !== current.patch) return "patch";
  if (current.prerelease.length && !candidate.prerelease.length) return "release";
  return "prerelease";
}

function findExecutableFields(value, path = "", seen = new WeakSet(), result = []) {
  if (!value || typeof value !== "object") return result;
  if (seen.has(value)) {
    result.push(diagnostic("error", "policy-pack-cycle-forbidden", path, "Policy pack documents must be acyclic JSON values."));
    return result;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    value.forEach((item, index) => findExecutableFields(item, `${path}/${index}`, seen, result));
  } else {
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${path}/${pointerToken(key)}`;
      if (FORBIDDEN_EXECUTABLE_FIELDS.has(key.toLowerCase().replaceAll(/[^a-z]/gu, ""))) {
        result.push(diagnostic(
          "error",
          "policy-pack-executable-field-forbidden",
          childPath,
          `Declarative Community Policy Packs must not contain an executable field named ${JSON.stringify(key)}.`
        ));
      }
      findExecutableFields(child, childPath, seen, result);
    }
  }
  seen.delete(value);
  return result;
}

function finishPublicationValidation(policyPack, diagnostics) {
  diagnostics.sort(compareDiagnostics);
  const counts = diagnostics.reduce((result, item) => {
    result[item.severity] = (result[item.severity] || 0) + 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  return {
    apiVersion: COMMUNITY_POLICY_PACK_COMPATIBILITY_API_VERSION,
    schemaVersion: COMMUNITY_POLICY_PACK_SCHEMA_VERSION,
    valid: counts.error === 0,
    counts,
    diagnostics,
    document: asRecord(policyPack) ? cloneCanonical(policyPack) : null
  };
}

/**
 * Applies the stronger source-publication contract used by the starter kit.
 * Publisher metadata remains an unverified attribution and is never treated as
 * a signature or registry identity.
 */
export function validateCommunityPolicyPackPublication(policyPack, { idPrefix = "" } = {}) {
  const base = validateCommunityPolicyPack(policyPack);
  const diagnostics = base.diagnostics.map(item => ({ ...item }));
  const pack = asRecord(policyPack);
  if (!pack) return finishPublicationValidation(policyPack, diagnostics);

  if (!strictSemanticVersion(pack.version)) {
    diagnostics.push(diagnostic(
      "error",
      "policy-pack-version-not-strict-semver",
      "/version",
      "Published policy pack versions must use strict Semantic Versioning without leading zeroes."
    ));
  }
  if (typeof pack.id === "string" && pack.id.split(".").length < 3) {
    diagnostics.push(diagnostic(
      "error",
      "policy-pack-id-not-namespaced",
      "/id",
      "Published policy pack ids must contain a stable publisher namespace and pack slug."
    ));
  }
  if (idPrefix && (typeof pack.id !== "string" || !pack.id.startsWith(idPrefix))) {
    diagnostics.push(diagnostic(
      "error",
      "policy-pack-id-prefix-mismatch",
      "/id",
      `Policy pack id must start with the source-tree namespace ${JSON.stringify(idPrefix)}.`
    ));
  }

  const publisher = asRecord(pack.publisher);
  if (!publisher || typeof publisher.name !== "string" || !publisher.name.trim()) {
    diagnostics.push(diagnostic(
      "error",
      "policy-pack-publisher-required",
      "/publisher",
      "Published policy packs require a non-blank publisher attribution."
    ));
  }
  if (publisher?.url !== undefined) {
    let protocol = "";
    try {
      protocol = new URL(publisher.url).protocol;
    } catch {
      // The base validator reports malformed URLs; publication still fails closed below.
    }
    if (protocol !== "https:") {
      diagnostics.push(diagnostic(
        "error",
        "policy-pack-publisher-url-not-https",
        "/publisher/url",
        "Published policy pack publisher URLs must use HTTPS."
      ));
    }
  }

  diagnostics.push(...findExecutableFields(pack));
  return finishPublicationValidation(policyPack, diagnostics);
}

function compareField(left, right, field) {
  const normalize = field === "tags" || field === "evidencePaths"
    ? value => Array.isArray(value) ? [...value].sort(compareText) : value
    : value => value;
  return canonicalString(normalize(left?.[field])) === canonicalString(normalize(right?.[field]));
}

function diffRules(currentPack, candidatePack) {
  const changes = [];
  const currentRules = new Map(currentPack.rules.map(rule => [rule.id, rule]));
  const candidateRules = new Map(candidatePack.rules.map(rule => [rule.id, rule]));
  const ruleIds = [...new Set([...currentRules.keys(), ...candidateRules.keys()])].sort(compareText);

  for (const ruleId of ruleIds) {
    const current = currentRules.get(ruleId);
    const candidate = candidateRules.get(ruleId);
    if (!current) {
      changes.push({ classification: "additive", kind: "rule-added", ruleId });
      continue;
    }
    if (!candidate) {
      changes.push({ classification: "breaking", kind: "rule-removed", ruleId });
      continue;
    }
    for (const field of RULE_BEHAVIOR_FIELDS) {
      if (!compareField(current, candidate, field)) {
        changes.push({ classification: "breaking", field, kind: "rule-behavior-changed", ruleId });
      }
    }
    for (const field of RULE_METADATA_FIELDS) {
      if (!compareField(current, candidate, field)) {
        changes.push({ classification: "metadata", field, kind: "rule-metadata-changed", ruleId });
      }
    }
    const extensionFields = [...new Set([
      ...Object.keys(current).filter(field => !RULE_KNOWN_FIELDS.has(field)),
      ...Object.keys(candidate).filter(field => !RULE_KNOWN_FIELDS.has(field))
    ])].sort(compareText);
    for (const field of extensionFields) {
      if (!compareField(current, candidate, field)) {
        changes.push({ classification: "breaking", field, kind: "opaque-rule-extension-changed", ruleId });
      }
    }
  }

  for (const field of ["name", "description"]) {
    if (!compareField(currentPack, candidatePack, field)) {
      changes.push({ classification: "metadata", field, kind: "pack-metadata-changed" });
    }
  }
  const extensionFields = [...new Set([
    ...Object.keys(currentPack).filter(field => !PACK_KNOWN_FIELDS.has(field)),
    ...Object.keys(candidatePack).filter(field => !PACK_KNOWN_FIELDS.has(field))
  ])].sort(compareText);
  for (const field of extensionFields) {
    if (!compareField(currentPack, candidatePack, field)) {
      changes.push({ classification: "breaking", field, kind: "opaque-pack-extension-changed" });
    }
  }
  return changes.sort((left, right) => (
    compareText(left.ruleId || "", right.ruleId || "")
    || compareText(left.field || "", right.field || "")
    || compareText(left.kind, right.kind)
  ));
}

function upgradeResult({
  compatible = false,
  decision,
  diagnostics = [],
  direction = "unknown",
  installable = false,
  requiresExplicitReview = false,
  versionDelta = "unknown",
  changes = []
}) {
  return {
    apiVersion: COMMUNITY_POLICY_PACK_COMPATIBILITY_API_VERSION,
    compatible,
    installable,
    requiresExplicitReview,
    decision,
    direction,
    versionDelta,
    diagnostics: [...diagnostics].sort(compareDiagnostics),
    changes: changes.map(change => ({ ...change }))
  };
}

/**
 * Determines whether a candidate may replace an installed pack automatically.
 * Unknown behavioral extensions and ambiguous version moves fail closed.
 */
export function assessCommunityPolicyPackUpgrade(currentPack, candidatePack) {
  const currentValidation = validateCommunityPolicyPackPublication(currentPack);
  const candidateValidation = validateCommunityPolicyPackPublication(candidatePack);
  const current = asRecord(currentPack);
  const candidate = asRecord(candidatePack);
  const validationDiagnostics = [
    ...currentValidation.diagnostics.map(item => ({ ...item, code: `current.${item.code}`, path: `/current${item.path}` })),
    ...candidateValidation.diagnostics.map(item => ({ ...item, code: `candidate.${item.code}`, path: `/candidate${item.path}` }))
  ];

  if (current?.id !== candidate?.id) {
    return upgradeResult({
      decision: "id-incompatible",
      diagnostics: [
        ...validationDiagnostics,
        diagnostic("error", "policy-pack-id-incompatible", "/candidate/id", "Installed and candidate policy pack ids must be identical.")
      ]
    });
  }
  if (current?.schemaVersion !== candidate?.schemaVersion) {
    return upgradeResult({
      decision: "schema-incompatible",
      diagnostics: [
        ...validationDiagnostics,
        diagnostic("error", "policy-pack-schema-incompatible", "/candidate/schemaVersion", "Policy pack schema changes require an explicit schema migration contract.")
      ]
    });
  }
  if (!currentValidation.valid || !candidateValidation.valid) {
    return upgradeResult({ decision: "document-invalid", diagnostics: validationDiagnostics });
  }
  if (canonicalString(current.publisher) !== canonicalString(candidate.publisher)) {
    return upgradeResult({
      decision: "publisher-incompatible",
      diagnostics: [diagnostic(
        "error",
        "policy-pack-publisher-incompatible",
        "/candidate/publisher",
        "Publisher attribution changes cannot be accepted as an automatic upgrade because publisher identity is not cryptographically verified."
      )]
    });
  }

  const currentVersion = strictSemanticVersion(current.version);
  const candidateVersion = strictSemanticVersion(candidate.version);
  const comparison = compareSemanticVersions(currentVersion, candidateVersion);
  if (comparison > 0) {
    return upgradeResult({
      decision: "downgrade-rejected",
      direction: "downgrade",
      diagnostics: [diagnostic("error", "policy-pack-downgrade-rejected", "/candidate/version", "Policy pack downgrades are rejected by default.")]
    });
  }
  if (comparison === 0) {
    if (current.version !== candidate.version) {
      return upgradeResult({
        decision: "version-precedence-ambiguous",
        direction: "same",
        diagnostics: [diagnostic("error", "policy-pack-version-precedence-ambiguous", "/candidate/version", "Different version strings with equal SemVer precedence are not automatic upgrades.")]
      });
    }
    if (canonicalString(normalizePackForComparison(current)) !== canonicalString(normalizePackForComparison(candidate))) {
      return upgradeResult({
        decision: "same-version-content-changed",
        direction: "same",
        diagnostics: [diagnostic("error", "policy-pack-same-version-content-changed", "/candidate", "A published policy pack version is immutable.")],
        changes: diffRules(current, candidate)
      });
    }
    return upgradeResult({
      compatible: true,
      installable: true,
      decision: "same-version",
      direction: "same",
      versionDelta: "none"
    });
  }

  const delta = versionChange(currentVersion, candidateVersion);
  const changes = diffRules(current, candidate);
  const hasAdditive = changes.some(change => change.classification === "additive");
  const hasBreaking = changes.some(change => change.classification === "breaking");

  if (candidateVersion.prerelease.length || delta === "prerelease") {
    return upgradeResult({
      decision: "prerelease-review-required",
      direction: "upgrade",
      installable: true,
      requiresExplicitReview: true,
      versionDelta: delta,
      changes,
      diagnostics: [diagnostic("warning", "policy-pack-prerelease-review-required", "/candidate/version", "Pre-release policy packs are never automatic upgrades.")]
    });
  }
  if (delta === "major") {
    return upgradeResult({
      decision: "major-upgrade-review-required",
      direction: "upgrade",
      installable: true,
      requiresExplicitReview: true,
      versionDelta: delta,
      changes,
      diagnostics: [diagnostic("warning", "policy-pack-major-upgrade-review-required", "/candidate/version", "Major policy pack upgrades require explicit review of all rule changes.")]
    });
  }
  if (hasBreaking || (delta === "patch" && hasAdditive)) {
    return upgradeResult({
      decision: "version-bump-insufficient",
      direction: "upgrade",
      versionDelta: delta,
      changes,
      diagnostics: [diagnostic("error", "policy-pack-version-bump-insufficient", "/candidate/version", "The candidate version does not authorize its declared rule changes under the starter-kit SemVer contract.")]
    });
  }
  return upgradeResult({
    compatible: true,
    installable: true,
    decision: "compatible-upgrade",
    direction: "upgrade",
    versionDelta: delta,
    changes
  });
}
