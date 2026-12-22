import { unknownDeviceGroupFields } from "./tenant-snapshot-project-mapping.mjs";

export const COMMUNITY_POLICY_PACK_API_VERSION = "1.0.0";
export const COMMUNITY_POLICY_PACK_SCHEMA_VERSION = "1.0.0";
export const COMMUNITY_POLICY_PACK_KIND = "defender-rbac-community-policy-pack";

export const COMMUNITY_POLICY_TARGETS = Object.freeze([
  "project",
  "principals",
  "roles",
  "deviceGroups",
  "importedEntraRoles"
]);

export const COMMUNITY_POLICY_OPERATORS = Object.freeze([
  "equals",
  "not-equals",
  "exists",
  "not-exists",
  "contains",
  "not-contains",
  "in",
  "not-in",
  "empty",
  "not-empty",
  "greater-than",
  "greater-than-or-equal",
  "less-than",
  "less-than-or-equal",
  "length-greater-than-or-equal"
]);

const TARGET_SET = new Set(COMMUNITY_POLICY_TARGETS);
const OPERATOR_SET = new Set(COMMUNITY_POLICY_OPERATORS);
const UNARY_OPERATORS = new Set(["exists", "not-exists", "empty", "not-empty"]);
const NUMBER_OPERATORS = new Set([
  "greater-than",
  "greater-than-or-equal",
  "less-than",
  "less-than-or-equal"
]);
const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
const SEVERITY_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });
const FINDING_SEVERITY_ORDER = Object.freeze({ critical: 0, high: 1, medium: 2, low: 3, info: 4 });
const IDENTIFIER_PATTERN = /^[a-z0-9][a-z0-9._-]{2,127}$/u;
const SEMANTIC_VERSION_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/u;
const JSON_POINTER_PATTERN = /^(?:\/(?:[^~/]|~[01])*)*$/u;
const MAX_EXPRESSION_DEPTH = 32;
const MAX_EXPRESSION_NODES = 1000;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;

function cloneValue(value) {
  if (Array.isArray(value)) return value.map(cloneValue);
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort(compareText).map(key => [key, cloneValue(value[key])]));
  }
  return value;
}

function stableString(value) {
  if (value === undefined) return "undefined";
  return JSON.stringify(cloneValue(value));
}

function diagnostic(severity, code, path, message) {
  return { severity, code, path, message };
}

function compareDiagnostics(left, right) {
  return (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9)
    || compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message);
}

function finishValidation(document, diagnostics) {
  diagnostics.sort(compareDiagnostics);
  const counts = diagnostics.reduce((result, item) => {
    result[item.severity] = (result[item.severity] || 0) + 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  return {
    apiVersion: COMMUNITY_POLICY_PACK_API_VERSION,
    schemaVersion: COMMUNITY_POLICY_PACK_SCHEMA_VERSION,
    valid: counts.error === 0,
    counts,
    diagnostics,
    document: asRecord(document) ? cloneValue(document) : null
  };
}

function boundedString(value, maxLength, requireContent = false) {
  return typeof value === "string"
    && value.length <= maxLength
    && (!requireContent || value.trim().length > 0);
}

function absoluteUri(value) {
  if (!boundedString(value, 2000, true)) return false;
  try {
    return Boolean(new URL(value).protocol);
  } catch {
    return false;
  }
}

function validatePointer(value, path, add) {
  if (typeof value !== "string" || value.length > 1000 || !JSON_POINTER_PATTERN.test(value)) {
    add("error", "invalid-json-pointer", path, "Policy paths must use RFC 6901 JSON Pointer syntax.");
    return false;
  }
  return true;
}

function validateExpression(value, path, add, state, depth = 0) {
  state.nodes += 1;
  if (state.nodes > MAX_EXPRESSION_NODES) {
    if (!state.nodeLimitReported) {
      add("error", "expression-node-limit", path, `Policy expression exceeds ${MAX_EXPRESSION_NODES} nodes.`);
      state.nodeLimitReported = true;
    }
    return;
  }
  if (depth > MAX_EXPRESSION_DEPTH) {
    add("error", "expression-depth-limit", path, `Policy expression exceeds ${MAX_EXPRESSION_DEPTH} nesting levels.`);
    return;
  }
  const expression = asRecord(value);
  if (!expression) {
    add("error", "expression-not-object", path, "Policy condition must be an object.");
    return;
  }

  const forms = ["all", "any", "not"].filter(key => Object.hasOwn(expression, key));
  if (Object.hasOwn(expression, "path") || Object.hasOwn(expression, "operator")) forms.push("predicate");
  if (forms.length !== 1) {
    add("error", "expression-form-ambiguous", path, "Policy condition must contain exactly one of all, any, not, or path/operator.");
    return;
  }

  const form = forms[0];
  if (form === "all" || form === "any") {
    const children = expression[form];
    if (!Array.isArray(children) || children.length === 0 || children.length > 50) {
      add("error", "expression-children-invalid", `${path}/${form}`, `${form} must contain between 1 and 50 conditions.`);
      return;
    }
    children.forEach((child, index) => validateExpression(child, `${path}/${form}/${index}`, add, state, depth + 1));
    return;
  }
  if (form === "not") {
    validateExpression(expression.not, `${path}/not`, add, state, depth + 1);
    return;
  }

  validatePointer(expression.path, `${path}/path`, add);
  if (!OPERATOR_SET.has(expression.operator)) {
    add("error", "operator-unsupported", `${path}/operator`, `Unsupported policy operator ${JSON.stringify(expression.operator)}.`);
  }
  if (!UNARY_OPERATORS.has(expression.operator) && !Object.hasOwn(expression, "value")) {
    add("error", "predicate-value-missing", `${path}/value`, `Operator ${JSON.stringify(expression.operator)} requires a comparison value.`);
  }
  if (["in", "not-in"].includes(expression.operator) && !Array.isArray(expression.value)) {
    add("error", "predicate-value-not-array", `${path}/value`, `Operator ${JSON.stringify(expression.operator)} requires an array value.`);
  } else if (["in", "not-in"].includes(expression.operator) && expression.value.length > 1000) {
    add("error", "predicate-value-array-limit", `${path}/value`, "Policy membership lists may contain at most 1000 entries.");
  }
  if (NUMBER_OPERATORS.has(expression.operator) && !Number.isFinite(expression.value)) {
    add("error", "predicate-number-invalid", `${path}/value`, `Operator ${JSON.stringify(expression.operator)} requires a finite number value.`);
  }
  if (expression.operator === "length-greater-than-or-equal"
      && (!Number.isSafeInteger(expression.value) || expression.value < 0)) {
    add("error", "predicate-length-invalid", `${path}/value`, "Length threshold must be a non-negative safe integer.");
  }
}

export function validateCommunityPolicyPack(policyPack) {
  const diagnostics = [];
  const add = (severity, code, path, message) => diagnostics.push(diagnostic(severity, code, path, message));
  const pack = asRecord(policyPack);
  if (!pack) {
    add("error", "policy-pack-not-object", "", "Community policy pack must be a JSON object.");
    return finishValidation(policyPack, diagnostics);
  }

  if (pack.kind !== COMMUNITY_POLICY_PACK_KIND) {
    add("error", "policy-pack-kind-unsupported", "/kind", `Policy pack kind must be ${JSON.stringify(COMMUNITY_POLICY_PACK_KIND)}.`);
  }
  if (pack.schemaVersion !== COMMUNITY_POLICY_PACK_SCHEMA_VERSION) {
    add("error", "policy-pack-schema-unsupported", "/schemaVersion", `Policy pack schemaVersion must be ${COMMUNITY_POLICY_PACK_SCHEMA_VERSION}.`);
  }
  if (!IDENTIFIER_PATTERN.test(pack.id ?? "")) {
    add("error", "policy-pack-id-invalid", "/id", "Policy pack id must be a stable lowercase identifier.");
  }
  if (!SEMANTIC_VERSION_PATTERN.test(pack.version ?? "")) {
    add("error", "policy-pack-version-invalid", "/version", "Policy pack version must use Semantic Versioning.");
  }
  if (!boundedString(pack.name, 4000, true)) add("error", "policy-pack-name-missing", "/name", "Policy pack name must be non-blank and at most 4000 characters.");
  if (pack.description !== undefined && !boundedString(pack.description, 4000)) {
    add("error", "policy-pack-description-invalid", "/description", "Policy pack description must be a string of at most 4000 characters.");
  }
  if (pack.publisher !== undefined) {
    const publisher = asRecord(pack.publisher);
    if (!publisher) {
      add("error", "policy-pack-publisher-invalid", "/publisher", "Policy pack publisher must be an object.");
    } else {
      if (!boundedString(publisher.name, 4000, true)) add("error", "policy-pack-publisher-name-invalid", "/publisher/name", "Publisher name must be non-blank and at most 4000 characters.");
      if (publisher.url !== undefined && !absoluteUri(publisher.url)) add("error", "policy-pack-publisher-url-invalid", "/publisher/url", "Publisher URL must be an absolute URI of at most 2000 characters.");
    }
  }
  if (!Array.isArray(pack.rules) || pack.rules.length === 0 || pack.rules.length > 500) {
    add("error", "policy-rules-invalid", "/rules", "Policy pack must contain between 1 and 500 rules.");
    return finishValidation(pack, diagnostics);
  }

  const ruleIds = new Map();
  pack.rules.forEach((value, index) => {
    const path = `/rules/${index}`;
    const rule = asRecord(value);
    if (!rule) {
      add("error", "policy-rule-not-object", path, "Policy rule must be an object.");
      return;
    }
    if (!IDENTIFIER_PATTERN.test(rule.id ?? "")) {
      add("error", "policy-rule-id-invalid", `${path}/id`, "Policy rule id must be a stable lowercase identifier.");
    } else if (ruleIds.has(rule.id)) {
      add("error", "policy-rule-id-duplicate", `${path}/id`, `Policy rule id ${JSON.stringify(rule.id)} is already used at ${ruleIds.get(rule.id)}.`);
    } else {
      ruleIds.set(rule.id, `${path}/id`);
    }
    if (!boundedString(rule.title, 4000, true)) add("error", "policy-rule-title-missing", `${path}/title`, "Policy rule title must be non-blank and at most 4000 characters.");
    if (rule.description !== undefined && !boundedString(rule.description, 4000)) {
      add("error", "policy-rule-description-invalid", `${path}/description`, "Policy rule description must be a string of at most 4000 characters.");
    }
    if (!SEVERITIES.has(rule.severity)) {
      add("error", "policy-rule-severity-invalid", `${path}/severity`, `Unsupported finding severity ${JSON.stringify(rule.severity)}.`);
    }
    if (!TARGET_SET.has(rule.target)) {
      add("error", "policy-rule-target-invalid", `${path}/target`, `Unsupported policy target ${JSON.stringify(rule.target)}.`);
    }
    if (!boundedString(rule.message, 4000, true)) add("error", "policy-rule-message-missing", `${path}/message`, "Policy rule message must be non-blank and at most 4000 characters.");
    if (rule.recommendation !== undefined && !boundedString(rule.recommendation, 4000)) {
      add("error", "policy-rule-recommendation-invalid", `${path}/recommendation`, "Policy rule recommendation must be a string of at most 4000 characters.");
    }
    validateExpression(rule.condition, `${path}/condition`, add, { nodes: 0, nodeLimitReported: false });

    if (rule.evidencePaths !== undefined) {
      if (!Array.isArray(rule.evidencePaths) || rule.evidencePaths.length > 50) {
        add("error", "policy-evidence-paths-invalid", `${path}/evidencePaths`, "evidencePaths must be an array with at most 50 entries.");
      } else {
        const seen = new Set();
        rule.evidencePaths.forEach((pointer, pointerIndex) => {
          const pointerPath = `${path}/evidencePaths/${pointerIndex}`;
          if (validatePointer(pointer, pointerPath, add)) {
            if (seen.has(pointer)) add("error", "policy-evidence-path-duplicate", pointerPath, `Evidence path ${JSON.stringify(pointer)} is duplicated.`);
            seen.add(pointer);
          }
        });
      }
    }
    if (rule.tags !== undefined) {
      if (!Array.isArray(rule.tags) || rule.tags.length > 50) {
        add("error", "policy-rule-tags-invalid", `${path}/tags`, "Policy rule tags must be an array with at most 50 entries.");
      } else {
        const seenTags = new Set();
        rule.tags.forEach((tag, tagIndex) => {
          const tagPath = `${path}/tags/${tagIndex}`;
          if (!boundedString(tag, 4000, true)) {
            add("error", "policy-rule-tag-invalid", tagPath, "Policy rule tag must be a non-blank string of at most 4000 characters.");
          } else if (seenTags.has(tag)) {
            add("error", "policy-rule-tag-duplicate", tagPath, `Policy rule tag ${JSON.stringify(tag)} is duplicated.`);
          }
          seenTags.add(tag);
        });
      }
    }
  });
  return finishValidation(pack, diagnostics);
}

function decodePointerToken(value) {
  return value.replaceAll("~1", "/").replaceAll("~0", "~");
}

function resolvePointer(value, pointer) {
  if (pointer === "") return { exists: true, value };
  let current = value;
  for (const token of pointer.slice(1).split("/").map(decodePointerToken)) {
    if ((Array.isArray(current) || asRecord(current)) && Object.hasOwn(current, token)) {
      current = current[token];
    } else {
      return { exists: false, value: undefined };
    }
  }
  return { exists: true, value: current };
}

function isEmpty(value) {
  if (value === null || value === undefined) return true;
  if (typeof value === "string" || Array.isArray(value)) return value.length === 0;
  if (asRecord(value)) return Object.keys(value).length === 0;
  return false;
}

function contains(actual, expected) {
  if (Array.isArray(actual)) return actual.some(value => stableString(value) === stableString(expected));
  if (typeof actual === "string" && typeof expected === "string") return actual.includes(expected);
  return false;
}

function evaluatePredicate(expression, subject) {
  const resolved = resolvePointer(subject, expression.path);
  const actual = resolved.value;
  switch (expression.operator) {
    case "equals": return resolved.exists && stableString(actual) === stableString(expression.value);
    case "not-equals": return !resolved.exists || stableString(actual) !== stableString(expression.value);
    case "exists": return resolved.exists;
    case "not-exists": return !resolved.exists;
    case "contains": return resolved.exists && contains(actual, expression.value);
    case "not-contains": return !resolved.exists || !contains(actual, expression.value);
    case "in": return resolved.exists && expression.value.some(value => stableString(value) === stableString(actual));
    case "not-in": return !resolved.exists || !expression.value.some(value => stableString(value) === stableString(actual));
    case "empty": return !resolved.exists || isEmpty(actual);
    case "not-empty": return resolved.exists && !isEmpty(actual);
    case "greater-than": return Number.isFinite(actual) && actual > expression.value;
    case "greater-than-or-equal": return Number.isFinite(actual) && actual >= expression.value;
    case "less-than": return Number.isFinite(actual) && actual < expression.value;
    case "less-than-or-equal": return Number.isFinite(actual) && actual <= expression.value;
    case "length-greater-than-or-equal": return (typeof actual === "string" || Array.isArray(actual)) && actual.length >= expression.value;
    default: return false;
  }
}

function evaluateExpression(expression, subject) {
  if (Object.hasOwn(expression, "all")) return expression.all.every(child => evaluateExpression(child, subject));
  if (Object.hasOwn(expression, "any")) return expression.any.some(child => evaluateExpression(child, subject));
  if (Object.hasOwn(expression, "not")) return !evaluateExpression(expression.not, subject);
  return evaluatePredicate(expression, subject);
}

function collectConditionPaths(expression, result = new Set()) {
  if (Object.hasOwn(expression, "all")) expression.all.forEach(child => collectConditionPaths(child, result));
  else if (Object.hasOwn(expression, "any")) expression.any.forEach(child => collectConditionPaths(child, result));
  else if (Object.hasOwn(expression, "not")) collectConditionPaths(expression.not, result);
  else result.add(expression.path);
  return result;
}

function subjectId(entity) {
  for (const key of ["id", "externalId", "templateId"]) {
    if (["string", "number"].includes(typeof entity?.[key]) && String(entity[key]).trim()) return String(entity[key]).trim();
  }
  return "";
}

function subjectLabel(entity, fallback) {
  for (const key of ["name", "displayName", "userPrincipalName", "upn"]) {
    if (typeof entity?.[key] === "string" && entity[key].trim()) return entity[key].trim();
  }
  return fallback;
}

function findingId(pack, rule, subject) {
  const component = value => encodeURIComponent(String(value));
  return `community-policy/${component(pack.id)}@${component(pack.version)}/${component(rule.id)}/${component(subject.target)}/${component(subject.id)}`;
}

function observations(rule, entity) {
  const paths = [...new Set([
    ...collectConditionPaths(rule.condition),
    ...(Array.isArray(rule.evidencePaths) ? rule.evidencePaths : [])
  ])].sort(compareText);
  return paths.map(path => {
    const resolved = resolvePointer(entity, path);
    return {
      path,
      exists: resolved.exists,
      ...(resolved.exists ? { value: cloneValue(resolved.value) } : {})
    };
  });
}

function finishEvaluation(policyPack, diagnostics, findings, evaluated) {
  diagnostics.sort(compareDiagnostics);
  findings.sort((left, right) => (
    (FINDING_SEVERITY_ORDER[left.severity] ?? 9) - (FINDING_SEVERITY_ORDER[right.severity] ?? 9)
      || compareText(left.id, right.id)
  ));
  const counts = findings.reduce((result, finding) => {
    result[finding.severity] = (result[finding.severity] || 0) + 1;
    result.total += 1;
    return result;
  }, { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 });
  return {
    apiVersion: COMMUNITY_POLICY_PACK_API_VERSION,
    schemaVersion: COMMUNITY_POLICY_PACK_SCHEMA_VERSION,
    evaluated,
    policyPack: asRecord(policyPack) ? cloneValue(policyPack) : null,
    counts,
    diagnostics,
    findings
  };
}

export function evaluateCommunityPolicyPack(policyPack, project) {
  const validation = validateCommunityPolicyPack(policyPack);
  if (!validation.valid) {
    return finishEvaluation(policyPack, cloneDiagnostics(validation.diagnostics), [], false);
  }
  const document = asRecord(project);
  if (!document) {
    return finishEvaluation(policyPack, [diagnostic("error", "project-not-object", "", "Policy evaluation requires a project object.")], [], false);
  }

  const diagnostics = [];
  const findings = [];
  const rules = [...policyPack.rules].sort((left, right) => compareText(left.id, right.id));
  for (const rule of rules) {
    let subjects;
    if (rule.target === "project") {
      subjects = [{ entity: document, id: "project", label: "Project", sourcePath: "", target: "project" }];
    } else {
      const collection = document[rule.target];
      if (!Array.isArray(collection)) {
        diagnostics.push(diagnostic("error", "project-collection-missing", `/${rule.target}`, `Policy target ${rule.target} must be an array.`));
        continue;
      }
      const indexed = collection.map((entity, index) => ({ entity, index, id: subjectId(entity) }));
      const idCounts = indexed.reduce((map, item) => map.set(item.id, (map.get(item.id) || 0) + 1), new Map());
      for (const item of indexed) {
        const path = `/${rule.target}/${item.index}`;
        if (!asRecord(item.entity)) {
          diagnostics.push(diagnostic("error", "policy-subject-not-object", path, "Policy subject must be an object."));
        } else if (!item.id) {
          diagnostics.push(diagnostic("error", "policy-subject-id-missing", `${path}/id`, "Policy subject requires a stable id, externalId, or templateId."));
        } else if (idCounts.get(item.id) > 1) {
          diagnostics.push(diagnostic("error", "policy-subject-id-duplicate", `${path}/id`, `Policy subject id ${JSON.stringify(item.id)} is duplicated.`));
        }
      }
      subjects = indexed
        .filter(item => asRecord(item.entity) && item.id && idCounts.get(item.id) === 1)
        .map(item => ({
          entity: item.entity,
          id: item.id,
          label: subjectLabel(item.entity, item.id),
          sourcePath: `/${rule.target}/${item.index}`,
          target: rule.target
        }))
        .sort((left, right) => compareText(left.id, right.id));
    }

    const conditionFields = new Set([...collectConditionPaths(rule.condition)].map(path => String(path).split("/")[1]));
    for (const subject of subjects) {
      // A setting that the source could not state is neither present nor empty.
      if (rule.target === "deviceGroups" && unknownDeviceGroupFields(subject.entity).some(field => conditionFields.has(field))) continue;
      if (!evaluateExpression(rule.condition, subject.entity)) continue;
      const id = findingId(policyPack, rule, subject);
      findings.push({
        id,
        source: "community-policy-pack",
        policyPackId: policyPack.id,
        policyPackVersion: policyPack.version,
        ruleId: rule.id,
        severity: rule.severity,
        title: rule.title.trim(),
        message: rule.message.trim(),
        recommendation: typeof rule.recommendation === "string" ? rule.recommendation.trim() : "",
        tags: Array.isArray(rule.tags) ? [...new Set(rule.tags.map(value => String(value).trim()).filter(Boolean))].sort(compareText) : [],
        subject: {
          target: subject.target,
          id: subject.id,
          label: subject.label,
          sourcePath: subject.sourcePath
        },
        evidence: {
          type: "policy-evaluation",
          policyPack: { id: policyPack.id, version: policyPack.version },
          ruleId: rule.id,
          subject: { target: subject.target, id: subject.id, sourcePath: subject.sourcePath },
          observations: observations(rule, subject.entity)
        }
      });
    }
  }
  return finishEvaluation(policyPack, diagnostics, findings, true);
}

function cloneDiagnostics(items) {
  return items.map(item => ({ ...item }));
}
