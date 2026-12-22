import { validateCommunityPolicyPack } from "./community-policy-pack.mjs";
import { validateFindingReview } from "./finding-review.mjs";
import { createSignedEvidenceVerificationReceiptId } from "./signed-evidence-bundle.mjs";

export const PROJECT_SEMANTICS_API_VERSION = "1.0.0";

const PROJECT_COLLECTIONS = Object.freeze([
  "principals",
  "roles",
  "deviceGroups",
  "importedEntraRoles"
]);

const ROLE_COLLECTIONS = Object.freeze(["roles", "importedEntraRoles"]);
const SEVERITY_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");
const childPath = (path, key) => `${path}/${pointerToken(key)}`;
const identifier = value => {
  if (!["string", "number"].includes(typeof value)) return "";
  return String(value).trim();
};
const normalizedName = value => typeof value === "string"
  ? value.normalize("NFKC").trim().replace(/\s+/gu, " ").toLowerCase()
  : "";

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function compareDiagnostics(left, right) {
  return (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9)
    || compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message);
}

function finishResult(diagnostics) {
  diagnostics.sort(compareDiagnostics);
  const counts = diagnostics.reduce((result, diagnostic) => {
    result[diagnostic.severity] = (result[diagnostic.severity] || 0) + 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  return {
    apiVersion: PROJECT_SEMANTICS_API_VERSION,
    valid: counts.error === 0,
    counts,
    diagnostics
  };
}

function collectionIndex(project, collection, add) {
  const values = project[collection];
  if (!Array.isArray(values)) {
    add("error", "collection-not-array", `/${collection}`, `${collection} must be an array.`);
    return { values: [], byId: new Map() };
  }

  const byId = new Map();
  values.forEach((value, index) => {
    const entityPath = `/${collection}/${index}`;
    const entity = asRecord(value);
    if (!entity) {
      add("error", "entity-not-object", entityPath, `${collection}[${index}] must be an object.`);
      return;
    }

    const idPath = childPath(entityPath, "id");
    const id = identifier(entity.id);
    if (!id) {
      add("error", "missing-entity-id", idPath, `${collection}[${index}] requires a non-empty ID.`);
      return;
    }
    if (byId.has(id)) {
      add(
        "error",
        "duplicate-entity-id",
        idPath,
        `${collection} contains the ID ${JSON.stringify(id)} more than once; first at ${byId.get(id).path}.`
      );
      return;
    }
    byId.set(id, { entity, path: idPath });
  });
  return { values, byId };
}

function roleNameField(entity, collection) {
  const fields = collection === "importedEntraRoles" ? ["displayName", "name"] : ["name", "displayName"];
  return fields.find(field => normalizedName(entity[field])) || fields[0];
}

function validateUniqueRoleNames(indices, add) {
  for (const collection of ROLE_COLLECTIONS) {
    const seen = new Map();
    indices.get(collection).values.forEach((value, index) => {
      const entity = asRecord(value);
      if (!entity) return;
      const field = roleNameField(entity, collection);
      const key = normalizedName(entity[field]);
      if (!key) return;
      const path = `/${collection}/${index}/${field}`;
      const externalId = identifier(entity.externalId);
      const earlier = seen.get(key);
      if (earlier) {
        // Roles of the tenant are identified by their ID, not by their name.
        const distinctSources = externalId !== "" && !earlier.externalIds.has("") && !earlier.externalIds.has(externalId);
        add(
          distinctSources ? "warning" : "error",
          "duplicate-role-name",
          path,
          `The role name ${JSON.stringify(String(entity[field]).trim())} is used more than once; first at ${earlier.path}.`
        );
        earlier.externalIds.add(externalId);
      } else {
        seen.set(key, { path, externalIds: new Set([externalId]) });
      }
    });
  }
}

function validateDeviceGroups(indices, add) {
  const names = new Map();
  const ranks = new Map();
  const principals = indices.get("principals").byId;

  indices.get("deviceGroups").values.forEach((value, index) => {
    const group = asRecord(value);
    if (!group) return;
    const groupPath = `/deviceGroups/${index}`;
    const nameKey = normalizedName(group.name);
    if (nameKey) {
      const path = childPath(groupPath, "name");
      if (names.has(nameKey)) {
        add(
          "error",
          "duplicate-device-group-name",
          path,
          `The device scope name ${JSON.stringify(String(group.name).trim())} is used more than once; first at ${names.get(nameKey)}.`
        );
      } else {
        names.set(nameKey, path);
      }
    }

    if (group.rank !== null && group.rank !== undefined) {
      const rankKey = String(group.rank).trim();
      const path = childPath(groupPath, "rank");
      if (ranks.has(rankKey)) {
        add(
          "error",
          "duplicate-device-group-rank",
          path,
          `The device scope rank ${JSON.stringify(group.rank)} is used more than once; first at ${ranks.get(rankKey)}.`
        );
      } else {
        ranks.set(rankKey, path);
      }
    }

    if (!Object.hasOwn(group, "accessGroupIds")) return;
    if (!Array.isArray(group.accessGroupIds)) {
      add("error", "device-acl-not-array", childPath(groupPath, "accessGroupIds"), "The technical field “accessGroupIds” of the device scope must be an array.");
      return;
    }
    group.accessGroupIds.forEach((value, accessIndex) => {
      const principalId = identifier(value);
      const path = `${groupPath}/accessGroupIds/${accessIndex}`;
      const principal = principals.get(principalId)?.entity;
      if (!principal) {
        add("error", "device-acl-group-unresolved", path, `The access list of the device scope refers to the unknown group ${JSON.stringify(principalId)}.`);
      } else if (String(principal.type || "").trim().toLowerCase() !== "group") {
        add("error", "device-acl-principal-not-group", path, `The identifier ${JSON.stringify(principalId)} in the access list of the device scope does not refer to a group.`);
      }
    });
  });
}

function assignmentTimestamp(value) {
  if (typeof value !== "string" || !value.trim()) return Number.NaN;
  return Date.parse(value);
}

function validateAssignments(indices, add) {
  const assignmentIds = new Map();
  const principals = indices.get("principals").byId;

  for (const collection of ROLE_COLLECTIONS) {
    indices.get(collection).values.forEach((value, roleIndex) => {
      const role = asRecord(value);
      if (!role || !Object.hasOwn(role, "assignments")) return;
      const assignmentsPath = `/${collection}/${roleIndex}/assignments`;
      if (!Array.isArray(role.assignments)) {
        add("error", "assignments-not-array", assignmentsPath, `${collection}[${roleIndex}].assignments must be an array.`);
        return;
      }

      role.assignments.forEach((value, assignmentIndex) => {
        const assignmentPath = `${assignmentsPath}/${assignmentIndex}`;
        const assignment = asRecord(value);
        if (!assignment) {
          add("error", "assignment-not-object", assignmentPath, `${collection}[${roleIndex}].assignments[${assignmentIndex}] must be an object.`);
          return;
        }

        const idPath = childPath(assignmentPath, "id");
        const id = identifier(assignment.id);
        if (!id) {
          add("error", "missing-assignment-id", idPath, "An assignment requires a non-empty ID.");
        } else if (assignmentIds.has(id)) {
          add(
            "error",
            "duplicate-assignment-id",
            idPath,
            `The assignment ID ${JSON.stringify(id)} is used more than once; first at ${assignmentIds.get(id)}.`
          );
        } else {
          assignmentIds.set(id, idPath);
        }

        if (Object.hasOwn(assignment, "principalIds")) {
          const principalIdsPath = childPath(assignmentPath, "principalIds");
          if (!Array.isArray(assignment.principalIds)) {
            add("error", "principal-ids-not-array", principalIdsPath, "The principalIds field of the assignment must be an array.");
          } else {
            assignment.principalIds.forEach((value, principalIndex) => {
              const principalId = identifier(value);
              if (!principals.has(principalId)) {
                add(
                  "error",
                  "unresolved-principal-reference",
                  `${principalIdsPath}/${principalIndex}`,
                  `The assignment refers to the unknown assignment target ${JSON.stringify(principalId)}.`
                );
              }
            });
          }
        }

        const hasValidFrom = assignment.validFrom !== null && assignment.validFrom !== undefined;
        const hasValidTo = assignment.validTo !== null && assignment.validTo !== undefined;
        const validFrom = hasValidFrom ? assignmentTimestamp(assignment.validFrom) : Number.NaN;
        const validTo = hasValidTo ? assignmentTimestamp(assignment.validTo) : Number.NaN;
        if (hasValidFrom && Number.isNaN(validFrom)) {
          add("error", "assignment-time-invalid", childPath(assignmentPath, "validFrom"), "The validFrom field of the assignment must be a valid timestamp.");
        }
        if (hasValidTo && Number.isNaN(validTo)) {
          add("error", "assignment-time-invalid", childPath(assignmentPath, "validTo"), "The validTo field of the assignment must be a valid timestamp.");
        }
        if (!Number.isNaN(validFrom) && !Number.isNaN(validTo) && validFrom > validTo) {
          add("error", "assignment-time-range-invalid", childPath(assignmentPath, "validTo"), "For an assignment, validFrom must not be later than validTo.");
        }
      });
    });
  }
}

function validateAssuranceRecords(project, add) {
  const collections = [
    { key: "communityPolicyPacks", validate: validateCommunityPolicyPack, identity: item => `${item?.id || ""}@${item?.version || ""}` },
    { key: "findingReviews", validate: validateFindingReview, identity: item => String(item?.findingId || "") }
  ];
  for (const { key, validate, identity } of collections) {
    if (project[key] === undefined) continue;
    if (!Array.isArray(project[key])) {
      add("error", "assurance-collection-not-array", `/${key}`, `${key} must be an array.`);
      continue;
    }
    const seen = new Map();
    project[key].forEach((record, index) => {
      const path = `/${key}/${index}`;
      const id = identity(record).trim();
      if (id && seen.has(id)) add("error", "assurance-record-duplicate", path, `${key} contains the stable key ${JSON.stringify(id)} more than once; first at ${seen.get(id)}.`);
      else if (id) seen.set(id, path);
      const result = validate(record);
      result.diagnostics.forEach(item => add(item.severity, `assurance.${item.code}`, `${path}${item.path || ""}`, item.message));
    });
  }
}

function validateEvidenceVerificationReceipts(project, add) {
  if (project.evidenceVerifications === undefined) return;
  if (!Array.isArray(project.evidenceVerifications)) {
    add("error", "evidence-verifications-not-array", "/evidenceVerifications", "evidenceVerifications must be an array.");
    return;
  }

  const seen = new Map();
  project.evidenceVerifications.forEach((value, index) => {
    const receipt = asRecord(value);
    if (!receipt) return;
    const path = `/evidenceVerifications/${index}/id`;
    const id = identifier(receipt.id);
    const bundleHash = identifier(receipt.bundleHash);
    const keyId = identifier(receipt.keyId);
    if (!id || !bundleHash || !keyId) return;

    const expectedId = createSignedEvidenceVerificationReceiptId(bundleHash, keyId);
    if (id !== expectedId) {
      add(
        "error",
        "evidence-verification-id-mismatch",
        path,
        `The receipt ID must be derived exactly from bundleHash and keyId; expected ${JSON.stringify(expectedId)}.`
      );
    }
    if (seen.has(id)) {
      add(
        "error",
        "evidence-verification-id-duplicate",
        path,
        `The evidence receipt ID ${JSON.stringify(id)} occurs more than once; first at ${seen.get(id)}.`
      );
    } else {
      seen.set(id, path);
    }
  });
}

function validateGraphImports(project, add) {
  if (project.graphImports === undefined) return;
  const graphImports = asRecord(project.graphImports);
  if (!graphImports) {
    add("error", "graph-imports-not-object", "/graphImports", "graphImports must be an object.");
    return;
  }

  const definitions = graphImports.roleDefinitions;
  const assignments = graphImports.roleAssignments;
  if (definitions !== undefined && !Array.isArray(definitions)) {
    add("error", "graph-role-definitions-not-array", "/graphImports/roleDefinitions", "Graph roleDefinitions must be an array.");
  }
  if (assignments !== undefined && !Array.isArray(assignments)) {
    add("error", "graph-role-assignments-not-array", "/graphImports/roleAssignments", "Graph role assignments must be an array.");
  }

  const definitionIds = new Map();
  if (Array.isArray(definitions)) {
    definitions.forEach((value, index) => {
      const path = `/graphImports/roleDefinitions/${index}`;
      const definition = asRecord(value);
      if (!definition) {
        add("error", "graph-role-definition-not-object", path, `Graph roleDefinitions[${index}] must be an object.`);
        return;
      }
      const id = identifier(definition.id);
      if (!id) {
        add("error", "graph-role-definition-id-missing", `${path}/id`, "A Graph role definition requires a non-empty ID.");
      } else if (definitionIds.has(id)) {
        add("error", "graph-role-definition-id-duplicate", `${path}/id`, `Graph roleDefinitions contains the ID ${JSON.stringify(id)} more than once; first at ${definitionIds.get(id)}.`);
      } else {
        definitionIds.set(id, `${path}/id`);
      }
      if (!normalizedName(definition.displayName) && !normalizedName(definition.name)) {
        add("error", "graph-role-definition-name-missing", `${path}/displayName`, "A Graph role definition requires displayName or name.");
      }
    });
  }

  const assignmentIds = new Map();
  if (Array.isArray(assignments)) {
    assignments.forEach((value, index) => {
      const path = `/graphImports/roleAssignments/${index}`;
      const assignment = asRecord(value);
      if (!assignment) {
        add("error", "graph-role-assignment-not-object", path, `Graph role assignment ${index + 1} must be an object.`);
        return;
      }
      const id = identifier(assignment.id);
      if (!id) {
        add("error", "graph-role-assignment-id-missing", `${path}/id`, "A Graph role assignment requires a non-empty ID.");
      } else if (assignmentIds.has(id)) {
        add("error", "graph-role-assignment-id-duplicate", `${path}/id`, `The Graph role assignment ID ${JSON.stringify(id)} occurs more than once; first at ${assignmentIds.get(id)}.`);
      } else {
        assignmentIds.set(id, `${path}/id`);
      }
      const roleDefinitionId = identifier(assignment.roleDefinitionId);
      if (!roleDefinitionId) {
        add("error", "graph-role-reference-missing", `${path}/roleDefinitionId`, "A Graph role assignment requires roleDefinitionId.");
      } else if (Array.isArray(definitions) && !definitionIds.has(roleDefinitionId)) {
        add("error", "graph-role-reference-unresolved", `${path}/roleDefinitionId`, `The Graph role assignment refers to the unknown role definition ${JSON.stringify(roleDefinitionId)}.`);
      }
      const principalIds = [assignment.principalId, ...(Array.isArray(assignment.principalIds) ? assignment.principalIds : [])]
        .map(identifier)
        .filter(Boolean);
      if (principalIds.length === 0) {
        add("error", "graph-principal-reference-missing", `${path}/principalIds`, "A Graph role assignment requires principalId or principalIds for at least one assignment target.");
      }
    });
  }
}

/**
 * Validates cross-record invariants of the canonical project model. Structural
 * field validation remains the JSON Schema's responsibility. The function is
 * read-only, preserves extension fields and has no DOM, storage, time or Node
 * runtime dependency.
 */
export function validateProjectSemantics(project) {
  const diagnostics = [];
  const add = (severity, code, path, message) => diagnostics.push({ severity, code, path, message });
  const document = asRecord(project);
  if (!document) {
    add("error", "project-not-object", "", "The project must be a JSON object.");
    return finishResult(diagnostics);
  }

  const indices = new Map(PROJECT_COLLECTIONS.map(collection => [
    collection,
    collectionIndex(document, collection, add)
  ]));
  validateUniqueRoleNames(indices, add);
  validateDeviceGroups(indices, add);
  validateAssignments(indices, add);
  validateAssuranceRecords(document, add);
  validateEvidenceVerificationReceipts(document, add);
  validateGraphImports(document, add);
  return finishResult(diagnostics);
}
