import { createAppScopeResolver, parseAppScope } from "./app-scope.mjs";

export const DEFENDER_RBAC_RESTORE_PLANNER_API_VERSION = "1.0.0";

export const DEFENDER_RBAC_RESTORE_COLLECTIONS = Object.freeze([
  "defenderRoleDefinitions",
  "defenderRoleAssignments",
  "defenderCustomAppScopes"
]);

export const DEFENDER_RBAC_RESTORE_AUTHORITY_COLLECTIONS = Object.freeze([
  ...DEFENDER_RBAC_RESTORE_COLLECTIONS,
  "principals"
]);

export const DOCUMENTED_DEFENDER_RBAC_API_CAPABILITIES = Object.freeze({
  source: "microsoft-graph-beta-documented",
  roleDefinitions: Object.freeze({ create: true, update: false, delete: true }),
  roleAssignments: Object.freeze({ create: true, update: false, delete: true }),
  customAppScopes: Object.freeze({ create: false, update: false, delete: false })
});

export const DEFENDER_RBAC_RESTORE_WRITE_CONTRACT = Object.freeze({
  version: "1.0.0",
  roleDefinition: Object.freeze({
    payloadFields: Object.freeze(["id", "displayName", "description", "isBuiltIn", "rolePermissions"]),
    rolePermissionFields: Object.freeze(["allowedResourceActions", "excludedResourceActions"])
  }),
  roleAssignment: Object.freeze({
    payloadFields: Object.freeze(["id", "displayName", "description", "roleDefinitionId", "principalIds", "appScopeIds"])
  })
});

const RISK_RANK = Object.freeze({ none: 0, low: 1, medium: 2, high: 3, critical: 4 });
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_FINGERPRINT_PATTERN = /^sha256:[a-f0-9]{64}$/;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const bodyOf = entity => asRecord(entity?.payload) || asRecord(entity?.raw) || asRecord(entity) || {};
const encodeId = value => encodeURIComponent(String(value));
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const timestamp = value => typeof value === "string" ? Date.parse(value) : Number.NaN;

function clockTimestamp(value) {
  if (value instanceof Date) return value.getTime();
  if (typeof value === "number") return value;
  if (typeof value === "string") return Date.parse(value);
  return Number.NaN;
}

function normalizedId(value) {
  const id = typeof value === "string" || typeof value === "number" ? String(value).trim() : "";
  return UUID_PATTERN.test(id) ? id.toLowerCase() : id;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

function canonicalSet(values) {
  if (!Array.isArray(values)) return [];
  return [...values]
    .map(value => typeof value === "string" ? value.trim() : value)
    .sort((left, right) => compareText(JSON.stringify(canonical(left)), JSON.stringify(canonical(right))));
}

function rolePayload(entity) {
  const body = bodyOf(entity);
  const rolePermissions = Array.isArray(body.rolePermissions)
    ? body.rolePermissions.map(permission => {
      const item = asRecord(permission) || {};
      return {
        allowedResourceActions: canonicalSet(item.allowedResourceActions),
        excludedResourceActions: canonicalSet(item.excludedResourceActions)
      };
    }).sort((left, right) => compareText(JSON.stringify(canonical(left)), JSON.stringify(canonical(right))))
    : [];
  return canonical({
    displayName: body.displayName ?? null,
    description: body.description ?? null,
    rolePermissions
  });
}

function assignmentPayload(entity) {
  const body = bodyOf(entity);
  return canonical({
    displayName: body.displayName ?? null,
    description: body.description ?? null,
    roleDefinitionId: normalizedId(body.roleDefinitionId),
    principalIds: canonicalSet(body.principalIds).map(normalizedId),
    appScopeIds: canonicalSet(body.appScopeIds)
  });
}

// Two assignments with the same scopes are equal, however the scopes are written.
function sameAssignment(left, right) {
  const comparable = payload => ({ ...payload, appScopeIds: payload.appScopeIds.map(id => parseAppScope(id).key).sort(compareText) });
  return sameValue(comparable(left), comparable(right));
}

function appScopeResolver(snapshot) {
  return createAppScopeResolver([...indexEntities(snapshot, "defenderCustomAppScopes")]
    .map(([id, entity]) => ({ ...bodyOf(entity), id: bodyOf(entity).id ?? id })));
}

function unknownWriteContractFields(entity, resourceType, side) {
  if (!entity) return [];
  const body = bodyOf(entity);
  const fields = [];
  const contract = resourceType === "role-definition"
    ? DEFENDER_RBAC_RESTORE_WRITE_CONTRACT.roleDefinition
    : DEFENDER_RBAC_RESTORE_WRITE_CONTRACT.roleAssignment;
  const allowedPayloadFields = new Set(contract.payloadFields);
  for (const field of Object.keys(body)) {
    if (!allowedPayloadFields.has(field)) fields.push(`${side}/payload/${field}`);
  }
  if (resourceType === "role-definition" && Array.isArray(body.rolePermissions)) {
    const allowedPermissionFields = new Set(contract.rolePermissionFields);
    body.rolePermissions.forEach((permission, index) => {
      if (!asRecord(permission)) return;
      for (const field of Object.keys(permission)) {
        if (!allowedPermissionFields.has(field)) fields.push(`${side}/payload/rolePermissions/${index}/${field}`);
      }
    });
  }
  return fields.sort(compareText);
}

function entityId(entity) {
  return normalizedId(bodyOf(entity).id || entity?.sourceId || entity?.id);
}

function indexEntities(snapshot, collection) {
  const entities = Array.isArray(snapshot?.data?.[collection]) ? snapshot.data[collection] : [];
  return new Map(entities
    .map(entity => [entityId(entity), entity])
    .filter(([id]) => Boolean(id))
    .sort(([left], [right]) => compareText(left, right)));
}

function explicitCustomState(entity) {
  if (!entity) return "absent";
  const value = bodyOf(entity).isBuiltIn;
  if (value === false) return "custom";
  if (value === true) return "built-in";
  return "unknown";
}

function sameValue(left, right) {
  return JSON.stringify(canonical(left)) === JSON.stringify(canonical(right));
}

function validationBoundToSnapshot(validation, snapshot) {
  return Boolean(asRecord(validation)
    && asRecord(validation.document)
    && validation.document.snapshotId === snapshot?.snapshotId
    && validation.document.contentHash === snapshot?.contentHash);
}

function authoritativeForRestore(validation) {
  const collections = new Set(Array.isArray(validation?.authoritativeCollections)
    ? validation.authoritativeCollections
    : []);
  return DEFENDER_RBAC_RESTORE_AUTHORITY_COLLECTIONS.every(collection => collections.has(collection));
}

function normalizedCapabilities(input) {
  const source = typeof input?.source === "string" && input.source.trim()
    ? input.source.trim()
    : "caller-declared";
  const resource = name => ({
    create: input?.[name]?.create === true,
    update: input?.[name]?.update === true,
    delete: input?.[name]?.delete === true
  });
  return {
    source,
    roleDefinitions: resource("roleDefinitions"),
    roleAssignments: resource("roleAssignments"),
    customAppScopes: resource("customAppScopes")
  };
}

function operationId(resourceType, resourceId) {
  return `${resourceType}:${encodeId(resourceId)}`;
}

function blockerId(code, operation = "plan", discriminator = "") {
  return `blocker:${encodeId(code)}:${encodeId(operation)}${discriminator ? `:${encodeId(discriminator)}` : ""}`;
}

function createBlocker(code, message, details = {}) {
  const operation = details.operationId || "plan";
  const discriminator = details.capability || details.appScopeId || details.principalId || details.resourceId || "";
  return canonical({
    id: blockerId(code, operation, discriminator),
    code,
    scope: details.operationId ? "operation" : "plan",
    message,
    ...details
  });
}

function riskFor(resourceType, action) {
  if (action === "noop") return { level: "none", reasonCodes: [] };
  if (resourceType === "role-definition" && ["delete", "recreate"].includes(action)) {
    return { level: "critical", reasonCodes: ["role-identity-or-permission-change", "dependent-access-may-be-interrupted"] };
  }
  if (action === "delete" || action === "recreate") {
    return { level: "high", reasonCodes: ["effective-access-may-be-interrupted"] };
  }
  return { level: "medium", reasonCodes: ["effective-access-will-expand-or-change"] };
}

function actionApproval(action) {
  return action === "noop"
    ? { required: false, mode: "not-required" }
    : { required: true, mode: "explicit-human" };
}

function baseOperation(resourceType, resourceId, action, before, desired, reasonCodes = []) {
  return {
    id: operationId(resourceType, resourceId),
    resourceType,
    resourceId,
    action,
    reasonCodes: [...new Set(reasonCodes)].sort(),
    before: before ?? null,
    desired: desired ?? null,
    risk: riskFor(resourceType, action),
    approval: actionApproval(action),
    managed: action !== "noop" || reasonCodes.includes("already-in-desired-state"),
    blocked: false,
    blockerIds: [],
    requiredCapabilities: [],
    produces: []
  };
}

function planRoleOperations(backupRoles, currentRoles, blockers) {
  const roleIds = [...new Set([...backupRoles.keys(), ...currentRoles.keys()])].sort(compareText);
  return roleIds.map(roleId => {
    const desiredEntity = backupRoles.get(roleId);
    const currentEntity = currentRoles.get(roleId);
    const desiredState = explicitCustomState(desiredEntity);
    const currentState = explicitCustomState(currentEntity);
    const before = currentEntity ? rolePayload(currentEntity) : null;
    const desired = desiredEntity ? rolePayload(desiredEntity) : null;
    const equal = Boolean(desiredEntity && currentEntity && sameValue(before, desired));

    if (desiredState === "built-in" || currentState === "built-in") {
      const operation = baseOperation("role-definition", roleId, "noop", before, desired, [
        equal ? "built-in-excluded" : "built-in-drift-not-restorable"
      ]);
      operation.managed = false;
      const item = createBlocker(
        "built-in-role-write-forbidden",
        `The built-in Defender role ${roleId} must not be classified or modified by the restore planner.`,
        {
          operationId: operation.id,
          resourceType: operation.resourceType,
          resourceId: roleId,
          backupClassification: desiredState,
          currentClassification: currentState
        }
      );
      blockers.push(item);
      operation.blocked = true;
      operation.blockerIds.push(item.id);
      return operation;
    }

    if (desiredState === "unknown" || currentState === "unknown") {
      const operation = baseOperation("role-definition", roleId, "noop", before, desired, [
        "custom-status-not-proven"
      ]);
      operation.managed = false;
      const item = createBlocker(
        "role-custom-status-unknown",
        `For the Defender role ${roleId}, isBuiltIn is not explicitly false; it is not treated as custom.`,
        { operationId: operation.id, resourceType: operation.resourceType, resourceId: roleId }
      );
      blockers.push(item);
      operation.blocked = true;
      operation.blockerIds.push(item.id);
      return operation;
    }

    let action;
    let reasons;
    if (!currentEntity) {
      action = "create";
      reasons = ["missing-from-current-tenant"];
    } else if (!desiredEntity) {
      action = "delete";
      reasons = ["not-present-in-trusted-backup"];
    } else if (equal) {
      action = "noop";
      reasons = ["already-in-desired-state"];
    } else {
      action = "recreate";
      reasons = ["role-definition-drift", "update-api-not-documented-for-defender"];
    }
    const operation = baseOperation("role-definition", roleId, action, before, desired, reasons);
    if (["create", "recreate"].includes(action)) {
      operation.produces.push({
        name: "roleDefinitionId",
        symbolicRef: `result:${operation.id}:roleDefinitionId`,
        note: "The role ID returned by Microsoft Graph; assignments bind to it only at execution time."
      });
    }
    return operation;
  });
}

function roleStateForAssignment(entity, roleIndex) {
  if (!entity) return "absent";
  const roleId = normalizedId(bodyOf(entity).roleDefinitionId);
  const role = roleIndex.get(roleId);
  return explicitCustomState(role);
}

function planAssignmentOperations({
  backupAssignments,
  currentAssignments,
  backupRoles,
  currentRoles,
  roleOperations,
  resolveBackupScope,
  resolveCurrentScope,
  currentPrincipals,
  blockers
}) {
  const roleOperationById = new Map(roleOperations.map(operation => [operation.resourceId, operation]));
  const assignmentIds = [...new Set([...backupAssignments.keys(), ...currentAssignments.keys()])].sort(compareText);

  return assignmentIds.map(assignmentId => {
    const desiredEntity = backupAssignments.get(assignmentId);
    const currentEntity = currentAssignments.get(assignmentId);
    const before = currentEntity ? assignmentPayload(currentEntity) : null;
    const desired = desiredEntity ? assignmentPayload(desiredEntity) : null;
    const desiredRoleState = roleStateForAssignment(desiredEntity, backupRoles);
    const currentRoleState = roleStateForAssignment(currentEntity, currentRoles);
    const equal = Boolean(desiredEntity && currentEntity && sameAssignment(before, desired));
    const desiredRoleId = normalizedId(desired?.roleDefinitionId);
    const roleOperation = roleOperationById.get(desiredRoleId);
    const dependencyRecreated = Boolean(equal && roleOperation && ["create", "recreate"].includes(roleOperation.action));

    const manageableDesired = ["absent", "custom"].includes(desiredRoleState);
    const manageableCurrent = ["absent", "custom"].includes(currentRoleState);
    if (!manageableDesired || !manageableCurrent) {
      const operation = baseOperation("role-assignment", assignmentId, "noop", before, desired, [
        "assignment-target-role-not-proven-custom"
      ]);
      operation.managed = false;
      const code = [desiredRoleState, currentRoleState].includes("built-in")
        ? "built-in-role-assignment-write-forbidden"
        : "assignment-role-custom-status-unknown";
      const item = createBlocker(
        code,
        `The Defender assignment ${assignmentId} does not refer exclusively to explicitly custom roles.`,
        {
          operationId: operation.id,
          resourceType: operation.resourceType,
          resourceId: assignmentId,
          backupRoleClassification: desiredRoleState,
          currentRoleClassification: currentRoleState
        }
      );
      blockers.push(item);
      operation.blocked = true;
      operation.blockerIds.push(item.id);
      return operation;
    }

    let action;
    let reasons;
    if (!currentEntity) {
      action = "create";
      reasons = ["missing-from-current-tenant"];
    } else if (!desiredEntity) {
      action = "delete";
      reasons = ["not-present-in-trusted-backup"];
    } else if (dependencyRecreated) {
      action = "recreate";
      reasons = ["role-definition-will-be-recreated", "update-api-not-documented-for-defender"];
    } else if (equal) {
      action = "noop";
      reasons = ["already-in-desired-state"];
    } else {
      action = "recreate";
      reasons = ["role-assignment-drift", "update-api-not-documented-for-defender"];
    }
    const operation = baseOperation("role-assignment", assignmentId, action, before, desired, reasons);

    if (desiredEntity) {
      const desiredRoleOperation = roleOperationById.get(desiredRoleId);
      operation.roleDefinitionIdBinding = desiredRoleOperation
        && ["create", "recreate"].includes(desiredRoleOperation.action)
        ? {
          kind: "planned-result",
          backupRoleDefinitionId: desiredRoleId,
          symbolicRef: `result:${desiredRoleOperation.id}:roleDefinitionId`
        }
        : { kind: "existing", roleDefinitionId: desiredRoleId };
    }

    if (desiredEntity) {
      for (const principalId of desired?.principalIds || []) {
        if (currentPrincipals.has(normalizedId(principalId))) continue;
        const item = createBlocker(
          "principal-missing-in-current-tenant",
          `The assignment target ${principalId} required for assignment ${assignmentId} does not exist in the current authoritative inventory.`,
          {
            operationId: operation.id,
            resourceType: operation.resourceType,
            resourceId: assignmentId,
            principalId
          }
        );
        blockers.push(item);
        operation.blockerIds.push(item.id);
      }

      for (const appScopeId of desired?.appScopeIds || []) {
        if (["all", "workload"].includes(parseAppScope(appScopeId).kind)) continue;
        const backupScope = resolveBackupScope(appScopeId).definition;
        const currentScope = resolveCurrentScope(appScopeId).definition;
        if (!backupScope) {
          const item = createBlocker(
            "custom-app-scope-backup-evidence-missing",
            `The non-standard scope ${appScopeId} is not documented as a custom app scope in the backup.`,
            {
              operationId: operation.id,
              resourceType: operation.resourceType,
              resourceId: assignmentId,
              appScopeId
            }
          );
          blockers.push(item);
          operation.blockerIds.push(item.id);
        }
        if (!currentScope) {
          const item = createBlocker(
            "custom-app-scope-create-unsupported",
            `The custom app scope ${appScopeId} required for ${assignmentId} is currently missing; Defender documents no create writeback for it.`,
            {
              operationId: operation.id,
              resourceType: operation.resourceType,
              resourceId: assignmentId,
              appScopeId,
              backupScopePresent: Boolean(backupScope)
            }
          );
          blockers.push(item);
          operation.blockerIds.push(item.id);
          continue;
        }
        if (!backupScope) continue;
        if (!sameValue(backupScope, currentScope)) {
          const item = createBlocker(
            "custom-app-scope-update-unsupported",
            `The custom app scope ${appScopeId} differs from the backup; Defender documents no update writeback for it.`,
            {
              operationId: operation.id,
              resourceType: operation.resourceType,
              resourceId: assignmentId,
              appScopeId
            }
          );
          blockers.push(item);
          operation.blockerIds.push(item.id);
        }
      }
    }
    operation.blocked = operation.blockerIds.length > 0;
    operation.blockerIds.sort(compareText);
    return operation;
  });
}

function applyWriteContractGates(operations, entityIndexes, blockers) {
  for (const operation of operations) {
    const indexes = operation.resourceType === "role-definition"
      ? entityIndexes.roles
      : entityIndexes.assignments;
    const unknownFields = [
      ...unknownWriteContractFields(indexes.backup.get(operation.resourceId), operation.resourceType, "backup"),
      ...unknownWriteContractFields(indexes.current.get(operation.resourceId), operation.resourceType, "current")
    ].sort(compareText);
    if (!unknownFields.length) continue;
    const item = createBlocker(
      "restore-write-contract-unknown-field",
      `${operation.resourceType} ${operation.resourceId} contains fields outside the explicit restore write contract.`,
      {
        operationId: operation.id,
        resourceType: operation.resourceType,
        resourceId: operation.resourceId,
        writeContractVersion: DEFENDER_RBAC_RESTORE_WRITE_CONTRACT.version,
        unknownFields
      }
    );
    blockers.push(item);
    operation.blockerIds.push(item.id);
    operation.blockerIds = [...new Set(operation.blockerIds)].sort(compareText);
    operation.blocked = true;
  }
}

function requiredCapabilities(operation) {
  const resource = operation.resourceType === "role-definition" ? "roleDefinitions" : "roleAssignments";
  if (operation.action === "create") return [{ resource, capability: "create" }];
  if (operation.action === "delete") return [{ resource, capability: "delete" }];
  if (operation.action === "recreate") return [
    { resource, capability: "delete" },
    { resource, capability: "create" }
  ];
  return [];
}

function applyCapabilityGates(operations, capabilities, blockers) {
  for (const operation of operations) {
    operation.requiredCapabilities = requiredCapabilities(operation)
      .map(item => `${item.resource}.${item.capability}`)
      .sort(compareText);
    for (const requirement of requiredCapabilities(operation)) {
      if (capabilities[requirement.resource]?.[requirement.capability] === true) continue;
      const capability = `${requirement.resource}.${requirement.capability}`;
      const item = createBlocker(
        "api-capability-missing",
        `The required Defender API capability ${capability} is not confirmed as available.`,
        {
          operationId: operation.id,
          resourceType: operation.resourceType,
          resourceId: operation.resourceId,
          capability
        }
      );
      blockers.push(item);
      operation.blockerIds.push(item.id);
    }
    operation.blockerIds = [...new Set(operation.blockerIds)].sort(compareText);
    operation.blocked = operation.blockerIds.length > 0;
  }
}

function makeStep(operation, action, phase) {
  return {
    id: `step:${operation.id}:${action}`,
    phase,
    action,
    operationId: operation.id,
    resourceType: operation.resourceType,
    resourceId: operation.resourceId,
    blocked: operation.blocked,
    blockerIds: [...operation.blockerIds],
    dependsOn: []
  };
}

function createExecutionOrder(operations) {
  const steps = [];
  for (const operation of operations) {
    if (operation.action === "noop") continue;
    if (operation.resourceType === "role-assignment") {
      if (["delete", "recreate"].includes(operation.action)) steps.push(makeStep(operation, "delete", 10));
      if (["create", "recreate"].includes(operation.action)) steps.push(makeStep(operation, "create", 40));
    } else {
      if (["delete", "recreate"].includes(operation.action)) steps.push(makeStep(operation, "delete", 20));
      if (["create", "recreate"].includes(operation.action)) steps.push(makeStep(operation, "create", 30));
    }
  }

  const byId = new Map(steps.map(step => [step.id, step]));
  const roleCreateById = new Map();
  const roleDeleteById = new Map();
  const assignmentDeleteByCurrentRoleId = new Map();
  const operationById = new Map(operations.map(operation => [operation.id, operation]));

  for (const step of steps) {
    const operation = operationById.get(step.operationId);
    if (step.resourceType === "role-definition" && step.action === "create") roleCreateById.set(step.resourceId, step);
    if (step.resourceType === "role-definition" && step.action === "delete") roleDeleteById.set(step.resourceId, step);
    if (step.resourceType === "role-assignment" && step.action === "delete") {
      const roleId = normalizedId(operation.before?.roleDefinitionId);
      if (!assignmentDeleteByCurrentRoleId.has(roleId)) assignmentDeleteByCurrentRoleId.set(roleId, []);
      assignmentDeleteByCurrentRoleId.get(roleId).push(step);
    }
  }

  for (const step of steps) {
    const operation = operationById.get(step.operationId);
    if (step.resourceType === "role-definition" && step.action === "delete") {
      step.dependsOn.push(...(assignmentDeleteByCurrentRoleId.get(step.resourceId) || []).map(item => item.id));
    }
    if (step.resourceType === "role-definition" && step.action === "create") {
      const ownDelete = byId.get(`step:${step.operationId}:delete`);
      if (ownDelete) step.dependsOn.push(ownDelete.id);
    }
    if (step.resourceType === "role-assignment" && step.action === "create") {
      const ownDelete = byId.get(`step:${step.operationId}:delete`);
      if (ownDelete) step.dependsOn.push(ownDelete.id);
      const desiredRoleId = normalizedId(operation.desired?.roleDefinitionId);
      const roleCreate = roleCreateById.get(desiredRoleId);
      if (roleCreate) step.dependsOn.push(roleCreate.id);
    }
    step.dependsOn = [...new Set(step.dependsOn)].sort(compareText);
  }

  return steps.sort((left, right) => left.phase - right.phase
    || compareText(left.resourceType, right.resourceType)
    || compareText(left.resourceId, right.resourceId)
    || compareText(left.action, right.action));
}

function summarize(operations, executionOrder) {
  const byAction = { create: 0, delete: 0, recreate: 0, noop: 0 };
  for (const operation of operations) byAction[operation.action] += 1;
  return {
    operationCount: operations.length,
    mutatingOperationCount: operations.filter(operation => operation.action !== "noop").length,
    blockedOperationCount: operations.filter(operation => operation.blocked).length,
    stepCount: executionOrder.length,
    byAction
  };
}

function highestRisk(operations) {
  return operations.reduce((result, operation) => RISK_RANK[operation.risk.level] > RISK_RANK[result]
    ? operation.risk.level
    : result, "none");
}

function resultHeader(backupSnapshot, currentSnapshot, backupVerification, currentIntegrity, capabilities) {
  return {
    apiVersion: DEFENDER_RBAC_RESTORE_PLANNER_API_VERSION,
    kind: "defender-rbac-restore-dry-run",
    mode: "read-only",
    dryRun: true,
    writeImplemented: false,
    planId: `restore-plan:${encodeId(backupSnapshot?.snapshotId || "unknown")}:${encodeId(currentSnapshot?.snapshotId || "unknown")}`,
    backup: {
      snapshotId: backupSnapshot?.snapshotId ?? null,
      contentHash: backupSnapshot?.contentHash ?? null,
      capturedAt: backupSnapshot?.capturedAt ?? null,
      tenantId: backupSnapshot?.tenant?.id ?? null,
      verification: {
        verified: backupVerification?.verified === true,
        valid: backupVerification?.valid === true,
        authentic: backupVerification?.authentic === true,
        trusted: backupVerification?.trusted === true,
        contentHashValid: backupVerification?.contentHashValid === true,
        snapshotValid: backupVerification?.snapshotValid === true,
        authoritative: backupVerification?.authoritative === true,
        method: backupVerification?.method ?? null,
        keyId: backupVerification?.keyId ?? null
      }
    },
    current: {
      snapshotId: currentSnapshot?.snapshotId ?? null,
      contentHash: currentSnapshot?.contentHash ?? null,
      capturedAt: currentSnapshot?.capturedAt ?? null,
      tenantId: currentSnapshot?.tenant?.id ?? null,
      integrity: {
        valid: currentIntegrity?.valid === true,
        actualHash: currentIntegrity?.actualHash ?? null,
        expectedHash: currentIntegrity?.expectedHash ?? null
      }
    },
    scope: {
      collections: [...DEFENDER_RBAC_RESTORE_COLLECTIONS],
      authorityDependencies: ["principals"],
      managedResources: ["custom-role-definition", "custom-role-assignment"],
      excludedWrites: ["built-in-role", "custom-app-scope"],
      writeContractVersion: DEFENDER_RBAC_RESTORE_WRITE_CONTRACT.version
    },
    capabilities
  };
}

/**
 * Creates a deterministic Defender Unified-RBAC restore dry-run. The function
 * is pure: it performs no HTTP calls, never mutates input, and contains no
 * write executor. Snapshot schema/semantic validation and signed-envelope
 * verification and current-snapshot hash recomputation remain separate
 * concerns and must be supplied as bound, successful attestations; a raw or
 * merely self-asserted backup or syntactic current hash fails closed. The
 * normalizer contract is independently pinned by expectedContractFingerprint.
 */
export function planDefenderRbacRestore(input = {}) {
  const {
    backupSnapshot,
    currentSnapshot,
    backupVerification,
    currentIntegrity,
    backupValidation,
    currentValidation,
    now,
    maxCurrentAgeMs,
    expectedContractFingerprint
  } = input;
  const capabilities = normalizedCapabilities(input.apiCapabilities || DOCUMENTED_DEFENDER_RBAC_API_CAPABILITIES);
  const result = resultHeader(backupSnapshot, currentSnapshot, backupVerification, currentIntegrity, capabilities);
  const gates = [];
  const blockers = [];
  const addGate = (id, passed, message, details = {}) => {
    gates.push(canonical({ id, passed, message, ...details }));
    if (!passed) blockers.push(createBlocker(id, message, details));
  };

  const verificationBound = backupVerification?.verified === true
    && backupVerification?.valid === true
    && backupVerification?.authentic === true
    && backupVerification?.trusted === true
    && backupVerification?.contentHashValid === true
    && backupVerification?.snapshotValid === true
    && backupVerification?.authoritative === true
    && typeof backupVerification?.method === "string"
    && Boolean(backupVerification.method.trim())
    && backupVerification?.snapshotId === backupSnapshot?.snapshotId
    && backupVerification?.contentHash === backupSnapshot?.contentHash;
  addGate(
    "backup-verification-not-bound",
    verificationBound,
    "The external backup verification must succeed and be bound to the snapshotId and contentHash of this backup."
  );

  const sameTenant = Boolean(normalizedId(backupSnapshot?.tenant?.id))
    && normalizedId(backupSnapshot?.tenant?.id) === normalizedId(currentSnapshot?.tenant?.id);
  addGate(
    "cross-tenant-restore-forbidden",
    sameTenant,
    "The backup and the current snapshot must unambiguously identify the same tenant.",
    {
      backupTenantId: backupSnapshot?.tenant?.id ?? null,
      currentTenantId: currentSnapshot?.tenant?.id ?? null
    }
  );

  const currentIntegrityBound = currentIntegrity?.valid === true
    && currentIntegrity?.snapshotId === currentSnapshot?.snapshotId
    && currentIntegrity?.contentHash === currentSnapshot?.contentHash
    && currentIntegrity?.actualHash === currentSnapshot?.contentHash
    && currentIntegrity?.expectedHash === currentSnapshot?.contentHash;
  addGate(
    "current-content-hash-invalid",
    currentIntegrityBound,
    "The current tenant snapshot requires a successful hash recomputation bound to the snapshot ID and contentHash."
  );

  const backupCapturedMs = timestamp(backupSnapshot?.capturedAt);
  const backupPublishedMs = timestamp(backupSnapshot?.publishedAt);
  const currentCapturedMs = timestamp(currentSnapshot?.capturedAt);
  const currentPublishedMs = timestamp(currentSnapshot?.publishedAt);
  const chronological = Number.isFinite(backupCapturedMs)
    && Number.isFinite(backupPublishedMs)
    && Number.isFinite(currentCapturedMs)
    && Number.isFinite(currentPublishedMs)
    && currentCapturedMs >= backupCapturedMs
    && currentPublishedMs >= backupPublishedMs;
  addGate(
    "current-snapshot-predates-backup",
    chronological,
    "The current snapshot must be at least as recent as the backup in both capture and publication time.",
    {
      backupCapturedAt: backupSnapshot?.capturedAt ?? null,
      backupPublishedAt: backupSnapshot?.publishedAt ?? null,
      currentCapturedAt: currentSnapshot?.capturedAt ?? null,
      currentPublishedAt: currentSnapshot?.publishedAt ?? null
    }
  );

  const agePolicyConfigured = maxCurrentAgeMs !== undefined && maxCurrentAgeMs !== null;
  const nowMs = agePolicyConfigured ? clockTimestamp(now) : Number.NaN;
  const normalizedNowMs = Number.isFinite(nowMs) ? new Date(nowMs).getTime() : Number.NaN;
  const agePolicyValid = !agePolicyConfigured
    || (Number.isSafeInteger(maxCurrentAgeMs) && maxCurrentAgeMs >= 0 && Number.isFinite(normalizedNowMs));
  if (agePolicyConfigured) {
    addGate(
      "current-age-policy-invalid",
      agePolicyValid,
      "maxCurrentAgeMs requires a non-negative safe integer and a valid, explicit now timestamp.",
      { maxCurrentAgeMs, now: Number.isFinite(normalizedNowMs) ? new Date(normalizedNowMs).toISOString() : null }
    );
  }
  const currentAgeMs = agePolicyValid && agePolicyConfigured && Number.isFinite(currentCapturedMs)
    ? normalizedNowMs - currentCapturedMs
    : null;
  if (agePolicyConfigured && agePolicyValid) {
    addGate(
      "current-snapshot-too-old",
      Number.isFinite(currentAgeMs) && currentAgeMs >= 0 && currentAgeMs <= maxCurrentAgeMs,
      "The current data state lies outside the permitted freshness window or in the future.",
      { currentAgeMs, maxCurrentAgeMs }
    );
  }
  result.temporalPolicy = {
    chronologicalRequired: true,
    maxCurrentAgeMs: agePolicyConfigured ? maxCurrentAgeMs : null,
    now: agePolicyConfigured && Number.isFinite(normalizedNowMs) ? new Date(normalizedNowMs).toISOString() : null,
    currentAgeMs
  };

  const backupNormalizerVersion = backupSnapshot?.producer?.normalizerVersion;
  const currentNormalizerVersion = currentSnapshot?.producer?.normalizerVersion;
  const normalizerCompatible = typeof backupNormalizerVersion === "string"
    && Boolean(backupNormalizerVersion.trim())
    && backupNormalizerVersion === currentNormalizerVersion;
  addGate(
    "producer-normalizer-incompatible",
    normalizerCompatible,
    "The backup and the current snapshot must use exactly the same producer.normalizerVersion.",
    { backupNormalizerVersion: backupNormalizerVersion ?? null, currentNormalizerVersion: currentNormalizerVersion ?? null }
  );

  const backupContractFingerprint = backupSnapshot?.producer?.contractFingerprint;
  const currentContractFingerprint = currentSnapshot?.producer?.contractFingerprint;
  const expectedContractFingerprintValid = typeof expectedContractFingerprint === "string"
    && SHA256_FINGERPRINT_PATTERN.test(expectedContractFingerprint);
  addGate(
    "expected-contract-fingerprint-invalid",
    expectedContractFingerprintValid,
    "A trusted expectedContractFingerprint in the format sha256:<64 lowercase hex> is mandatory.",
    { expectedContractFingerprint: expectedContractFingerprint ?? null }
  );
  const contractFingerprintBound = expectedContractFingerprintValid
    && backupContractFingerprint === expectedContractFingerprint
    && currentContractFingerprint === expectedContractFingerprint;
  addGate(
    "producer-contract-fingerprint-unbound",
    contractFingerprintBound,
    "The backup and the current snapshot must be bound exactly to the trusted expectedContractFingerprint.",
    {
      expectedContractFingerprint: expectedContractFingerprintValid ? expectedContractFingerprint : null,
      backupContractFingerprint: backupContractFingerprint ?? null,
      currentContractFingerprint: currentContractFingerprint ?? null
    }
  );
  result.contractBinding = {
    expectedContractFingerprint: expectedContractFingerprintValid ? expectedContractFingerprint : null,
    backupContractFingerprint: backupContractFingerprint ?? null,
    currentContractFingerprint: currentContractFingerprint ?? null,
    bound: contractFingerprintBound
  };

  const backupBound = validationBoundToSnapshot(backupValidation, backupSnapshot);
  addGate(
    "backup-validation-not-bound",
    backupBound,
    "The schema/semantic validation of the backup is missing or not bound to the snapshot ID and hash."
  );
  const currentBound = validationBoundToSnapshot(currentValidation, currentSnapshot);
  addGate(
    "current-validation-not-bound",
    currentBound,
    "The schema/semantic validation of the current snapshot is missing or not bound to the snapshot ID and hash."
  );

  const backupAuthoritative = backupBound
    && backupValidation.valid === true
    && backupValidation.migrated !== true
    && backupValidation.authoritative === true
    && authoritativeForRestore(backupValidation);
  addGate(
    "backup-authority-insufficient",
    backupAuthoritative,
    "The backup must be unmodified, complete, and authoritative for all Defender RBAC restore collections.",
    { authoritativeCollections: backupValidation?.authoritativeCollections || [] }
  );
  const currentAuthoritative = currentBound
    && currentValidation.valid === true
    && currentValidation.migrated !== true
    && currentValidation.authoritative === true
    && authoritativeForRestore(currentValidation);
  addGate(
    "current-authority-insufficient",
    currentAuthoritative,
    "The current tenant snapshot must be complete and authoritative for all Defender RBAC restore collections.",
    { authoritativeCollections: currentValidation?.authoritativeCollections || [] }
  );

  result.gates = gates.sort((left, right) => compareText(left.id, right.id));
  if (result.gates.some(gate => !gate.passed)) {
    result.valid = false;
    result.restorable = false;
    result.risk = { level: "none", reasonCodes: ["restore-gate-failed"] };
    result.approval = { status: "blocked", required: false, mode: "unavailable" };
    result.summary = summarize([], []);
    result.blockers = blockers.sort((left, right) => compareText(left.id, right.id));
    result.operations = [];
    result.executionOrder = [];
    return result;
  }

  const backupRoles = indexEntities(backupSnapshot, "defenderRoleDefinitions");
  const currentRoles = indexEntities(currentSnapshot, "defenderRoleDefinitions");
  const backupAssignments = indexEntities(backupSnapshot, "defenderRoleAssignments");
  const currentAssignments = indexEntities(currentSnapshot, "defenderRoleAssignments");
  const currentPrincipals = indexEntities(currentSnapshot, "principals");

  const roleOperations = planRoleOperations(backupRoles, currentRoles, blockers);
  const assignmentOperations = planAssignmentOperations({
    backupAssignments,
    currentAssignments,
    backupRoles,
    currentRoles,
    roleOperations,
    resolveBackupScope: appScopeResolver(backupSnapshot),
    resolveCurrentScope: appScopeResolver(currentSnapshot),
    currentPrincipals,
    blockers
  });
  const operations = [...roleOperations, ...assignmentOperations]
    .sort((left, right) => compareText(left.resourceType, right.resourceType)
      || compareText(left.resourceId, right.resourceId));
  applyWriteContractGates(operations, {
    roles: { backup: backupRoles, current: currentRoles },
    assignments: { backup: backupAssignments, current: currentAssignments }
  }, blockers);
  applyCapabilityGates(operations, capabilities, blockers);
  const executionOrder = createExecutionOrder(operations);
  const uniqueBlockers = [...new Map(blockers.map(blocker => [blocker.id, blocker])).values()]
    .sort((left, right) => compareText(left.id, right.id));
  const mutatingOperations = operations.filter(operation => operation.action !== "noop");
  const restorable = uniqueBlockers.length === 0;

  result.valid = true;
  result.restorable = restorable;
  result.risk = {
    level: highestRisk(operations),
    reasonCodes: [...new Set(operations.flatMap(operation => operation.risk.reasonCodes))].sort(compareText)
  };
  result.approval = uniqueBlockers.length
    ? { status: "blocked", required: false, mode: "unavailable" }
    : mutatingOperations.length
      ? { status: "required", required: true, mode: "explicit-human" }
      : { status: "not-required", required: false, mode: "not-required" };
  result.summary = summarize(operations, executionOrder);
  result.blockers = uniqueBlockers;
  result.operations = operations;
  result.executionOrder = executionOrder;
  return result;
}
