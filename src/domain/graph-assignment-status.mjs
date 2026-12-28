import { ACTIVE_ACCESS_STATUSES, effectForPath, prepareAccessModel, wayActivation } from "./effective-access-explorer.mjs";

const WITHOUT_SCOPES = Object.freeze(Object.fromEntries(["principalIds", "deviceScopes", "deviceScopeRefs", "identityScopes", "cloudScopes", "dataCollections", "scopeRefs", "rawAppScopeIds", "appScopeIds"].map(field => [field, []])));

/**
 * Whether an assignment is active on one path of the relationship graph, by the
 * same rules as Effective access. The path leads through one data source, so
 * the assignment is evaluated for this data source only. How certain a scope
 * is does not matter here: it is a separate statement.
 *
 * Returns { active, status: "active" | "inactive" | "undetermined", reason }.
 */
export function graphAssignmentStatus(project, role, assignment, { asOf, dataSource = null }) {
  const entra = role.source === "entra";
  // Permissions, targets, and scopes do not influence the status; leaving them
  // out keeps a graph with many assignments fast.
  const evaluated = { ...role, permissions: {}, unknownResourceActions: [], assignments: [{ ...assignment, ...WITHOUT_SCOPES, ...(!entra && dataSource ? { dataSources: [dataSource] } : {}) }] };
  const { assignments: [item], evidence } = prepareAccessModel({
    ...project,
    principals: [],
    deviceGroups: [],
    roles: entra ? [] : [evaluated],
    importedEntraRoles: entra ? [evaluated] : []
  }, { asOf }, () => {});
  if (!item) return { active: false, status: "undetermined", reason: "not-evaluable" };
  const effect = effectForPath(item.activity, evidence, { provenanceKnown: true }, wayActivation(item.source, item.activation));
  if (ACTIVE_ACCESS_STATUSES.has(effect)) return { active: true, status: "active", reason: item.activity.reason };
  const reason = item.activity.status === "active" ? "data-source-inactive" : item.activity.reason;
  return { active: false, status: effect === "inactive" ? "inactive" : "undetermined", reason };
}
