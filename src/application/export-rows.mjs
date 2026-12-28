import { includedRolePermissions } from "../domain/defender-access-rules.mjs";
import { assessAssignmentActivity, distinctScopes, otherDirectoryObject, prepareAccessModel } from "../domain/effective-access-explorer.mjs";
import { findingDecisionState } from "../domain/finding-review.mjs";
import { collectionSourceStatus } from "../domain/tenant-snapshot-project-mapping.mjs";
import { CSV_NOTE_PREFIX } from "./csv-import.mjs";

// Rows of the CSV, XLSX, Markdown, HTML and print outputs. The functions read
// the project and the catalogs from their context and know neither the browser
// nor the file formats, so every statement of an output can be tested alone.
//
// Column names are a contract: the CSV import and scripts of users read them.
// Existing columns keep their name and their place, new ones go to the end.

export const NO_SCOPE_LIMIT = "No scope limit in this data state";
export const NOT_OBSERVED = "Not currently observed";
const PERIOD_NOT_KNOWN = "Not known, see scope evidence";
const SCOPES_NOT_KNOWN = "Scopes not known, see scope evidence";

const SCOPE_LABELS = Object.freeze({ device: "Device scopes", identity: "Identity scopes", cloud: "Cloud scopes", "data-collection": "Data collections" });
const UNKNOWN_SCOPES = "Unknown scopes";
const SCOPE_ORDER = Object.freeze([...Object.values(SCOPE_LABELS), UNKNOWN_SCOPES]);
const ENTRA_KINDS = Object.freeze({ direct: "Direct", "pim-active": "PIM active", "pim-eligible": "PIM eligible" });
const ENDED_OR_FUTURE = Object.freeze({ expired: "ended", "not-yet-valid": "not yet valid" });
const LISTED_NAMES = 12;
const NO_ASSIGNMENT = Object.freeze({ name: "", principalIds: [], dataSources: [], includeFutureSources: false });

/** Keeps a spreadsheet from running a name as a formula. */
export function safeSpreadsheet(value) {
  const text = String(value ?? "");
  return /^[\u0000-\u0020]*[=+\-@]/.test(text) ? `'${text}` : text;
}

export function csvCell(value) {
  return `"${safeSpreadsheet(value).replace(/"/g, '""')}"`;
}

export function rowsToCsv(rows) {
  if (!rows.length) return "";
  const headers = Object.keys(rows[0]);
  return `${headers.map(csvCell).join(",")}\r\n${rows.map(row => headers.map(header => csvCell(row[header])).join(",")).join("\r\n")}`;
}

// An entry of a CSV list. The import splits at ";", "|" and line breaks, so an
// entry that contains one of them, or that looks quoted itself, stands in
// quotation marks. A spreadsheet reads a cell that starts with one as text.
const csvEntry = value => /[;|\r\n]|^"/u.test(value) ? `"${String(value).replace(/"/g, '""')}"` : value;

const yesNo = value => value ? "Yes" : "No";
const includesManage = level => level === "manage" || level === "read-manage";
const absent = item => item?.sourcePresence?.status === "absent-non-authoritative";
const objectRows = rows => [Object.keys(rows[0] || {}), ...rows.map(row => Object.values(row))];
const nameKey = value => String(value).trim().toLocaleLowerCase("en");

/** The head of a report. A local model has no capture, a tenant state without a capture time says so. */
export function dataStateFacts({ source, capturedAt, captured, status, notices }) {
  return [
    source ? `Source: ${source}` : "",
    capturedAt ? `Captured: ${captured}` : captured,
    status ? `Status: ${status}` : "",
    notices.length ? `Source notices: ${notices.length}` : ""
  ].filter(Boolean);
}

/**
 * context:
 * - state: the project
 * - permissions, dataSources: the catalogs as shown, with local names
 * - originalPermission(id), originalDataSource(id): the Microsoft entries
 * - permissionLabel(permission): the name of a permission in reports
 * - roleRows: Unified RBAC and Entra roles as in the role matrix
 * - entraRoles: the Entra roles of catalog and data state
 * - permissionLevel(role, permissionId), entraDataSources(role), entraConflicts
 * - findings: the merged worklist; reviewOf(findingId): its review record
 * - dataState: source, capture, status, warning and notices of the data
 * - labels: names of technical values, see exportRows() in the application template
 * - now: evaluation time in milliseconds
 */
export function createExportRows(context) {
  const { state, permissions, dataSources, labels, dataState, now = Date.now() } = context;
  const principals = new Map((state.principals || []).map(item => [item.id, item]));
  const sources = new Map(dataSources.map(item => [item.id, item]));
  const sourceName = id => sources.get(id)?.name || id;
  const sourceShort = id => sources.get(id)?.short || id;
  const permissionLabel = context.permissionLabel || (permission => permission.label);
  const unifiedAssignments = state.roles.flatMap(role => role.assignments.map(assignment => ({ role, assignment })));

  const nameCounts = new Map();
  for (const { displayName, id } of principals.values()) {
    const key = nameKey(displayName || id);
    nameCounts.set(key, (nameCounts.get(key) || 0) + 1);
  }

  // Who an assignment target is. Two people can have the same name, so the UPN
  // or the object ID tells them apart.
  function target(id) {
    const principal = principals.get(id);
    if (!principal) return { name: id, type: "Unknown object", upn: "", objectId: id, ambiguous: true, observation: "" };
    const name = principal.displayName || id;
    return {
      name,
      type: principal.unresolved === true ? "Missing object" : otherDirectoryObject(principal)?.label || { user: "User", group: "Group" }[principal.type] || "Unknown type",
      upn: principal.upn || principal.userPrincipalName || "",
      objectId: principal.externalId || principal.id,
      ambiguous: nameCounts.get(nameKey(name)) > 1,
      observation: absent(principal) ? NOT_OBSERVED : ""
    };
  }
  const targetReference = item => item.upn || item.objectId;
  const targetText = item => {
    const reference = item.upn || (item.ambiguous || ["Missing object", "Unknown type"].includes(item.type) ? item.objectId : "");
    const details = [item.type.toLocaleLowerCase("en"), item.name.includes(reference) ? "" : reference, item.observation.toLocaleLowerCase("en")].filter(Boolean);
    return `${item.name} (${details.join(", ")})`;
  };
  const targetName = item => item.ambiguous && item.name !== targetReference(item) ? `${item.name} (${item.type}, ${targetReference(item)})` : item.name;

  // An object that the latest data state no longer contains is kept, but it is not current.
  function observation(role, assignment) {
    const targets = (assignment?.principalIds || []).map(target).filter(item => item.observation).map(targetName);
    const names = `${targets.slice(0, LISTED_NAMES).join(", ")}${targets.length > LISTED_NAMES ? `, +${targets.length - LISTED_NAMES} more` : ""}`;
    return [
      absent(role) ? `Role: ${NOT_OBSERVED.toLocaleLowerCase("en")}` : "",
      targets.length ? `Assignment targets ${NOT_OBSERVED.toLocaleLowerCase("en")}: ${names}` : ""
    ].filter(Boolean).join("; ");
  }

  // Limits that the CSV import could not read. Until the review of the assignment
  // they are unknown, which is not the same as "no limit".
  function unreadLimits(assignment) {
    const notes = assignment.reviewRequired ? (assignment.scopeNotes || []).filter(note => String(note).startsWith(CSV_NOTE_PREFIX)).map(note => String(note).slice(String(note).indexOf(": ") + 2)) : [];
    const missing = notes.filter(note => note.startsWith("missing columns ")).flatMap(note => [...note.matchAll(/“([^”]*)”/gu)].map(match => match[1]));
    const isFrom = name => /^(?:valid from|gültig ab|gultig ab)\b/iu.test(name), isTo = name => /^(?:valid (?:to|until)|gültig bis|gultig bis)\b/iu.test(name);
    return { from: [...notes, ...missing].some(isFrom), to: [...notes, ...missing].some(isTo), scopes: missing.some(name => !isFrom(name) && !isTo(name)) };
  }
  const noScope = assignment => unreadLimits(assignment).scopes ? SCOPES_NOT_KNOWN : NO_SCOPE_LIMIT;

  // Scopes follow the evaluation of Effective access, so an output names the same ones.
  const scopesOf = new Map();
  function evaluateScopes(roles) {
    const model = prepareAccessModel({ ...state, principals: [], roles, importedEntraRoles: [] }, {}, () => {});
    for (const item of model.assignments) scopesOf.set(item.source.entity, distinctScopes(item.scopes, model.deviceGroups));
  }
  function assignmentScopes(role, assignment) {
    if (!scopesOf.size) evaluateScopes(state.roles);
    // An ID that occurs twice is ambiguous for the whole project, but not here.
    if (!scopesOf.has(assignment)) evaluateScopes([{ ...role, assignments: [assignment] }]);
    const unresolved = new Set((assignment.unresolvedScopeRefs || []).map(item => String(item?.id ?? item)));
    const groups = new Map();
    for (const scope of scopesOf.get(assignment) || []) {
      if (["data-source", "future-data-source", "tenant"].includes(scope.kind)) continue;
      const name = scope.name || scope.id, label = unresolved.has(name) ? UNKNOWN_SCOPES : SCOPE_LABELS[scope.kind] || UNKNOWN_SCOPES;
      groups.set(label, (groups.get(label) || new Set()).add(name));
    }
    return SCOPE_ORDER.filter(label => groups.has(label)).map(label => ({ label, names: [...groups.get(label)].sort((left, right) => left.localeCompare(right, "en")) }));
  }
  function scopeLines(role, assignment) {
    const lines = assignmentScopes(role, assignment).map(({ label, names }) => `${label}: ${names.join(", ")}`);
    const notes = assignment.scopeNotes || [];
    return [...(lines.length ? lines : [noScope(assignment)]), ...(notes.length ? [`Scope evidence: ${notes.join(", ")}`] : [])];
  }

  // Whether an assignment is in force follows the rule of Effective access.
  const asOf = new Date(now).toISOString();
  const periodState = assignment => ENDED_OR_FUTURE[assessAssignmentActivity(assignment, asOf).activity.reason] || "";
  function validity(assignment) {
    const from = assignment.validFrom || assignment.startDateTime, to = assignment.validTo || assignment.endDateTime, state = periodState({ ...assignment, kind: undefined, assignmentType: undefined });
    const unread = unreadLimits(assignment);
    if (!from && !to) return unread.from || unread.to ? PERIOD_NOT_KNOWN : "Not time-limited";
    return `${from || (unread.from ? PERIOD_NOT_KNOWN : "Open start")} – ${to || (unread.to ? PERIOD_NOT_KNOWN.replace("Not", "not") : "open end")}${state ? ` (${state})` : ""}`;
  }

  // --- Permissions
  const granted = role => permissions.filter(item => role.permissions?.[item.id] && role.permissions[item.id] !== "none");
  // Permissions that a role only has because a granted one includes them. They
  // are always marked and never counted or exported as granted.
  const catalog = new Map(permissions.map(item => [item.id, item]));
  function inclusions(role) {
    const ownIds = new Set(granted(role).map(item => item.id));
    return new Map(includedRolePermissions(role).filter(item => catalog.has(item.id) && !ownIds.has(item.id)).map(({ id, level, dataSources: only, impliedBy }) => {
      const by = catalog.get(impliedBy.permissionId), name = by ? permissionLabel(by) : impliedBy.permissionId;
      return [id, { level, by: name, only: only ? `, only in ${only.map(sourceName).join(", ")}` : "" }];
    }));
  }
  // An own name behind which another permission stands. The import knows the names only without this note.
  function namedWithOrigin(item) {
    const original = context.originalPermission(item.id);
    return original && original.label !== item.label ? `${item.label} (Microsoft name: ${original.label})` : item.label;
  }

  // --- CSV and XLSX
  function roles({ csv = false } = {}) {
    const list = values => (values || []).map(value => csv ? csvEntry(value) : value).join("; ");
    const activation = dataSources.map(source => `${source.short}: ${labels.activation(state.workloads[source.id]?.status || "unknown")}, in model ${state.workloads[source.id]?.active ? "active" : "inactive"}`).join("; ");
    return state.roles.flatMap(role => {
      const permissionText = granted(role).map(item => `${item.group} \\ ${item.subgroup} \\ ${csv ? item.label : namedWithOrigin(item)} (${role.permissions[item.id]})`).join("\n");
      const permissionIds = granted(role).map(item => `${item.id} (${role.permissions[item.id]})`).join("\n");
      return (role.assignments.length ? role.assignments : [NO_ASSIGNMENT]).map(assignment => ({
        "Role name": role.name,
        "Role description": role.description,
        "Role type": role.kind,
        "Role permissions": permissionText,
        "Assignment name": assignment.name,
        "Assigned data sources": assignment.dataSources.map(sourceName).join("; "),
        // The import finds assignment targets by these names; "Principal IDs" tells equal names apart.
        "Assigned users or user groups": list(assignment.principalIds.map(id => target(id).name)),
        "Include future data sources": yesNo(assignment.includeFutureSources),
        "Assignment type": labels.assignmentType(assignment.assignmentType || "local"),
        "Valid from": assignment.validFrom || "",
        "Valid until": assignment.validTo || "",
        "Device scopes": list(assignment.deviceScopes),
        "Scope evidence": list(assignment.scopeNotes),
        "Review required": yesNo(assignment.reviewRequired),
        "Unmapped resource actions": (role.unknownResourceActions || []).join("; "),
        "Data source activation state": activation,
        "Identity scopes": list(assignment.identityScopes),
        "Cloud scopes": list(assignment.cloudScopes),
        "Data collections": list(assignment.dataCollections),
        Observation: observation(role, assignment),
        ...(csv ? { "Principal IDs": list(assignment.principalIds.map(id => target(id).objectId)) } : {}),
        "Permission IDs": permissionIds
      }));
    });
  }

  const roleCsv = () => roles({ csv: true });

  const deviceScopes = () => labels.sortDeviceGroups(state.deviceGroups).map(group => ({
    Rank: labels.deviceRank(group),
    Name: group.name,
    Description: group.description,
    "Remediation level": group.remediation || labels.notInDataState,
    "Assignment rules": labels.deviceFieldUnknown(group, "rules") ? labels.notInDataState : labels.deviceRules(group.rules) || group.rulesText || "",
    "Allowed Entra groups": labels.deviceAccess(group, "; "),
    "Device count": group.deviceCount,
    "Default group": yesNo(labels.deviceIsDefault(group)),
    Observation: absent(group) ? NOT_OBSERVED : ""
  }));

  const matrix = () => [
    ["Role", "Source", ...permissions.map(item => `${permissionLabel(item)} [${item.levels.join("/")}]`)],
    ...context.roleRows.map(role => {
      const included = inclusions(role);
      return [role.name, role.source, ...permissions.map(item => {
        const level = context.permissionLevel(role, item.id) || "", inclusion = level && level !== "none" ? null : included.get(item.id);
        return inclusion ? `${inclusion.level} (included in ${inclusion.by}${inclusion.only})` : level;
      })];
    })
  ];

  const assignments = () => [
    ["Role", "Assignment", "Assignment targets", "Data sources", "Future data sources", "Assignment type", "Valid from", "Valid until", "Scope evidence", "Review required", "Structured scopes", "Scopes", "Observation"],
    ...unifiedAssignments.map(({ role, assignment }) => [
      role.name,
      assignment.name,
      assignment.principalIds.map(id => targetName(target(id))).join("; "),
      assignment.dataSources.map(sourceName).join("; "),
      yesNo(assignment.includeFutureSources),
      labels.assignmentType(assignment.assignmentType || "local"),
      assignment.validFrom || "",
      assignment.validTo || "",
      (assignment.scopeNotes || []).join("; "),
      yesNo(assignment.reviewRequired),
      [...(assignment.deviceScopes || []), ...(assignment.dataCollections || []), ...(assignment.identityScopes || []), ...(assignment.cloudScopes || [])].join("; "),
      assignmentScopes(role, assignment).map(({ label, names }) => `${label}: ${names.join(", ")}`).join("\n") || noScope(assignment),
      observation(role, assignment)
    ])
  ];

  // One row for each target: complete for every size of assignment and easy to filter.
  const assignmentTargets = () => [
    ["Role", "Assignment", "Assignment target", "Type", "UPN", "ID", "Observation"],
    ...unifiedAssignments.flatMap(({ role, assignment }) => assignment.principalIds.map(target).map(item => [role.name, assignment.name, item.name, item.type, item.upn, item.objectId, item.observation]))
  ];

  const entraKind = assignment => assignment.kind || assignment.assignmentType || "direct";
  const inDataState = role => role.imported || state.importedEntraRoles.includes(role);
  function entraScope(assignment) {
    // Imports write "/" for a missing directory scope; an application scope is then the only limit.
    const directory = assignment.directoryScopeId || (assignment.appScopeId ? "" : "/");
    return [
      directory && !(directory === "/" && assignment.appScopeId) ? directory === "/" ? "Entire tenant" : directory : "",
      assignment.appScopeId ? `Application scope: ${assignment.appScopeId}` : ""
    ].filter(Boolean).join(", ");
  }
  const entraHolders = () => context.entraRoles.flatMap(role => (role.assignments || []).flatMap(assignment => {
    const holders = (assignment.principalIds || []).map(target), kind = entraKind(assignment);
    const from = assignment.validFrom || assignment.startDateTime || "", to = assignment.validTo || assignment.endDateTime || "";
    return (holders.length ? holders : [{ name: "No assignment target", type: "", upn: "", objectId: "", observation: "" }]).map(holder => ({
      role: role.displayName, templateId: role.templateId || "", holder: holder.name, type: holder.type, reference: targetReference(holder),
      kind: ENTRA_KINDS[kind] || kind, scope: entraScope(assignment), from, to, validity: validity(assignment), status: entraStatus(assignment),
      observation: [absent(role) ? `Role: ${NOT_OBSERVED.toLocaleLowerCase("en")}` : "", holder.observation].filter(Boolean).join("; ")
    }));
  }));
  // An eligible, ended, or future assignment gives no access at the time of the export.
  const entraStatus = assignment => {
    const { status, reason } = assessAssignmentActivity(assignment, asOf).activity;
    return status === "active" ? "Active" : { "eligible-not-active": "Eligible", expired: "Ended", "not-yet-valid": "Not yet valid" }[reason] || "Undetermined";
  };
  const entraCounts = role => {
    const count = status => (role.assignments || []).filter(assignment => entraStatus(assignment) === status).length;
    return { active: count("Active"), eligible: count("Eligible"), ended: count("Ended"), future: count("Not yet valid") };
  };

  const entraRoles = () => [
    ["Display name", "Template ID", "Category", "Mapped data sources", "Mapped features", "Effect", "Conflict", "Active assignments", "Eligible assignments", "Observation"],
    ...context.entraRoles.map(role => {
      const row = { id: role.id, source: "entra", templateId: role.templateId, permissions: role.permissions || {} };
      const counts = inDataState(role) ? entraCounts(role) : { active: "", eligible: "" };
      return [
        role.displayName, role.templateId || "", labels.entraCategory(role.category),
        context.entraDataSources(row).map(sourceName).join("; "),
        permissions.map(item => [item, context.permissionLevel(row, item.id)]).filter(([, level]) => level !== "none").map(([item, level]) => `${item.label}:${labels.level(level)}`).join("; "),
        role.effect || "", context.entraConflicts?.[role.id] || "", counts.active, counts.eligible, absent(role) ? NOT_OBSERVED : ""
      ];
    })
  ];

  const entraAssignments = () => [
    ["Entra role", "Template ID", "Holder", "Holder type", "UPN or ID", "Kind", "Directory scope", "Valid from", "Valid until", "Status at export", "Observation"],
    ...entraHolders().map(row => [row.role, row.templateId, row.holder, row.type, row.reference, row.kind, row.scope, row.from, row.to, row.status, row.observation])
  ];

  const permissionCatalog = () => [
    ["ID", "Group", "Subgroup", "Local permission", "Microsoft permission", "Levels", "Local description", "Microsoft description", "Data sources", "Preview"],
    ...permissions.map(item => {
      const original = context.originalPermission(item.id);
      return [item.id, item.group, item.subgroup, item.label, original.label, item.levels.join("/"), item.description, original.description, item.sources.join("; "), yesNo(item.preview)];
    })
  ];

  const activation = () => [
    ["Data source", "Microsoft source", "Active", "Status", "Scope type", "Local note"],
    ...dataSources.map(source => [source.name, context.originalDataSource(source.id).name, yesNo(state.workloads[source.id]?.active), labels.activation(state.workloads[source.id]?.status || source.activation), labels.scopeType(source.scopeType), source.note])
  ];

  const dataStateRows = () => [
    ["Property", "Value"],
    ["Tenant", dataState.tenantName],
    ["Model type", dataState.modelType],
    ...(dataState.source ? [["Source", dataState.source]] : []),
    ...(dataState.captured ? [["Captured", dataState.captured]] : []),
    ...(dataState.capturedAt ? [["Captured (UTC)", dataState.capturedAt]] : []),
    ...(dataState.status ? [["Status", dataState.status]] : []),
    ...(dataState.warning ? [["Warning", `${dataState.warning.title}. ${dataState.warning.copy}`]] : []),
    ["Source notices", dataState.notices.length],
    ...dataState.notices.map((notice, index) => [`Source notice ${index + 1}`, notice]),
    ...(dataState.ownNames || []).map((name, index) => [`Own name ${index + 1}`, name]),
    ["Exported (UTC)", new Date(now).toISOString()],
    ["Application release", dataState.release],
    ["Permission catalog", dataState.catalogDate],
    ["Schema version", state.schemaVersion]
  ];

  const workbook = () => [
    ["Matrix", matrix()],
    ["Roles", objectRows(roles())],
    ["Assignments", assignments()],
    ["Device scopes", objectRows(deviceScopes())],
    ["Entra roles", entraRoles()],
    ["Permission catalog", permissionCatalog()],
    ["Activation", activation()],
    ["Assignment targets", assignmentTargets()],
    ["Entra assignments", entraAssignments()],
    ["Data state", dataStateRows()]
  ];

  // --- Markdown, HTML and print report
  function rolePermissions(role) {
    const included = inclusions(role), ownIds = new Set(granted(role).map(item => item.id));
    return permissions.filter(item => ownIds.has(item.id) || included.has(item.id)).map(item => {
      const inclusion = included.get(item.id), level = inclusion?.level || role.permissions[item.id];
      return { id: item.id, group: item.group, subgroup: item.subgroup, label: permissionLabel(item), level, levelLabel: labels.level(level), included: inclusion ? `included in “${inclusion.by}”${inclusion.only}` : "" };
    });
  }

  // Findings come from the same merged worklist as in the application, and one
  // rule decides which of them are open.
  const decisionDate = (review, lapsed) => {
    const endsAt = review?.exception?.expiresAt, dueAt = review?.reReview?.dueAt;
    if (endsAt && lapsed !== "review-overdue") return { date: endsAt, dateLabel: lapsed ? "ended" : "ends" };
    return { date: dueAt || "", dateLabel: lapsed ? "review was due" : "next review" };
  };
  const reportFindings = () => context.findings.map(finding => {
    const review = context.reviewOf(finding.id), decision = findingDecisionState(review, now);
    return {
      id: finding.id,
      severity: finding.severity || "info",
      severityLabel: labels.findingSeverity(finding.severity),
      title: finding.title || finding.id,
      subject: finding.subject?.label || finding.subject?.id || "Current project",
      message: finding.message || finding.copy || "",
      recommendation: finding.recommendation || "",
      status: review?.status || "open",
      statusLabel: labels.findingReview(review),
      decided: decision.decided,
      lapsed: decision.lapsed,
      origin: labels.findingOrigin(finding),
      decision: review?.decision || "",
      owner: review?.owner?.displayName || review?.owner?.id || "",
      ...decisionDate(review, decision.lapsed)
    };
  });

  const reportRoles = () => state.roles.map(role => {
    const own = granted(role);
    return {
      name: role.name, kind: labels.roleKind(role), granted: own.length, manage: own.filter(item => includesManage(role.permissions[item.id])).length, included: inclusions(role).size, assignments: role.assignments.length,
      dataSources: [...new Set(role.assignments.flatMap(assignment => assignment.dataSources.map(sourceShort)))].join(", ") || "None",
      notObserved: absent(role)
    };
  });

  const reportAssignments = () => unifiedAssignments.map(({ role, assignment }) => ({
    role: role.name,
    assignment: assignment.name || "Unnamed assignment",
    targets: assignment.principalIds.map(id => targetText(target(id))),
    dataSources: assignment.dataSources.map(sourceShort).join(", ") || "None",
    future: yesNo(assignment.includeFutureSources),
    scopes: scopeLines(role, assignment),
    type: labels.assignmentType(assignment.assignmentType || "local"),
    validity: validity(assignment),
    review: assignment.reviewRequired ? "Required" : "Not required",
    notObserved: absent(role)
  }));

  const ruleText = rules => (rules || []).map(rule => `${rule.property} ${rule.operator} ${(rule.values || []).join(", ")}`).join("\n") || "No rule";
  const reportDeviceScopes = () => labels.sortDeviceGroups(state.deviceGroups).map(group => ({
    rank: labels.deviceRank(group), name: group.name, devices: Number(group.deviceCount || 0), remediation: labels.deviceRemediation(group),
    access: labels.deviceAccess(group) || "No access group", rules: labels.deviceFieldUnknown(group, "rules") ? labels.notInDataState : ruleText(group.rules),
    isDefault: labels.deviceIsDefault(group), notObserved: absent(group)
  }));

  const reportActivation = () => dataSources.map(source => ({ name: source.name, status: labels.activation(state.workloads[source.id]?.status || source.activation), inModel: state.workloads[source.id]?.active ? "Active" : "Inactive" }));

  // Eligible is not active: PIM must first activate the role. Without PIM data the number is unknown, not zero.
  const snapshot = state.graphImports?.evidence?.snapshot;
  const eligibleCaptured = !Array.isArray(snapshot?.sources) || collectionSourceStatus(snapshot, "pimEligibleInstances") === "complete";
  const reportEntraRoles = () => context.entraRoles.map(role => {
    const { active, eligible, ended, future } = entraCounts(role);
    const eligibleText = eligibleCaptured ? `${eligible} eligible` : eligible ? `${eligible} eligible, not captured completely` : "eligible not in this data state";
    return { name: role.displayName, templateId: role.templateId || "", inSnapshot: inDataState(role) ? [`${active} active`, eligibleText, ended ? `${ended} ended` : "", future ? `${future} not yet valid` : ""].filter(Boolean).join(", ") : "Not in the data state", effect: role.effect || "Not documented", notObserved: absent(role) };
  });

  function report() {
    const findings = reportFindings(), open = findings.filter(finding => !finding.decided);
    return {
      dataState,
      findings,
      roles: reportRoles(),
      permissions: state.roles.map(role => ({ role: role.name, permissions: rolePermissions(role) })),
      assignments: reportAssignments(),
      activation: reportActivation(),
      deviceScopes: reportDeviceScopes(),
      entra: reportEntraRoles(),
      entraAssignments: entraHolders(),
      unknownActions: state.roles.flatMap(role => (role.unknownResourceActions || []).map(action => ({ role: role.name, action }))),
      summary: {
        roles: state.roles.length, assignments: unifiedAssignments.length, deviceScopes: state.deviceGroups.length,
        open: open.length, openHigh: open.filter(finding => ["critical", "high"].includes(finding.severity)).length, decided: findings.length - open.length
      }
    };
  }

  return { roleCsv, deviceScopes, workbook, report };
}
