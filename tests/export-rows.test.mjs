import assert from "node:assert/strict";

import { createExportRows, csvCell, dataStateFacts, rowsToCsv, safeSpreadsheet } from "../src/application/export-rows.mjs";
import { csvList, EXPECTED_INCLUSIONS, EXPECTED_SCOPES, EXPORT_FIXTURE } from "./export-fixture-project.mjs";

// Statements of the CSV, XLSX and report outputs, compared with the project
// they are made of. The catalogs are small on purpose: every permission has a
// different level in the project, so a shifted column cannot stay unnoticed.
const project = structuredClone(EXPORT_FIXTURE);
project.schemaVersion = "2.0.0";
const permissions = [
  { id: "sec.data.basic", group: "Operations", subgroup: "Data", label: "Security data", levels: ["read"], description: "", sources: ["endpoint"] },
  { id: "sec.alerts", group: "Operations", subgroup: "Data", label: "Alerts", levels: ["manage"], description: "", sources: ["endpoint"] },
  { id: "sec.response", group: "Operations", subgroup: "Data", label: "Response", levels: ["manage"], description: "", sources: ["endpoint", "identity"] },
  { id: "posture.exposure", group: "Posture", subgroup: "Exposure", label: "Exposure", levels: ["read", "manage"], description: "", sources: ["cloud"], preview: true },
  ...["hard", "soft", "query"].map(kind => ({ id: `sec.actions.${kind}`, group: "Operations", subgroup: "Actions", label: `Execute ${kind} actions`, levels: ["manage"], description: "", sources: ["endpoint"] })),
  { id: "auth.authorization", group: "Settings", subgroup: "Authorization", label: "Authorization", levels: ["read", "manage"], description: "", sources: ["endpoint", "sentinel"] }
];
const dataSources = ["endpoint", "vulnerability", "identity", "cloud", "office", "sentinel"].map(id => ({ id, name: `Defender ${id}`, short: id, activation: "unknown", scopeType: "tenant", note: "" }));
const entraRole = { ...project.importedEntraRoles[0], imported: true, category: "Security", effect: "Full access" };
const entraRoles = [entraRole, { id: "entra-reader", displayName: "Security Reader", templateId: "reader", category: "Security", effect: "Read", permissions: {} }];
const reviews = { expired: { findingId: "expired", status: "exception", exception: { expiresAt: "2026-12-01T00:00:00.000Z" }, reReview: { dueAt: "2026-11-01T00:00:00.000Z" } }, valid: { findingId: "valid", status: "accepted-risk", reReview: { dueAt: "2027-06-01T00:00:00.000Z" } } };
const createRows = (state = project, extra = {}) => createExportRows({
  state, permissions, dataSources, entraRoles, now: Date.parse("2026-12-28T12:00:00.000Z"),
  originalPermission: id => permissions.find(item => item.id === id), originalDataSource: id => dataSources.find(item => item.id === id),
  roleRows: [...state.roles, ...entraRoles.map(role => ({ ...role, name: role.displayName, source: "entra", assignments: [] }))],
  permissionLevel: (role, id) => role.permissions?.[id] || "none", entraDataSources: () => ["office"],
  findings: [{ id: "expired", severity: "high", title: "Expired" }, { id: "valid", severity: "high", title: "Valid" }, { id: "new", severity: "medium", title: "New" }], reviewOf: id => reviews[id] || null,
  dataState: { tenantName: "Export fixture", modelType: "File", source: "fixture.json", capturedAt: "2026-07-20T09:30:00.000Z", captured: "Jul 20, 2026 (161 days ago)", status: "Stale", warning: { title: "Data state is stale", copy: "Capture it again." }, notices: project.sync.issues.map(item => item.message), release: "test", catalogDate: "2026-12-27" },
  labels: {
    assignmentType: value => `type:${value}`, activation: value => `status:${value}`, level: value => `level:${value}`, roleKind: role => role.kind, scopeType: value => value, entraCategory: value => value,
    findingSeverity: value => value, findingReview: review => review?.status || "open", findingOrigin: () => "Built-in",
    sortDeviceGroups: groups => [...groups], deviceRank: group => group.rank, deviceRemediation: group => group.remediation, deviceAccess: (group, separator = ", ") => group.accessGroupIds.join(separator), deviceIsDefault: () => false, deviceFieldUnknown: () => false, deviceRules: rules => rules.map(rule => rule.property).join(";"),
    notInDataState: "Not in this data state"
  },
  ...extra
});
const rows = createRows();
const assignments = project.roles.flatMap(role => role.assignments.map(assignment => ({ role, assignment })));
const principal = id => project.principals.find(item => item.id === id);
const table = ([header, ...body]) => body.map(row => { assert.equal(row.length, header.length, "every row fills every column"); return Object.fromEntries(header.map((name, index) => [name, row[index]])); });
const workbook = new Map(rows.workbook());
const sheet = name => table(workbook.get(name));

// --- Formula protection
for (const start of ["=", "+", "-", "@"]) {
  assert.equal(safeSpreadsheet(`${start}cmd`), `'${start}cmd`, `a name with ${start} must not run as a formula`);
  assert.equal(csvCell(`${start}cmd`), `"'${start}cmd"`);
}
assert.equal(safeSpreadsheet("\t =cmd"), "'\t =cmd", "leading white space does not hide a formula");
assert.equal(safeSpreadsheet("a=b"), "a=b");
assert.equal(safeSpreadsheet(null), "");
assert.equal(csvCell('5" disk'), '"5"" disk"');
const csv = rowsToCsv(rows.roleCsv());
for (const name of [project.roles[0].name, project.roles[0].description, project.roles[0].assignments[0].name]) assert.ok(csv.includes(`"'${name}"`), `${name} is protected in the CSV file`);
assert.doesNotMatch(csv, /(?:^|,|\r\n)"[=+\-@]/u, "no CSV cell starts a formula");

// --- Column contract: existing columns keep name and place, new ones are at the end
assert.deepEqual(Object.keys(rows.roleCsv()[0]), [
  "Role name", "Role description", "Role type", "Role permissions", "Assignment name", "Assigned data sources", "Assigned users or user groups", "Include future data sources", "Assignment type", "Valid from", "Valid until",
  "Device scopes", "Scope evidence", "Review required", "Unmapped resource actions", "Data source activation state",
  "Identity scopes", "Cloud scopes", "Data collections", "Observation", "Principal IDs", "Permission IDs"
]);
assert.deepEqual(workbook.get("Assignments")[0].slice(0, 11), ["Role", "Assignment", "Assignment targets", "Data sources", "Future data sources", "Assignment type", "Valid from", "Valid until", "Scope evidence", "Review required", "Structured scopes"]);
assert.deepEqual(workbook.get("Entra roles")[0].slice(0, 7), ["Display name", "Template ID", "Category", "Mapped data sources", "Mapped features", "Effect", "Conflict"]);
assert.deepEqual([...workbook.keys()], ["Matrix", "Roles", "Assignments", "Device scopes", "Entra roles", "Permission catalog", "Activation", "Assignment targets", "Entra assignments", "Data state"]);

// --- Role CSV and sheet "Roles"
const roleRows = rows.roleCsv();
assert.equal(roleRows.length, assignments.length + 1, "one row for each assignment, and one for the role without any");
assignments.forEach(({ role, assignment }, index) => {
  const row = roleRows[index];
  assert.equal(row["Role name"], role.name);
  assert.equal(row["Assignment name"], assignment.name);
  assert.equal(row["Valid from"], assignment.validFrom || "");
  assert.equal(row["Valid until"], assignment.validTo || "");
  assert.equal(row["Review required"], assignment.reviewRequired ? "Yes" : "No");
  assert.equal(row["Include future data sources"], assignment.includeFutureSources ? "Yes" : "No");
  assert.equal(row["Assigned data sources"], assignment.dataSources.map(id => `Defender ${id}`).join("; "));
  for (const [column, field] of [["Device scopes", "deviceScopes"], ["Identity scopes", "identityScopes"], ["Cloud scopes", "cloudScopes"], ["Data collections", "dataCollections"], ["Scope evidence", "scopeNotes"]]) assert.equal(row[column], csvList(assignment[field]), column);
  assert.equal(row["Assigned users or user groups"], csvList(assignment.principalIds.map(id => principal(id).displayName)), "the import reads plain names from this column");
  assert.equal(row["Principal IDs"], assignment.principalIds.map(id => principal(id).externalId).join("; "), "two people with one name differ by their ID");
  for (const [id, level] of Object.entries(role.permissions)) assert.ok(row["Role permissions"].split("\n").some(line => line.endsWith(`${permissions.find(item => item.id === id).label} (${level})`)), `${role.name}: ${id}`);
  assert.equal(row["Unmapped resource actions"], role.unknownResourceActions.join("; "));
  assert.deepEqual(row["Permission IDs"].split("\n").sort(), Object.entries(role.permissions).map(([id, level]) => `${id} (${level})`).sort(), "granted permissions only, by their stable ID");
  row["Permission IDs"].split("\n").forEach((entry, position) => assert.ok(row["Role permissions"].split("\n")[position].includes(`${permissions.find(item => item.id === entry.split(" ")[0]).label} (`), "both columns have the same order"));
});
assert.equal(roleRows.at(-1)["Role name"], "Not assigned");
// The sheet has no "Principal IDs" (sheet "Assignment targets" does), and shows list entries as they are.
const listColumns = { "Device scopes": "deviceScopes", "Identity scopes": "identityScopes", "Cloud scopes": "cloudScopes", "Data collections": "dataCollections", "Scope evidence": "scopeNotes" };
assert.equal(workbook.get("Roles")[0].at(-1), "Permission IDs");
sheet("Roles").forEach((row, index) => {
  const { "Principal IDs": _ids, ...expected } = roleRows[index], assignment = assignments[index]?.assignment;
  if (assignment) { for (const [column, field] of Object.entries(listColumns)) expected[column] = assignment[field].join("; "); expected["Assigned users or user groups"] = assignment.principalIds.map(id => principal(id).displayName).join("; "); }
  assert.deepEqual(row, expected);
});

// --- List cells: the separator inside an entry does not split it, and no entry starts a formula
const listRow = roleRows[assignments.findIndex(({ assignment }) => assignment.id === "unread-end")];
assert.equal(listRow["Device scopes"], '"=1+1;x"; """Quoted"" scope"; Tier 0 systems');
assert.equal(listRow["Assigned users or user groups"], '"North;South team"; John Smith');
assert.equal(roleRows[0]["Assigned users or user groups"], '"=SOC | ""Blue"" team"; John Smith', "the import also splits at |");
assert.equal(csvCell(listRow["Device scopes"]), '"""=1+1;x""; """"""Quoted"""" scope""; Tier 0 systems"', "a quoted entry is text for a spreadsheet");
assert.ok(rowsToCsv([{ scopes: '=1+1; "a;b"' }]).endsWith(`"'=1+1; ""a;b"""`), "a formula before a quoted entry is still protected");

// --- An own name is a name of the project; the ID and, in the workbook, the Microsoft name say what it stands for
const renamed = createRows(project, { permissions: permissions.map(item => item.id === "sec.alerts" ? { ...item, label: "Response" } : item) });
const renamedCsv = renamed.roleCsv().at(-1), renamedSheet = table(new Map(renamed.workbook()).get("Roles")).at(-1);
assert.deepEqual([renamedCsv["Role permissions"], renamedCsv["Permission IDs"]], ["Operations \\ Data \\ Response (manage)", "sec.alerts (manage)"]);
assert.deepEqual([renamedSheet["Role permissions"], renamedSheet["Permission IDs"]], ["Operations \\ Data \\ Response (Microsoft name: Alerts) (manage)", "sec.alerts (manage)"]);
assert.match(roleRows[2].Observation, /^Role: not currently observed$/u);
assert.match(roleRows[3].Observation, /Assignment targets not currently observed: Former auditors/u);
assert.equal(roleRows[0].Observation, "");

// --- Matrix: every level stands under its own permission
for (const row of sheet("Matrix").slice(0, project.roles.length)) {
  const role = project.roles.find(item => item.name === row.Role);
  for (const permission of permissions) {
    const included = EXPECTED_INCLUSIONS[role.id]?.[permission.id], by = permissions.find(item => item.id === included?.by)?.label;
    const expected = included ? `${included.level} (included in ${by}${included.only ? `, only in Defender ${included.only}` : ""})` : role.permissions[permission.id] || "none";
    assert.equal(row[`${permission.label} [${permission.levels.join("/")}]`], expected, `${role.name}: ${permission.id}`);
  }
}
const granting = structuredClone(project);
granting.roles[2].permissions["sec.actions.soft"] = "manage";
const grantingRow = table(new Map(createRows(granting).workbook()).get("Matrix"))[2];
assert.equal(grantingRow["Execute soft actions [manage]"], "manage", "a permission that is granted itself is not marked as included");

// --- Assignments with scopes, and every target with type, UPN and ID
const assignmentRows = sheet("Assignments"), targetRows = sheet("Assignment targets");
assignments.forEach(({ role, assignment }, index) => {
  const row = assignmentRows[index];
  assert.deepEqual([row.Role, row.Assignment, row["Valid from"], row["Valid until"], row["Review required"]], [role.name, assignment.name, assignment.validFrom || "", assignment.validTo || "", assignment.reviewRequired ? "Yes" : "No"]);
  assert.deepEqual(row.Scopes.split("\n"), EXPECTED_SCOPES[assignment.id], `scopes of ${assignment.name}`);
  const targets = targetRows.filter(item => item.Role === role.name && item.Assignment === assignment.name);
  assert.deepEqual(targets.map(item => [item["Assignment target"], item.Type, item.UPN, item.ID]), assignment.principalIds.map(principal).map(item => [item.displayName, item.type === "user" ? "User" : "Group", item.upn || "", item.externalId]));
});
assert.equal(assignmentRows[0]["Assignment targets"], '=SOC | "Blue" team; John Smith (User, john.smith@example.com)', "only an ambiguous name needs more than the name");
assert.equal(assignmentRows[1]["Assignment targets"], "John Smith (User, john.smith2@example.com)");
assert.equal(targetRows.find(item => item["Assignment target"] === "Former auditors").Observation, "Not currently observed");

// --- Entra roles: holders, and active apart from eligible
const holders = project.importedEntraRoles[0].assignments;
const entraRows = sheet("Entra assignments");
assert.equal(entraRows.length, holders.reduce((sum, item) => sum + item.principalIds.length, 0), "every holder in the model is in the file");
assert.deepEqual(entraRows.map(row => [row["Entra role"], row.Holder, row["UPN or ID"], row.Kind, row["Directory scope"], row["Valid from"], row["Valid until"], row["Status at export"]]), [
  ["Security Administrator", "+Responders", principal("group-plus").externalId, "Direct", "/administrativeUnits/unit-1", "", "", "Active"],
  ["Security Administrator", "John Smith", "john.smith@example.com", "PIM active", "Entire tenant", holders[1].startDateTime, holders[1].endDateTime, "Ended"],
  ["Security Administrator", "John Smith", "john.smith2@example.com", "PIM eligible", "Entire tenant", holders[2].startDateTime, "", "Eligible"]
]);
assert.deepEqual(sheet("Entra roles").map(row => [row["Active assignments"], row["Eligible assignments"]]), [[1, 1], ["", ""]], "an activation that has ended is not active any more");

// --- Data state
const dataState = Object.fromEntries(workbook.get("Data state").slice(1));
assert.equal(dataState.Status, "Stale");
assert.equal(dataState["Captured (UTC)"], "2026-07-20T09:30:00.000Z");
assert.equal(dataState.Warning, "Data state is stale. Capture it again.");
assert.equal(dataState["Source notices"], 7);
assert.equal(dataState["Source notice 7"], "Notice number 7 of the source.");

const state = { source: "fixture.json", capturedAt: "2026-07-20T09:30:00.000Z", captured: "Jul 20, 2026", status: "Complete", notices: ["one"] };
assert.deepEqual(dataStateFacts(state), ["Source: fixture.json", "Captured: Jul 20, 2026", "Status: Complete", "Source notices: 1"]);
assert.deepEqual(dataStateFacts({ ...state, capturedAt: null, captured: "Capture time unknown", notices: [] }), ["Source: fixture.json", "Capture time unknown", "Status: Complete"]);
assert.deepEqual(dataStateFacts({ source: "Local project", capturedAt: null, captured: "", status: "", notices: [] }), ["Source: Local project"]);

// --- Report
const report = rows.report();
assert.deepEqual(report.assignments.map(row => row.scopes.filter(line => !line.startsWith("Scope evidence"))), assignments.map(({ assignment }) => EXPECTED_SCOPES[assignment.id]));
assert.ok(report.assignments[0].scopes.includes("Scope evidence: Ticket 42"));
assert.deepEqual(report.assignments.map(row => row.validity), ["2026-01-01T00:00:00.000Z – 2099-12-31T23:00:00.000Z", "2099-01-01T00:00:00.000Z – open end (not yet valid)", "Open start – 2020-01-01T00:00:00.000Z (ended)", "Not time-limited", "Not time-limited", "Not known, see scope evidence"]);
assert.deepEqual(report.assignments.map(row => row.review), ["Not required", "Not required", "Not required", "Required", "Not required", "Required"]);
assert.deepEqual(report.assignments[0].targets, ['=SOC | "Blue" team (group)', "John Smith (user, john.smith@example.com)"]);
assert.deepEqual(report.assignments[3].targets, ["Former auditors (group, not currently observed)"]);
assert.deepEqual(report.roles.map(role => [role.granted, role.manage, role.assignments, role.notObserved]), project.roles.map(role => [
  Object.keys(role.permissions).length, Object.values(role.permissions).filter(level => ["manage", "read-manage"].includes(level)).length, role.assignments.length, !!role.sourcePresence
]));
// Included permissions are named and counted apart from the granted ones.
assert.deepEqual(report.roles.map(role => role.included), project.roles.map(role => Object.keys(EXPECTED_INCLUSIONS[role.id] || {}).length));
for (const [index, role] of project.roles.entries()) {
  const listed = report.permissions[index].permissions, expected = EXPECTED_INCLUSIONS[role.id] || {};
  assert.deepEqual(listed.map(item => item.id), permissions.map(item => item.id).filter(id => role.permissions[id] || expected[id]), `${role.name}: granted and included permissions in catalog order`);
  for (const item of listed) assert.equal(item.included, expected[item.id] ? `included in “${permissions.find(entry => entry.id === expected[item.id].by).label}”${expected[item.id].only ? `, only in Defender ${expected[item.id].only}` : ""}` : "", `${role.name}: ${item.id}`);
}
assert.equal(report.roles[0].manage, 2, "read and manage in one level counts as manage");
assert.deepEqual(report.unknownActions, [{ role: "@Threat response", action: "microsoft.xdr/newarea/newaction/manage" }]);
assert.deepEqual(report.entra.map(row => row.inSnapshot), ["1 active, 1 eligible, 1 ended", "Not in the data state"]);
assert.deepEqual(report.entraAssignments.map(row => [row.kind, row.validity]), [["Direct", "Not time-limited"], ["PIM active", `${holders[1].startDateTime} – ${holders[1].endDateTime} (ended)`], ["PIM eligible", `${holders[2].startDateTime} – open end`]]);
// An ended exception is open again, exactly as in the worklist.
assert.deepEqual(report.findings.map(item => [item.id, item.decided, item.lapsed]), [["expired", false, "exception-expired"], ["valid", true, null], ["new", false, null]]);
assert.deepEqual([report.summary.open, report.summary.openHigh, report.summary.decided], [2, 1, 1]);
assert.deepEqual([report.findings[0].dateLabel, report.findings[1].dateLabel], ["ended", "next review"]);

// --- A period or a scope that the import could not read is not "no limit"
const unread = change => {
  const copy = structuredClone(project), assignment = copy.roles[2].assignments[0];
  change(assignment);
  return createRows(copy).report().assignments.at(-1);
};
const note = value => [`Not understood in the CSV, line 3: ${value}`];
assert.equal(unread(item => { item.validFrom = "2026-01-01T00:00:00.000Z"; }).validity, "2026-01-01T00:00:00.000Z – not known, see scope evidence");
assert.equal(unread(item => { item.validTo = "2099-01-01T00:00:00.000Z"; item.scopeNotes = note("Valid from “tomorrow”"); }).validity, "Not known, see scope evidence – 2099-01-01T00:00:00.000Z");
assert.equal(unread(item => { item.validTo = "2099-01-01T00:00:00.000Z"; }).validity, "Open start – 2099-01-01T00:00:00.000Z", "a date entered later answers the note");
assert.equal(unread(item => { item.reviewRequired = false; }).validity, "Not time-limited", "after the review, the assignment has no limit");
assert.equal(unread(item => { item.scopeNotes = note("Data source “x”"); }).validity, "Not time-limited", "another unread value says nothing about the period");
const missingColumns = unread(item => { item.deviceScopes = []; item.scopeNotes = note("missing columns “Valid until”, “Device scopes”"); });
assert.deepEqual([missingColumns.validity, missingColumns.scopes[0]], ["Not known, see scope evidence", "Scopes not known, see scope evidence"]);
assert.equal(unread(item => { item.deviceScopes = []; }).scopes[0], "No scope limit in this data state", "only the period was unread");

// --- Unknown is not zero, and an ambiguous assignment ID costs no scope
const withoutPim = structuredClone(project);
withoutPim.graphImports = { evidence: { snapshot: { sources: [{ id: "pim", status: "partial", collections: ["pimEligibleInstances"], errors: [{ code: "graph.pim-license-required" }] }] } } };
withoutPim.importedEntraRoles[0].assignments = holders.slice(0, 2);
assert.equal(createRows(withoutPim, { entraRoles: [{ ...withoutPim.importedEntraRoles[0], imported: true }] }).report().entra[0].inSnapshot, "1 active, eligible not in this data state, 1 ended");
const duplicate = structuredClone(project);
duplicate.roles[1].assignments[0].id = "limited";
assert.deepEqual(createRows(duplicate).report().assignments.map(row => row.scopes[0]), assignments.map(({ assignment }) => EXPECTED_SCOPES[assignment.id][0]));

console.log("export rows suite ok");
