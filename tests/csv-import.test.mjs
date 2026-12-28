import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// The expected instants below are written for this time zone. A date without a
// time zone in a CSV means local time, like the date fields of the assignment dialog.
process.env.TZ = "Europe/Berlin";

const {
  csvProjectName,
  decodeCsvBytes,
  groupCsvNotices,
  linkCsvImport,
  parseCsv,
  readCsvDate,
  readRoleCsv
} = await import("../src/application/csv-import.mjs");

const securityData = { group: "Security operations", subgroup: "Security data" };
const settings = { group: "Authorization and settings", subgroup: "Security settings" };
const permissions = [
  { id: "sec.data.basic", ...securityData, names: ["Security data basics"], levels: ["read"] },
  { id: "sec.alerts", ...securityData, names: ["Alerts"], levels: ["manage"] },
  { id: "sec.response", ...securityData, names: ["Response", "Response actions"], levels: ["manage"] },
  { id: "sec.live.basic", ...securityData, names: ["Basic live response", "Live response – basic permission"], levels: ["manage"] },
  { id: "sec.email.quarantine", ...securityData, names: ["Email & collaboration quarantine", "Email quarantine"], levels: ["manage"] },
  { id: "raw.email.content", group: "Security operations", subgroup: "Raw data (Email & collaboration)", names: ["Email & collaboration content"], levels: ["read"] },
  { id: "raw.email.alertContent", group: "Security operations", subgroup: "Raw data (Email & collaboration)", names: ["Email & collaboration content: Emails associated with alerts"], levels: ["read"] },
  { id: "auth.authorization", group: "Authorization and settings", subgroup: "Authorization", names: ["Authorization"], levels: ["read", "manage"] },
  { id: "auth.core", ...settings, names: ["Core security settings", "Security settings"], levels: ["read", "manage"] },
  { id: "data.manage", group: "Data operations", subgroup: "Data management (preview)", names: ["Data", "Data management"], levels: ["manage"] }
];
const dataSources = [
  { id: "endpoint", names: ["Microsoft Defender for Endpoint"] },
  { id: "vulnerability", names: ["Microsoft Defender Vulnerability Management"] },
  { id: "office", names: ["Microsoft Defender for Office 365"] },
  { id: "identity", names: ["Microsoft Defender for Identity"] },
  { id: "cloudApps", names: ["Microsoft Defender for Cloud Apps"] },
  { id: "cloud", names: ["Microsoft Defender for Cloud"] },
  { id: "exposure", names: ["Microsoft Security Exposure Management"] },
  { id: "threatIntelligence", names: ["Microsoft Threat Intelligence"] },
  { id: "sentinel", names: ["Microsoft Sentinel"] }
];
const assignmentTypes = { local: "Local assignment", direct: "Direct assignment", catalog: "Effect per Microsoft catalog", "pim-active": "PIM assignment, active", "pim-eligible": "PIM assignment, eligible", unified: "Unified RBAC assignment" };

function read(text) {
  let count = 0;
  return readRoleCsv(text, { permissions, dataSources, assignmentTypes, createId: prefix => `${prefix}-${++count}`, now: "2026-12-28T10:00:00.000Z" });
}
const quote = value => `"${String(value).replaceAll('"', '""')}"`;
const csv = (headers, ...rows) => [headers, ...rows].map(row => row.map(quote).join(",")).join("\n");
const messages = result => result.notices.map(notice => `${notice.line ?? "-"}: ${notice.message}`);
const about = (result, text) => messages(result).filter(message => message.includes(text));
const codes = result => result.errors.map(error => [error.code, error.line]);

// Dates: ISO 8601 and DD.MM.YYYY are read, everything else stays unread.
for (const [value, start, end] of [
  ["2026-12-31T22:30:00Z", "2026-12-31T22:30:00.000Z", "2026-12-31T22:30:00.000Z"],
  ["2026-12-31T22:30:00.1234567+02:00", "2026-12-31T20:30:00.123Z", "2026-12-31T20:30:00.123Z"],
  ["2026-07-01T08:15", "2026-07-01T06:15:00.000Z", "2026-07-01T06:15:00.000Z"],
  ["2026-12-31 18:00:05", "2026-12-31T17:00:05.000Z", "2026-12-31T17:00:05.000Z"],
  ["31.12.2025", "2025-12-30T23:00:00.000Z", "2025-12-31T22:59:00.000Z"],
  ["02.12.2026", "2026-12-01T23:00:00.000Z", "2026-12-02T22:59:00.000Z"],
  ["2026-12-31", "2026-12-30T23:00:00.000Z", "2026-12-31T22:59:00.000Z"],
  ["30.06.2026 18:00", "2026-06-30T16:00:00.000Z", "2026-06-30T16:00:00.000Z"],
  ["30.06.2026 18:00:30", "2026-06-30T16:00:30.000Z", "2026-06-30T16:00:30.000Z"],
  ["29.02.2028", "2028-02-28T23:00:00.000Z", "2028-02-29T22:59:00.000Z"]
]) {
  assert.equal(readCsvDate(value), start, `${value} as start`);
  assert.equal(readCsvDate(value, { endOfDay: true }), end, `${value} as end`);
}
for (const value of ["12/31/2025", "01/02/2026", "31.02.2026", "2026-02-30", "29.02.2027", "31.12.25", "2026-12-31T25:00", "2026-13-01", "31.12.2026 24:30", "Dec 31, 2026", "never", "46022", "2026", "-"]) {
  assert.equal(readCsvDate(value), null, `${value} must not be interpreted`);
}

// A6 and B5: a date that is not understood never becomes "no end date".
{
  const headers = ["Rollenname", "Berechtigungen", "Zuweisungsname", "Zugewiesene Benutzer oder Gruppen", "Datenquellen", "Gültig ab", "Gültig bis"];
  const row = (name, from, to) => ["R", "Security data basics (read)", name, `SG-${name}`, "Microsoft Defender for Endpoint", from, to];
  const result = read(csv(headers, row("German", "01.03.2026", "31.12.2026"), row("US", "", "12/31/2025"), row("Impossible", "31.02.2026", ""), row("Open", "", "")));
  assert.deepEqual(result.errors, []);
  const [german, us, impossible, open] = result.roles[0].assignments;
  assert.deepEqual([german.validFrom, german.validTo, german.reviewRequired], ["2026-02-28T23:00:00.000Z", "2026-12-31T22:59:00.000Z", false]);
  assert.deepEqual([us.validFrom, us.validTo, us.reviewRequired], [null, null, true]);
  assert.ok(us.scopeNotes.some(note => note.includes("line 3") && note.includes("Valid until") && note.includes("12/31/2025")), "the raw value stays with the assignment");
  assert.deepEqual([impossible.validFrom, impossible.reviewRequired], [null, true]);
  assert.deepEqual([open.validFrom, open.validTo, open.reviewRequired, open.scopeNotes], [null, null, false, []]);
  assert.equal(about(result, "12/31/2025").length, 1);
  assert.match(about(result, "12/31/2025")[0], /^3: /u);
  assert.match(about(result, "31.02.2026")[0], /^4: /u);
  assert.equal(result.notices.length, 2, messages(result).join("\n"));
}

// B5: the file that the application writes itself keeps permissions and periods.
{
  const own = csv(
    ["Role name", "Role description", "Role type", "Role permissions", "Assignment name", "Assigned data sources", "Assigned users or user groups", "Include future data sources", "Assignment type", "Valid from", "Valid until", "Device scopes", "Scope evidence", "Review required", "Unmapped resource actions", "Data source activation state", "Identity scopes", "Cloud scopes", "Data collections"],
    ["SOC", "Text", "custom", "Security operations \\ Security data \\ Security data basics (read)\nAuthorization and settings \\ Security settings \\ Core security settings (read-manage)\nAuthorization and settings \\ Authorization \\ Authorization (manage)", "EU", "Microsoft Defender for Endpoint; Microsoft Defender for Identity; Microsoft Defender for Cloud; Microsoft Sentinel", "SG-A; SG-B", "Yes", "PIM assignment, eligible", "2026-01-01T00:00:00.000Z", "2026-11-01T08:30:00.000Z", "EU Workstations", "Ticket 12", "No", "microsoft.xdr/new/read", "Endpoint: Active", "ad.example/Ops", "/subscriptions/prod", "sentinel-de; sentinel-eu"],
    ["Empty", "", "custom", "", "", "", "", "No", "Local assignment", "", "", "", "", "No", "", "Endpoint: Active", "", "", ""]
  );
  const result = read(own), [soc, empty] = result.roles, [assignment] = soc.assignments;
  assert.deepEqual(result.errors, []);
  assert.deepEqual(soc.permissions, { "sec.data.basic": "read", "auth.core": "read-manage", "auth.authorization": "manage" });
  assert.deepEqual(soc.unknownResourceActions, ["microsoft.xdr/new/read"]);
  assert.deepEqual([soc.kind, soc.description], ["custom", "Text"]);
  assert.deepEqual([assignment.validFrom, assignment.validTo], ["2026-01-01T00:00:00.000Z", "2026-11-01T08:30:00.000Z"]);
  assert.deepEqual([assignment.assignmentType, assignment.includeFutureSources, assignment.reviewRequired], ["pim-eligible", true, false]);
  assert.deepEqual(assignment.dataSources, ["endpoint", "identity", "cloud", "sentinel"]);
  assert.deepEqual([assignment.identityScopes, assignment.cloudScopes, assignment.dataCollections, assignment.deviceScopes], [["ad.example/Ops"], ["/subscriptions/prod"], ["sentinel-de", "sentinel-eu"], ["EU Workstations"]]);
  assert.deepEqual([empty.assignments, empty.permissions], [[], {}]);
  assert.deepEqual(messages(result), ["-: Columns not imported: “Data source activation state”.", "5: Role “Empty” has no permissions in this file."]);
}

// A7 and B4: a permission that is not understood stays visible and grants nothing.
{
  const role = text => { const result = read(csv(["Role name", "Permissions"], ["R", text])); assert.deepEqual(result.errors, []); return { ...result, role: result.roles[0] }; };
  const expectRole = (text, granted, unknown) => {
    const result = role(text);
    assert.deepEqual(result.role.permissions, granted, text);
    assert.deepEqual(result.role.unknownResourceActions, unknown, text);
    for (const raw of unknown) assert.equal(about(result, raw).length, 1, `${raw} needs a notice with its line`);
    assert.equal(result.notices.length, unknown.length, messages(result).join("\n"));
  };
  expectRole("Security data basics (read)\nEmail quarantine (manage)\nAll read and manage permissions\nFoo bar (manage)", { "sec.data.basic": "read", "sec.email.quarantine": "manage" }, ["All read and manage permissions", "Foo bar (manage)"]);
  expectRole("Response (read)", {}, ["Response (read)"]);
  expectRole("Security data basics (manage)", {}, ["Security data basics (manage)"]);
  expectRole("Response (read and manage)", { "sec.response": "manage" }, []);
  expectRole("Security data basics (read and manage)", { "sec.data.basic": "read" }, ["Security data basics (read and manage)"]);
  expectRole("Core security settings (Read, Manage)", { "auth.core": "read-manage" }, []);
  expectRole("Security data basics (read-only) | Alerts (manage); Authorization (read)", { "sec.data.basic": "read", "sec.alerts": "manage", "auth.authorization": "read" }, []);
  expectRole("Security operations: Alerts (manage)\nSecurity data / Response (manage)\nRead – Core security settings", { "sec.alerts": "manage", "sec.response": "manage", "auth.core": "read" }, []);
  expectRole("Email & collaboration content: Emails associated with alerts (read)", { "raw.email.alertContent": "read" }, []);
  // Comma lists count only when every entry is a complete, known name with its level.
  expectRole("Security data basics (read), Alerts (manage), Response (manage)", { "sec.data.basic": "read", "sec.alerts": "manage", "sec.response": "manage" }, []);
  expectRole("Security data basics (read), Future thing (manage)", { "sec.data.basic": "read" }, ["Future thing (manage)"]);
  expectRole("Alerts, incidents and hunting (manage)", {}, ["Alerts, incidents and hunting (manage)"]);
  // A longer unknown name is not the known name that it contains.
  expectRole("Basic live response with file upload (manage)", {}, ["Basic live response with file upload (manage)"]);
  expectRole("アラート", {}, ["アラート"]);
  // Without a level only the lowest one is certain. The rest is open.
  expectRole("Core security settings", { "auth.core": "read" }, ["Core security settings"]);
  expectRole("Basic live response", { "sec.live.basic": "manage" }, []);

  const rows = read(csv(["Role name", "Permissions"], ["R", "Core security settings (manage)"], ["R", "Core security settings (read)\nUnknown one"], ["R", "Unknown one"]));
  assert.deepEqual(rows.roles.map(item => [item.permissions, item.unknownResourceActions]), [[{ "auth.core": "read-manage" }, ["Unknown one"]]], "a later row never lowers a level");
  assert.deepEqual(groupCsvNotices(rows.notices).map(group => group.lines), [[3, 5]]);
}

// Data sources, future data sources, review flag and assignment type.
{
  const headers = ["Role name", "Assignment name", "Principals", "Data sources", "Data source IDs", "Include future data sources", "Review required", "Assignment type"];
  const one = (...cells) => { const result = read(csv(headers, ["R", "A", "SG", ...cells])); return { ...result, assignment: result.roles[0].assignments[0] }; };
  const known = one("Microsoft Defender for Endpoint, Microsoft Defender for Identity; MDO", "", "No", "No", "Direct");
  assert.deepEqual(known.assignment.dataSources, ["endpoint", "office", "identity"]);
  assert.deepEqual([known.assignment.assignmentType, known.assignment.reviewRequired], ["direct", false]);
  assert.deepEqual(messages(known), ["-: The file has no column for permissions. The roles are imported without permissions."]);
  const all = one("All data sources, including future ones", "", "", "", "");
  assert.equal(all.assignment.dataSources.length, 9);
  assert.equal(all.assignment.includeFutureSources, true);
  assert.deepEqual([all.assignment.assignmentType, all.assignment.reviewRequired], ["local", false]);
  assert.deepEqual(one("All except Sentinel", "", "No", "No", "local").assignment.reviewRequired, true);
  for (const [cells, raw] of [
    [["Microsoft Defender for Endpoint; Defender for Printers", "", "No", "No", "local"], "Defender for Printers"],
    [["", "endpoint; printers", "No", "No", "local"], "printers"],
    [["", "Endpoint", "sometimes", "No", "local"], "sometimes"],
    [["", "endpoint", "No", "perhaps", "local"], "perhaps"],
    [["", "endpoint", "No", "No", "Berechtigt"], "Berechtigt"]
  ]) {
    const result = one(...cells);
    assert.deepEqual(result.assignment.dataSources, ["endpoint"]);
    assert.equal(result.assignment.reviewRequired, true, raw);
    assert.equal(result.assignment.includeFutureSources, false);
    assert.match(about(result, `“${raw}”`)[0] || "", /^2: /u, `${raw}: ${messages(result).join("\n")}`);
    assert.ok(result.assignment.scopeNotes.some(note => note.includes(raw)));
  }
  assert.equal(one("", "endpoint", "No future data sources", "No", "local").assignment.includeFutureSources, false);
  assert.equal(read(csv(["Rollenname", "Zuweisungsname", "Zukünftige Datenquellen"], ["R", "A", "Ja"])).roles[0].assignments[0].includeFutureSources, true);
}

// B6: names join rows only as long as no IDs contradict.
{
  const headers = ["Role ID", "Role external ID", "Role name", "Permissions", "Assignment name", "Principal IDs", "Principal names", "Data source IDs"];
  const row = (id, external, name, permission, assignment, principalId, principal) => [id, external, name, permission, assignment, principalId, principal, "endpoint"];
  const names = result => result.roles.map(role => [role.name, role.permissions, role.assignments.map(item => item.name)]);

  const plain = read(csv(headers, row("", "", "SOC", "Security data basics (read)", "A", "", "SG-1"), row("", "", "soc", "Alerts (manage)", "B", "", "sg-1")));
  assert.deepEqual(names(plain), [["SOC", { "sec.data.basic": "read", "sec.alerts": "manage" }, ["A", "B"]]]);
  assert.equal(plain.principals.length, 1);
  assert.deepEqual(plain.notices, []);

  const twins = read(csv(headers, row("r1", "e1", "Tier 1", "Security data basics (read)", "A", "p1", "Anna Berger"), row("r2", "e2", "Tier 1", "Core security settings (manage)", "B", "p2", "Anna Berger")));
  assert.deepEqual(names(twins), [["Tier 1", { "sec.data.basic": "read" }, ["A"]], ["Tier 1", { "auth.core": "manage" }, ["B"]]]);
  assert.deepEqual(twins.roles.map(role => [role.id, role.externalId]), [["r1", "e1"], ["r2", "e2"]]);
  assert.deepEqual(twins.principals.map(item => item.id), ["p1", "p2"]);

  const joined = read(csv(headers, row("", "", "Tier 1", "Alerts (manage)", "A", "", "Anna Berger"), row("r1", "e1", "Tier 1", "Security data basics (read)", "B", "p1", "Anna Berger")));
  assert.equal(joined.roles.length, 1, "the only role with this name is the same role, in any order of the rows");
  assert.equal(joined.roles[0].id, "r1");
  assert.deepEqual(joined.roles[0].assignments.map(item => item.principalIds), [["p1"], ["p1"]]);

  const open = read(csv(headers, row("r1", "", "Tier 1", "Security data basics (read)", "A", "p1", "Anna Berger"), row("r2", "", "Tier 1", "Alerts (manage)", "B", "p2", "Anna Berger"), row("", "", "Tier 1", "Core security settings (manage)", "C", "", "Anna Berger"), row("", "", "tier 1", "Alerts (manage)", "D", "p1", "Anna Berger")));
  assert.equal(open.roles.length, 3, "a row without ID never goes to the first role with this name");
  // A project needs role names that are unique, except for roles with different source IDs.
  assert.deepEqual(open.roles.map(role => [role.name, role.externalId]), [["Tier 1", "r1"], ["Tier 1", "r2"], ["Tier 1 (without ID, line 4)", undefined]]);
  assert.deepEqual(open.roles[2].assignments.map(item => item.name), ["C", "D"]);
  const target = open.principals.find(item => item.id === open.roles[2].assignments[0].principalIds[0]);
  assert.deepEqual([target.displayName, ["p1", "p2"].includes(target.id)], ["Anna Berger", false]);
  assert.deepEqual(open.notices.filter(notice => notice.code === "csv.role-ambiguous").map(notice => notice.line), [4, 5]);
  assert.match(about(open, "“Tier 1”")[0], /separate role “Tier 1 \(without ID, line 4\)”/u);
  assert.equal(about(open, "“Anna Berger”").length, 1);

  const renamed = read(csv(headers, row("r1", "", "Old name", "Alerts (manage)", "A", "p1", "SG-1"), row("r1", "", "New name", "Alerts (manage)", "B", "p1", "SG-9")));
  assert.deepEqual([renamed.roles.length, renamed.principals.length], [1, 1]);
  assert.equal(about(renamed, "“New name”").length, 1);
  assert.equal(about(renamed, "“SG-9”").length, 1);

  const pairs = read(csv(headers, row("", "", "R", "Alerts (manage)", "A", "p1; p2", "SG-1")));
  assert.equal(pairs.roles[0].assignments[0].reviewRequired, true);
  assert.match(messages(pairs)[0], /^2: .*2 IDs.*1 name/u);
}

// B6: the comparison with the project happens later and never picks the first name.
{
  const headers = ["Role name", "Permissions", "Assignment name", "Principal IDs", "Principal names"];
  const project = [
    { id: "usr-anna", externalId: "ext-regular", type: "user", displayName: "Anna Berger", upn: "anna@contoso.com" },
    { id: "usr-anna-adm", externalId: "ext-admin", type: "user", displayName: "Anna Berger", upn: "adm-anna@contoso.com" },
    { id: "grp-soc", externalId: "ext-soc", type: "group", displayName: "SG-SOC", members: 7 }
  ];
  const link = (...rows) => {
    const result = read(csv(headers, ...rows.map(([id, name]) => ["R", "Alerts (manage)", `A ${name}`, id, name])));
    const before = structuredClone(result);
    const linked = linkCsvImport({ principals: result.principals, roles: result.roles, csv: { notices: result.notices, principalLines: result.principalLines } }, project);
    assert.deepEqual(result, before, "the read file stays unchanged");
    return { ...linked, targets: linked.roles[0].assignments.flatMap(item => item.principalIds) };
  };
  const unique = link(["", "sg-soc"], ["", "ADM-anna@contoso.com"], ["ext-soc", "SG-SOC"], ["", "New group"]);
  assert.deepEqual(unique.targets.slice(0, 3), ["grp-soc", "usr-anna-adm", "grp-soc"]);
  assert.deepEqual(unique.principals.slice(0, 2), [project[2], project[1]], "a known target keeps the data of the project");
  assert.equal(unique.principals.length, 3);
  assert.deepEqual(unique.csv.notices, []);

  const ambiguous = link(["", "Anna Berger"]);
  assert.ok(!project.some(item => item.id === ambiguous.targets[0]));
  assert.deepEqual(ambiguous.principals.map(item => [item.displayName, item.unresolved]), [["Anna Berger", true]]);
  assert.match(messages(ambiguous.csv)[0], /^2: .*“Anna Berger”.*2 /u);
  // IDs come from a file: a name of a JavaScript property is an ID like any other.
  assert.equal(link(["constructor", "SG-1"], ["__proto__", "SG-2"]).principals.length, 2);

  const renamed = link(["ext-soc", "SG-Other"]);
  assert.deepEqual(renamed.targets, ["grp-soc"]);
  assert.match(messages(renamed.csv)[0], /“SG-Other”.*“SG-SOC”/u);

  const inFile = read(csv(headers, ["R", "Alerts (manage)", "A", "p1", "Twin"], ["R", "Alerts (manage)", "B", "p2", "Twin"], ["R", "Alerts (manage)", "C", "", "Twin"]));
  const alone = linkCsvImport({ principals: inFile.principals, roles: inFile.roles, csv: { notices: inFile.notices, principalLines: inFile.principalLines } }, []);
  assert.deepEqual(alone.principals.map(item => item.unresolved === true), [false, false, true]);
}

// B12: a damaged file is rejected with the line, never read differently.
{
  const good = 'Role name;Permissions;Assignment name\r\nA;"Alerts (manage)\r\nResponse (manage)";"As ""A"""\r\n\r\nB;Alerts (manage);5" screens\r\n';
  const parsed = parseCsv(good);
  assert.deepEqual(parsed.errors, []);
  assert.deepEqual(parsed.rows.map(row => [row.line, row.cells]), [[2, ["A", "Alerts (manage)\r\nResponse (manage)", 'As "A"']], [5, ["B", "Alerts (manage)", '5" screens']]]);

  const open = read('Role name,Permissions,Assignment name\nA,Security data basics (read),"As A\nB,Alerts (manage),As B\nC,Alerts (manage),As C\n');
  assert.deepEqual(codes(open), [["csv.unclosed-quote", 2]]);
  assert.deepEqual([open.roles, open.principals], [[], []]);
  assert.deepEqual(codes(read('Role name,Permissions\nA,"Alerts (manage)\nB,"Response (manage)"\n')), [["csv.text-after-quote", 2]]);
  assert.deepEqual(codes(read('Role name,Permissions\rA,"Alerts (manage)\rResponse (manage)"\rB,x,y\r')), [["csv.column-count", 4]]);
  const wide = read("Role name,Permissions,Assignment name\nA,Alerts (manage),As A,,\nB,Alerts (manage)\nC,Alerts (manage),As C,extra\nD,Alerts (manage),As D,,extra\n");
  assert.deepEqual(codes(wide), [["csv.column-count", 4], ["csv.column-count", 5]], "a value without a header has no meaning");
  assert.match(wide.errors[0].message, /^Line 4 has 4 columns, the header has 3\./u);
  assert.deepEqual(messages(read("Role name,Permissions,Assignment name\nA,Alerts (manage),As A,,\n")), [], "empty cells behind the last column carry nothing");
  assert.deepEqual(codes(read(csv(["Role name", "Assignment ID", "Assignment name"], ["A", "x", "1"], ["B", "x", "2"]))), [["csv.duplicate-assignment-id", 3]]);
  assert.deepEqual(codes(read(csv(["Role name", "Assignment name", "Valid from", "Valid to"], ["A", "1", "2026-12-31", "2026-01-01"]))), [["csv.period-reversed", 2]]);
}

// Spreadsheet programs can leave out empty cells at the end of a row. The row is
// read, but a missing end date or scope is no statement that there is no limit.
{
  const headers = "Role name,Permissions,Assignment name,Principals,Data sources,Assignment type,Valid until,Device scopes,Scope evidence,Review required";
  const start = name => `R,Alerts (manage),${name},SG-${name},Microsoft Defender for Endpoint`;
  const result = read([headers, `${start("Full")},local,2026-12-31,,,No`, `${start("NoEvidence")},local,2026-12-31,EU`, `${start("NoScope")},local,2026-12-31`, `${start("NoPeriod")},local`, `${start("NoPeriod2")},local`, "S,Alerts (manage)"].join("\n"));
  assert.deepEqual(result.errors, []);
  const [full, noEvidence, noScope, noPeriod] = result.roles[0].assignments;
  assert.deepEqual([full.reviewRequired, full.validTo, full.scopeNotes], [false, "2026-12-31T22:59:00.000Z", []], "an empty cell that is present is a statement of the file");
  assert.deepEqual([noEvidence.reviewRequired, noEvidence.deviceScopes, noEvidence.scopeNotes], [false, ["EU"], []]);
  assert.deepEqual([noScope.reviewRequired, noScope.validTo], [true, "2026-12-31T22:59:00.000Z"]);
  assert.ok(noScope.scopeNotes[0].includes("line 4") && noScope.scopeNotes[0].includes("“Device scopes”") && !noScope.scopeNotes[0].includes("Valid until"));
  assert.equal(noPeriod.reviewRequired, true);
  assert.ok(noPeriod.scopeNotes[0].includes("“Valid until”") && noPeriod.scopeNotes[0].includes("“Device scopes”"));
  assert.deepEqual([result.roles[1].name, result.roles[1].permissions, result.roles[1].assignments], ["S", { "sec.alerts": "manage" }, []]);
  assert.deepEqual(groupCsvNotices(result.notices).map(group => `${group.where} ${group.message}`), [
    "Line 3, role “R”: 8 of 10 columns are present. The missing columns at the end are treated as empty.",
    "Line 4, role “R”: 7 of 10 columns are present. The missing columns at the end are treated as empty. “Device scopes” is missing, so the assignment needs your review.",
    "Lines 5, 6: 6 of 10 columns are present. The missing columns at the end are treated as empty. “Valid until”, “Device scopes” are missing, so the assignment needs your review.",
    "Line 7, role “S”: 2 of 10 columns are present. The missing columns at the end are treated as empty."
  ]);
  assert.deepEqual(result.roles[0].rawImportRows[3]["valid until"], "");
  assert.deepEqual(messages(read("Role name,Permissions,,\nA,Alerts (manage)\n")), [], "columns without a header and without a value are no loss");
  const many = read([headers, ...Array.from({ length: 40 }, (_, index) => `${start(`A${index}`)},local`)].join("\n"));
  assert.deepEqual(groupCsvNotices(many.notices).map(group => group.where), ["Lines 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 and 28 more:"]);
}

{
  const text = "Rollenname;Berechtigungen;Gültig bis\nPrüfer Süd;Security data basics (read);2026-12-31\n", utf16 = Buffer.from(`\ufeff${text}`, "utf16le");
  assert.deepEqual(decodeCsvBytes(new TextEncoder().encode(text)), { text, encoding: "utf-8" });
  assert.deepEqual(decodeCsvBytes(new TextEncoder().encode(`\ufeff${text}`)), { text, encoding: "utf-8" });
  assert.deepEqual(decodeCsvBytes(new Uint8Array(utf16)), { text, encoding: "utf-16le" });
  assert.deepEqual(decodeCsvBytes(new Uint8Array(Buffer.from(utf16).swap16())), { text, encoding: "utf-16be" });
  assert.deepEqual(decodeCsvBytes(new Uint8Array(Buffer.from(text, "latin1"))), { text, encoding: "windows-1252" });
  assert.deepEqual(decodeCsvBytes(Uint8Array.of(0x80, 0x31)), { text: "€1", encoding: "windows-1252" });
  assert.throws(() => decodeCsvBytes(Uint8Array.of(0xef, 0xbb, 0xbf, 0x41, 0xfc)), { code: "csv.encoding" });
}

// E12: which files are a role list, and which columns are not read.
{
  assert.deepEqual(codes(read("Name;Datum;Betrag\nMüller;01.02.2026;12\n")), [["csv.columns-missing", 1]]);
  assert.match(read("Name;Datum;Betrag\nMüller;01.02.2026;12\n").errors[0].message, /“Name”, “Datum”, “Betrag”/u);
  assert.deepEqual(codes(read("Permissions,Assignment name\nAlerts (manage),A\n")), [["csv.role-column-missing", 1]]);
  assert.deepEqual(codes(read("Role Name,Permissions\n")), [["csv.no-rows", null]]);
  assert.deepEqual(codes(read("")), [["csv.no-rows", null]]);
  assert.deepEqual(codes(read("Role Name,Permissions\n,Alerts (manage)\n")), [["csv.no-role-name", null]]);
  assert.deepEqual(read("Role Name,Permissions\nSOC,Alerts (manage)\n").errors, []);

  const extra = read(csv(["Role name", "Permissions", "Ticket", "Kostenstelle", "", "Name"], ["A", "Alerts (manage)", "T1", "7", "x", "Second name"], ["", "Alerts (manage)", "", "", "", ""]));
  assert.deepEqual(messages(extra), [
    "-: Columns not imported: “Ticket”, “Kostenstelle”, column 5 without a header.",
    "-: The columns “Role name” and “Name” have the same meaning. The first one with a value is used.",
    "3: The role name is missing. This line was not imported."
  ]);
}

assert.equal(csvProjectName("C:\\exports\\role-export.CSV"), "role-export (CSV)");
assert.equal(csvProjectName(" .csv"), "Imported CSV file");

assert.deepEqual(groupCsvNotices([
  { line: 9, message: "Same." }, { line: null, message: "File." }, { line: 4, role: "SOC", message: "One." }, { line: 3, role: "A", message: "Same." }, { line: 3, role: "A", message: "Same." }
]).map(group => `${group.where} ${group.message}`.trim()), ["File.", "Lines 3, 9: Same.", "Line 4, role “SOC”: One."]);
assert.equal(groupCsvNotices(Array.from({ length: 15 }, (_, index) => ({ line: index + 2, message: "Same." })))[0].where, "Lines 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 and 3 more:");

// The roles CSV of the application states the IDs of the permissions. They decide;
// the names beside them, own or from Microsoft, are only compared.
{
  const renamed = permissions.map(item => item.id === "sec.alerts" ? { ...item, label: "Alerts", names: ["Response", "Alerts"] } : { ...item, label: item.names[0] });
  const readRenamed = (cells, catalog = renamed) => { let count = 0; const result = readRoleCsv(csv(["Role name", "Role permissions", "Permission IDs"], ...cells.map(([names, ids], index) => [`R${index}`, names, ids])), { permissions: catalog, dataSources, assignmentTypes, createId: prefix => `${prefix}-${++count}`, now: "2026-12-28T10:00:00.000Z" }); assert.deepEqual(result.errors, []); return result; };
  const path = "Security operations \\ Security data \\ ";

  const same = readRenamed([[`${path}Response (manage)\nAuthorization and settings \\ Security settings \\ Core security settings (read-manage)`, "sec.alerts (manage)\nauth.core (read-manage)"]]);
  assert.deepEqual(same.roles[0].permissions, { "sec.alerts": "manage", "auth.core": "read-manage" });
  assert.deepEqual(messages(same), []);
  // Read in a project without the own name: the ID still decides, and the difference is visible.
  const elsewhere = readRenamed([[`${path}Response (manage)`, "sec.alerts (manage)"]], permissions);
  assert.deepEqual([elsewhere.roles[0].permissions, elsewhere.roles[0].unknownResourceActions], [{ "sec.alerts": "manage" }, []]);
  assert.match(messages(elsewhere)[0], /^2: .*“Role permissions”.*“Security operations \\ Security data \\ Response \(manage\)”.*“sec\.alerts \(manage\)”.*The IDs are used/u);
  // An own name that this project does not know says nothing against the ID.
  assert.deepEqual(messages(readRenamed([[`${path}Respond now (manage)`, "sec.response (manage)"]], permissions)), []);
  for (const [names, ids] of [["Alerts (manage)", "sec.alerts (manage)\nsec.live.basic (manage)"], ["Core security settings (manage)", "auth.core (read)"], ["Alerts (manage)\nBasic live response (manage)", "sec.alerts (manage)"]]) {
    const result = readRenamed([[names, ids]]);
    assert.equal(result.notices.length, 1, `${names} | ${ids}: ${messages(result).join("\n")}`);
    assert.equal(result.roles[0].unknownResourceActions.length, 0);
  }
  const partly = readRenamed([["Alerts (manage)", "sec.alerts (manage)\nsec.future (manage)\nsec.response (read)"]]);
  assert.deepEqual([partly.roles[0].permissions, partly.roles[0].unknownResourceActions], [{ "sec.alerts": "manage" }, ["sec.future (manage)", "sec.response (read)"]]);
  assert.equal(about(partly, "“sec.future (manage)”").length, 1);
  // Without a usable ID the names are read as before.
  assert.deepEqual(readRenamed([["Core security settings (read)", ""], ["Core security settings (read)", "7"]]).roles.map(role => [role.permissions, role.unknownResourceActions]), [[{ "auth.core": "read" }, []], [{ "auth.core": "read" }, ["7"]]]);

  // Without IDs a name that means two permissions is not guessed.
  const guess = readRenamed([[`${path}Response (manage)`, ""], ["Alerts (manage)", ""], ["Alerts (manage), Response (manage)", ""]]);
  assert.deepEqual(guess.roles.map(role => [role.permissions, role.unknownResourceActions]), [[{}, [`${path}Response (manage)`]], [{ "sec.alerts": "manage" }, []], [{ "sec.alerts": "manage" }, ["Response (manage)"]]]);
  assert.match(about(guess, "Response (manage)”")[0], /^2: .*“Alerts”.*“Response”/u);
  const swappedSources = [{ id: "endpoint", names: ["Microsoft Sentinel", "Microsoft Defender for Endpoint"] }, ...dataSources.slice(1)];
  const sources = readRoleCsv(csv(["Role name", "Assignment name", "Data sources"], ["R", "A", "Microsoft Sentinel; Microsoft Defender for Identity"]), { permissions, dataSources: swappedSources, assignmentTypes, createId: prefix => prefix });
  assert.deepEqual([sources.roles[0].assignments[0].dataSources, sources.roles[0].assignments[0].reviewRequired], [["identity"], true]);
}

// List cells: an entry in double quotes can contain the separator.
{
  const headers = ["Role name", "Assignment name", "Principals", "Device scopes", "Scope evidence", "Unmapped resource actions"];
  const lists = (...cells) => { const result = read(csv(headers, ["R", "A", ...cells])); const role = result.roles[0], [assignment] = role.assignments; return [result.principals.map(item => item.displayName), assignment.deviceScopes, assignment.scopeNotes, role.unknownResourceActions]; };
  assert.deepEqual(lists('SG-A; "Odd; Group"', 'Tier 0; "Ser;vers"; """Lab"" north"; Rest', '"a|b"', '"x;y"\nz'), [["SG-A", "Odd; Group"], ["Tier 0", "Ser;vers", '"Lab" north', "Rest"], ["a|b"], ["x;y", "z"]]);
  assert.deepEqual(lists("SG-A;SG-B", 'Tier "0"; "Lab" north; "open', "", ""), [["SG-A", "SG-B"], ['Tier "0"', '"Lab" north', '"open'], [], []], "text that is not written in this form stays as it is");
}

// The CSV export writes an apostrophe before a value that a spreadsheet would run as a formula.
{
  const result = read(csv(["Role name", "Assignment name", "Principals", "Device scopes"],
    ["'=Role", "'-A", "'+Responders; Normal", "'@Threat response; '+Second"],
    ["'Quoted' role", "' =B", "'\u2019n' group", "'EU"]));
  assert.deepEqual(result.roles.map(role => [role.name, role.assignments.map(item => [item.name, item.deviceScopes])]), [["=Role", [["-A", ["@Threat response", "'+Second"]]]], ["'Quoted' role", [["=B", ["'EU"]]]]], "only the first character of a cell is protected");
  assert.deepEqual(result.principals.map(item => item.displayName), ["+Responders", "Normal", "'\u2019n' group"]);
  assert.deepEqual(messages(result), ["-: The file has no column for permissions. The roles are imported without permissions."]);
}

// Damaged or hostile files must not block the page.
{
  const timed = work => { const start = performance.now(), result = work(); return [result, performance.now() - start]; };
  const long = "mde ".repeat(50_000), [sources, sourcesTime] = timed(() => read(csv(["Role name", "Assignment name", "Data sources"], ["R", "A", long])));
  assert.deepEqual(sources.roles[0].assignments[0].dataSources, ["endpoint"]);
  assert.equal(sources.roles[0].assignments[0].reviewRequired, false);
  assert.ok(sourcesTime < 2000, `a cell with 200 KB took ${Math.round(sourcesTime)} ms`);
  const rows = ["Role name,Permissions,Assignment name,Principals,Valid until", ...Array.from({ length: 100_000 }, (_, index) => `SOC,Foo ${index} (read),A${index},SG-1,12/31/2025`)].join("\n");
  const [many, manyTime] = timed(() => { const result = read(rows); return groupCsvNotices(linkCsvImport({ principals: result.principals, roles: result.roles, csv: result }, []).csv.notices); });
  assert.equal(many.find(group => group.message.includes("12/31/2025")).lines.length, 100_000);
  assert.ok(manyTime < 6000, `100,000 rows took ${Math.round(manyTime)} ms`);
  const [grouped, groupTime] = timed(() => groupCsvNotices(Array.from({ length: 100_000 }, (_, index) => ({ line: index + 2, message: "Same." }))));
  assert.equal(grouped[0].lines.length, 100_000);
  assert.ok(groupTime < 2000, `grouping took ${Math.round(groupTime)} ms`);
  const tooLong = read(`Role name,Permissions\nA,Alerts (manage)\nB,"${"x".repeat(1_000_001)}"\n`);
  assert.deepEqual(codes(tooLong), [["csv.cell-too-long", 3]]);
  assert.match(tooLong.errors[0].message, /^Line 3 has a cell with 1,000,001 characters\. .*1,000,000/u);
}

// The delivered sample file is read completely and without a notice.
{
  const sample = read(readFileSync(new URL("../demo-data/04-nordlicht-werke-portal-export.csv", import.meta.url), "utf8"));
  assert.deepEqual(sample.errors, []);
  assert.deepEqual(sample.roles.map(role => [role.id, role.assignments.length]), [["role-soc-level1", 1], ["role-incident-responder", 1], ["role-threat-hunter", 1]]);
  assert.deepEqual(sample.roles[2].assignments[0].principalIds, ["grp-threat-hunting", "usr-mara-hoffmann"]);
  assert.deepEqual(sample.notices.filter(notice => notice.code !== "csv.permission-unknown"), []);
}

console.log("csv import ok");
