// One small project with everything an output can get wrong: periods that are
// limited, in the future or over, a pending review, read and manage in one
// level, an unknown action, names that a spreadsheet would run as a formula,
// every kind of scope, an active and an eligible PIM assignment, two people
// with the same name, objects that the last data state no longer contains,
// permissions that include others, names that contain the separator of a list,
// and an end date that the CSV import could not read.
// Used by tests/export-rows.test.mjs and tests/e2e/export-content.spec.mjs.

const absent = { status: "absent-non-authoritative", absentAt: "2026-07-20T09:30:00.000Z", observedAt: "2026-07-01T09:30:00.000Z", sourceName: "fixture.json", sourceRevision: 3 };
const id = number => `00000000-0000-4000-8000-${String(number).padStart(12, "0")}`;
const assignment = (assignmentId, name, values) => ({
  id: assignmentId, name, principalIds: [], dataSources: [], includeFutureSources: false, dataCollections: [], deviceScopes: [], identityScopes: [], cloudScopes: [],
  scopeNotes: [], assignmentType: "local", validFrom: null, validTo: null, reviewRequired: false, ...values
});

export const EXPORT_FIXTURE = Object.freeze({
  meta: { tenantName: "Export fixture", tenantId: "", mode: "snapshot-readonly", contextKind: "file", createdAt: "2026-07-20T09:30:00.000Z", updatedAt: "2026-07-20T09:30:00.000Z" },
  sync: {
    mode: "file", status: "stale", lastUpdatedAt: "2026-07-20T09:30:00.000Z", sourceName: "fixture.json", sourceSchemaVersion: "1.0.0",
    issues: Array.from({ length: 7 }, (_, index) => ({ severity: "warning", code: `fixture.notice-${index + 1}`, message: `Notice number ${index + 1} of the source.` }))
  },
  workloads: { endpoint: { active: true, status: "active" }, identity: { active: true, status: "active" }, cloud: { active: false, status: "inactive" } },
  principals: [
    { id: "john-1", externalId: id(1), type: "user", displayName: "John Smith", upn: "john.smith@example.com" },
    { id: "john-2", externalId: id(2), type: "user", displayName: "John Smith", upn: "john.smith2@example.com" },
    { id: "group-formula", externalId: id(3), type: "group", displayName: "=SOC | \"Blue\" team" },
    { id: "group-plus", externalId: id(4), type: "group", displayName: "+Responders" },
    { id: "group-list", externalId: id(6), type: "group", displayName: "North;South team" },
    { id: "group-gone", externalId: id(5), type: "group", displayName: "Former auditors", sourcePresence: absent }
  ],
  roles: [
    {
      id: "role-response", source: "unified", kind: "custom", name: "@Threat response", description: "-Response to incidents",
      permissions: { "sec.data.basic": "read", "sec.response": "manage", "posture.exposure": "read-manage" },
      unknownResourceActions: ["microsoft.xdr/newarea/newaction/manage"],
      assignments: [
        assignment("limited", "-Time limited", { principalIds: ["group-formula", "john-1"], dataSources: ["endpoint", "vulnerability"], deviceScopes: ["Tier 0 systems", "Production servers"], scopeNotes: ["Ticket 42"], validFrom: "2026-01-01T00:00:00.000Z", validTo: "2099-12-31T23:00:00.000Z" }),
        assignment("future", "Starts later", { principalIds: ["john-2"], dataSources: ["identity"], identityScopes: ["corp.example.com/SOC"], validFrom: "2099-01-01T00:00:00.000Z" })
      ]
    },
    {
      id: "role-cloud", source: "unified", kind: "custom", name: "Cloud review", description: "", permissions: { "posture.exposure": "read" }, unknownResourceActions: [], sourcePresence: absent,
      assignments: [
        assignment("expired", "Ended", { principalIds: ["group-plus"], dataSources: ["cloud", "sentinel"], cloudScopes: ["Production subscriptions"], dataCollections: ["workspace-eu"], validTo: "2020-01-01T00:00:00.000Z" }),
        assignment("review", "Review pending", { principalIds: ["group-gone"], dataSources: ["office"], includeFutureSources: true, reviewRequired: true }),
        assignment("unknown-scope", "Unknown scope", { principalIds: ["group-plus"], dataSources: ["endpoint"], rawAppScopeIds: ["/NewScope/7"], scopeRefs: [{ id: "/NewScope/7", kind: "workload", label: "/NewScope/7", resolved: false }], unresolvedScopeRefs: [{ id: "/NewScope/7", kind: "workload", label: "/NewScope/7", resolved: false }] })
      ]
    },
    {
      id: "role-actions", source: "unified", kind: "custom", name: "Hard actions", description: "", permissions: { "sec.actions.hard": "manage", "auth.authorization": "read" }, unknownResourceActions: [],
      assignments: [
        assignment("unread-end", "Unread end date", { principalIds: ["group-list", "john-1"], dataSources: ["endpoint", "sentinel"], deviceScopes: ["=1+1;x", "\"Quoted\" scope", "Tier 0 systems"], scopeNotes: ["Not understood in the CSV, line 3: Valid until “12/31/2025”"], reviewRequired: true })
      ]
    },
    { id: "role-unused", source: "unified", kind: "custom", name: "Not assigned", description: "", permissions: { "sec.alerts": "manage" }, unknownResourceActions: [], assignments: [] }
  ],
  deviceGroups: [
    { id: "tier0", name: "Tier 0 systems", description: "", rank: 1, remediation: "No automated response", rules: [{ property: "Tag", operator: "equals", values: ["Tier0"] }], accessGroupIds: ["group-plus"], deviceCount: 3 },
    { id: "servers", name: "Production servers", description: "", rank: 2, remediation: "Full remediation", rules: [], accessGroupIds: ["group-formula"], deviceCount: 40 }
  ],
  importedEntraRoles: [{
    id: "entra-import", source: "entra", kind: "builtIn", displayName: "Security Administrator", templateId: "194ae4cb-b126-40b2-bd5b-6091b380977d", externalId: "194ae4cb-b126-40b2-bd5b-6091b380977d", permissions: {},
    assignments: [
      { id: "entra-direct", kind: "direct", name: "Direct assignment", principalIds: ["group-plus"], directoryScopeId: "/administrativeUnits/unit-1" },
      { id: "entra-active", kind: "pim-active", name: "PIM active", principalIds: ["john-1"], directoryScopeId: "/", startDateTime: "2026-07-20T06:00:00.000Z", endDateTime: "2026-07-20T14:00:00.000Z" },
      { id: "entra-eligible", kind: "pim-eligible", name: "PIM eligible", principalIds: ["john-2"], directoryScopeId: "/", startDateTime: "2026-06-01T08:00:00.000Z", endDateTime: null }
    ]
  }]
});

/** What every output must say about the scopes of an assignment: names with their kind. */
export const EXPECTED_SCOPES = Object.freeze({
  limited: ["Device scopes: Production servers, Tier 0 systems"],
  future: ["Identity scopes: corp.example.com/SOC"],
  expired: ["Cloud scopes: Production subscriptions", "Data collections: workspace-eu"],
  review: ["No scope limit in this data state"],
  "unknown-scope": ["Unknown scopes: /NewScope/7"],
  "unread-end": ["Device scopes: \"Quoted\" scope, =1+1;x, Tier 0 systems"]
});

/** Permissions that Microsoft includes in the granted ones of a role, with the granted one that includes them. */
export const EXPECTED_INCLUSIONS = Object.freeze({
  "role-actions": Object.freeze({
    "sec.actions.soft": Object.freeze({ level: "manage", by: "sec.actions.hard", only: "" }),
    "sec.actions.query": Object.freeze({ level: "manage", by: "sec.actions.hard", only: "" }),
    "sec.data.basic": Object.freeze({ level: "read", by: "auth.authorization", only: "sentinel" })
  })
});

/** A list cell of the CSV file: an entry with a separator of the import, or with a quotation mark at its start, is quoted. */
export const csvList = values => values.map(value => [";", "|", "\n"].some(separator => value.includes(separator)) || value.startsWith('"') ? `"${value.replaceAll('"', '""')}"` : value).join("; ");
