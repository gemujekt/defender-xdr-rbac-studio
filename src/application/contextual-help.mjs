const TOPICS = {
  "work-context": {
    eyebrow: "Working context",
    title: "Which data state is currently being reviewed?",
    description: "The context separates demo data, a local working model, a read-only file data state, directly retrieved tenant data, and a local change scenario. This keeps visible which statements are backed by evidence and which are only planned.",
    rows: [
      { label: "Demo data", value: "Sample data with no statement about a real tenant" },
      { label: "Local model", value: "Project state edited and saved in the browser" },
      { label: "File or direct retrieval", value: "Read-only source state with its own trust assessment" },
      { label: "Scenario", value: "Unsaved changes that exist only locally" }
    ],
    note: "Before concluding a review, always check the context, the source time, and data trust together.",
    manualTarget: "manual-orientation"
  },
  "north-star-metric": {
    eyebrow: "Key metric",
    title: "How is review success calculated?",
    description: "The key metric shows completed, evidence-backed RBAC reviews relative to active projects and UTC calendar months. It is calculated entirely in the browser from the valid local review decisions.",
    rows: [
      { label: "Completed review", value: "Final decision with a responsible owner, rationale, meaningful evidence, and an unambiguous UTC timestamp" },
      { label: "Active project", value: "Project with explicit activity or at least one valid review decision in the respective UTC calendar month" },
      { label: "Calculation", value: "Completed reviews divided by the sum of active projects per UTC calendar month" },
      { label: "Not evaluable", value: "Invalid time ranges, incomplete review decisions, invalid projects, or duplicate project or finding identifiers" }
    ],
    note: "The application outputs only aggregated local values. Project, tenant, person, decision, and evidence data are neither transmitted for this calculation nor disclosed in the metric.",
    manualTarget: "manual-orientation"
  },
  "effective-access": {
    eyebrow: "Access explanation",
    title: "How is effective access derived?",
    description: "The view connects an assignment target with group memberships, role assignments, permissions, data sources, and scopes. Every access shown remains traceable to a concrete path. “By permission” and “By device scope” turn the question around and list the people.",
    rows: [
      { label: "Permissions", value: "Counts each permission once and only if it applies now; eligible or ended ones are named separately" },
      { label: "Confirmed", value: "Active path with sufficiently complete evidence" },
      { label: "Modeled", value: "Derivable from the local target model; no current tenant evidence" },
      { label: "Possible", value: "Path derivable, but source or membership evidence is incomplete" },
      { label: "Inactive", value: "Assignment is eligible, expired, or not yet valid; currently no active path" },
      { label: "Undetermined", value: "Missing memberships or unknown fields prevent a reliable statement" },
      { label: "Unknown actions", value: "Shown verbatim and never reinterpreted as an invented permission" }
    ],
    note: "A missing path is a reliable negative finding only if the underlying memberships and sources were collected completely.",
    manualTarget: "manual-access"
  },
  "permission-matrix": {
    eyebrow: "Role and permission matrix",
    title: "How do you read the role and permission matrix?",
    description: "The matrix compares roles with the classified permissions. Filters change only the visible section; they do not remove any role or permission from the project. Empty cells only show that the selected section contains no classified permission level.",
    rows: [
      { label: "Read", value: "The role may view the assigned function within the effective data sources and scopes" },
      { label: "Manage", value: "The role may edit the assigned function or perform a functional action" },
      { label: "Empty cell", value: "No classified permission level in the current filter; not evidence that access is missing overall" },
      { label: "Additive effect", value: "Other roles, group memberships, and built-in Entra roles can extend access further" },
      { label: "Unknown actions", value: "Preserved verbatim outside the known matrix mapping and must be reviewed separately" }
    ],
    note: "A single matrix cell does not replace an access explanation. For a reliable statement, always review the assignment target, all additive roles, data sources, scopes, and the source state together.",
    manualTarget: "manual-matrix"
  },
  "relationship-graph": {
    eyebrow: "Relationship graph",
    title: "Which relationships does the relationship graph show?",
    description: "The relationship graph shows modeled connections between the selected set of roles, assignments, assignment targets, data sources, permissions, and scopes. Search and role selection change only the presentation; the complete project data is preserved.",
    rows: [
      { label: "Select roles", value: "Limits the drawn paths to the deliberately selected set of roles" },
      { label: "Search all objects in the relationship graph", value: "Searches the complete relationship index and can reveal a hidden role on demand" },
      { label: "Summary node", value: "Groups large sets and leads to the complete source view with search and paging" },
      { label: "Path view on small screens", value: "Presents the same relationships semantically without a wide drawing area" }
    ],
    note: "A visible connection is a modeled relationship, not an additional authority. Its reliability still depends on membership evidence, source coverage, timeliness, and data trust.",
    manualTarget: "manual-graph"
  },
  "editing-session": {
    eyebrow: "Local editing",
    title: "How does the editing session protect the baseline?",
    description: "Editing mode collects related changes in a local scenario. The last saved project state stays unchanged until the draft is deliberately saved. Read-only sources are treated as a local working copy for this purpose.",
    rows: [
      { label: "Draft", value: "Unsaved local changes with a visible change counter" },
      { label: "Undo", value: "Reverts the last editing step within the current session" },
      { label: "Discard", value: "Restores the unchanged baseline of the session" },
      { label: "Save", value: "Applies the draft as a new local project revision and ends the session" }
    ],
    note: "Saving means only local storage of the project in the browser. The application cannot make changes in Microsoft Defender, Entra, or Microsoft Graph; dialogs protect unsaved input from accidental loss.",
    manualTarget: "manual-edit"
  },
  "data-trust": {
    eyebrow: "Data trust",
    title: "What do the six trust dimensions mean?",
    description: "Schema, semantics, authenticity and integrity, completeness, deletion authority, and timeliness are assessed separately. A single green dimension does not automatically make a data state trustworthy overall.",
    rows: [
      { label: "Schema", value: "Required fields, data types, and fixed size limits" },
      { label: "Semantics", value: "References, uniqueness, and consistency of content" },
      { label: "Authenticity and integrity", value: "Cryptographic checksum (hash) and, where applicable, a signature checked against an external trust source. A matching checksum alone does not prove who created the file" },
      { label: "Completeness", value: "Required collections and declared source status" },
      { label: "Deletion authority", value: "Whether missing objects may be treated as removed at all" },
      { label: "Timeliness", value: "Time basis, maximum age, and invalid future timestamps" }
    ],
    note: "Files that are read in receive no deletion authority without an externally confirmed chain of trust. Unobserved objects are safely preserved.",
    manualTarget: "manual-data"
  },
  "change-plan": {
    eyebrow: "Local planning",
    title: "What does the change plan provide?",
    description: "The plan deterministically compares the open draft with its unchanged baseline. It shows model changes, scope of impact, review blockers, and a conservative restore plan as a trial run.",
    rows: [
      { label: "Baseline", value: "Saved state at the start of the draft" },
      { label: "Scenario comparison", value: "Object and path changes with stable identities" },
      { label: "Scope of impact", value: "Directly and indirectly affected roles, assignment targets, assignments, and scopes" },
      { label: "Approval conditions", value: "Data trust, review decisions, reproducibility, and signature evidence" }
    ],
    note: "The application makes no change in the Microsoft tenant. The locked execution step deliberately has no call path.",
    manualTarget: "manual-plan"
  },
  "device-scopes": {
    eyebrow: "Device-based scope",
    title: "How do device scopes limit access?",
    description: "Device scopes combine rank, device criteria, and permitted Entra security groups. They add a device-based visibility boundary to role permissions and must therefore be reviewed together with the role assignments.",
    rows: [
      { label: "Rank", value: "Priority when device criteria overlap" },
      { label: "Access groups", value: "Entra groups that may see this device scope" },
      { label: "Without access group", value: "May be visible to all authorized portal users" },
      { label: "Application scope", value: "Technical reference from Microsoft Graph, preserved verbatim" }
    ],
    note: "A similar name does not replace a stable model ID. Unresolved or custom references stay visible as evidence that requires review.",
    manualTarget: "manual-scopes"
  },
  "entra-additive": {
    eyebrow: "Additive role effect",
    title: "How do built-in Entra roles take effect?",
    description: "Built-in Entra roles extend access in addition to custom Unified RBAC roles. A more narrowly defined local role or a smaller device scope does not take back these additively granted permissions.",
    rows: [
      { label: "Principle", value: "Union of all active role assignments" },
      { label: "Role source", value: "Microsoft-defined Entra role observed in the project" },
      { label: "Local restriction", value: "Cannot revoke additive Entra permissions" },
      { label: "Review path", value: "Trace the assignment target, active role, permission, and source state together" }
    ],
    note: "For a reliable assessment, direct Entra assignments and those inherited through groups must be fully observed. Missing memberships lead to an undetermined statement.",
    manualTarget: "manual-entra"
  },
  "community-rules": {
    eyebrow: "Review rules",
    title: "How do community policy packs work?",
    description: "A policy pack describes declarative review rules and runs no program code. Built-in and additionally loaded rules together produce stable findings with origin, affected object, and bound evidence.",
    rows: [
      { label: "Origin", value: "Built-in analysis or a uniquely named policy pack" },
      { label: "Bound identifier", value: "Contains the identifier (ID) and version of the policy pack as well as the rule and object; decisions therefore stay bound to exactly this policy pack version" },
      { label: "Publisher information", value: "Remains an unconfirmed metadata entry without an external signature" },
      { label: "Update", value: "Compatible versions are replaced only after a complete check, without a visible intermediate state; large version jumps require a manual review" }
    ],
    note: "Never trust a policy pack based on the displayed publisher name alone. Check the file, version, and rule changes before activating it.",
    manualTarget: "manual-assurance"
  },
  "signed-evidence": {
    eyebrow: "Signed evidence",
    title: "When is the signature of a review conclusion confirmed?",
    description: "The local check connects an externally signed review conclusion with the independently obtained public key, the bound project, and the bound trust evidence. Only the complete check of these components confirms the conclusion.",
    rows: [
      { label: "Signature confirmed", value: "The cryptographic check confirms that the document is still bound unchanged to the selected public key" },
      { label: "Signature not confirmed", value: "The check is incomplete or failed; the review conclusion must then not be treated as confirmed" },
      { label: "Source binding", value: "The checksums (hashes) of the project and the bound trust evidence must match exactly" },
      { label: "Current state", value: "Review decisions must not have changed since the signature" },
      { label: "Privacy", value: "All four files stay local; nothing is uploaded" }
    ],
    note: "Cryptography does not automatically confirm the identity of the key holder. Distribution, revocation, and retention of the public key remain an external organizational process.",
    manualTarget: "manual-assurance"
  },
  "migration-plan": {
    eyebrow: "Guided migration",
    title: "What are the limits of the migration plan?",
    description: "The assistant maps observed source roles to local target roles and documents permission gaps, approval conditions, activation order, and a conservative fallback plan.",
    rows: [
      { label: "Source state", value: "Roles and assignments observed read-only" },
      { label: "Target picture", value: "Local Unified RBAC scenario with traceable mappings" },
      { label: "Approval conditions", value: "Data trust, coverage level, open findings, and restorability" },
      { label: "Execution", value: "Switchover and fallback take place outside this application" }
    ],
    note: "The migration plan makes no change in the tenant. Before an external switchover, all unknown actions, incomplete memberships, and open mappings must be resolved.",
    manualTarget: "manual-plan"
  },
  "read-only-source": {
    eyebrow: "Read-only data source",
    title: "Which technical boundary applies to direct retrieval?",
    description: "The prepared interface accepts only predefined read paths using the HTTP GET method. The browser receives no Microsoft access token and can use neither freely selectable target addresses nor write methods.",
    rows: [
      { label: "Same web origin", value: "The browser calls only fixed read paths under the same web address as the loaded application; the server restricts the permitted Microsoft endpoints" },
      { label: "Microsoft access token", value: "The access token stays on the server and is never passed to the browser or the loaded application" },
      { label: "Time-bound data state", value: "Each retrieval produces a read-only snapshot with a source time, not a continuous connection to the tenant" },
      { label: "No tenant change", value: "Tenant changes are technically excluded; the indicator tenantWrite=false confirms that this retrieval cannot create, change, or delete anything in the Microsoft tenant" },
      { label: "Rejected", value: "Request bodies, redirects, foreign tenants, freely selectable targets, and all write methods" },
      { label: "Session", value: "Sign-in and tenant assignment are enforced on the server" },
      { label: "Production use", value: "Still requires real sign-in, collectors, storage, and tenant isolation" }
    ],
    note: "Prepared means technically checked but not yet connected for production. The interface must not infer current tenant operation from it.",
    manualTarget: "manual-data"
  },
  "local-evidence": {
    eyebrow: "Versions and audit log",
    title: "Which evidence is reliable locally?",
    description: "Local versions are strictly validated in browser storage (IndexedDB) and saved only after a safe revision comparison. They can be applied only to an active local draft. The change log in the project, by contrast, remains editable project content.",
    rows: [
      { label: "Local version", value: "Strictly validated, restorable project state" },
      { label: "Apply to draft", value: "Replaces only the current local draft; the previous draft remains reachable through Undo" },
      { label: "Decide afterward", value: "Review the applied state, then deliberately save or discard it" },
      { label: "Audit log", value: "Chronological project events without an immutability guarantee" },
      { label: "Evidence bundle", value: "Files bound by cryptographic checksums (hashes) for external signing and independent review" },
      { label: "Production evidence", value: "Requires server-side, append-only, signed storage" }
    ],
    note: "Applying a version and all further editing steps stay local and change no Microsoft tenant. The “Signature confirmed” state applies only to the current browser check and must be cryptographically verified again after a reload.",
    manualTarget: "manual-audit"
  }
};

function deepFreeze(value) {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

export const CONTEXTUAL_HELP_TOPICS = deepFreeze(TOPICS);

export function contextualHelpById(id) {
  return CONTEXTUAL_HELP_TOPICS[String(id || "")] ?? null;
}
