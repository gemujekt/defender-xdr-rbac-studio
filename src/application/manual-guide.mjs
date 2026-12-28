const CHAPTERS = [
  {
    id: "manual-orientation",
    index: 1,
    label: "Orientation and review priorities",
    title: "Understand the working context and review priorities",
    summary: "The overview separates data origin, trust state, and the need for action before you examine individual roles or permissions.",
    route: "overview",
    actionLabel: "Open overview",
    searchTerms: "overview access model working context function catalog demo demo notice sample data import own data local model file direct retrieval scenario review priority key metric review success active projects month utc not evaluable header storage state timeliness captured session only",
    prerequisites: "First clarify whether demo data, a local model, a file data state, a read-only direct retrieval, or a local scenario is open. The context badge in the header and the title of the browser tab name the view and the tenant.",
    steps: [
      { title: "Use the demo notice", body: "On the first start with demo data, a notice above the overview explains that all content is sample data unrelated to a real tenant. “Import your own data” opens “Data import and output”, “Open quick start” leads to this chapter, and “Hide notice” hides the notice permanently in this browser." },
      { title: "Open the working context", body: "In the header, open the button that shows the tenant name and the context badge. In read-only mode you see the tenant ID, model mode, and sources; to make changes, first activate editing mode." },
      { title: "Read the storage and data state indicator", body: "The status indicator in the header separates two statements: whether the local project is saved, for example “Unsaved draft” or “Session only, not saved permanently”, and whether the data state is stale or incomplete. For a read-only direct retrieval it shows a single statement combining status and capture age; the tooltip gives the exact capture date." },
      { title: "Assess data trust", body: "Review schema, semantics, authenticity and integrity, completeness, deletion authority, and timeliness separately. A single green dimension does not confirm the entire data state." },
      { title: "Work on the most important finding", body: "The highlighted review priority names the most important finding. Outside editing mode, the button at the top right of the overview (“Review permission”, “Review device scope”, or “Review access”) leads to the affected view. In the work list, “Details” opens the associated finding, or “Decide” in editing mode." },
      { title: "Interpret review success correctly", body: "The key metric counts only completed review decisions with a responsible owner, decision, meaningful evidence, and an unambiguous UTC timestamp. A project counts as active in a UTC calendar month if explicit activity or a valid review decision was documented there. Invalid, incomplete, or duplicate measurement data deliberately result in “Not evaluable”." },
      { title: "Maintain the function catalog", body: "In editing mode, open the working context again and choose “Function catalog”. There, adjust only local function names and short names; stable identifiers and technical source values remain unchanged." }
    ],
    statusInterpretation: "“Ready” describes a technical model and evidence state. A conclusion on the substance results only from documented review decisions.",
    safetyBoundary: "Context and source time must be reviewed together before any approval. Demo data and local scenarios must not be presented as the current tenant state.",
    commonError: "Confusing a local target model with a directly collected actual state.",
    screenshot: "overview",
    screenshotAlt: "Overview with demo notice, working context, review priority, metrics, and evidence quality",
    screenshotCaption: "The overview connects the need for action with the current data and trust state."
  },
  {
    id: "manual-access",
    index: 2,
    label: "Effective access",
    title: "Trace effective access",
    summary: "The view explains which permissions a user or group receives and through which memberships, roles, assignments, and scopes they arise. It also answers the reverse question: who holds a permission, and who reaches a device scope.",
    route: "access",
    actionLabel: "Open effective access",
    searchTerms: "effective access assignment target user group membership role path permission confirmed modeled possible undetermined who can do this who has access reverse search by permission by device scope",
    prerequisites: "For reliable statements in the captured role model, identities, transitive group memberships, roles, and sources must be completely and currently observed. Portal activation and other permission models require their own evidence.",
    steps: [
      { title: "Select an assignment target", body: "Search by name, user name, or stable Entra ID and select exactly the identity to review. For large sets, page through all matches with “Next” and “Back”; each page shows at most 50 identities. The number “Permissions” counts each permission once and only if it applies now; permissions that are only eligible in PIM or have ended are named below it as “not active now”." },
      { title: "Filter by path status", body: "Filter by confirmed, modeled or possible, inactive, or undetermined. These states describe the evidence quality of the access path. If an identity has more than 25 paths, page through the path list below it; the count in the list header always covers all paths." },
      { title: "Open the cause", body: "Each path shows the group route, assignment, role, function, data source, and scope. Open the role or choose “Open in relationship graph” for technical detail." },
      { title: "Ask who holds a permission", body: "Choose “By permission” above the list and select a permission. The result names every person with the group, assignment, and role that lead to it. The number “Active” counts only access that applies now; assignments that are only eligible in PIM or have ended are listed as “Not active”. “Only in” names the data sources if the permission applies in fewer of them than usual, for example only in Microsoft Defender for Office 365. “Documented for” says the same for Entra roles that also have built-in access in Defender for Cloud Apps, which the documented mapping does not describe. “Included in” names the stronger permission that contains this one. In the role matrix, “Who can do this?” opens the same answer." },
      { title: "Ask who reaches a device scope", body: "Choose “By device scope” and select a device scope, and narrow the result to one permission if needed. Each way states why it applies: the assignment names the device scope, a group is on its access list, or it is an Entra role. Only Global Administrators and Security Administrators reach every device; for other Entra roles, access to device data may need more configuration, so they count at most as “Possible”. If the members of a group on the access list are not known, people with a role for devices appear as “Undetermined”. The details of a device scope offer “Who can access this device scope?”." },
      { title: "Check whether the list is complete", body: "The box above the list names everything that can keep a person out of it, for example an assigned group without known members, a role with actions that are not mapped to a permission, or an Entra role of which it is not known what it allows in Defender. Entra roles for which Microsoft documents no Defender permission, for example Billing Administrator, are not listed there. “Not assessed” names Entra roles whose built-in access in Defender for Cloud Apps is outside the documented mapping, for example Security Operator; the answer stays complete for Unified RBAC. “Assigned groups” lists every group whose members have the access, including members that this data state does not contain." }
    ],
    statusInterpretation: "“Undetermined” is not missing access. Under “Time basis and limits of the statement”, evaluation and data capture are shown separately. Timeliness is checked again at evaluation time; time-bound assignments that have expired in the meantime stay inactive. Unknown actions and retained objects are preserved without suggesting confirmed current access.",
    safetyBoundary: "No match proves at most the absence of active paths in the completely reviewed captured model. Legacy RBAC, Azure RBAC, and other services that were not collected are not ruled out. Known service identities remain unconfirmed because type support is incomplete.",
    commonError: "Using an incomplete membership collection as proof of missing access, or reading a list with the notice “The list may be incomplete” as the full list of people.",
    screenshot: "access",
    screenshotAlt: "Effective access with search for assignment targets and complete access paths",
    screenshotCaption: "Every effective permission remains traceable to the assignment target, role, source, and scope."
  },
  {
    id: "manual-matrix",
    index: 3,
    label: "Roles and permissions",
    title: "Compare roles and permissions",
    summary: "The roles × permissions matrix places custom Unified RBAC roles and additive built-in Entra roles side by side in the same functional structure.",
    route: "matrix",
    actionLabel: "Open roles × permissions",
    searchTerms: "roles permissions matrix read manage r m r+m inherited through entra catalog filter empty roles information button create role",
    prerequisites: "The permission catalog and all unknown actions from imported data are kept separate. An action that cannot be mapped must not be reinterpreted as a known permission.",
    steps: [
      { title: "Narrow the set of roles", body: "Use search and the source and role selection. The “Hide empty roles” setting removes only roles without any visible grant from the display." },
      { title: "Read the grant level", body: "The matrix cells abbreviate Read as “R”, Manage as “M”, and both levels as “R+M”; the legend also lists “Inherited through Entra” for permissions from built-in Entra roles. The information button of a permission explains the catalog path, permission ID, grant levels, and data sources." },
      { title: "Review the role profile", body: "The profile shows stable identifiers, assignments, data sources, and the complete permission coverage." },
      { title: "Search the central inventory", body: "Below the matrix is the “Central inventory” area. Search there by name, stable ID, scope, origin, or review status, narrow the object type if needed, and open the matching result." }
    ],
    statusInterpretation: "Built-in Entra roles take effect additively. A narrower Unified RBAC role does not take back their permissions.",
    safetyBoundary: "The permission catalog and effective access answer different questions; a catalog entry alone does not prove effective access.",
    commonError: "Mistaking an empty matrix cell for a reliable negative finding.",
    screenshot: "matrix",
    screenshotAlt: "Roles × permissions matrix with search field, selection filters, and permission columns",
    screenshotCaption: "Clearly labeled columns and information buttons make it easier to compare many functions."
  },
  {
    id: "manual-scopes",
    index: 4,
    label: "Device scopes",
    title: "Review device scopes and access lists",
    summary: "Device scopes (device groups in the Defender portal) combine rank, assignment rules, remediation level, and permitted Entra security groups with the role-based permissions.",
    route: "scopes",
    actionLabel: "Open device scopes",
    searchTerms: "device scopes device groups rank assignment rule remediation level access list default group ungrouped devices no access group entra groups create device scope",
    prerequisites: "Device scope IDs must be stable and unique. A similar name does not replace a technical assignment. Rules, rank, and access groups come from a portal record or a CSV file because Microsoft offers no public retrieval path for them.",
    steps: [
      { title: "Check the rank order", body: "A device belongs to exactly the first matching device scope, that is, the one with the smallest rank value. The default group, “Ungrouped devices” in the demo data, catches devices that match no other rule." },
      { title: "Read assignment and remediation", body: "The interface translates known Microsoft source values into clear English labels; the unchanged technical source value is preserved in the details. Longer assignment rules are shown on two lines. “Not in this data state” means that the imported file does not contain the value, for example because the device scope is known only from the device inventory; it does not mean that the value is empty." },
      { title: "Check the access groups", body: "The Entra access list determines who may see and operate the device scope. Without an access group, the scope can be open to all authorized portal users." }
    ],
    statusInterpretation: "“Default group” describes the catch-all rule. A scope without a restrictive access group carries the “No access group” badge in the list of device scopes, produces the finding “Device scope without access group”, and shows the value “Open” under “Access list” in the details.",
    safetyBoundary: "Device scopes add to role permissions but replace neither the role review nor the complete evaluation of additive Entra roles.",
    commonError: "Assigning by device name or an external identifier instead of the stable device scope ID."
  },
  {
    id: "manual-entra",
    index: 5,
    label: "Built-in Entra roles",
    title: "Classify additive Entra roles",
    summary: "Built-in Entra roles and time-bound assignments from Privileged Identity Management (PIM) extend the Defender permissions additionally and must therefore be evaluated together with Unified RBAC.",
    route: "entra",
    actionLabel: "Open built-in Entra roles",
    searchTerms: "entra roles built-in additive union assignment pim privileged catalog observed workload role mapping activation sentinel exchange identity saas",
    prerequisites: "Direct, group-based, and active or eligible PIM assignments require a traceable source state.",
    steps: [
      { title: "Distinguish the role source", body: "Identify whether a role is known only from the catalog or was actually observed in the open data state." },
      { title: "Trace the assignments", body: "Review direct and inherited assignments and their time status. Incomplete group memberships remain visible." },
      { title: "Assess the additive effect", body: "Compare the Entra effect with the identity’s Unified RBAC roles. The union of all active role models is what counts." },
      { title: "Look up workload role mappings", body: "Below the role cards, “Workload role mappings” lists what an existing workload role becomes when its workload is activated in Unified RBAC, for Defender for Endpoint, Email & collaboration, Exchange Online, Defender for Identity, SaaS Security, Defender for Cloud and Microsoft Sentinel. The search field filters these tables as well." }
    ],
    statusInterpretation: "A role without an origin badge comes from the bundled catalog. The “Imported from Microsoft Graph” badge additionally confirms that the role was observed in the open source state.",
    safetyBoundary: "A local role restriction cannot revoke additively granted Entra permissions.",
    commonError: "Reviewing only custom roles and overlooking privileged Entra assignments."
  },
  {
    id: "manual-plan",
    index: 6,
    label: "Change plan",
    title: "Plan changes safely",
    summary: "The plan compares the saved baseline with the local scenario, shows the scope of impact, and produces a conservative restore plan as a trial run.",
    route: "plan",
    actionLabel: "Open change plan",
    searchTerms: "change plan scenario comparison baseline scope of impact restore trial run migration approval conditions",
    prerequisites: "A reliable comparison requires a saved baseline, an open local draft, and sufficiently complete sources. Without an open draft, a button leads to “Edit” in the header and briefly highlights it.",
    steps: [
      { title: "Read the scenario comparison", body: "Review added, changed, and removed objects as well as all affected access paths." },
      { title: "Assess the scope of impact", body: "Directly and indirectly affected roles, assignment targets, assignments, scopes, and device scopes are shown separately." },
      { title: "Meet the approval conditions", body: "Clarify data trust, open findings, unknown actions, migration mappings, and restorability before any external implementation." },
      { title: "Find the guided migration", body: "The guided Unified RBAC migration is not in the change plan but in the relationship graph. There, open “Open plan and gaps” to edit the mapping, gaps, acceptance, and fallback plan." }
    ],
    statusInterpretation: "A met approval condition confirms only the local plan. It does not authorize any change in the Microsoft tenant.",
    safetyBoundary: "The notice “No changes in the tenant” applies without exception: the application has no execution path for tenant changes. Switchover and fallback take place in a separate, externally authorized process.",
    commonError: "Equating a complete local trial run with an approved production implementation."
  },
  {
    id: "manual-graph",
    index: 7,
    label: "Relationship graph",
    title: "Examine role and access paths in the relationship graph",
    summary: "The relationship graph connects roles, assignment targets, data sources, functions, and scopes, and offers an equivalent semantic list view on small screens.",
    route: "graph",
    actionLabel: "Open relationship graph",
    searchTerms: "relationship graph node edge role path search zoom in zoom out pan arrow keys shift list view small screens keyboard operation",
    prerequisites: "Select at least one role. For large models, a role set limited by subject matter is recommended.",
    steps: [
      { title: "Define the set of roles", body: "Search for roles in the selection field, mark the set you need, and apply the selection. The result status shows the number of visible matches." },
      { title: "Examine a relationship", body: "Point at a node or move the keyboard focus to it to trace its complete path; unrelated objects fade. Select a node to see related roles and connected objects. Several assignments can share a data source or a scope. A role, an assignment, or an assignment target shows only the scopes of its own assignments; a data source or a scope shows every assignment through it, and the lists beside the graph name the assignment behind each entry. Search leads directly to matching nodes. Data sources appear with short names such as “Endpoint” or “Sentinel”, unless you set your own short name under “Data sources” in the working context." },
      { title: "Adjust the display", body: "Use the plus and minus keys to zoom in or out. The arrow keys pan the view, in larger steps together with the Shift key. The digit key 0 resets the view; the F key and the “Fit” button fit it completely. The graph opens fitted to the window; a very large selection opens at 70 percent, centred on the selected object. On small screens, the list view shows the same relationships without a wide drawing area." },
      { title: "Export the graph", body: "SVG and PNG show the graph with the current selection. draw.io creates one page for each selected role. All three contain only the drawn nodes: at most 12 assignment targets for each assignment and 12 scopes for each data source of an assignment. The JSON project file and the XLSX file contain all of them." }
    ],
    statusInterpretation: "A displayed edge is a modeled relationship. “Active in the model” follows the same rules as “Effective access”. If a device scope comes from an access list and is not named in the assignment, the permission evidence says so. Its reliability still depends on the source and trust state.",
    safetyBoundary: "The relationship graph visualizes relationships but calculates no additional authority and changes no model data.",
    commonError: "Interpreting a hidden role as nonexistent, although it is merely not part of the current selection."
  },
  {
    id: "manual-data",
    index: 8,
    label: "Data import and output",
    title: "Import, assess, and export data",
    summary: "Project files, tenant data states, Microsoft Graph data packages, and CSV files from the Defender portal go through a shared trust assessment; outputs stay local.",
    route: "io",
    actionLabel: "Open data import and output",
    searchTerms: "data import export read file jump bar assessment assumption cloud environment tenant overview update data state retrieve current data no new data state last complete state collection run failed attempts technical details request id single-file html appearance project json csv graph package schema semantics integrity completeness deletion authority timeliness read access bff retrieval service correction editor diagnostic report line column local data recovery missing role definition appscope scope check again",
    prerequisites: "Keep the source file and its independent proof of origin. Publisher or state information in a file is initially only a claim. Import project files in editing mode; update a read-only data state instead while no draft is open.",
    steps: [
      { title: "Read the file and choose the format", body: "For a data import, activate editing mode, open “Data import and output”, and choose “Read file”. The “Read file” card is at the top of the page, before the current data state and the tenant overview; the jump bar above it leads directly to every area of the page. In view mode, the card explains the route through “Edit” in the header and offers a button that leads there. Files up to 32 MB with at most 1,000,000 data values are read; a project holds at most 20,000 assignment targets and group members. Project JSON preserves the working model; CSV does not contain every device or origin property. In a CSV, write dates as YYYY-MM-DD or DD.MM.YYYY. The review names every value of a CSV that was not understood, with its line." },
      { title: "Check the assessment assumption", body: "Below the file selection, the collapsed “Assessment assumption” row shows the assumed cloud environment and its maturity level. Change “Cloud environment for the assessment” only if the data state comes from a different Microsoft cloud. The selection controls only the assessment; it configures neither a Microsoft Graph endpoint nor an access token." },
      { title: "Correct a rejected file yourself", body: "“Correct data import” leaves the project state unchanged. The dialog names the detected data format, begins with the error message and a numbered guide, and offers filterable diagnostics, a data-minimizing diagnostic report, and, for files up to 2 MB, a JSON or CSV correction editor. For a JSON syntax error, the message names the line and column; “Show location in correction editor” jumps straight there. After correcting, choose “Check changed file again”. The full trust check is not weakened. A wrong checksum cannot be corrected here: exports created with version 0.4.1 or older often carry one, so export again with the current scripts." },
      { title: "Limit local data recovery correctly", body: "If a new export is not available, the error dialog can isolate readable roles, assignment targets, and scopes into an explicitly untrusted local recovery project. Confirm this fallback only for a local analysis. Schema, integrity, completeness, and deletion authority remain unconfirmed; signed tenant data states are not recovered by bypassing their signature." },
      { title: "Decide on repairable deviations", body: "“Prepare data import” summarizes what must be clarified before the import: “Automatic repairs” such as duplicated values, “Assignment targets to resolve”, “Role definitions to resolve”, “Actions to map”, and “Scopes to resolve”. Keep, map, or discard each case deliberately. Assignment targets and access groups without a directory object are preselected as placeholders and stay marked as “Missing object” in the views. Missing roles are kept as placeholders without any permission assumption. Unknown actions and scopes are kept unchanged as raw data by default; manual function and data source mappings are logged separately." },
      { title: "Choose a new project or an addition", body: "“Create new local project from this file” saves the previous state as a local version and replaces roles, assignment targets, device scopes, and imported Entra roles with no remainder. “Add file to the existing local project” merges additively and is not available for a file of another tenant. Adding a file never removes review decisions or policy packs, and fewer group members replace the stored ones only after a confirmation. If both sides decided differently on a finding, the newer decision is kept and named in the dialog. If several existing assignment targets fit one in the file, choose the one that is meant. Names that the file gives to permissions or data sources are listed next to the Microsoft names. A local project replacement creates no deletion authority in the Microsoft tenant." },
      { title: "Review the trust dimensions", body: "Assess schema, semantics, authenticity and integrity, completeness, deletion authority, and timeliness separately before you confirm the import into the draft. The timeliness row names the capture time, age, and the permitted maximum age. A project file keeps the capture time of its data state; the time at which the file was saved is shown separately. For a CSV or a local model it says “Capture time not in this file”. While conflicts are open, the dialog footer shows their number and jumps to the first open conflict when clicked." },
      { title: "Get a data state of your own tenant", body: "The application does not sign in to Microsoft and cannot create a data state itself. The file comes from the PowerShell exporter “Export-DefenderRbacSnapshot.ps1” in the project repository; the optional setup script “Initialize-DefenderRbacAccess.ps1” prepares the read-only app registration it needs and prints the export commands. The README chapter “Connect your tenant” describes the three commands and the way for organizations that block device code sign-in. Roles, assignments, and groups are only read; the app registration is the single change in the tenant, and you can remove it again." },
      { title: "Update the data state", body: "Renew an imported data state on the “Current data state” card with “Refresh data state”, and a direct retrieval with “Retrieve current data”. Both are possible only while no draft is open and go through the same guided review, the dialog “Review data state update”; confirm it with “Update data state”. A data state of another tenant replaces the demo model or the previous tenant completely; the previous state is saved as a local version first. If the file lacks PIM, Entra assignment or membership data that the current data state has, the dialog asks for a confirmation. It also does so if the file is older than the current data state, and names both capture times. “Groups with changed members” and the notice below it show who gains or loses access before you confirm. The context badge in the header then reads “FILE DATA STATE”. If the retrieval service returns the same data state as at the last import, the dialog reports “No new data state”; “Open review anyway” shows it regardless. Afterwards, “What changed?” on the same card compares the new data state with the previous one; the chapter on versions describes the comparison." },
      { title: "Use the tenant overview", body: "“Open tenant overview” is available only when the application is provided together with the read-only retrieval service, locally for example through “npm run dev:live”, and no draft is open. Search only within the tenants reported by the retrieval service. Each row names the status of the latest data state (for example “Complete”, “Partial”, “Stale”, “Failed”, “No valid data state”, or “Data state rejected”), its capture time, and, if reported, the last collection run with failed attempts and the next attempt. If the latest state is incomplete or rejected, the review or error dialog offers “Review last complete state”." },
      { title: "Classify errors in direct retrieval", body: "An error dialog for direct retrieval never changes the local data state. It explains the cause in plain language; error code, HTTP status, and request ID are under “Technical details”. In the local preview, every rejected request appears with this request ID in the terminal of the retrieval service. “Try again” appears only if a new attempt has a chance of success, for example when the retrieval service is temporarily unreachable." },
      { title: "Understand read-only direct retrieval", body: "The browser uses only fixed read paths under the same web address as the application. These paths use only the HTTP GET method, that is, retrievals without write effect. The Microsoft access token stays on the server; redirects, write methods, and freely selectable targets are blocked. The result is a time-bound snapshot, not a continuous connection." },
      { title: "Configure the appearance", body: "Activate editing mode and, under “Generate custom application”, choose the “Appearance” button. Set the application name, subtitle, color scheme, start appearance, and optionally a logo, apply the entries to the draft, and save it." },
      { title: "Create the single-file HTML", body: "After saving, choose “Functional single-file HTML”. The generated file contains the saved project state and the configured appearance, works on its own in the browser, and uses its own browser storage, separate from other outputs. It has no network access by design; the read-only direct retrieval from the step “Understand read-only direct retrieval” is therefore never available in it. The file holds a project of up to 32 MB. If its project cannot be loaded, it shows an error and never sample data." },
      { title: "Produce a suitable output", body: "Choose project file, report, table, configured standalone application, or evidence bundle according to the recipient and the purpose of the review. The Markdown, HTML, and print reports name the source, age, and status of the data, the scopes of every assignment, and the holders of Entra roles with active and eligible assignments apart. Objects that the latest data state no longer contains are marked “Not currently observed”. Permissions that Microsoft includes in others, for example soft actions in hard actions, are marked as included and not counted as granted in the reports, in the XLSX sheet “Matrix”, and in the graph; the roles CSV and the sheet “Roles” list granted permissions only, with their stable IDs in “Permission IDs”. The XLSX file also lists every assignment target with its type, UPN, and ID, and all source notices on the sheet “Data state”." }
    ],
    statusInterpretation: "“With repairs” confirms the semantics of the derived working copy. “Checksum matches, not signed” means that the content is unchanged since the checksum was calculated; who created the file is not verified. “Original checksum matches, not signed” says the same about the unchanged source file of a repaired working copy. “Read-only” describes the technical retrieval boundary, not completeness, integrity, or timeliness of the source.",
    safetyBoundary: "A data import from a file receives no deletion authority without an externally confirmed chain of trust. For direct retrieval, tenant changes are technically excluded; the secondary indicator “tenantWrite=false” confirms that nothing in the Microsoft tenant can be created, changed, or deleted.",
    commonError: "Choosing additive mode and then expecting a complete project replacement, or treating a partial state as a complete backup and missing objects as tenant deletions.",
    screenshot: "io",
    screenshotAlt: "Data import and output view with jump bar, the “Read file” card, the current data state, the tenant overview, and the output formats",
    screenshotCaption: "Read file, current data state, tenant overview, and output formats follow in a fixed order; the jump bar leads directly to every area."
  },
  {
    id: "manual-assurance",
    index: 9,
    label: "Findings and policy packs",
    title: "Decide on findings and secure evidence",
    summary: "Built-in and additionally imported review rules produce traceable findings. Every editing step binds the reviewing identity, owner, and rationale; evidence and the next review date are mandatory depending on the decision.",
    route: "overview",
    actionLabel: "Open the findings work list",
    searchTerms: "finding policy pack community responsible person decision evidence exception next review attestation evidence bundle signature",
    prerequisites: "Editing mode must be active; otherwise the work list opens only “Details” instead of “Decide”. The affected model state, the stable identifier of the finding, and the bound evidence must be traceable before the decision.",
    steps: [
      { title: "Classify the finding", body: "Review the origin, rule, affected object, severity, and the listed evidence items. Each item names role, function, and grant level in readable form; the technical data path appears in small type below. Community policy packs run no program code. The work list is divided into pages of 50 findings." },
      { title: "Classify the finding provisionally", body: "Outside editing mode, the finding notes that to decide you must first choose “Edit” in the header. An open finding then initially offers only “Triage provisionally”. Only after that are “Accept risk”, “Confirm as remediated”, and “Time-limited exception” available." },
      { title: "Document responsibility and decision", body: "Record the reviewing identity, the responsible person or group, the decision, the rationale, and the evidence note." },
      { title: "Set a time limit", body: "A risk acceptance requires the next review date. An exception additionally requires an expiry date; the review date must not be after this expiry. When one of these dates has passed, the finding is open again in the overview, the work list, and every report, with the label “Exception expired” or “review overdue”." },
      { title: "Secure the evidence bundle", body: "Export the project and the bound trust evidence as files, sign the review conclusion outside the browser, and then check together whether the signature is confirmed, the sources are bound, and the subject-matter state is unchanged." }
    ],
    statusInterpretation: "“Resolved”, “Risk accepted”, and “Exception” are different review decisions and remain traceable through the bound identifier of the finding.",
    safetyBoundary: "Publisher information of a policy pack and the identity behind a public key require an external trust decision.",
    commonError: "Using a locally saved review decision without external identity or signature evidence as immutable production evidence."
  },
  {
    id: "manual-audit",
    index: 10,
    label: "Versions and audit log",
    title: "Master versions, the audit log, and data recovery",
    summary: "Local versions protect working states from silent overwriting between parallel browser tabs; the project log, by contrast, remains changeable project content.",
    route: "audit",
    actionLabel: "Open versions and audit log",
    searchTerms: "what changed compare versions difference gained lost access first captured no longer observed versions audit log signature public key data recovery recovery damaged raw data export reset delete all local data storage conflict browser storage version storage usage 32 mb session only browser storage unavailable unreadable json file single-file html browser tab restore rename export version delete",
    prerequisites: "Named versions must be strictly validated. Production evidence additionally requires server-side, append-only, signed storage.",
    steps: [
      { title: "Save a version", body: "Before important review or editing steps, use “Save version” to save a named, validated state. The dialog shows how much of the local version storage is used (up to 10 versions and at most 32 MB). If the space is not enough, it announces which older versions will be removed; a single version that is too large is rejected, and you save the project as a JSON file instead. A safe revision comparison detects parallel changes and prevents silent overwriting." },
      { title: "See what changed", body: "Choose “Compare” for a version, “What changed?” on the “Current data state” card, or “Show changes” in the overview. “People and groups” shows who has more or less access and why, for example a new group membership, a changed role, an ended PIM activation, or a data source that is no longer activated. “Roles and other objects” lists the changed roles, assignments, group members, and device scopes. Each state is evaluated at the time it was captured." },
      { title: "Read uncertain changes correctly", body: "“No longer observed” means that an object is missing in the newer file; a file is no proof of deletion. “First captured” and “No longer captured” mean that only one of the two states contains this kind of data, for example because the newer export includes group members. “Undetermined” names a role that a person gained or lost without the data stating what it allows. These entries count as “Not certain” and never as gained or lost access. Versions of another tenant cannot be compared." },
      { title: "Restore a version", body: "First start editing mode and choose “Apply to draft” for the version you want. After confirmation, the checked version replaces only the current local draft; the previous draft stays in its undo history. An applied data state keeps its marking until you change it; with the first change it becomes a scenario. Review the applied state and then deliberately save or discard it. Nothing is changed in the Microsoft tenant." },
      { title: "Manage a version", body: "End an open draft before you rename a version, export it as a JSON file, or delete it. If an action is blocked, the associated information button explains the specific reason. Deleting a version does not change the current project model." },
      { title: "Recognize session-only operation", body: "If the browser blocks the storage of this page, for example through blocked site data, the application reports “Browser storage unavailable” and the header shows “Session only, browser storage blocked”. Changes then apply only until the tab is closed; export important states with “Export project as JSON file” or “Export draft as JSON file”. If the saved project is only temporarily unreadable, the application reports that the local data cannot be read reliably and offers “Reload page”; the saved data remains unchanged." },
      { title: "Resolve a storage conflict", body: "If the application reports “Save conflict detected”, first export the rejected local state as a file. Then deliberately load the newer revision; there is no automatic merge or silent overwriting." },
      { title: "Classify the audit log", body: "The local log documents project events but is neither immutable nor signed on the server." },
      { title: "Check a signed review conclusion", body: "Choose the signed review conclusion, public key, source project, and bound trust evidence. Only this completely checked combination leads to the state “Cryptographically confirmed in this session”; otherwise the evidence stays “Still open” or is shown as “Superseded”." },
      { title: "Recover damaged storage", body: "In data recovery mode, normal views, editing, and outputs stay blocked. First save the raw data as a file; only then are restoration or a deliberately confirmed reset offered." },
      { title: "Delete local data completely", body: "The “Delete all local data” button removes only project and version data from browser storage. Beforehand, the confirmation dialog offers “Back up project as file first”; details on storage locations are collapsed under “Technical details”. Embedded baseline data remains a physical part of an already generated single-file HTML; it can be removed from it only by deleting that file or by generating a new single-file HTML from a cleaned project." }
    ],
    statusInterpretation: "The state “Cryptographically confirmed in this session” applies only to the current browser check. After a reload, the application requires “Renewed cryptographic check required”, and after a change to the subject matter, “Superseded”.",
    safetyBoundary: "Damaged raw data is never silently replaced or overwritten with demo data. “Delete all local data” cleans only browser storage; embedded baseline data requires deleting or regenerating the single-file HTML.",
    commonError: "Equating the changeable project log with a tamper-proof external audit store."
  },
  {
    id: "manual-edit",
    index: 11,
    label: "Editing mode",
    title: "Edit changes as a local scenario",
    summary: "Editing mode keeps related changes in a local draft and protects the saved baseline until you deliberately save or discard the draft.",
    route: "overview",
    actionLabel: "Go to overview",
    searchTerms: "edit editing activate draft scenario undo redo save discard dialog unsaved local risk change plan apply in this session draft as json file",
    prerequisites: "Editing is possible only in a local, unlocked project state. Read-only sources are never changed directly.",
    steps: [
      { title: "Start editing", body: "Choose “Edit” in the header and confirm “Activate editing”. On very narrow screens, the switch shows only the pencil icon. The action area on small screens shows the number and state of the draft changes." },
      { title: "Adjust the model", body: "Edit roles, assignment targets, data sources, and device scopes within the same scenario. Dialogs warn before unsaved input is lost." },
      { title: "Check the impact", body: "Use scenario comparison, scope of impact, and findings before you save the local draft." },
      { title: "Finish deliberately", body: "“Save” opens a summary with the number of new, changed, and removed objects and the risk level; “Open change plan” leads to the detailed review. If the draft removes many objects, the dialog warns before saving. After confirmation, the application applies the draft as a new local revision; Discard restores the unchanged baseline." },
      { title: "Finish without permanent storage", body: "If no verified browser storage is available, the dialog asks “Apply changes for this session?”; “Apply in this session” keeps the state only until the tab is closed. If saving fails, the dialog reports “Draft not saved” and offers “Export draft as JSON file”; the draft stays open." }
    ],
    statusInterpretation: "“Unsaved draft” means only that local changes are open; the narrow bar additionally shows the number of changes. Nothing was changed in the Microsoft tenant.",
    safetyBoundary: "Undo and Redo apply only within the current draft session; the saved state remains unchanged until you save.",
    commonError: "Interpreting the “Go to overview” button as the start of editing; the mode is activated only through “Edit” in the header."
  },
  {
    id: "manual-terms",
    index: 12,
    label: "Terms and operation",
    title: "Terms, keyboard operation, and appearance",
    summary: "Consistent terminology, visible focus, and equivalent ways to operate by keyboard and on small screens support shared review.",
    route: null,
    actionLabel: null,
    searchTerms: "terms glossary keyboard focus esc key zoom appearance dark appearance display system setting notices close blocked action small screen accessibility assignment target data source scope evidence bundle",
    prerequisites: "Use the stable IDs shown in the interface when names are similar or changeable.",
    steps: [
      { title: "Operate with the keyboard", body: "The Tab key moves between controls. The Enter key or the Space key activates buttons. The Escape key (Esc) closes menus, information windows, and dialogs, or clears an active search." },
      { title: "Adjust the appearance", body: "The browser zoom level scales the entire interface. Switch on the dark appearance with the “Activate dark appearance” button (moon icon) in the header, or on small screens in the “More” menu under “Appearance” with “Dark appearance”. On first start, the application follows your device’s system setting. Both appearances preserve contrast, focus, and the meaning of the status indicators." },
      { title: "Understand notices and blocked actions", body: "Notices appear at the bottom right. Success messages disappear after a few seconds; errors and warnings stay until you choose “Close notice”. If a dialog is open, errors appear directly in it. Blocked buttons in the header such as “Undo”, “Redo”, or “Save version” remain reachable: a click or the Enter key explains why the action is currently unavailable." },
      { title: "Use alternatives on small screens", body: "The main navigation shows four labeled destinations and “More”. On small screens, wide tables and the relationship graph have equivalent, clearly structured card or list views." }
    ],
    statusInterpretation: "Color is never the only status information; text, icon, and accessible name convey the same meaning.",
    safetyBoundary: "Technical product names, HTTP methods, API paths, JSON keys, and unchanged source values are preserved as secondary information.",
    commonError: "Interpreting a translated display as a change to the underlying technical source value.",
    glossary: [
      { term: "Assignment target", definition: "User or Entra security group that a role assignment refers to. For a group, the permissions apply to its members through verified memberships." },
      { term: "Data source", definition: "Defender workload (for example Microsoft Defender for Endpoint) that a role assignment applies to." },
      { term: "Scope", definition: "Technical limit of an assignment, for example tenant, device scope, or custom application scope." },
      { term: "Data state", definition: "Versioned, time-bound source state from a tenant or a file." },
      { term: "Evidence bundle", definition: "Files bound by cryptographic checksums (hashes) from the model, trust evidence, and review decisions for external signing and independent review." },
      { term: "Drift", definition: "Provable difference between a reference state and a later captured data state." }
    ]
  }
];

function deepFreeze(value) {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

export const MANUAL_GUIDE_SECTIONS = deepFreeze(CHAPTERS);

const routeTargets = {};
for (const section of MANUAL_GUIDE_SECTIONS) {
  if (section.route && !Object.hasOwn(routeTargets, section.route)) routeTargets[section.route] = section.id;
}
export const MANUAL_ROUTE_TARGETS = deepFreeze(routeTargets);

export function manualGuideSectionById(id) {
  return MANUAL_GUIDE_SECTIONS.find(section => section.id === String(id || "")) ?? null;
}
