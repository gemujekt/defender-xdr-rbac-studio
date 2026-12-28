# Defender coverage validation, December 2026

Status: current validation record  
Retrieval date of every Microsoft Learn page cited here: 5 December 2026  
Valid for: Defender XDR Access Assurance Workbench 0.5.1  
Authoritative status document: `docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`

## Purpose and method

This record compares what Microsoft Defender XDR Unified RBAC offers today with
what the application models, imports and displays. Every row names the
Microsoft Learn page that was read, the coverage result and what changed or why
an item stays open.

Method:

1. The Microsoft Learn pages were retrieved on 5 December 2026 and read in
   full. Where a page states its own last update, that date is given.
2. Each documented capability was compared with the permission catalog, the
   data-source catalog and the built-in Entra role table in
   `src/presentation/index.template.html`, the action definition pack in
   `definitions/microsoft-defender-actions.v3.json`, the collectors
   (`Export-DefenderRbacSnapshot.ps1`, `src/powershell/`,
   `src/infrastructure/collector/`), the schemas and the documents.
3. Catalog entries were added or corrected only where Microsoft Learn provides
   literal wording. Technical identifiers that Microsoft Learn does not publish
   (Graph action strings, application scope tokens) were not invented. They
   are listed as open items (fail-closed rule, assumption
   `A9-action-mapping-is-exact`).

No tenant was available. Nothing in this record is tenant evidence.

Coverage values:

- **covered**: modeled, displayed and, where Microsoft publishes a technical
  contract, imported;
- **partially covered**: modeled and displayed from the Microsoft catalog, but
  a technical identifier or a read path is not published, so an import keeps
  the raw value and marks it for review;
- **not covered**: outside the application's model, with the reason stated.

## Sources

| Key | Microsoft Learn page | Page last updated |
| --- | --- | --- |
| S1 | [Permissions in Microsoft Defender unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/custom-permissions-details) | 9 November 2026 |
| S2 | [Microsoft Defender unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/manage-rbac) | 5 December 2026 |
| S3 | [Activate Microsoft Defender unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/activate-defender-rbac) | 5 December 2026 |
| S4 | [Create custom roles with Microsoft Defender unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/create-custom-rbac-roles) | 5 December 2026 |
| S5 | [Map existing RBAC permissions to unified RBAC permissions](https://learn.microsoft.com/en-us/defender-xdr/compare-rbac-roles) | 5 December 2026 |
| S6 | [What's new in Microsoft Defender unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/whats-new-in-microsoft-defender-urbac) | 5 December 2026 |
| S7 | [Configure Microsoft Sentinel scoping (row-level RBAC)](https://learn.microsoft.com/en-us/defender-xdr/scoping) | 5 December 2026 |
| S8 | [Configure scoped access for identity security](https://learn.microsoft.com/en-us/defender-for-identity/configure-scoped-access) | 17 November 2026 |
| S9 | [Manage cloud scopes and unified RBAC](https://learn.microsoft.com/en-us/azure/defender-for-cloud/cloud-scopes-unified-rbac) | 20 October 2026 |
| S10 | [Edit, delete and export roles](https://learn.microsoft.com/en-us/defender-xdr/edit-delete-rbac-roles) | 5 December 2026 |
| S11 | [Manage access with Microsoft Entra global roles](https://learn.microsoft.com/en-us/defender-xdr/m365d-permissions) | 5 December 2026 |
| S12 | [Microsoft Entra built-in roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference) | 12 November 2026 |
| S13 | [roleManagement resource type (Graph beta)](https://learn.microsoft.com/en-us/graph/api/resources/rolemanagement?view=graph-rest-beta) | 21 July 2025 |
| S14 | [List roleDefinitions (Graph beta)](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-beta) | 20 August 2025 |
| S15 | [List unifiedRoleAssignmentMultiple (Graph beta)](https://learn.microsoft.com/en-us/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta) | 20 August 2025 |
| S16 | [List customAppScopes (Graph beta)](https://learn.microsoft.com/en-us/graph/api/unifiedrbacapplicationmultiple-list-customappscopes?view=graph-rest-beta) | 6 August 2025 |
| S17 | [unifiedRbacApplicationMultiple resource type (Graph beta)](https://learn.microsoft.com/en-us/graph/api/resources/unifiedrbacapplicationmultiple?view=graph-rest-beta) | 21 July 2025 |
| S18 | [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference) | 3 December 2026 |
| S19 | [List roleEligibilityScheduleInstances (Graph v1.0)](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0) and [List roleAssignmentScheduleInstances (Graph v1.0)](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0) | 13 November 2025 |
| S20 | [List machines API](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines) and [Supported Defender for Endpoint APIs](https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-list) | 5 December 2026 |
| S21 | [Create and manage device groups](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups) | 5 December 2026 |
| S22 | [Manage unified RBAC in multitenant management](https://learn.microsoft.com/en-us/defender-xdr/mto-urbac) | 5 December 2026 |

## 1. Permission model

Microsoft documents 35 named permissions in S1. Nine of them have both a read
and a manage level, which yields 44 atomic grants. The catalog holds all 35.

| Permission group in S1 | Permissions | Catalog IDs | Coverage | Result of this validation |
| --- | --- | --- | --- | --- |
| Security operations, Security data (established) | Security data basics (read); Alerts, Response, Basic live response, Advanced live response, File collection, Email & collaboration quarantine, Email & collaboration advanced actions (manage) | `sec.data.basic`, `sec.alerts`, `sec.response`, `sec.live.basic`, `sec.live.advanced`, `sec.file.collection`, `sec.email.quarantine`, `sec.email.advanced` | covered | Labels and descriptions follow the literal Microsoft names. Alternative short names stay importable as aliases. Email actions have no documented Graph action string of their own and are reachable only through the observed aggregate action. |
| Security operations, Security data (automation) | Automation rules (read, manage); Playbooks (read, manage); Integrations (read, manage) | `sec.automation.rules`, `sec.playbooks`, `sec.integrations` | partially covered | Covered in the matrix, role editor, exports and name-based imports. No Graph action string is published, see open item O1. |
| Security operations, Security data (actions) | Execute query actions, Execute soft actions, Execute hard actions, Approve soft actions, Approve hard actions (manage) | `sec.actions.query`, `sec.actions.soft`, `sec.actions.hard`, `sec.approve.soft`, `sec.approve.hard` | partially covered | Covered in the matrix, role editor, exports and name-based imports. The documented inclusion chain (hard includes soft includes query) is stated in the descriptions; the application does not derive implied grants. No Graph action string is published, see O1. |
| Security operations, Raw data (Email & collaboration) | Email & collaboration metadata, Email & collaboration content, Email & collaboration content: Emails associated with alerts, Email & collaboration content: Quarantine Emails (read) | `raw.email.metadata`, `raw.email.content`, `raw.email.alertContent`, `raw.email.quarantineContent` | covered | Names follow the literal wording. The four-alert-type limit of the alert content permission is stated. Individual Graph action strings are not published; only the observed aggregate action maps them. |
| Security posture, Posture management | Vulnerability management (read); Exception handling, Remediation handling, Application handling, Security baseline assessment (manage); Exposure Management (read, manage) | `posture.vulnerability`, `posture.exception`, `posture.remediation`, `posture.application`, `posture.baseline`, `posture.exposure` | covered | Names follow the literal wording. Security baseline assessment and Exposure Management (manage) have no published Graph action string, see O1. |
| Security posture, AI code scan | Run scan, Upload results (manage); Scan results (read, manage) | `ai.scan.run`, `ai.results.upload`, `ai.results` | partially covered | Names follow the literal wording. S1 carries no preview marker for this group, so the catalog carries none. No Graph action string is published, see O1. |
| Authorization and settings | Authorization (read, manage); Core security settings (read, manage); Detection tuning (manage); System settings (read, manage) | `auth.authorization`, `auth.core`, `auth.detection`, `auth.system` | covered | Descriptions follow S1. Detection tuning has no individual published action string; only the observed aggregate action maps it. |
| Data operations (Preview) | Data (manage); Analytics Jobs Schedule (read, manage) | `data.manage`, `data.analyticsSchedule` | partially covered | Names follow the literal wording; preview flag confirmed by S1. No Graph action string is published, see O1. |

Statements that apply to the whole model:

| Capability | Evidence | Coverage | Note |
| --- | --- | --- | --- |
| Read and manage as separate levels | S1 | covered | Each dual-level permission keeps separate read and manage states. |
| "All read-only permissions" and "All read and manage permissions" add future permissions automatically | S4 | partially covered | The application stores the resulting grants, not the selection mode. Graph delivers such a role as aggregate actions; the observed aggregates are mapped, every other aggregate stays raw. A new Microsoft permission therefore appears as unmapped until the pack is reviewed. |
| Workload applicability of a permission | S1 ("all permissions are applicable to all supported workloads" unless stated) | covered | The eight new permissions are assigned to all data sources on the basis of this general statement. Microsoft publishes no per-workload table for them. |
| Built-in Unified RBAC roles for Microsoft Sentinel (Defender Unified RBAC Reader, Responder, Contributor and Responder, Scoped Reader, Data Manager) | S5 | partially covered | Imported like any role definition that Graph returns. The bundled workload role mapping reference lists the five built-in roles with their documented permissions; their identifiers are not published, so an imported role is not matched to them automatically. |

## 2. Data sources, activation and scope types

| Data source or scope | Evidence | Coverage | Result of this validation |
| --- | --- | --- | --- |
| Microsoft Defender for Endpoint, device groups as scope | S2, S4, S21 | covered | Unchanged. Device-group rules, rank, remediation level and access groups still have no public read path (assumption `A8-device-groups-need-portal-evidence`). |
| Microsoft Defender Vulnerability Management | S2 | covered | Unchanged. |
| Microsoft Defender for Office 365 | S2, S3 | covered | Unchanged. Recorded: Unified RBAC is the default for new Plan 2 organizations since July 2026; Exchange Online PowerShell and Security & Compliance PowerShell keep their own roles. |
| Microsoft Defender for Identity, scoped access by Active Directory domain or organizational unit | S2, S8 | covered | Note extended: Microsoft lists experiences where scoping is unavailable. |
| Microsoft Defender for Cloud Apps | S2, S6 | covered | Status kept as preview. S2 still marks the row "(Preview)" although S6 reports worldwide availability since December 2025. The discrepancy is displayed, not resolved. |
| Microsoft Defender for Cloud, cloud scopes | S2, S4, S9 | covered | S9 defines cloud scopes (preview) as groupings of Azure subscriptions, AWS accounts, GCP projects, DevOps organizations and registries; S4 additionally names subscriptions, resource groups and individual resources. Labels and the note say "Cloud scope". Scope values are kept as delivered or entered; the membership of a cloud scope has no published read path. Active by default. |
| Microsoft Security Exposure Management | S2, S3 | covered | Unchanged. Automatically active. |
| Microsoft Threat Intelligence (Nation-State Notification alerts) | S2, S4 | partially covered | **Added** as data source `threatIntelligence`. Security data basics (read) and Alerts (manage) carry the documented meaning. Activation state is `unknown` because Microsoft documents no toggle. The application scope token is not published, see O2. |
| Microsoft Sentinel, activation per workspace | S2, S3 | covered | Unchanged. |
| Microsoft Sentinel, data collections (workspaces and the default data lake) | S4 | covered | Assignments keep data collections separately. Note extended. |
| Microsoft Sentinel scopes (row-level, up to 100 reusable scope tags per tenant) | S7 | partially covered | **Documented** in the data-source note and the scope-type label. Scope values can be recorded on an assignment as free text. The application has no dedicated Sentinel scope entity and Graph publishes no contract for it, see O3. |
| "Include future data sources automatically" | S4 | covered | Stored per assignment and raised as a review finding. |
| Workload activation status | S3, S10 | partially covered | Graph does not return the activation toggle. The portal CSV export contains it; a snapshot import infers only which data sources assignments reference and marks the status as unknown. |
| Remote tenant groups (GDAP) as assignment targets | S4 | partially covered | An unresolvable assignment target stays a review-required placeholder. There is no dedicated principal type, see O4. |
| Multitenant management of Unified RBAC | S22 | not covered | One project describes one tenant. Cross-tenant management is outside the frozen scope. Each tenant can be reviewed as its own project. |
| Purview-governed experiences (Data Loss Prevention, Insider Risk Management) | S2 | not covered | Microsoft states these are governed by Microsoft Purview RBAC, not by Unified RBAC. Out of scope by definition. |
| Azure RBAC and Azure Resource Manager roles for Microsoft Sentinel | S2 | not covered | S2 states that Sentinel experiences keep honoring Azure roles in addition to Unified RBAC. The application does not read Azure RBAC, so Sentinel access can be broader than shown. The Sentinel note says so. |

## 3. Built-in Microsoft Entra roles

Evidence for the mapping: S5, section "Microsoft Entra Global roles access".
Role names and template IDs: S12. "All workloads" in that table means
Defender for Endpoint, Defender Vulnerability Management, Defender for
Office 365 and Defender for Identity.

| Entra role | Coverage | Result of this validation |
| --- | --- | --- |
| Global Administrator, Security Administrator | covered | Includes Email & collaboration content: Quarantine Emails (read) for Defender for Office 365 and Detection tuning (manage); S5 grants "Security settings (All permissions)", and that subgroup contains Core security settings and Detection tuning. |
| Security Operator | covered | Includes Quarantine Emails (read) for Defender for Office 365 and Detection tuning (manage) for the same reason. |
| Security Reader, Global Reader | covered | Includes Quarantine Emails (read) for Defender for Office 365. |
| Entra SOC Identity Responder (template ID `58f930cc-fcf4-4152-852c-1d7dbf502139`) | covered | S5 lists it as "SOC Identity Responder" with Security data basics (read), Alerts (manage) and Response (manage) for all workloads. |
| Exchange Administrator, SharePoint Administrator, Service Support Administrator, User Administrator, Helpdesk Administrator, Compliance Administrator, Compliance Data Administrator, Billing Administrator | covered | Confirmed unchanged against S5. |
| Other Entra roles in the bundled table (for example Cloud App Security Administrator, Intune Administrator, Attack Simulation Administrator) | covered | Listed for orientation with an empty Unified RBAC mapping because S5 assigns them none. |
| Entra role mapping for data sources other than the four named workloads | partially covered | S5 documents the default mapping only for the four workloads plus Exposure Management. The effect of Entra roles on Defender for Cloud Apps, Defender for Cloud, Microsoft Threat Intelligence and Microsoft Sentinel is not derived. S7 additionally states that Entra global roles are not restricted by Sentinel scopes. |
| Workload role mappings (Defender for Endpoint and Vulnerability Management, Email & collaboration, Exchange Online permissions, Defender for Identity, SaaS Security, Defender for Cloud, Microsoft Sentinel) | covered | The bundled reference catalog reproduces all seven S5 tables (67 entries) with their notes and is shown, searchable, under "Built-in Entra roles › Workload role mappings". Entries without a Unified RBAC equivalent are marked. The catalog is reference data; the migration planner keeps working on imported roles. |

## 4. Collection interfaces

| Interface | Evidence | Coverage | Result of this validation |
| --- | --- | --- | --- |
| `GET /beta/roleManagement/defender/roleDefinitions` | S13, S14 | covered | Confirmed. Still beta only. Least privileged permission `RoleManagement.Read.Defender` (delegated and application), as used. |
| `GET /beta/roleManagement/defender/roleAssignments` | S15 | covered | Confirmed. Same permission. |
| `GET /beta/roleManagement/defender/customAppScopes` | S16 | covered | Confirmed. S16 lists this call as available in the global service only; the exporter's national-cloud profiles already export only with `-AllowPartial`. |
| `resourceNamespaces` relationship of the Defender provider | S17 | not covered | S17 lists the relationship, but the list operations for resource namespaces and resource actions do not name the Defender provider. The collectors do not call it. It is the most promising evidence path for O1 and is recorded there. |
| Graph permission identifiers | S18 | covered | `RoleManagement.Read.Defender` confirmed: application `4d6e30d1-e64e-4ae7-bf9d-c706cc928cef`, delegated `dd689728-6eb8-4deb-bd38-2924a935f3de`. |
| Entra role definitions and assignments (Graph v1.0) | status document, primary references | covered | Confirmed unchanged. |
| PIM active and eligible instances (Graph v1.0) | S19 | covered | Confirmed. `RoleManagement.Read.Directory` is a documented higher-privileged permission for both calls. |
| Device inventory `GET https://api.security.microsoft.com/api/machines` | S20 | covered | Confirmed: base URI, `Machine.Read` (delegated) and `Machine.Read.All` (application), `rbacGroupId` and `rbacGroupName` on the machine resource, at most 10,000 records per page. |
| Regional Defender for Endpoint API hosts | S20 | not covered | Microsoft recommends regional hosts for performance only. The collectors keep the single fixed global origin on purpose (assumption `A12-explicit-cloud-boundary`). |
| Device group definitions | S21 | partially covered | No public read API. Portal CSV evidence remains the documented path. |
| Portal role export (CSV) | S10 | covered | Import by column and permission name. The matcher accepts the literal Microsoft names and alternative short names, and a one-word name must be the whole entry so that an unknown permission is not imported as a grant. A CSV without ID columns, which is what the portal exports, is supported. |

## 5. Action definition pack

| Item | Evidence | Coverage | Result of this validation |
| --- | --- | --- | --- |
| Eleven individual action strings | S14, example response for the Defender provider | covered | The example response is cited as a second source for the action strings that appear in it literally. |
| Remaining reviewed action strings, including the aggregate actions | Reviewed entries of the action definition pack (`definitions/microsoft-defender-actions.v3.json`); Microsoft publishes no reference for them | covered | Unchanged. No new mapping was added. |
| Pairing of action string and permission | S1, S14 | partially covered | Microsoft Learn publishes permission names (S1) and example action strings (S14), but no table that pairs them. The pairing rests on name correspondence and the reviewed definition pack. Recorded as O5. |
| Action strings for 15 catalog permissions, and individual strings for 7 more | none published | partially covered | See O1. |

## Recheck on 27 December 2026

Microsoft changed four of the cited pages after 5 December 2026: S2 and S5 on
21 December, S3 on 10 December, and S12 on 23 December. The bundled catalogs
were compared entry by entry with the pages of 27 December 2026.

| Compared content | Result |
| --- | --- |
| Permission catalog (S1, page version of 9 November 2026) | Unchanged: 35 permissions, 44 atomic grants, preview marker only for Data operations. |
| Data sources (S2) and activation (S3) | Unchanged. Defender for Cloud Apps is still marked "(Preview)" in S2; S6 lists no entry after December 2025. |
| Workload role mappings (S5) | Unchanged: all 67 entries of the seven tables agree. |
| Entra roles (S5) | **Corrected** for Security Operator: S5 grants "Security settings (All permissions)" for "All workloads except Microsoft Defender for Office 365". The catalog had included Defender for Office 365. |
| Role template ID of Entra SOC Identity Responder (S12) | Confirmed. |

S3 no longer mentions GDAP groups, so the contradiction recorded in O4 is gone;
O4 stays open because the returned object type is still not documented. The
Graph sources (S13 to S19) and the action definition pack were not part of this
recheck.

## Open items

| ID | Open item | Why it stays open | What closes it |
| --- | --- | --- | --- |
| O1 | No reviewed Graph action string for 15 permissions: `sec.automation.rules`, `sec.playbooks`, `sec.integrations`, `sec.actions.query`, `sec.actions.soft`, `sec.actions.hard`, `sec.approve.soft`, `sec.approve.hard`, `posture.baseline`, `posture.exposure` (manage level only; read is mapped), `ai.scan.run`, `ai.results.upload`, `ai.results`, `data.manage`, `data.analyticsSchedule`. Seven further permissions are mapped only through aggregate (wildcard) actions and have no individual string: `sec.email.quarantine`, `sec.email.advanced`, the four raw email permissions and `auth.detection` | Microsoft Learn publishes no action strings for them, and no tenant was available. Guessing a string would violate the fail-closed rule. An imported role that carries such an action shows it as an unmapped technical action and is marked for review. | Raw `roleDefinitions` from a real tenant that uses these permissions, or Microsoft documentation with the literal strings. Trying `GET /beta/roleManagement/defender/resourceNamespaces` in an acceptance run would show whether Microsoft exposes the action catalog. |
| O2 | No application scope token for Microsoft Threat Intelligence | The tokens in use (`Mde`, `Mdo`, `Mdi`, `Mda`, `Mdc`, `SecureScoreExternal`) cover the established data sources. Microsoft documents none for the new data source. | A real assignment that selects this data source. Until then the raw scope value is preserved and marked as unresolved; an assignment for all data sources (`/`) includes the new data source. |
| O3 | Microsoft Sentinel scopes are not a first-class entity, and their Graph representation is unknown | S7 describes the portal experience only. | A tenant observation of an assignment with Sentinel scopes, followed by a decision whether the frozen scope admits a dedicated entity. |
| O4 | Remote tenant groups (GDAP) have no dedicated principal type | S4 documents the assignment option, not the returned object. S3 still says GDAP groups are unsupported for Microsoft Sentinel while S2 and S4 say they are supported; the documentation contradicts itself. | A tenant observation of such an assignment. |
| O5 | Action-to-permission pairing is not published by Microsoft | See section 5. | Microsoft documentation of the pairing, or confirmation in a tenant acceptance run. |
| O6 | Entra role effect on data sources beyond the four named workloads | S5 is silent. | Microsoft documentation. |
| O7 | The synthetic Graph snapshot does not exercise the eight permissions of the automation and actions groups or the Microsoft Threat Intelligence data source | The synthetic snapshot derives its roles from action strings, which do not exist for these permissions (O1). The built-in demo project does exercise them: the demo roles grant all eight of these permissions, and the threat-hunting assignment covers Microsoft Threat Intelligence through its all-data-sources scope rather than a dedicated source entry. | Closing O1. |

All open items are repeated in
`docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`.

## Catalog state after this validation

- Permission catalog: 35 permissions with names and descriptions in the
  literal Microsoft wording; alternative short names are accepted as import
  aliases; catalog date 27 December 2026.
- Data-source catalog: 9 data sources including Microsoft Threat Intelligence;
  cloud scopes are multicloud; notes for Defender for Identity, Defender for
  Cloud Apps and Microsoft Sentinel.
- Entra role table: includes Entra SOC Identity Responder and the role mappings
  listed in section 3.
- Import: a one-word permission name must be the whole entry; a CSV without
  ID columns, which is what the portal exports, can be imported and saved.
- Definitions: review date of the action pack and the support matrix is
  5 December 2026; the Graph example response is cited as a source. The
  mapping version is 3.0.0.
- Tests: static catalog assertions and the browser test
  `tests/e2e/defender-coverage-catalog.spec.mjs`, which imports a CSV with the
  current Microsoft names and checks the resulting grants and data sources.
