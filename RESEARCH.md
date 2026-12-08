# Defender XDR RBAC – Research and architecture basis

Updated: 16 July 2026. The statements are based on current Microsoft documentation; beta and preview features are explicitly marked.

## Scope note

The feature scope of the project has been frozen since 7 November
2026 as a local, single-user, read-only view of Unified RBAC. The write
endpoints listed under "Import and live connectors" and the two-tier target
architecture under "Production architecture" are background research. They are
superseded by that decision and are not planned.

## Revalidation of 5 December 2026

The research below is dated 16 July 2026 and is kept as written. A full
comparison with the Microsoft Learn documentation retrieved on 5 December 2026
is recorded in `docs/product/defender-coverage-validation-2026-12.md`. Where
that record and this document differ, the record is current. The differences:

- The permission catalog now has 35 named rows and 44 atomic grants, not 27
  and 33. Microsoft added eight rows to Security operations, Security data:
  Automation rules, Playbooks and Integrations (each read and manage), Execute
  query actions, Execute soft actions, Execute hard actions, Approve soft
  actions and Approve hard actions (each manage).
- The AI code scan group no longer carries a preview marker on Microsoft
  Learn. Data operations is still preview.
- Microsoft Threat Intelligence is a selectable data source that controls
  access to Nation-State Notification alerts.
- Microsoft Sentinel has row-level scopes in addition to workspaces and the
  data lake as data collections.
- Cloud scopes of Defender for Cloud (preview) group Azure subscriptions, AWS
  accounts, GCP projects, DevOps organizations and registries; they are not
  limited to Azure resources.
- Assignments can target remote tenant groups through a GDAP relationship.
- The Entra role Entra SOC Identity Responder
  (`58f930cc-fcf4-4152-852c-1d7dbf502139`) has a documented default mapping.
  Global Administrator, Security Administrator, Security Operator, Global
  Reader and Security Reader additionally receive Email & collaboration
  content: Quarantine Emails (read) for Defender for Office 365.
- Unified RBAC is the default for new Defender for Office 365 Plan 2
  organizations since July 2026.

## Summary

Microsoft Defender XDR is the central SecOps interface for correlated incidents, alerts, hunting, investigation and response across multiple data sources. The permission model is not a single RBAC system. Effective access arises additively from several layers:

```text
Entra Directory Roles
∪ Defender Unified RBAC
∪ still-active legacy workload RBACs
∪ Azure RBAC for Defender for Cloud and Sentinel
∪ Exchange/Purview/Intune/Cloud Apps-specific roles
```

There is no general `deny` that restricts broader permissions from another layer again. A broad Entra role therefore remains effective even after Unified RBAC is activated.

The application must store at least five entities separately:

1. `roleDefinition`: name, description and function permissions.
2. `roleAssignment`: role, principals, data sources and concrete app scopes.
3. `principal`: user, Entra group or service principal.
4. `workloadScope`: workload, OU/domain, Azure resource, Sentinel data collection or tenant.
5. `deviceGroup`: MDE rules, rank, remediation level and Entra group ACL.

## Defender Unified RBAC

Unified RBAC is managed in the Microsoft Defender portal under **System > Permissions and roles**. New Defender for Endpoint and Defender for Identity tenants have used it by default since 2025; for new Defender for Office 365 P2 organizations, default activation begins in July 2026. Activation nevertheless happens per data source or workload. Workloads that are not activated keep their previous role model.

Supported or integrated data sources include Defender XDR, Endpoint, Vulnerability Management, Office 365, Identity, Defender for Cloud, Exposure Management, Defender for Cloud Apps (preview) and Microsoft Sentinel. Some workload functions remain outside Unified RBAC, for example Exchange and Security & Compliance PowerShell, Purview scenarios, parts of App Governance and direct Azure access.

Sources: [Unified RBAC overview](https://learn.microsoft.com/en-us/defender-xdr/manage-rbac), [Activate Unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/activate-defender-rbac), [Create custom roles](https://learn.microsoft.com/en-us/defender-xdr/create-custom-rbac-roles)

### Current function catalog

Microsoft currently describes 27 named function rows. Because several rows have both `Read` and `Manage`, this yields 33 atomic grants.

| Group | Function | Level |
|---|---|---|
| Security operations / Security data | Security data basics | Read |
|  | Alerts | Manage |
|  | Response | Manage |
|  | Basic live response | Manage |
|  | Advanced live response | Manage |
|  | File collection | Manage |
|  | Email & collaboration quarantine | Manage |
|  | Email & collaboration advanced actions | Manage |
| Security operations / Raw email data | Email & collaboration metadata | Read |
|  | Email & collaboration content | Read |
|  | Emails associated with alerts | Read |
|  | Quarantine emails | Read |
| Security posture / Posture management | Vulnerability management | Read |
|  | Exception handling | Manage |
|  | Remediation handling | Manage |
|  | Application handling | Manage |
|  | Security baseline assessment | Manage |
|  | Exposure Management | Read, Manage |
| Security posture / AI code scan | Run scan | Manage, Preview |
|  | Upload results | Manage, Preview |
|  | Scan results | Read, Manage, Preview |
| Authorization and settings | Authorization | Read, Manage |
|  | Core security settings | Read, Manage |
|  | Detection tuning | Manage |
|  | System settings | Read, Manage |
| Data operations | Data | Manage, Preview |
|  | Analytics Jobs Schedule | Read, Manage, Preview |

Source: [Defender XDR permissions](https://learn.microsoft.com/en-us/defender-xdr/custom-permissions-details)

Important modeling rule: The display row is not always atomic. `Exposure Management`, `Scan results`, `Authorization`, `Core security settings`, `System settings` and `Analytics Jobs Schedule` must each support separate Read and Manage states.

### Role definition and assignment

A role definition alone does not create access. An assignment connects the same permission set with:

- one or more principals,
- one or more data sources,
- optionally concrete scopes,
- optionally all future data sources.

`Include future data sources` is security-relevant: A workload activated later can extend access without a renewed role approval. The tool should treat this state as a review finding.

## Scoping at device level

Defender for Endpoint device groups are a separate scope system. They limit device-related visibility and actions in addition to the Unified RBAC assignment.

A device group record needs:

```json
{
  "name": "Production Servers",
  "rank": 2,
  "rules": [
    { "property": "tag", "operator": "equals", "values": ["Production"] },
    { "property": "osPlatform", "operator": "in", "values": ["WindowsServer", "Linux"] }
  ],
  "remediationLevel": "Semi - approval required for system folders",
  "allowedEntraGroupIds": ["..."],
  "isDefault": false
}
```

### Evaluation logic

1. Rules check device name, domain, tags and operating system.
2. A device can satisfy several group rules.
3. Only the group with the highest rank wins, that is, the smallest rank number; rank 1 has the highest priority.
4. A device is thereby assigned to exactly one device group.
5. Devices that do not match fall into `Ungrouped devices`.
6. The Entra group ACL of the winning group decides which RBAC users can see or manage the device.
7. If no Entra access group is entered, the group is, according to Microsoft, reachable for all users with portal access.

Microsoft documents up to 2,000 device groups. Several values of the same rule property are evaluated as OR. The current documentation is not clear enough about the logical combination of different property types; a production connector should validate this semantics on the tenant side and preserve the original rules losslessly.

Remediation levels:

- No automated response
- Semi - approval required for all folders
- Semi - approval required for non-temporary folders
- Semi - approval required for system folders
- Full remediation

Source: [Create and manage device groups](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups)

## Entra built-in roles as an additive overlay

The five general portal roles are:

| Role | Template ID | Classification |
|---|---|---|
| Global Administrator | `62e90394-69f5-4237-9190-012177145e10` | Very broad; bootstrap/break-glass only |
| Security Administrator | `194ae4cb-b126-40b2-bd5b-6091b380977d` | Security configuration and RBAC administration |
| Security Operator | `5f2222b1-57c3-48ba-8ad5-d4759f1fde6f` | Operational response with far-reaching identity and endpoint effects |
| Global Reader | `f2ef992c-3afb-46b9-b7cf-a126ee74c451` | Broad read-only directory access, but mapping caveats |
| Security Reader | `5d6b6bb7-de71-4623-b4af-96380a352509` | Security read access, but mapping caveats |

Further relevant workload- or function-related roles:

| Role | Template ID | Focus |
|---|---|---|
| Exchange Administrator | `29232cdf-9323-42fd-ade2-1d097af3e4de` | Defender for Office / Exchange |
| SharePoint Administrator | `f28a1f50-f6e7-4571-818b-6a12f2af6b6c` | Exposure Management Mapping |
| Compliance Administrator | `17315797-102d-40b4-93e0-432062caca18` | MDO, MDCA, App Governance, Purview |
| Compliance Data Administrator | `e6d1a23a-da11-4be4-9570-befc86d067a7` | MDO, MDCA, App Governance |
| Service Support Administrator | `f023fd81-a637-4b56-95fd-791ac0226033` | Exposure Management read |
| User Administrator | `fe930be7-5e62-47db-91af-98c3a49a38b1` | Exposure Management read |
| Helpdesk Administrator | `729827e3-9c14-49f7-bb1b-9608f156bbb8` | Exposure Management / Intune Help Desk |
| Attack Simulation Administrator | `c430b396-e693-46cc-96f3-db01bf8bb62a` | Attack Simulation Training |
| Attack Payload Author | `9c6df0f2-1e7c-4dc3-b195-66dfbd24aa8f` | Payload creation |
| Cloud App Security Administrator | `892c5842-a9a6-463a-8041-72aa08ca3cf6` | Defender for Cloud Apps |
| Fabric Administrator | `a9ea8996-122f-4c74-9520-8edcd192826c` | Partial MDCA access; older docs: PBI Admin |
| Intune Administrator | `3a2c62db-5318-420d-8d74-23affee5d9d5` | Intune, no general XDR access |
| Application Administrator | `9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3` | MDCA Information Protection Enablement |
| Cloud Application Administrator | `158c047a-c907-4556-b7ef-446551a6b5f7` | MDCA Information Protection Enablement |
| Billing Administrator | `b0f54661-2d74-4c50-afa3-1ec803f12efe` | No Defender mapping |
| License Administrator | `4d6ac14f-3453-41d0-bef9-a3e0c569773a` | Limited license view |
| Cloud Device Administrator | `7698a772-787b-4ac8-901f-60d6b08affd2` | Entra device objects, not MDE telemetry |
| Privileged Role Administrator | `e8611ab8-c189-46e8-94e1-60213ab1f814` | Entra roles/PIM, no Defender access of its own |

Sources: [Defender XDR access](https://learn.microsoft.com/en-us/defender-xdr/m365d-permissions), [Entra built-in role reference](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference), [Unified RBAC role mapping](https://learn.microsoft.com/en-us/defender-xdr/compare-rbac-roles)

### Keeping documentation conflicts visible

The current Microsoft mapping must not be blindly flattened into a simple read/write matrix:

- Global Reader and Security Reader receive `Response (manage)` for Defender for Office in the mapping, although both roles are described as read-only.
- For Security Operator, `Alerts (manage)` is missing in the Unified RBAC mapping, although the general Entra role description names alert management.
- Cloud App Security Administrator has broad MDCA access, but not full App Governance management on its own.
- `PBI Admin` in older MDCA documentation corresponds to Fabric Administrator today.

Recommended provenance fields:

```json
{
  "documentedGrant": true,
  "semanticConflict": true,
  "conflictReason": "...",
  "sourceUrl": "https://learn.microsoft.com/...",
  "sourceCheckedAt": "2026-07-16",
  "requiresTenantValidation": true
}
```

## Import and live connectors

### Defender Microsoft Graph Beta

Documented endpoints. The project uses only the `GET` endpoints and the
permission `RoleManagement.Read.Defender`; the write endpoints are listed as
background research and are not used:

```text
GET    /beta/roleManagement/defender/roleDefinitions
POST   /beta/roleManagement/defender/roleDefinitions
DELETE /beta/roleManagement/defender/roleDefinitions/{id}

GET    /beta/roleManagement/defender/roleAssignments
POST   /beta/roleManagement/defender/roleAssignments
DELETE /beta/roleManagement/defender/roleAssignments/{id}

GET    /beta/roleManagement/defender/customAppScopes
```

Permissions:

```text
RoleManagement.Read.Defender
RoleManagement.ReadWrite.Defender
```

`PATCH` is currently not reliably documented for Defender role definitions and assignments. The safe change pattern is therefore: read, diff locally, dry run, create the new definition/assignment, verify the read-back and only then delete the old resource. `customAppScopes` is currently documented as read-only for Defender. Device group rules, rank, remediation level and ACL remain portal-related.

`appScopeIds` can contain, among others:

- `/` for all current and future workloads,
- `Mdi`, `Mdc`, `Mda`, `Mde`, `Mdo`, `SecureScoreExternal`,
- `/<ScopeType>/<ScopeId>` for concrete scopes.

Technical `microsoft.xdr/...` actions must be stored as opaque keys. Microsoft currently publishes no complete machine-readable Defender action catalog. Unknown actions must not be lost during import and export.

Sources: [List Defender role definitions](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-beta), [Create Defender role definition](https://learn.microsoft.com/en-us/graph/api/rbacapplication-post-roledefinitions?view=graph-rest-beta), [List Defender role assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta), [Create Defender role assignment](https://learn.microsoft.com/en-us/graph/api/rbacapplicationmultiple-post-roleassignments?view=graph-rest-beta), [List Defender custom scopes](https://learn.microsoft.com/en-us/graph/api/unifiedrbacapplicationmultiple-list-customappscopes?view=graph-rest-beta)

### CSV

The Defender portal export is a reliable snapshot import for roles, descriptions, function names, assignments, data sources and principals. It is not a perfect round-trip format, however: stable IDs, complete device group rules and some workload-related details are missing. The importer should preserve original rows and unmapped columns.

Sources: [Import Unified RBAC roles](https://learn.microsoft.com/en-us/defender-xdr/import-rbac-roles), [Edit, delete and export roles](https://learn.microsoft.com/en-us/defender-xdr/edit-delete-rbac-roles)

### Entra Graph

Entra role definitions, direct assignments and PIM active/eligible should be imported through Microsoft Graph v1.0. For group-based effective permissions, transitive group memberships are additionally required. Defender roles are not Entra roles; JIT for Defender can be modeled indirectly through PIM for Groups and a group-based Unified RBAC assignment.

## Production architecture

Background research, superseded by the scope freeze of 7 November 2026: the
project does not pursue a hosted backend, a browser sign-in or a controlled
apply. The section is kept to document why the application is read-only.

A pure HTML SPA is suitable for mockups, offline modeling, file imports and local exports. For a secure tenant connection, the target architecture should have two tiers:

```text
Browser-SPA
  ├─ Visualization, matrix, diff, draft, file import/export
  ├─ MSAL authorization code flow with PKCE for delegated read access
  └─ never a client secret or certificate

Backend/BFF
  ├─ App-only inventory and controlled apply
  ├─ Graph-Beta-Capability-Probes
  ├─ Dry run, read-back and rollback snapshots
  ├─ Append-only audit with actor/app/request IDs
  └─ Exports and signed approval states
```

For every planned change, the tool should report the API capability field by field:

| Object/field | Read | Write | Status |
|---|---|---|---|
| Defender role definition | Graph Beta | Create/Delete | no reliable PATCH |
| Defender role assignment | Graph Beta | Create/Delete | no reliable PATCH |
| Defender custom app scope | Graph Beta | not documented | treat as read-only |
| Device group matching/rank/remediation/ACL | Portal/evidence | Portal | no stable Graph CRUD |
| Entra roles/assignments/PIM | Graph v1.0 | Graph v1.0 | more stable than Defender beta |

## Requirements for the canonical model

- Always preserve source IDs and raw payloads.
- Never use display names as the sole primary key.
- Model permissions as `function + level`.
- Strictly separate role and assignment.
- Store scopes typed; additionally preserve raw `appScopeIds`.
- Store the workload activation state per data source.
- Keep Entra, Unified, legacy and Azure RBAC as separate sources.
- Distinguish direct, group-based, PIM-active and PIM-eligible assignments.
- Compute effective permissions as a union and show the provenance of every cell.
- Treat documentation conflicts and unknown actions as data state, not as free-text loss.
- In live mode, never show “editable” across the board when only create/delete or portal-only is possible.

## Implementation

The file `index.html` implements this basis as a local, standalone SPA. It contains the roles × permissions matrix, relationship graph, device group model, Entra catalog, JSON/Graph/CSV import, undo/redo, local snapshots, and exports to JSON, CSV, XLSX, Markdown, HTML, PDF print view, SVG, PNG and draw.io.
