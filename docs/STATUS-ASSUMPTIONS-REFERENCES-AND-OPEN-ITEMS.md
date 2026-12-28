# Status, assumptions, references and open items

Updated: 28 December 2026  
Coverage validation against Microsoft Learn: 5 December 2026 (`docs/product/defender-coverage-validation-2026-12.md`)

Valid for: Defender XDR Access Assurance Workbench 0.5.1  
Machine-readable evidence baseline: `docs/current-evidence-baseline.json`

## Purpose and authority

This document is the single authoritative entry point for a reliable
assessment of the current delivery.
It separates implemented behavior, automated evidence, assumptions and
acceptance work that has not yet been performed.
A green automated test is not evidence of a run against a real tenant or of
exact portal equivalence.

If documents conflict, use this authority order:

1. `delivery-manifest.json` and `SHA256SUMS` from the concrete package for its
   content and validation counters;
2. `docs/current-evidence-baseline.json` for the approved current baseline;
3. this document for assumptions, references and open work;
4. the operating guides for procedures.

## Document register

| Document group | Status | Use |
| --- | --- | --- |
| `README.md`, `docs/GUIDE-SNAPSHOT-AND-APPLICATION.md`, `docs/SETUP-AND-DEPLOYMENT-STAGES.md` and this status document | current | Entry point, operation, procedures and authoritative interpretation |
| `docs/architecture/current-state.md`, `docs/deployment.md`, `docs/backup-and-restore.md`, `docs/evidence-bundles.md`, `docs/connectors/*.md`, `docs/product/strategic-roadmap.md` | current | Architecture, security, operation and product contracts with a current evidence pointer |
| `PRIVACY.md`, `SECURITY.md`, `SUPPORT.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md` | current | Privacy, vulnerability reporting, support, contributions and decision model |
| `CHANGELOG.md` | current | Contents, fixes and known limits of the public releases |
| `RESEARCH.md` | time-bound, dated 16 July 2026, with a revalidation section of 5 December 2026 | Domain research and rationale for the data model; the current Microsoft references are listed in this document |
| `docs/product/defender-coverage-validation-2026-12.md` | current validation record | Coverage of the Defender XDR Unified RBAC capabilities per Microsoft Learn, with evidence URL, result and open items |
| `docs/architecture/resilient-snapshot-import.md`, ADRs in `docs/adr/` | implementation and decision basis | Explains the target design and safety decisions; the implementation status follows this document |
| design-partner, consent, accessibility and observation templates in `docs/product/` | normative or empty collection framework | Defines later manual evidence; a template is not an executed result |
| generated HTML files in `docs/` | current derivative | Deterministically generated and checked against their Markdown or embedded manual source |

Current operating documents must not present superseded figures as the latest
state; `npm run docs:baseline:check` enforces this automatically, together with
a check for superseded interface labels.

## Role resolution result

The application can resolve individual roles within the data contracts exposed
by Microsoft. It does not scrape the Defender XDR portal HTML.

| Area | Implemented path | Evidence | Boundary |
| --- | --- | --- | --- |
| Defender role definitions | Graph beta `roleManagement/defender/roleDefinitions`; duplicate or empty actions are removed and recorded | PowerShell, collection service, import and browser tests | Beta contract can change |
| Defender role assignments | Graph beta `roleManagement/defender/roleAssignments` | Role, assignment target and scope references are checked | Deleted or unreadable targets remain review-required; HTTP 403 on a single Defender endpoint yields a partial result, only 403 on all three endpoints aborts the run |
| Defender permissions | Exact mapping of technical `allowedResourceActions` to the Microsoft permission catalog of 35 permissions | Mapping 3.0.0 and the snapshot import regression with synthetic data | New actions remain unknown until reviewed; 15 catalog permissions have no reviewed action string yet and appear in an import only as unmapped technical actions |
| Entra roles | Graph v1.0 definition list and expanded `roleDefinition` on assignments | Matching by both `id` and `templateId` | Only referenced roles enter the effective model |
| PIM | Active and eligible instances with expanded `roleDefinition` | Import and regression tests | Without Entra ID P2 or Entra ID Governance the PIM sources are `unavailable` and the data state is partial; `-ExcludePim` produces a complete data state without PIM |
| Assignment targets | `directoryObjects/getByIds` in batches of at most 1,000 IDs with a typed fallback and a final lookup of partner references (CSP/GDAP) | Transport, collection service, exporter and failure-case tests | Missing permission, deletion or provider gaps produce placeholders; an ID without a directory object makes the data state partial but does not prevent the file |
| Group paths | Transitive membership for explicitly referenced groups | Empty groups are valid zero-member evidence | Effective access is limited without complete membership evidence; hidden memberships additionally require `Member.Read.Hidden` |
| Device inventory (Defender for Endpoint) | `GET https://api.security.microsoft.com/api/machines` with an access token for the resource `https://api.securitycenter.microsoft.com` | Transport, collection service and offline exporter tests | Not accepted against a real tenant; a delegated token returns only devices from visible device groups; HTTP 404 on the first page counts as an empty inventory |
| Defender device groups | Observed group from the device inventory plus optional CSV portal evidence | Import and minimization tests | Rules, rank, remediation level and access lists have no complete public read path |

The interface shows the source type, technical actions, derived functions,
assignment targets and scopes for each role. Missing evidence is represented as
`unknown`, `partial` or a review-required placeholder. It is never interpreted
as absence of access or as a healthy configuration.

## Evidence classes

The evidence classes are also defined in `docs/current-evidence-baseline.json`:

- **Implemented:** present in the current source.
- **Automated:** covered by a named test against synthetic or fixture data.
- **Accepted in a tenant:** confirmed by a real read-only collection and portal
  sampling. This evidence does not exist yet. An external tester reported a
  first attempt with version 0.4.1 in December 2026. It found three problems:
  the sign-in host `login.microsoft.com` was rejected, one assignment without a
  directory object prevented the file, and the application rejected an exported
  file because of a wrong checksum. All three are reproduced offline and fixed
  in 0.4.2. A complete successful run has not been reported.

## Development assumptions

| ID | Assumption | Consequence if it does not hold |
| --- | --- | --- |
| `A1-unified-rbac-scope` | The workload under review uses Microsoft Defender Unified RBAC or returns the corresponding provider data. | Legacy or non-activated workloads can require additional portal evidence. |
| `A2-read-permissions-and-consent` | The executing account or service identity has the documented read permissions and the required admin consent. | Sources become `partial`, `forbidden` or `failed`; missing records must not be interpreted as absent objects. |
| `A3-provider-identifiers` | Microsoft returns `roleDefinitionId`, `id` and, where applicable, `templateId` according to the Graph contract. | The assignment remains in a review-required placeholder role. |
| `A4-defender-beta-contract` | Defender role-management endpoints keep the observed beta shape. | Contract drift is diagnosed and requires a mapping review and renewed acceptance. |
| `A5-missing-evidence-is-unknown` | Data that was not returned is unknown, not automatically empty. | Any other interpretation could understate effective access. |
| `A6-partial-has-no-deletion-authority` | A partial data state must not justify automatic deletion, neither in the tenant nor locally. | Missing objects could otherwise be removed in error, which is why this boundary is fixed. |
| `A7-local-replacement-is-not-tenant-write` | A confirmed project replacement changes only the local working state. | It must never be presented as a Microsoft change or as evidence of deletion. |
| `A8-device-groups-need-portal-evidence` | Device-group values that cannot be retrieved through a public API are supplied as portal or CSV evidence. | Role and device-scope evaluations remain limited for this dimension. |
| `A9-action-mapping-is-exact` | Only exact, verified action strings are classified. An asterisk inside a Microsoft action is part of the key, not a runtime wildcard. | New or divergent actions remain unknown without loss. |
| `A10-no-live-tenant-acceptance` | No test tenant was available in the development environment. The external attempt with version 0.4.1 did not complete and is not an acceptance. | Standards, serialization and failure paths are tested; portal equivalence and tenant-specific behavior are not accepted yet. |
| `A11-independent-community-project` | The application is an independent Apache-2.0 community project, not a Microsoft product. | Its view and mapping do not replace the Defender portal, Microsoft support or Microsoft approval. |
| `A12-explicit-cloud-boundary` | The PowerShell exporter binds the selected sign-in path and every token use to exactly one fixed Microsoft Graph origin for `Global`, `USGov`, `USGovDoD` or `China` and exports national clouds only with `-AllowPartial`. With `-UseMgGraphSession`, Microsoft's module holds the token; the exporter requires the matching tenant and cloud and discards answers from any other address. The collection service, the Node transport and the device inventory remain limited to the global cloud. | National or sovereign clouds are technically separated in the PowerShell transport, but still require their own permission, contract and tenant acceptance and are not considered supported. |

## Technical prerequisites

- for file-based export, PowerShell 7.4 or later and either an operator-owned
  public-client app with public client flows enabled and delegated admin consent
  (no Graph PowerShell module required) or an existing `Connect-MgGraph` session
  of the module `Microsoft.Graph.Authentication` with the same read scopes; the device inventory additionally
  requires the delegated permission `Machine.Read` of the `WindowsDefenderATP`
  API;
- for the collection service and the local retrieval service, Node.js 24.14.1 or later
  and a separate app registration with a certificate (recommended) or client
  secret and the application permissions `RoleManagement.Read.Defender` and
  `Directory.Read.All`, optionally `RoleManagement.Read.Directory` for Entra
  roles and PIM and `Machine.Read.All` of the `WindowsDefenderATP` API for the
  device inventory;
- a current browser with Web Crypto and IndexedDB for the complete local trust
  and storage path;
- Web Locks for coordinated complete local deletion across tabs; otherwise that
  operation remains intentionally disabled;
- network access to the fixed endpoints of the explicitly selected Microsoft
  cloud or an approved proxy; the collection service is limited to the global
  cloud;
- a data state captured immediately before review because freshness uses a
  24-hour window by default.

## Primary references

References were last reviewed on 5 December 2026. The permission
catalog, the data sources and the Entra role mapping were compared again on
27 December 2026.

| Topic | Primary reference | Use |
| --- | --- | --- |
| Defender Unified RBAC | [Microsoft Defender Unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/manage-rbac) | Role model, activation, portal context and the minimum Security Administrator role |
| Defender permissions | [Defender permission catalog](https://learn.microsoft.com/en-us/defender-xdr/custom-permissions-details) | Target permissions of the action mapping; page version of 9 November 2026 with 35 permissions |
| Assignments, data sources and scopes | [Create custom roles](https://learn.microsoft.com/en-us/defender-xdr/create-custom-rbac-roles) | Data sources including Microsoft Threat Intelligence, data collections, remote tenant groups and scope types |
| Entra role mapping | [Map existing RBAC permissions](https://learn.microsoft.com/en-us/defender-xdr/compare-rbac-roles) | Default Unified RBAC permissions of built-in Entra roles and of workload roles |
| Microsoft Sentinel scopes | [Configure Microsoft Sentinel scoping](https://learn.microsoft.com/en-us/defender-xdr/scoping) | Row-level scopes for Sentinel tables |
| Defender role management API | [List roleDefinitions, Graph beta](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-beta) | Beta contract, permission `RoleManagement.Read.Defender` and literal example action strings |
| Entra role definitions | [List roleDefinitions](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-1.0) | Role definitions and provider contract |
| Entra role assignments | [List unifiedRoleAssignments](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0) | Assignments and OData expansion |
| Active PIM instances | [List roleAssignmentScheduleInstances](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0) | Active time-bound role paths |
| Eligible PIM instances | [List roleEligibilityScheduleInstances](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0) | Eligible role paths |
| Directory objects | [Get directory objects by IDs](https://learn.microsoft.com/en-us/graph/api/directoryobject-getbyids?view=graph-rest-1.0) | Resolution of assignment targets, at most 1,000 IDs per call, permission `Directory.Read.All` |
| Group memberships | [List group transitive members](https://learn.microsoft.com/en-us/graph/api/group-list-transitivemembers?view=graph-rest-1.0) | Effective group paths; hidden memberships only with `Member.Read.Hidden` |
| Defender device groups | [Create and manage device groups](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups) | Portal path **Settings > Endpoints > Permissions > Device groups**, portal values and the manual evidence boundary |
| Canonical JSON | [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) | Browser- and PowerShell-compatible content hash |

The Defender role-management calls are beta endpoints. The Microsoft permission
catalog is the subject-matter reference. A technical action string is added to
the versioned local mapping only after a verifiable review. Additional sources
used by the exporter, including the Defender for Endpoint token resource, are
listed with their own review date in
`docs/connectors/export-defender-rbac-snapshot.md`.

## Current automated evidence

Project verification, the complete browser suite, the PowerShell suite and the
release build were run on 28 December 2026 on the state of version 0.5.1. The large
import measurement comes from the complete validation run of 7 November 2026;
each row names its run date. A plain-language summary of what works and what
does not is in the `README.md` section "What works today and what does not".

| Check | Result (date of run) | Proves | Does not prove |
| --- | --- | --- | --- |
| Project verification | passed (28 December 2026) | Build, contracts, fixtures, integrity and domain behavior | Behavior against a real tenant |
| Chromium | 324 passed, 2 intentionally skipped, 0 failed (28 December 2026) | Complete local Chromium suite including the snapshot import regression, the answers about access checked against an independent calculation on a random tenant, the start-up guard, the runtime error notice, storage failure paths and the live read-only service | Portal or real touch-device acceptance |
| Portable browser core | 3 passed, 0 failed (28 December 2026) | Core journey in Chromium, Firefox and WebKit | Complete non-Chromium state coverage |
| Accessibility | 9 passed, 0 failed (28 December 2026) | Automated axe checks of views and dialogs | Manual screen reader, keyboard and touch acceptance |
| PowerShell | 359 passed, 0 failed, 1 Windows-only test skipped (28 December 2026) | Pester 5.7.1 on PowerShell 7.5.0 with Node.js 24.14.1 in a Linux x64 container: paging, retry including Retry-After, JSON transport, hash, failure state, minimization and offline end-to-end exporter runs against a fixture stub, including assignments without a directory object, texts with invisible characters and emoji, blocked device code sign-in and `-UseMgGraphSession` against a stand-in module; on 22 December 2026 `-UseMgGraphSession` was also checked outside the suite with the real module Microsoft.Graph.Authentication 2.42.0 against a local test server without internet access; 33 of the cases cover the setup script `Initialize-DefenderRbacAccess.ps1` against a tenant stub (plan and dry run, permissions, consent, certificate, repeat run, refusal to reuse an app registration with a foreign owner or credential, removal). The properties this reuse check reads (`owners`, `federatedIdentityCredentials`, `passwordCredentials`, `keyCredentials` and `/me`) were compared with the Microsoft Graph v1.0 `$metadata` on 14 December 2026. On 12 December 2026 the setup script was additionally checked outside the suite: all 10 types and 32 fields it sends or reads match the Microsoft Graph v1.0 `$metadata`; the parameters it uses exist in Azure CLI 2.94.1 and Microsoft.Graph.Authentication 2.42.0; without a sign-in, with a rejected token against Microsoft Graph and without any sign-in tool it stops with the documented message and exit code 1 | Real token, consent and tenant behavior; for the setup script a complete run with a real administrator sign-in, including app creation and replication delays; the Windows run happens in CI |
| Large import | median 2,657.55 ms, p95 2,827.83 ms and maximum 2,847.81 ms against a 5,000 ms budget (7 November 2026, separate run); within the full suite on 28 December 2026, in parallel with other tests, p95 3,849.15 ms | 20,000 assignment targets and 2,000 device groups in 20 fresh Chromium contexts using Chromium 149.0.7827.55 and Node.js 24.14.1 on macOS arm64 | Human task time and tenant network behavior |
| Release bundle | 13 files including the CycloneDX SBOM, the VEX statement with the recorded dependency audit (0 known vulnerabilities in 7 production dependencies) and the security, privacy and supply-chain notes, built twice, byte-identical and verified (28 December 2026); the delivery ZIP was built twice as well | Reproducible offline release | Publisher signature or provenance attestation |
| Microsoft Graph contract | 10 routes, 6 query options, 55 read fields and 138 Graph-shaped payloads in 36 test and demo files match Microsoft's published `$metadata` for v1.0 and beta, 0 errors, 0 warnings, 2 tolerated documentation conflicts (8 December 2026, `npm run graph:contract`; the added type `directoryObjectPartnerReference` was checked against the published `$metadata` on 22 December 2026, 0 errors, 0 warnings) | Requests and response shapes as Microsoft declares them; the PowerShell and Node allowlists are identical | Permissions, paging, throttling and real values; the Defender for Endpoint device API, whose description requires sign-in |

A snapshot import regression test with synthetic data covers unresolvable
assignment targets, unknown and wildcard action strings, duplicate set values,
partial data states, unassigned Entra catalog roles, `id` and `templateId`
variation, a missing role definition and empty groups. It contains no tenant
data.

## Open items

### Required before first productive use

1. Perform a complete, controlled read-only run with version 0.4.2 or later and `-AnalysisProfile EffectiveAccess`
   against the target tenant; for continuous operation, also run the collection
   service `npm run sync:tenant` with the intended service identity.
2. Confirm that no required source is `failed` and explain every partial source.
3. Compare at least one Defender role, Entra role, PIM assignment, group path
   and scope with the Defender or Entra portal.
4. Where needed, collect the device inventory and confirm that Microsoft accepts
   the token for the resource `https://api.securitycenter.microsoft.com`.
5. Export every unknown action and either review its mapping or explicitly
   accept it as unknown.
6. Supply portal-only device-group values with `-DeviceGroupCsv` where needed.
7. Retain the data state, import diagnostics, portal sample and evidence
   bundle together as the acceptance record.

### Open items from the coverage validation of 5 December 2026

The validation record `docs/product/defender-coverage-validation-2026-12.md`
compares the application with the current Microsoft Learn documentation. These
items stay open because Microsoft publishes no technical identifier for them
and no tenant was available. Nothing was guessed.

- **O1, action strings:** 15 catalog permissions have no reviewed Graph action
  string: the eight automation and action permissions added on 5 December 2026
  (automation rules, playbooks, integrations, execute query, soft and hard
  actions, approve soft and hard actions), security baseline assessment,
  Exposure Management at manage level, the three AI code scan permissions and
  the two data operations permissions. Seven further permissions are mapped
  only through aggregate (wildcard) action strings. A role that carries such an action
  shows it as an unmapped technical action and is marked for review.
- **O2, Microsoft Threat Intelligence:** the data source is cataloged, but its
  application scope token is unknown. An assignment that selects only this data
  source keeps the raw scope value and is marked as unresolved.
- **O3, Microsoft Sentinel scopes:** row-level scopes are described and can be
  recorded as text on an assignment; they are not an entity of their own, and
  their Graph representation is unknown.
- **O4, remote tenant groups (GDAP):** such an assignment target stays a
  review-required placeholder. Microsoft Learn contradicts itself on GDAP
  support for Microsoft Sentinel.
- **O5, action-to-permission pairing:** Microsoft Learn publishes permission
  names and example action strings, but no table that pairs them.
- **O6, Entra roles beyond the four named workloads:** the documented default
  mapping covers Defender for Endpoint, Defender Vulnerability Management,
  Defender for Office 365, Defender for Identity and Exposure Management only.
  Assigned roles whose effect is known to exist but is not mapped, for example
  Cloud App Security Administrator, are named as a gap in **Who can do this?**.
- **O7, demo data:** the synthetic Graph snapshot does not assign the
  permissions of the automation and actions groups or the Microsoft Threat
  Intelligence data source because no action strings exist for them.
  The built-in demo project grants all eight of these permissions; its
  threat-hunting assignment covers Microsoft Threat Intelligence through the
  all-data-sources scope, not through a dedicated source entry.

Not covered by design: multitenant management of Unified RBAC, Azure RBAC for
Microsoft Sentinel and Microsoft Purview RBAC. Microsoft states that Sentinel
experiences keep honoring Azure roles, so Sentinel access can be broader than
the application shows.

### Product and operational maturity still open

- acceptance against a real tenant: a complete export with device code sign-in
  and one with `-UseMgGraphSession`, the answer of Microsoft Graph to the lookup of
  partner references, token audience of the device inventory,
  certificate sign-in of the collection service (PS256), group paging with
  `$top=999`, `$expand=roleDefinition`, the exporter's second device sign-in,
  behavior without Entra ID P2 and in national clouds;
- the CI and release workflows for version 0.5.1. For version 0.5.0 both passed on
  27 December 2026. The separate `macOS` workflow did not complete, because GitHub
  assigned no macOS runner; the PowerShell tests of 0.4.3 passed on a maintainer's
  Mac instead (macOS 27, arm64, PowerShell 7.4.16);
- size limits: the exporter warns when a data state exceeds what the application
  can read (32 MB, 1,000,000 data values, 20,000 assignment targets and group
  members), but larger tenants still need an export without group members;
- evaluation of the Microsoft Graph `condition` on role assignments and role
  permissions; until then conditional access is shown as unconditional;
- which shape the service returns for `customAttributes` and `description` of
  Defender custom app scopes, where Microsoft's example and formal description
  disagree (both are accepted);
- a shared normalization contract and a parity test between the PowerShell
  exporter and the collection service on the same test data; only the canonical
  JSON for the checksum is covered by shared test vectors so far;
- publisher signature and provenance attestation of the release artifact;
- complete Firefox and WebKit state coverage;
- manual WCAG 2.2 AA, screen-reader, touch and real-browser acceptance;
- design-partner evidence and measured human time to first insight;
- empirical confirmation of all tenant-dependent Defender beta actions;
- any Microsoft write path. The application, the exporter and the collection
  service remain read-only; local plans and restore dry runs change nothing in
  the tenant.

The project is published as open source under Apache-2.0 at
`gemujekt/defender-xdr-rbac-studio`; 0.4.0 is the first public release, 0.5.1 the
current version. The
decisions behind it and the remaining repository settings are recorded in
`docs/product/community-release-owner-decision-record.md`.

### Deliberately out of scope (decision of 7 November 2026)

The core of the application is a clear visualization of the Defender XDR
Unified RBAC concept: roles, permissions, assignments, device groups and
effective access paths. The feature scope is frozen. Existing features remain,
no new operational features are built. Therefore no longer pursued:

- production multi-user sign-in (OIDC behind a TLS reverse proxy) and hosted,
  highly available operation of the collection service and its store;
- server-side tenant isolation and revision-safe central storage;
- multi-tenant or MSSP operation and any write path into the tenant.

The setup script `Initialize-DefenderRbacAccess.ps1` added in December 2026 is
onboarding help within this frozen scope: it prepares the read-only access that
the existing exporter and collection service need and adds no operational
feature.

The local read service (`npm run dev:live`) remains a single-user tool bound to
`127.0.0.1` and is not a production sign-in.

### Deliberately not an error

- An unknown action string is not guessed but preserved as raw data.
- A missing object is shown as a placeholder or observation gap.
- A partial data state has no deletion authority.
- A local project replacement is not a change in the Microsoft tenant.

## Acceptance criterion for portal equivalence

Role resolution for a concrete tenant is accepted only after a complete or
explained-partial read-only run and portal samples show no unexplained mismatch
for role name, action or permission, assignment target and scope. Until then the
status is: standards- and contract-based implementation, automated evidence,
not accepted against a live tenant.
