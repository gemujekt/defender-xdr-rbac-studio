<p align="center"><img src="assets/logo.svg" width="96" height="96" alt="Defender XDR Access Assurance Workbench logo"></p>
<h1 align="center">Defender XDR Access Assurance Workbench</h1>

<p align="center"><strong>Who can do what in Microsoft Defender XDR, on which devices and data, and why?</strong><br>
See the answer as a path you can follow, on your own machine. The workbench reads; it never changes a role or an assignment.</p>

<p align="center">
  <a href="https://github.com/gemujekt/defender-xdr-rbac-studio/actions/workflows/ci.yml"><img src="https://github.com/gemujekt/defender-xdr-rbac-studio/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/release-0.5.1-informational" alt="Release 0.5.1"></a>
  <a href=".node-version"><img src="https://img.shields.io/badge/node-24.14.1-339933" alt="Node.js 24.14.1"></a>
</p>

<p align="center">
  <a href="https://gemujekt.github.io/defender-xdr-rbac-studio/"><img src="assets/button-live-demo.svg" height="44" alt="Try the live demo in your browser"></a>
  &nbsp;
  <a href="https://github.com/gemujekt/defender-xdr-rbac-studio/releases/latest"><img src="assets/button-download.svg" height="44" alt="Download one HTML file from the latest release"></a>
  &nbsp;
  <a href="#connect-your-tenant"><img src="assets/button-connect-tenant.svg" height="44" alt="Connect your tenant in three commands"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/rbac-tour-dark.gif">
    <img src="assets/rbac-tour.gif" width="900" alt="A 40-second tour of the demo model. Effective access: Anna Berger holds no role, yet she has three permissions, and the view explains them as a path from person through group and assignment to the role. Who can do this: for the permission Response, the view names the person who holds it and the way to it. Relationship graph: three roles are selected, and pointing at a role or a scope traces its path across assignments, groups, data sources and scopes. Roles × permissions: the matrix of all roles against all 35 Unified RBAC permissions.">
  </picture>
</p>

Defender XDR Unified RBAC answers a simple question in several places. A
permission sits in a role, the role in an assignment, the assignment points at a
group, the group has members, and a scope decides which devices and data sources
it all applies to. Each piece is easy to look up. The path between them is what a
review, an audit or a migration actually needs, and the Defender portal leaves
that path to you: it lists the pieces and exports them as CSV, but it does not
connect them.

```mermaid
flowchart LR
  P(["Person"]) -- "member of" --> G["Group"]
  G -- "target of" --> A["Assignment"]
  A -- "grants" --> R["Role"]
  R -- "contains" --> X["Permissions<br>read or manage"]
  A -- "limited to" --> S["Scope<br>devices and data sources"]
```

This workbench closes that gap. It puts the pieces into one model and draws the
path. You load a read-only export of your tenant, or start with the built-in
demo, and get:

- **the path behind every permission**, from the person through group, assignment
  and role to the scope, with a clear label for what is confirmed and what is only
  modeled;
- **a matrix of all roles and all 35 Unified RBAC permissions**, next to the
  built-in Microsoft Entra roles that grant Defender access on their own;
- **findings you can decide on**, a change plan you can try out locally, and an
  evidence bundle for whoever asks how you know.

It is a single HTML file. It runs offline, sends nothing anywhere and has no way
to change your tenant. Connecting your own tenant adds one optional step outside
the application: a setup script that creates a read-only app registration.

> **Your own tenant in about ten minutes.** One setup script prepares the
> read-only access, one command checks the sign-in, one command exports. The
> script prints the next command each time:
> [Connect your tenant](#connect-your-tenant).

> **An independent community project.** Not a Microsoft product, and not supported
> or endorsed by Microsoft. It replaces neither the Defender portal nor Microsoft
> support. The application is feature-complete and covered by automated tests,
> but a **complete run against a real tenant is not confirmed yet**. A first
> attempt by an external tester found problems in the exporter that 0.4.2 fixes;
> see [what works today and what does not](#what-works-today-and-what-does-not).

## Contents

- [Try it in a minute](#try-it-in-a-minute)
- [What's new in 0.5.1](#whats-new-in-051)
- [Connect your tenant](#connect-your-tenant)
- [What you can do with it](#what-you-can-do-with-it)
- [Safe by design](#safe-by-design)
- [What works today and what does not](#what-works-today-and-what-does-not)
- [Run from source](#run-from-source)
- [Documentation](#documentation)
- [Project structure](#project-structure)
- [Contributing, help and license](#contributing-help-and-license)

## Try it in a minute

No installation, no account, no tenant.

1. Open the [live demo](https://gemujekt.github.io/defender-xdr-rbac-studio/), or
   download `defender-xdr-rbac-studio.html` from the
   [latest release](https://github.com/gemujekt/defender-xdr-rbac-studio/releases/latest)
   and open the file in a current browser. The demo model "Contoso-Demo" loads by
   itself; all of it is sample data.
2. Take the short tour:
   - **Effective access:** pick Anna Berger. She holds no role directly, yet she
     has three permissions. The view shows the group and the assignment that give
     them to her.
   - **Who can do this?** In the same view, switch to **By permission** and pick
     **Response**: the answer names every person with the group, assignment and
     role that lead to it, and says what could be missing from the list.
   - **Roles × permissions:** see at a glance which role may read and which may
     manage, across all permission groups.
   - **Relationship graph:** hover over a role and follow its edges to
     assignments, assignment targets and scopes.
   - **Access model:** the overview names the finding to look at first and walks
     you through a review in six phases, from data import to evidence export.

The live demo is the released file, unchanged, checked against the release
checksums and served by GitHub Pages. It runs entirely in your browser and
cannot send data anywhere. For your own tenant data, use the downloaded file on
your own machine: browser storage on `github.io` is shared by every page of the
same account.

Some browsers restrict storage and signature checks for files opened directly
from disk (`file://`). Viewing works everywhere; if saving is unavailable, use
[Run from source](#run-from-source). The **User manual** is built in, and the
information buttons in every view open the matching chapter.

## What's new in 0.5.1

This release corrects statements that claimed more than the data show. Projects
and exported files of earlier versions remain readable.

- **Real tenants:** the live view no longer rejects a data state because it
  contains a service principal, access groups from the portal CSV no longer stop
  the import, and object IDs and scopes are recognized in every documented
  spelling.
- **Honest answers:** **Who can do this?** names the roles, groups and scopes that
  can keep a person out of the list, and shows where a permission applies, for
  example only in Defender for Office 365.
- **Age and origin:** an old data state stays old after a project file is passed
  on. A matching checksum is no longer presented as a confirmed origin.
- **CSV import:** nothing is lost silently. Unknown permissions, unreadable dates
  and ambiguous names are listed with their line and wait for your decision.
- **Reports, exports and graph** name the scopes of every assignment, the holders of
  Entra roles and the age of the data. The graph follows only the assignments of
  the selected object.

The [changelog](CHANGELOG.md) lists every change.

Version 0.5.0 gave two questions that every review asks a direct answer:

- **Who can do this?** Pick a permission or a device scope under **Effective
  access** and see every person who has the access, and through which group,
  assignment and role. A box names what could be missing from the list.
- **What changed?** Compare the data state with an earlier one: who gained or lost
  access and why, and which roles, assignments, groups and device scopes changed.
- **Numbers you can rely on.** **Permissions** and **Scopes** of a person count
  each entry once and only if it applies now; eligible and ended assignments are
  named separately.
- **Checked against Microsoft Learn** on 27 December 2026: all 35 permissions, 9
  data sources and 67 role mappings are current. The mapping of the Entra role
  Security Operator is corrected.

Version 0.4.3 reports a refreshed data state only after it is saved and repaired
the delivery ZIP and the checksums of the release.

Version 0.4.2 made the way from your tenant into the application more reliable,
prompted by feedback on the first run against a real tenant:

- **Sign in with an existing `Connect-MgGraph` session.** The new switch
  `-UseMgGraphSession` is for organizations that block device code sign-in; see
  [Connect your tenant](#connect-your-tenant).
- **Assignments of deleted accounts no longer stop the export.** The file is
  written and marked as partial, and the console lists each affected ID with its
  assignments and roles. `-AllowPartial` is not needed for this.
- **Exported files pass the integrity check again.** Files from 0.4.0 and 0.4.1
  usually have a wrong checksum; export them again.
- **Your tenant replaces the demo model.** **Refresh data state** no longer mixes
  the data of two tenants and saves the previous state as a local version first.
- **Unknown stays unknown.** Portal settings of a device group that no source
  contains are shown as **Not in this data state**, and groups that hide their
  members are named instead of being recorded as empty.
- **Larger tenants.** The import reads files up to 32 MB, names its limits, and
  the exporter warns when a file comes close to them.
- **Better pseudonymization.** `-MinimizePersonalData` also covers guest names,
  network addresses, device names and contact data. Check minimized files that
  you have already shared.

The [changelog](CHANGELOG.md) lists every change, the
[complete guide](docs/GUIDE-SNAPSHOT-AND-APPLICATION.md) describes how to use
them.

## Connect your tenant

The demo shows what the workbench does. This section gets your own roles,
assignments and groups into it. Roles, assignments and groups are only read. The single change in
your tenant is one read-only app registration, which the setup script creates
after showing you its plan and which you can remove again.

### Your tenant in three commands

This takes about ten minutes. A *data state* is one JSON file with the roles,
assignments and group memberships of your tenant at one point in time; the
application reads it, and nothing is sent anywhere.

**Before you start**

1. Get the scripts and the application together:
   `git clone https://github.com/gemujekt/defender-xdr-rbac-studio.git`, or
   **Code > Download ZIP** on GitHub and unpack. The folder contains the scripts
   and the finished application, `index.html`; there is nothing to build and
   Node.js is not needed. Alternatively, the
   [latest release](https://github.com/gemujekt/defender-xdr-rbac-studio/releases/latest)
   offers a delivery ZIP (`defender-xdr-rbac-studio-<version>-delivery-<date>.zip`)
   with the application under `application/`, the scripts under `source/` and
   the guides under `documentation/`. Only the single HTML file of the release
   comes without the scripts. On Windows, after a ZIP download, run
   `Get-ChildItem -Recurse -Include *.ps1,*.psm1 | Unblock-File` once in
   the folder with the scripts.
2. Open PowerShell 7.4 or newer in that folder. This is the separate `pwsh`, not
   the built-in "Windows PowerShell" 5.1; install it with
   `winget install Microsoft.PowerShell` and check with `$PSVersionTable.PSVersion`.
3. Have a sign-in tool ready for command 1: the Azure CLI or the module
   `Microsoft.Graph.Authentication`. One of the two is enough.

```powershell
# 1. Once: create the read-only app registration. The script shows its plan and asks first.
az login --allow-no-subscriptions     # skip this line if you use the Microsoft Graph module instead
./Initialize-DefenderRbacAccess.ps1

# 2. Check the sign-in. Reads the tenant name and nothing else.
./Export-DefenderRbacSnapshot.ps1 -TenantId '<tenant-guid>' -GraphClientId '<application-client-guid>' -WhatIfPermissions

# 3. Create the data state.
./Export-DefenderRbacSnapshot.ps1 -TenantId '<tenant-guid>' -GraphClientId '<application-client-guid>' -OutFile snapshot.json
```

You do not have to fill in the placeholders yourself: the setup script ends by
printing commands 2 and 3 with your tenant ID and application ID. Commands 2 and
3 each show a Microsoft address and a code; open the address in your browser,
enter the code and sign in.

**Then look at your tenant.** Open the application (`index.html` in the same
folder, or `defender-xdr-rbac-studio.html` from the release), go to
**Data import and output**, choose **Refresh data state** on the
**Current data state** card and select `snapshot.json`. If **Prepare data
import** appears first, for example because of a deleted account, choose **Apply
corrections and continue**. Then confirm the dialog **Review data state update**
with **Update data state**. The header shows `FILE DATA STATE`, and your tenant
replaces the demo model.

**If your organization blocks device code sign-in.** Many organizations block
the sign-in with an address and a code through Conditional Access, and Microsoft
recommends that. In this case use a Microsoft Graph PowerShell session, which
signs in through your browser or the Windows account picker. It replaces
commands 1 to 3. Run both lines in the same PowerShell window:

```powershell
Connect-MgGraph -TenantId '<tenant-guid>' -Scopes RoleManagement.Read.Defender,Directory.Read.All,RoleManagement.Read.Directory -ContextScope Process
./Export-DefenderRbacSnapshot.ps1 -TenantId '<tenant-guid>' -UseMgGraphSession -OutFile snapshot.json
```

This needs the module `Microsoft.Graph.Authentication`
(`Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`) and an
administrator's consent to the three read permissions for Microsoft's own
Graph PowerShell app ("Microsoft Graph Command Line Tools"), which
`Connect-MgGraph` uses by default. If the sign-in asks for administrator
approval, a Cloud Application Administrator or higher runs the same
`Connect-MgGraph` command once and selects **Consent on behalf of your
organization**. To use your own app registration instead, see chapter 8.1 of the
[complete guide](docs/GUIDE-SNAPSHOT-AND-APPLICATION.md).

- **Exported with 0.4.0 or 0.4.1?** The application usually rejects these files
  because of a wrong checksum. Get the current scripts and export again.
- **Deleted accounts with a remaining role assignment** do not stop the export.
  The console lists them with their assignments, and the data state is marked as
  partial.
- **Which account?** Command 1 needs the Entra role Cloud Application
  Administrator or higher. Commands 2 and 3 need an account that may read the
  Defender permissions, usually Security Administrator. The same applies to the
  account you use with `Connect-MgGraph`. A Global Administrator covers
  everything.
- **What the setup script does:** it creates one app registration with three
  delegated read permissions (`RoleManagement.Read.Defender`,
  `Directory.Read.All`, `RoleManagement.Read.Directory`) and grants admin
  consent for them. *Delegated* means the app can only read what the signed-in
  person may read. The app gets no client secret and no write permission. If you
  use the Microsoft Graph module instead of the Azure CLI, the setup itself signs
  in with write permissions for app registrations and consent; that consent for
  "Microsoft Graph Command Line Tools" stays in the tenant until you revoke it
  under **Enterprise applications**. On a repeated run it reuses its app
  registration only when nobody else owns it and it carries no foreign
  credential. `-WhatIf` shows the plan only.
- **How to undo it:** `./Initialize-DefenderRbacAccess.ps1 -Remove` deletes the
  app registration; Microsoft Entra keeps it restorable for 30 days.
- **Not allowed to grant consent?** The script still finishes and prints the
  one portal page an administrator has to open.
- **Rather click than script?** Chapter 7 of the
  [complete guide](docs/GUIDE-SNAPSHOT-AND-APPLICATION.md) describes the same
  setup in the Microsoft Entra admin center in brief.
- **You are an early user.** The scripts are tested against simulated tenants
  and Microsoft's published interface descriptions. An external tester reported
  the first run against a real tenant, with version 0.4.1: the sign-in stopped
  at an unknown Microsoft address, an assignment without a matching account
  stopped the export, and the application rejected the file. Version 0.4.2 fixes
  all three; a complete run with it is not confirmed yet. If something does not
  work, the [support guide](SUPPORT.md) explains how to report it without exposing
  tenant data.
- **Stage 3** works the same way:
  `./Initialize-DefenderRbacAccess.ps1 -Mode CollectionService` creates a second
  app registration that reads on its own with a certificate, and prints the
  commands that start the collection service. It needs Node.js 24.14.1 or
  newer; see [Run from source](#run-from-source).

Add `-ExcludePim` in tenants without Microsoft Entra ID P2 and
`-MinimizePersonalData` to pseudonymize names before you share a data state.
[Setup and deployment stages](docs/SETUP-AND-DEPLOYMENT-STAGES.md) walks through
every stage with prerequisites, commands, click paths and success indicators.

### From demo to permanent connection

The three commands above are stage 2 of three. No stage changes roles, assignments or groups; stages 2 and 3 each need one read-only app registration, which the setup script creates on request; stage 2 also works with a Microsoft Graph PowerShell session instead. No stage is a prerequisite for the next.

| Stage | What you do | Where it is described |
| --- | --- | --- |
| 1. Practice | Import the synthetic data set "Nordlicht Werke" under **Data import and output** to learn the import review, including a deliberately faulty file | [demo-data/README.md](demo-data/README.md) |
| 2. One data state | Prepare the tenant with the setup script, run the PowerShell exporter with your own sign-in and import the resulting file | [Your tenant in three commands](#your-tenant-in-three-commands) |
| 3. Permanent connection | Let the collection service read at fixed intervals and open the tenant overview in the application | [Reference: Permanent connection to the tenant](docs/reference.md#permanent-connection-to-the-tenant) |

## What you can do with it

<p align="center"><img src="src/presentation/manual-screenshots/overview.webp" width="900" alt="The Access model view with the demo model: navigation on the left, the highest-priority finding and the six-phase review path from data import to evidence export"></p>

**Understand and review**

- **Access model:** roles, assignments, data sources and device scopes on one
  page, with data trust, findings and a visible review path.
- **Effective access:** search for users and groups and read their direct and
  indirect paths. Every statement is deliberately conservative: confirmed,
  modeled, possible, inactive or undetermined. Missing evidence is never read as
  "no access".
- **Who can do this?** The reverse question: pick a permission or a device scope
  and see every person with the group, assignment and role that lead to it, and
  what could be missing from the list.
- **Roles × permissions:** the Unified RBAC roles with the levels "R" (Read),
  "M" (Manage) and "R+M", with the Entra roles alongside.
- **Device scopes**, **Built-in Entra roles** and **Relationship graph**, with
  navigation in both directions between role, assignment, assignment target, data
  source and scope.
- **Findings** from built-in analyses and
  [community policy packs](community/policy-packs/README.md) in one work list with
  classification, owner, decision, evidence, time-limited exception and re-review.

**Plan and prove**

- **Change plan:** a protected editing mode with undo and redo, scenario
  comparison, scope of impact and a conservative restore plan as a trial run.
  Applying a change in the tenant stays with you, in the portal.
- **What changed?** Compare the current data state with an earlier one: who gained
  or lost access and why, and which roles, assignments, groups and device scopes
  changed.
- **Versions and audit log:** named local versions, a log of decisions and an
  evidence bundle that you sign and verify outside the browser.
- **Data import and output:** project files, tenant data states, Microsoft Graph
  data packages and portal CSV go in through a guided review; evidence bundle,
  JSON, CSV, XLSX, Markdown, HTML, a PDF print view, SVG, PNG and draw.io come
  out.

<p align="center"><img src="src/presentation/manual-screenshots/roles-permissions.webp" width="900" alt="The Roles × permissions view: a matrix of roles against permissions with the levels read, manage and both"></p>

## Safe by design

- **Read-only towards your access model.** Application, exporter, collection service and read
  service only read. They have no write path into Microsoft Defender, Entra ID
  or Microsoft Graph, and the restore planner executes nothing. The one
  exception is deliberate, optional and separate: the setup script
  `Initialize-DefenderRbacAccess.ps1` creates the read-only app registration in
  your tenant, shows its plan first and can remove it again.
- **Local.** The portable file makes no network connection at all
  (`connect-src 'none'`). Nothing is loaded from a CDN, and the application needs
  neither `eval` nor `new Function`. There is no telemetry.
- **Nothing is guessed.** An action Microsoft has not documented stays visible as
  an unmapped technical action and is marked for review. A file can never
  silently delete records that it does not mention.
- **Checkable.** Releases are built reproducibly, with checksums, a CycloneDX
  SBOM and a vulnerability statement (VEX); see [SUPPLY-CHAIN.md](SUPPLY-CHAIN.md).
  They are not signed yet.

[PRIVACY.md](PRIVACY.md) describes which data is stored where and how to delete
it; [SECURITY.md](SECURITY.md) describes how to report a vulnerability privately.

## What works today and what does not

The short version: the application itself is feature-complete and covered by
automated tests against synthetic data. What is **not** confirmed yet is a
complete run against a real Microsoft tenant. A first attempt by an external
tester with version 0.4.1 failed at three points: the exporter did not accept
the sign-in address `login.microsoft.com`, it stopped at an assignment without
a matching directory object, and the application rejected the file because of a
wrong checksum. Version 0.4.2 fixes these errors, verified with simulated
tenants only. Treat every result as "correct according to the
captured data", not as "confirmed in your tenant", until you have done the
acceptance run described in the status document.

**Works and is covered by automated tests**

| Area | What you can rely on |
| --- | --- |
| Local application | Access model, effective access, roles × permissions matrix, device scopes, built-in Entra roles with the Microsoft workload mappings, relationship graph and findings |
| Editing and history | Protected editing mode with undo and redo, change plan with risk assessment, named local versions, a local audit log and persistence across reloads |
| Data import | Project JSON, tenant data states, Microsoft Graph data packages and Defender portal or normalized CSV, each with a guided review, conflict decisions and a correction editor for faulty files |
| Output | Evidence bundle (ZIP), JSON, CSV, XLSX, Markdown, HTML report, PDF print view, SVG, PNG and draw.io |
| Command-line tools | Import validation, data state diff and impact, signing and verification of data states and evidence bundles, restore plan |
| Delivery | Portable single file without any network access, reproducible release bundle with SBOM, vulnerability statement (VEX) with the recorded dependency audit and a supply-chain description (`SUPPLY-CHAIN.md`); a new advisory stops the release until it is reviewed |
| Microsoft Graph contract | Every Graph route of both collectors, every query option, every field the application reads and all Graph-shaped test and demo data match Microsoft's published `$metadata` for v1.0 and beta (`npm run graph:contract`, offline suite in CI, live comparison weekly). This proves the requests and shapes, not tenant behavior. |

**Implemented, but not yet confirmed against a real tenant**

| Area | Tested against | Still open |
| --- | --- | --- |
| PowerShell exporter | Pester suite with a tenant stub, no network; `-UseMgGraphSession` additionally with the real module `Microsoft.Graph.Authentication` 2.42.0 against a local test server | A complete run in a real tenant after the fixes of 0.4.2, for both sign-in paths |
| Setup script for the app registration | Pester suite with a tenant stub; every type and field it sends matches Microsoft Graph's published `$metadata`; the sign-in and error paths were run against the real Azure CLI, the real Microsoft Graph module and Microsoft Graph itself, without a sign-in; the generated certificate file is accepted by the collection service | A complete run with a real administrator sign-in: creation, consent and replication behavior in a real tenant |
| Collection service and read service | Simulated Microsoft responses | Certificate sign-in, paging and throttling against Microsoft Graph |
| Device inventory (Defender for Endpoint) | Transport and offline tests | Whether Microsoft accepts the documented token audience; Microsoft publishes its interface description only after sign-in, so the Graph contract check cannot cover it |
| Role resolution as a whole | Regression tests with synthetic data | A portal comparison for at least one role, assignment, group path and scope |

<details>
<summary><strong>Works with known limits</strong> (14 items, each one named rather than hidden)</summary>

- **Permission catalog:** 15 of the 35 Defender permissions have no Graph action
  string published by Microsoft. A role that carries such an action shows it as
  an unmapped technical action and is marked for review; nothing is guessed.
- **Device groups:** rules, rank, remediation level and access list have no
  public read API. Export them from the Defender portal and add them as CSV.
- **Beta API:** Defender role management uses Microsoft Graph beta endpoints,
  whose contract can change.
- **Conditions are not evaluated:** Microsoft Graph can attach a `condition` to
  a role assignment or to a role permission. The application does not evaluate
  it, so conditional access is shown as unconditional, which overstates rather
  than understates access.
- **Microsoft's documentation contradicts itself on custom app scopes:** the
  example response shows `description` and `customAttributes` as a list, the
  formal interface description declares no `description` and an object. The
  application accepts both; which one the service returns is unconfirmed. The
  examples also write the scope type in the plural in `customAppScopes` and in
  the singular in assignments; both are recognized.
- **Effective access** is only as complete as the captured group memberships.
  PIM covers Entra directory roles only: eligible members of a PIM-enabled group
  are not read and appear only while their membership is active. Microsoft Graph
  may also leave out service principals that are members of a group.
  For service identities, partner-organization objects, devices and
  organizational contacts, access is never shown as confirmed.
- **Large tenants:** the data import reads files up to 32 MB with at most
  1,000,000 data values, and a project holds at most 20,000 assignment targets
  and group members. `-AnalysisProfile Core` leaves group members out and needs
  far less space.
- **Scopes Microsoft does not document technically:** the Microsoft Threat
  Intelligence scope token, Microsoft Sentinel row-level scopes (kept as text)
  and GDAP remote tenant groups (kept as review-required placeholders).
- **Microsoft Sentinel** keeps honoring Azure roles, so Sentinel access can be
  broader than the application shows.
- **Portal CSV has no stable IDs.** Importing a CSV back into the same project
  reports conflicts by design; use the project JSON for a round trip. It keeps
  the model, the capture time, review decisions and the audit log, but no
  checksum result and no deletion authority.
- **PDF print view** opens a new window; if the browser blocks it, export the
  HTML report instead.
- **Opened as a file (`file://`)**, some browsers restrict storage and Web
  Crypto; use `npm run dev` in that case.
- **Browser coverage:** Chromium runs the full suite; Firefox and WebKit run the
  core journey only.
- **Accessibility:** automated axe checks pass; manual screen reader, keyboard
  and touch acceptance has not been done.

</details>

**Not provided, by design or not yet**

- No write access to roles, assignments, groups or devices in Microsoft
  Defender, Entra ID or Microsoft Graph, by design. Changes are planned locally
  and applied by you in the portal. The optional setup script creates one
  read-only app registration and nothing else.
- No multi-user operation: no sign-in (OIDC), no hosted service, no central
  storage. The read service is a single-user tool on `127.0.0.1`.
- National clouds (`USGov`, `USGovDoD`, `China`) are not supported; the exporter
  can only produce partial data states there.
- Not covered: multitenant management of Unified RBAC, Azure RBAC for Microsoft
  Sentinel and Microsoft Purview RBAC.
- Release artifacts are reproducible and checksummed but not yet signed, and
  there is no provenance attestation.
- The local audit log is not tamper-proof and is not a compliance archive.

## Run from source

Prerequisites: Node.js 24.14.1 or newer and npm.

```bash
git clone https://github.com/gemujekt/defender-xdr-rbac-studio.git
cd defender-xdr-rbac-studio
npm ci
npm run doctor
npm run dev
```

`npm run doctor` checks the environment without network access and names a
remedy for every finding. `npm run dev` builds the application and serves it at
`http://127.0.0.1:8765/`. `npm run verify` runs the project checks and
`npm run test:e2e` the browser tests.

All data tools explain themselves with `npm run <command> -- --help`. The most
useful ones to start with:

| Command | Purpose |
| --- | --- |
| `npm run validate:import` | Check a project file or data state before importing it |
| `npm run snapshot:diff` | Compare two data states of the same tenant over time |
| `npm run tenant:preflight` | Assess whether a data state is ready for a cloud and connection |
| `npm run support:bundle` | Create a support bundle without direct tenant identifiers |
| `npm run sync:tenant` | Run the collection service for the permanent connection |

The [reference](docs/reference.md#command-overview) lists every command with
exit codes and examples.

## Documentation

| Document | Content |
| --- | --- |
| [Setup and deployment stages](docs/SETUP-AND-DEPLOYMENT-STAGES.md) | Start here: three deployment stages and a reference note on shared operation, with prerequisites, commands, click paths and success indicators |
| [Complete guide: snapshot and application](docs/GUIDE-SNAPSHOT-AND-APPLICATION.md) | 28 chapters from package verification through exporter and collection service to troubleshooting |
| [Application manual](docs/APPLICATION-MANUAL.html) | The built-in user manual as a standalone HTML file |
| [Reference](docs/reference.md) | Exporter variants, permanent connection, all commands, import check, local storage, evidence bundles, tests and reproducible builds |
| [Status, assumptions, references and open items](docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md) | The binding evidence state, the primary Microsoft references and the open acceptance checks |
| [Defender coverage validation, December 2026](docs/product/defender-coverage-validation-2026-12.md) | What Unified RBAC offers today, what the application covers and what stays open |
| [Build, deployment and release](docs/deployment.md) | Artifacts, hosting contract and release process |

Architecture and background:
[current-state analysis](docs/architecture/current-state.md),
[modularization plan](docs/architecture/modularization-roadmap.md),
[live tenant connection](docs/connectors/read-only-tenant.md),
[export contract](docs/connectors/export-defender-rbac-snapshot.md),
[evidence bundles](docs/evidence-bundles.md),
[backup and assisted restore](docs/backup-and-restore.md),
[UI and UX principles](docs/ui/interaction-and-layout-principles.md),
[product roadmap](docs/product/strategic-roadmap.md),
[domain research](RESEARCH.md) and the [changelog](CHANGELOG.md).

The user interface and all documentation are in English. The HTML documents are
generated from the Markdown sources, and `npm run verify` checks that they are in
sync.

## Project structure

```text
.github/      CI, release, live demo and Graph contract workflows, issue and pull request templates
assets/       Logo, social preview image and the animated tour (light and dark)
community/    Community policy packs with their own contribution guide
definitions/  Defender action catalog and tenant support matrix
demo-data/    Synthetic practice data set "Nordlicht Werke"
docs/         Guides, status, architecture, ADRs, product and connector documents
fixtures/     Valid, faulty and deviating test data
schemas/      Versioned project, data state, policy pack and verification contracts
scripts/      Build, verification, signing, restore and operations tools
src/          Domain, application, infrastructure and browser interface
tests/        Unit, contract, regression, browser, accessibility and Pester tests
```

`Export-DefenderRbacSnapshot.ps1` in the repository root is the PowerShell
exporter, `Initialize-DefenderRbacAccess.ps1` next to it the optional setup
script for the app registration. `index.html`, `THIRD_PARTY_NOTICES.txt` and the HTML documents under
`docs/` are generated but tracked, so that CI can detect a stale build
(`npm run generated:check-clean`); never edit them by hand.

## Contributing, help and license

Contributions are welcome, and three kinds help most right now:

- **A complete run against a real tenant.** This is the one check the project
  cannot do on its own; the first report led directly to the fixes in 0.4.2. If you try the exporter, tell us what worked and what did not; the
  [support guide](SUPPORT.md) explains how to report it without exposing tenant
  data.
- **Policy packs.** Review rules are plain JSON and need no build;
  [community/policy-packs](community/policy-packs/README.md) shows how to write
  one.
- **Bug reports and corrections**, especially where the application and
  Microsoft's documentation disagree.

[CONTRIBUTING.md](CONTRIBUTING.md) describes the workflow; commits are signed off
under [DCO 1.1](https://developercertificate.org/). The feature scope has been
frozen since 7 November 2026: the project stays a clear, local view of Unified
RBAC, and hosted multi-user operation is not pursued. The setup script is
onboarding help within that scope: it prepares the read-only access the
existing tools need and adds no operational feature. Please be kind to each
other; the [Code of Conduct](CODE_OF_CONDUCT.md) applies, and
[GOVERNANCE.md](GOVERNANCE.md) describes how decisions are made.

Report security issues only through the private channel in
[SECURITY.md](SECURITY.md).

Licensed under the [Apache License, Version 2.0](LICENSE); see [NOTICE](NOTICE)
for attribution. Package, storage and artifact names use the identifier
`defender-xdr-rbac-studio`. The maintainer `@gemujekt` owns the repository through
`.github/CODEOWNERS` and the `Release-Owners:` marker; `npm run release:check`
keeps public tags fail-closed if either is removed.
