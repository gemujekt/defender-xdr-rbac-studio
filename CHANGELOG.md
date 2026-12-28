# Changelog

All notable changes to this project are documented in this file. The structure
follows [Keep a Changelog]; released versions follow [Semantic Versioning].

## 0.5.1 – 2026-12-28

This release corrects statements that claimed more than the data show, closes
silent data loss in the CSV import, and removes obstacles that a data state from a
real tenant would have met. It comes from a systematic review of 0.5.0. Projects,
versions and exported files of earlier versions remain readable. A complete run
against a real tenant is still not confirmed.

### Fixed: data from a real tenant

- **Service principals:** the live view rejected a whole data state as soon as it
  contained a service principal, because Microsoft Graph returns the empty lists
  `keyCredentials` and `passwordCredentials` with it. Both collectors now store a
  fixed list of eight fields for service principals, and data states that already
  exist can be read. Real secrets are still rejected.
- **Portal CSV of the device groups:** a data state could not be imported if an access
  group had no exported role assignment. The exporter now reads these groups and
  their members, and the application keeps an unknown group as a placeholder.
- **Scopes and IDs:** application scopes are recognized in every documented
  spelling (singular, plural, with product prefix), and object IDs are compared
  without case and braces. Before, such objects counted as missing.
- **`-MinimizePersonalData`** also replaces the names of managed identities and
  removes tags and group mail nicknames. **Files that were minimized with 0.5.0 or
  earlier can still contain names of virtual machines, notes and mail nicknames.**

### Fixed: statements about access

- **Who can do this?** The answer is complete only if nobody can be missing. Roles
  whose effect in Defender is not known, access groups with unknown members,
  unresolved scopes and data sources that are switched off are named.
- **Where a permission applies:** both directions show the data sources in which a
  permission has an effect. Security Reader, for example, holds **Response** only in
  Defender for Office 365.
- **Included permissions:** **Execute hard actions** includes the soft and query
  actions, and **Approve hard actions** the soft approval. Views and matrix show this
  as included.
- **Entra roles and devices:** only Global Administrator and Security Administrator
  reach every device. Other Entra roles are shown as possible, and so are roles that
  are assigned for only a part of the directory.
- **What changed?** follows the same rules. A role with an unknown effect appears as
  not certain instead of "no change".
- **Relationship graph:** selecting a group or assignment highlights only its own
  scopes. Before, scopes of other assignments with the same data source were shown
  as well. Active permissions are no longer described as inactive in time.

### Fixed: age and origin of the data

- **Capture time:** a project file keeps the capture time, the notices and the audit
  log of its data state. Before, an old data state looked new after it was passed on.
  A CSV has no capture time, and the application says so.
- **Partial data states** say why: data are missing, the file has no checksum, or it does
  not say whether it is complete.
- **Origin:** a matching checksum of an unsigned file is shown as "Checksum matches,
  not signed" and no longer as confirmed origin.
- **Changed tenant data** always become a scenario, also after a saved version is
  restored.
- **Updating a data state** warns if the file is older than the current state, and
  shows changed group memberships and the affected people before you confirm. Before,
  it could report "0 changes".

### Fixed: import

- **CSV:** unknown permissions, levels, dates and columns are listed with their line
  and kept for review instead of being dropped. Dates are read as `2026-12-31` or
  `31.12.2026`; a date without a time now means the local day instead of midnight
  UTC. Files with an open quotation mark are rejected with the line, files in
  Windows-1252 are recognized.
- **Same names:** people and roles with the same name are kept apart, and you choose
  which existing person is meant.
- **Merging** keeps review decisions, policy packs and group memberships.
- **New project from a CSV** contains only the objects of the file. It no longer
  claims that Unified RBAC is not activated; a CSV does not contain this.
- **Assignments marked for review** can be opened and confirmed if their role comes
  from an import. Before, such a draft could not be saved.
- **Own names** that a project file gives to permissions are listed next to the
  Microsoft names before the import, in the views and in the reports.

### Fixed: reports and exports

- **Reports** name the scopes of every assignment, the holders of Entra roles, the
  source, age and status of the data, and objects that are no longer observed.
- **XLSX** has the new sheets "Assignment targets", "Entra assignments" and "Data
  state". The role CSV has the new columns "Identity scopes", "Cloud scopes", "Data
  collections", "Observation", "Principal IDs" and "Permission IDs" at the end. The
  import reads them, so that the CSV of a project can be read back without loss of
  permissions, periods and scopes. Entries that contain a semicolon are quoted.
- **Included permissions** are marked in the matrix sheet, the reports and the graph;
  the counts still contain granted permissions only.
- **draw.io:** crossing lines no longer stop the export.
- **Single-file application:** a large project no longer opens with the demo data.
- **Findings:** an expired exception counts as open again, in the overview, the work
  list and the report.

### Project

- **Tests:** the content of every export is compared with the model, and the
  independent calculation of access covers the new rules.

## 0.5.0 – 2026-12-27

This release answers two questions that were open before: who holds a permission,
and what changed since the previous data state. The export format is unchanged;
files exported with 0.4.2 or later remain valid. A complete run against a real
tenant is still not confirmed.

### Added

- **Who can do this?** **Effective access** now also answers the reverse question.
  **By permission** lists every person who holds a permission, **By device scope**
  every person who reaches a device scope, each with the group, assignment and
  role that lead to it. Eligible and ended assignments do not count as active.
  A box names what can keep a person out of the list, for example an assigned
  group without known members. The role matrix and the details of a device scope
  open the question directly, and the address can be used as a link.
- **What changed?** A saved version can be compared with the current state: per
  person, who has more or less access and why, and per object, which roles,
  assignments, group members and device scopes changed. After an update of the
  data state, the card **Current data state** and the overview offer the
  comparison with the previous state. Objects that are missing in a file are
  shown as **No longer observed**, and data that only one of the two states
  contains as **First captured** or **No longer captured**; neither counts as a
  change of rights.

### Fixed

- **Effective access:** the number **Permissions** of a person or group counts
  each permission once and only if it applies now. Before, it also included
  permissions of eligible, ended and future assignments and counted a permission
  once per role. Permissions that are not active are named below the number, and a
  permission without a matching data source is marked in the path.
- **Effective access:** **Scopes** counts every real scope once. Before, a device
  scope from an import was listed and counted three times, as name, as reference
  and as technical ID, and again for every assignment. The recorded values are now
  part of the evidence of a path.
- **Central inventory:** a person who has roles only through groups is no longer
  shown with "no role reference". The entry names the roles through groups, and it
  says "no known role reference" if the memberships are incomplete.
- **Security Operator:** the security settings of this Entra role no longer count
  for Defender for Office 365. Microsoft Learn excludes this workload.
- **Catalog date:** the note in the navigation names the date of the built-in
  permission catalog. Before, it showed the date stored in the project, so an older
  project made the catalog look outdated.

### Changed

- **Permission catalog:** compared with Microsoft Learn on 27 December 2026; 35
  permissions, 9 data sources and 67 workload role mappings are unchanged.
- **Presentation:** IDs are centered in their fields and stand in line with the text
  next to them. Facts are separated by commas, sentences or spacing instead of
  middle dots, also in reports, exports and browser tab titles.

### Project

- **Tests:** an independent calculation on random tenants checks both new functions
  and the numbers of a person in the browser. All browser tests wait until the
  application has started before the first click, which makes them reliable on busy
  machines.
- **README:** the animated tour shows the current interface and the question "Who
  can do this?".

## 0.4.3 – 2026-12-24

Maintenance release. It fixes problems found in a test of the published files of
0.4.2. The export format is unchanged; files exported with 0.4.2 remain valid.

### Fixed

- **Checksums:** the release no longer contains the file `SHA256SUMS`. It listed
  build paths that do not exist among the downloaded files, so every check
  against it failed. `RELEASE-SHA256SUMS` covers all files of the release bundle;
  the application and the guides now name this file.
- **Delivery ZIP:** the quick start in `README-DELIVERY.md` now describes the setup
  script and `-UseMgGraphSession`. The links in `documentation/` and in
  `PRIVACY.md` work, and the images of the README are included. The build stops if
  a delivered Markdown document contains a broken link.
- **Refresh data state:** the application reports "Data state updated" only after
  the data state is saved. Before, a large data state was lost if the page was
  reloaded right after the message. If saving fails, the message says so.
- **PowerShell scripts:** `-TenantId` explains what it expects if a domain name is
  given instead of the tenant ID.
- **Demo data:** the device groups of "Nordlicht Werke" have English names.

### Project

- **CI:** the PowerShell tests on macOS have their own workflow, `macos.yml`.
  GitHub does not always assign a macOS runner, and a missing runner marked the
  whole CI as failed.

## 0.4.2 – 2026-12-23

**Files exported with 0.4.0 or 0.4.1 usually cannot be imported. Export again
with the scripts of 0.4.2.** The older exporter calculated a wrong checksum as
soon as a text contained certain characters, for example a narrow no-break space
or an emoji. A role description that Microsoft ships in every tenant contains
such a character, so practically every export with the default profile is
affected. The application rejects these files correctly. Neither editing the
file nor updating only the application helps.

This and the next two problems come from the first run against a real tenant,
reported by an external tester. The fixes are verified with simulated tenants; a
complete run against a real tenant is not confirmed yet.

### Fixed: PowerShell exporter

- **Checksum:** the exporter now writes exactly the canonical JSON the
  application checks (RFC 8785). Shared test vectors keep both sides in step.
- **Sign-in:** the exporter stopped with "Microsoft identity returned an unsafe
  device verification URI" when Microsoft sent the sign-in address
  `login.microsoft.com`. It now accepts the known Microsoft sign-in domains and
  names the host if it still rejects an address.
- **Assignments without a directory object:** a single leftover assignment, for
  example of a deleted account, prevented the whole export with
  `graph.principal-not-found`. The file is now written, marked as partial, and
  the console lists each affected ID with its assignments and roles.
  `-AllowPartial` is not needed for this. Failed or skipped checks still prevent
  the file.
- **Partner-organization objects:** the exporter and the collection service now
  look up missing IDs a third time as partner references (CSP/GDAP), which
  Microsoft Graph leaves out of its default search.
- **`-MinimizePersonalData`, aborted exports:** the option stopped every export
  that includes Entra roles, and exports with an email address at the end of a
  sentence, with "the snapshot still contains an email or UPN pattern".
- **`-MinimizePersonalData`, missed names:** user principal names of guests
  (`…#EXT#@…`) and addresses with some special characters directly before the
  `@` stayed readable in free text such as descriptions. **Check minimized files
  you have already shared.** Existing pseudonyms stay the same.
- **`-MinimizePersonalData`, missed fields:** the network addresses of devices
  (`ipAddresses`, MAC addresses), the names of directory devices and the names,
  phone numbers and addresses of organizational contacts stayed in the file.
  They are now removed or pseudonymized.
- **Downloaded ZIP on Windows:** the documented command unblocked only the
  scripts, not the module they need, so the export did not start. The
  documentation and a new message of the exporter name the correct command.
- **Groups with hidden membership:** if Microsoft Graph returns no members for
  such a group, the export records them as unknown and names the group instead
  of recording an empty group.
- **Repeated group members:** a member that Microsoft Graph returns twice no
  longer prevents the file.
- **Output path:** the exporter checks `-OutFile` before the sign-in and says when
  it will replace an existing file.
- **Time correction:** an export no longer stops with "Collection clock moved
  backwards" when the computer sets its clock back during the run.

### Added: PowerShell exporter

- **Import limits:** the exporter warns if the application cannot import the
  file because of its size, or if the file is close to the limits.
- **Script version:** exported files name the version of the scripts that
  created them (`producer.release`). Before, it was always `1.0.0`.
- **`-UseMgGraphSession`** uses an existing `Connect-MgGraph` session, for
  organizations that block device code sign-in through Conditional Access.
  Tenant and cloud must match; otherwise the exporter stops before the first
  request and prints the matching `Connect-MgGraph` command. For the device
  inventory, `-MdeAccessToken` is needed as well.
- The sign-in prompt says how long the exporter waits and what to do if the
  browser reports that access is blocked.
- Rejected sign-ins show the Microsoft error number (`AADSTS…`) and, where it
  fits, a note on Conditional Access.
- If an export stops because of incomplete sources, the console lists the
  errors that caused it.

### Fixed: setup script

- With the Microsoft Graph module, `Initialize-DefenderRbacAccess.ps1` left its
  sign-in with write permissions in the user profile. It now names these
  permissions, keeps the session in the PowerShell window and closes it at the
  end. A Graph PowerShell sign-in you saved earlier has to be renewed afterwards.

### Fixed: data import in the application

- **Entra assignments with PIM data:** Microsoft Graph lists a permanent Entra
  assignment also among the active PIM assignments. The application treated the
  two records as a contradiction, showed no access for these roles and could not
  save the data state. It now joins them.
- **Ended assignments:** if an Entra role has no assignments any more, a complete
  data state now ends the access it gave. Before, the last assignment stayed
  active.
- **Smaller exports:** if a file lacks PIM, Entra assignment or membership data
  that the current data state has, the application says so and asks first.
- **Device groups from the machine inventory:** rank, rule, remediation level and
  access groups are shown as "Not in this data state" instead of invented
  values, and they no longer cause findings or prevent saving. The same device
  group from the inventory and from a portal CSV is joined into one, and the
  rule text of the CSV is shown as written.
- **Change review:** objects are no longer reported as changed only because the
  export has a new time stamp.
- **Several tenants:** data of another tenant can no longer be added to an
  existing project in editing mode.
- **Demo data in the tenant view:** "Refresh data state" kept the roles,
  accounts and device groups of the demo model, or of another tenant, next to
  your own data and included them in the analysis. A data state of another tenant
  now replaces the previous one, which is saved as a local version first.
  **If you refreshed the demo model with 0.4.1 or older, import the file once in
  editing mode with "Create new local project from this file".**
- **Findings:** members of assigned groups are no longer reported one by one as
  "Review user identity in the model". Users with a direct assignment still are.
- **Partner objects, devices and organizational contacts** in assigned groups
  are labelled as such instead of "Group", and their access is not shown as
  confirmed.
- **Wrong checksum:** the message names the two possible causes, an edited file
  or an export with 0.4.1 or older, and what to do in each case.
- **Large files:** the import reads files up to 32 MB instead of 10 MB. New
  checks name the limits of 1,000,000 data values and 20,000 assignment targets
  and group members. Before, everything above 20,000 was lost without a message
  when the project was loaded again.
- **Same display name:** two directory objects with the same name, for example
  a person's regular and admin account, were merged into one assignment target.
  The directory object ID now decides. **If you work with an imported project,
  import the data state again.**
- **Assignments without a directory object** are preselected as placeholders and
  accepted in one step. They carry the label **Missing object** in the views.
- **Exported projects** no longer grow with each new import and keep their group
  membership evidence.
- Errors are listed before warnings, invalid large files are assessed in
  seconds instead of up to a minute, and the findings worklist is divided into
  pages of 50.

### Project

- **Release workflow:** a release no longer waits for a macOS runner, because
  GitHub does not always assign one. The CI workflow still runs the PowerShell
  tests on macOS. For 0.4.2 they ran on a maintainer's Mac.

### Known limits

- After a refresh of a project from an older version, many group members can
  appear once as "Changed".

## 0.4.1 – 2026-12-17

Maintenance release. The application behaves as in 0.4.0 except for the
Markdown export fix below.

### Fixed

- **Markdown report:** table cells now escape a backslash before the cell
  separator. A value such as `a\|b` could previously shift the following cells
  of its row.
- **Validation contract check (`npm run validation:check`):** the check of the
  package version no longer backtracks exponentially on a crafted pre-release
  string. The accepted versions are unchanged. The check only reads a local
  file and is not part of the browser application.
- **Delivery archive:** the ZIP is now byte-identical regardless of the time
  zone of the build machine. In 0.4.0 the archive built by GitHub and a local
  build had identical file contents but different ZIP timestamps and therefore
  different checksums.

### Project

- GitHub code scanning (CodeQL) is enabled for the repository; the first two
  fixes above come from its first run.

## 0.4.0 – 2026-12-08

First public release.

### What the release contains

- **Local application:** a single HTML file that runs offline in a current
  browser. It shows the access model, effective access with the path from person
  through group, assignment and role to the scope, the matrix of roles against
  all 35 Unified RBAC permissions, device scopes, the built-in Microsoft Entra
  roles with their Microsoft workload mappings, a relationship graph and a
  shared work list of findings.
- **Review and planning:** a protected editing mode with undo and redo, a change
  plan with scenario comparison and scope of impact, a restore plan as a trial
  run, named local versions and a local audit log. Nothing is applied in the
  tenant.
- **Data import:** project JSON, tenant data states, Microsoft Graph data
  packages and Defender portal or normalized CSV, each with a guided review,
  conflict decisions and a correction editor for faulty files.
- **Output:** evidence bundle (ZIP), JSON, CSV, XLSX, Markdown, HTML report, PDF
  print view, SVG, PNG and draw.io.
- **Community policy packs:** declarative review rules in plain JSON that
  execute no code, with three starter packs.
- **User manual:** built into the application and available as a standalone
  HTML document, together with a setup guide and a complete guide.

### Tooling

- **PowerShell exporter** (`Export-DefenderRbacSnapshot.ps1`): creates a data
  state of a tenant with a delegated, read-only sign-in.
- **Setup script** (`Initialize-DefenderRbacAccess.ps1`, optional): creates the
  read-only app registration that the exporter or the collection service signs
  in with. It shows its plan and asks before any change, supports `-WhatIf` and
  is undone with `-Remove`. It creates no client secret and no write permission,
  and it reuses an existing app registration only when nobody else owns it and
  it carries no foreign credential.
- **Collection service and local read service** (`npm run sync:tenant`,
  `npm run dev:live:connected`): read a tenant at fixed intervals for a single
  user on `127.0.0.1`.
- **Command-line tools:** import validation, data state diff and impact,
  signing and verification of data states and evidence bundles, restore plan,
  support bundle and an environment check (`npm run doctor`).
- **Microsoft Graph contract check** (`npm run graph:contract`): compares every
  Graph route, query option and field the tools use with Microsoft's published
  `$metadata` for v1.0 and beta.

### Security and supply chain

- Application, exporter, collection service and read service only read; they
  have no write path into Microsoft Defender, Entra ID or Microsoft Graph. The
  optional setup script creates one read-only app registration per mode and
  nothing else.
- The portable file makes no network connection (`connect-src 'none'`), loads
  nothing from a CDN and contains no telemetry.
- Release bundles are built reproducibly and contain checksums, a CycloneDX
  SBOM, the maintainer's vulnerability statement (VEX) with the recorded
  dependency audit (0 known vulnerabilities in 7 production dependencies on
  8 December 2026), `SECURITY.md`, `PRIVACY.md` and `SUPPLY-CHAIN.md`. They are
  not signed, and there is no provenance attestation.
- The live demo on GitHub Pages serves the released file unchanged, checked
  against the release checksums.

### Known limits

- The application is covered by automated tests against synthetic data. It has
  not yet been run against a real Microsoft tenant; exporter, setup script and
  collection service are tested against simulated tenants and Microsoft's
  published interface descriptions.
- 15 of the 35 Defender permissions have no Graph action string published by
  Microsoft. Such an action stays visible as an unmapped technical action and
  is marked for review.
- Defender role management uses Microsoft Graph beta endpoints, whose contract
  can change. A `condition` on a role assignment or role permission is not
  evaluated.
- Device group rules, rank, remediation level and access lists have no public
  read API and are added as portal CSV.
- No multi-user operation, no sign-in (OIDC), no hosted service. National
  clouds are not supported.
- Chromium runs the full browser suite; Firefox and WebKit run the core journey.
  Automated accessibility checks pass; manual screen reader, keyboard and touch
  acceptance has not been done.

The complete list is in the README section "What works today and what does not"
and in `docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
[Semantic Versioning]: https://semver.org/spec/v2.0.0.html
