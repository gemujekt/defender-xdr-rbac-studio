# Resilient snapshot import

Document type: Implementation description. The binding current state of evidence,
assumptions, and open items is in
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md).

## Starting point

A data state can be valid in schema, content hash, and freshness and still
contain duplicate values in `allowedResourceActions`, role assignments pointing
to directory objects that were not delivered, and the status `partial`. An
import that treats every semantic error as a final block and allows only an
additive takeover has two independent availability problems:

1. A technically repairable set error blocks the entire import.
2. Even an importable partial state cannot trigger a clean local project
   switch. Unobserved objects of the old project remain as a residue.

## Target picture

The application separates five decisions:

| Decision | Meaning |
| --- | --- |
| Integrity of the original | Is the unchanged file structurally readable, and does its content hash match? |
| Importability | Can a consistent working copy be created from the safe parts? |
| Local import target | Should a new local project be created, or should the data be merged additively? |
| Deletion authority of the source | May absence in the source count as an actual deletion in the source system? |
| Local data recovery | Despite missing trust, are individual objects usable for an explicitly untrusted local rescue project? |

A local project replacement is not a deletion authority. Conversely, a missing
deletion authority must not prevent an explicitly chosen local project
replacement.

## Security boundaries

Recovery is offered only if all of the following conditions are met:

- the contract is a tenant snapshot;
- the schema of the original is valid;
- the integrity check of the original has not failed;
- every remaining semantic error is on a narrow recovery allowlist.

The allowlist currently comprises:

- `duplicate-set-value`;
- `unresolved-reference`.

Parse errors, duplicate JSON object keys, schema errors, a wrong content hash,
tenant mismatches, and other semantic errors that are not allowlisted remain
hard blockers for a snapshot assessed as trusted. They do not lead to a dead
end, however. The **Correct data import** dialog allows diagnosis, correction,
and a renewed complete check. If a readable object is present, a person can
additionally confirm a separate local data recovery. This recovery inherits
neither the integrity nor the schema, completeness, or deletion authority of the
original.

## The "Correct data import" dialog

Every rejected file opens **Correct data import** instead of a plain Close
dialog. The current project state remains unchanged. The dialog starts with the
error message and the format name of the file (for example “Project file”,
“Tenant data state”, or “Portal CSV”), names line and column for JSON errors,
and jumps to the affected location with **Show location in correction editor**.
Technical codes, check step, and data path appear as detail below each
diagnostic. It offers:

- a complete diagnosis filterable by text and severity (filters include “Notices”);
- concrete recommended actions for parse, schema, semantic, integrity, CSV, file
  size, and file access errors;
- a data-minimizing diagnostic report as JSON without the actual file content;
- a copyable text diagnosis for support cases;
- a built-in JSON or CSV correction editor up to 2 MB;
- download of the edited working copy;
- a renewed complete check in the same workflow.

The correction editor never changes the original file. The changed working copy
goes through classification, schema, semantic, and integrity checks again. A
wrong content hash is not confirmed by this. For a wrong content hash, the dialog
names both possible causes: a file edited after the export, or an export with
version 0.4.1 or older, which calculates a wrong checksum for some characters
and must be repeated with the current scripts.

Files up to 32 MB (33,554,432 bytes) with at most 1,000,000 data values can be
imported; a project holds at most 20,000 assignment targets and group members.
The value limit already applies while parsing. For larger files, the dialog names
the exceeded limit and recommends an export with `-AnalysisProfile Core`, which
leaves group members out.

### Local data recovery

For readable tenant snapshot, project, and app seed objects, the dialog can, as a
last fallback, isolate usable roles, assignment targets, device scopes, and Entra
roles. An explicit confirmation is required beforehand. The rescue project that
is created stores:

- `mode: local-rescue`;
- the original diagnostics and the original content hash;
- `tenantWrite: false` and `deletionAuthority: false`;
- `originalTrustNotInherited: true`;
- all subsequent user decisions.

Signed snapshots are not rescued by bypassing their signature. A local rescue is
a working aid for analysis, not confirmed tenant evidence.

## Derived working copy

Recovery never changes the checked original. It creates a deep working copy,
removes repeated set values based on the validated JSON paths, and checks the
semantics again. Each correction contains:

- error code and original JSON path;
- action performed;
- removed value;
- understandable justification.

If a snapshot declared as `complete` contains unknown references, only the
working copy is limited to `partial`. This keeps the references visible as
warnings and prevents them from creating deletion authority.

The trust display then distinguishes:

- **Original checksum matches, not signed**: The content hash of the unchanged
  original matches. The origin is not verified, because the file is not signed.
- **With repairs**: The derived working copy is semantically valid after the
  logged corrections.

## Assistant for user decisions

The **Prepare data import** dialog contains five areas.

### Automatic repairs

The application shows each removed duplicate with its code and source path.
These steps are deterministic and need no functional assignment.

### Unresolvable assignment targets

For each unknown principal ID, four decisions are available:

1. accept as a group placeholder;
2. accept as a user placeholder;
3. map to an existing local assignment target;
4. exclude the affected assignments.

All entries are preselected as placeholders and can be accepted in one step. An
earlier choice of a user placeholder is kept when the data state is refreshed.

A confirmed placeholder remains visible in the project with `unresolved: true`,
external ID, and decision status, and carries the label **Missing object** in the
views. A mapping rewrites the references to the chosen
target. An exclusion removes the affected assignments and logs their count. In
addition, each ID shows the number and names of the affected assignments and
device scopes.

### Missing role definitions

Assignments without a delivered Defender or Entra role definition are not
discarded. The application creates a placeholder role without any permission
assumption. In the assistant, the person can:

1. deliberately keep the placeholder role;
2. map its assignments to an existing role;
3. explicitly exclude the affected assignments.

The decision and the number of moved or excluded assignments are stored.
Colliding local assignment IDs receive a new local ID, while the external ID is
retained as evidence.

### Unknown technical actions

The default is **Do not map, keep as raw data**. A person can explicitly map an
action to a local function group and the level Read or Manage. The role receives
a separate `manualActionMappings` record with action, target permission, level,
source, and time. The original role payload is preserved.

### Unresolvable scopes

Structured `appScopeIds` without a matching `customAppScope` definition remain
visible as technical evidence. Three decisions are available per reference:

1. deliberately keep the raw reference;
2. additionally map it to a local data source;
3. explicitly exclude the reference from the working copy.

`manualScopeMappings`, the time, and the original reference make the decision
traceable. After a deliberate decision, the entry no longer blocks global saving.

## Local import target

The subsequent review dialog offers two clearly separated modes.

### Create a new local project from this file

- first creates a verified local version of the current state;
- starts with empty tenant collections;
- takes over only file content and confirmed assistant decisions;
- removes roles, assignment targets, device scopes, and imported Entra roles of
  the old project from the new draft;
- stays undoable or discardable until the global save.

### Insert file into the existing local project

- uses the existing project state as the basis;
- merges matches and changes;
- requires decisions for real conflicts;
- keeps unobserved local objects without deletion authority.

## Collector hardening

The PowerShell collector normalizes repeated or empty values in
`allowedResourceActions` and `excludedResourceActions` before the content hash.
The affected payload contains the normalization evidence under
`_defenderRbacCollector.repairs`.

Principal IDs are first read with the general `getByIds` call. Missing IDs are
then queried again with the types user, group, and service identity, and finally
as objects of a partner organization (`directoryObjectPartnerReference`), which
the default search leaves out. If this last query fails, the earlier result
stands. `principal-not-found` is created only after a successful Graph response.
It does not prevent the file: the data state is written as `partial`.
IDs left unchecked because of transport conditions receive
`principal-unchecked` instead. Systemic transport or serialization errors
prevent file output by default. Only `-AllowPartial` permits an explicitly
non-authoritative rescue snapshot. The assignment itself is always preserved so
that the user interface can offer a controlled decision.

## Functional readiness

Trust and usability are reported separately. A correct content hash does not
confirm a complete analysis. The application therefore assesses five functions
individually:

- role inventory;
- permission matrix;
- identity resolution;
- effective access;
- device scopes.

Each function receives the status usable, limited, or not usable, together with
a data-based justification. Missing portal evidence for complete device group
rules, for example, limits only the device scope analysis, not the role
inventory.

## Persisted evidence

After the takeover, the project contains:

- original content hash;
- list of automatic repairs;
- original and derived snapshot status;
- decisions on principals and actions;
- decisions on missing role definitions and scopes;
- marking of an untrusted local data recovery;
- time the assistant was completed;
- source errors and trust dimensions in the sync status.

This makes it possible to distinguish what Microsoft Graph delivered, what the
application repaired deterministically, and what a person decided on the merits.

## Verification

The automated verification comprises:

- unit tests for the recovery allowlist, non-mutation of the original, and
  integrity blockers;
- a browser test with three duplicate actions and nine unknown principals;
- a browser regression with synthetic data that covers unresolvable assignment
  targets, unknown and wildcard action strings, duplicate set values, partial
  data states, unassigned catalog roles, and complete local project
  replacement;
- a browser test of the complete project replacement including saving and a
  renewed project export;
- browser tests for unchanged raw data with unknown actions;
- browser tests for diagnostic export, JSON and CSV correction with a renewed
  check, and a local data recovery of a file with a hash error;
- a browser test for orphaned role assignments and unresolvable scopes including
  a saved project export;
- a browser test that imports files as the exporter writes them, including
  invisible characters, large files, and assignments without a directory object;
- shared RFC 8785 test vectors for the PowerShell exporter and the application;
- Pester tests for the collector normalization.

Without a test tenant, the Graph and MDE retrievals remain not
empirically confirmed against a real tenant. The snapshot contract, the error
handling, and the complete browser workflow are verified in an automated way
regardless.
