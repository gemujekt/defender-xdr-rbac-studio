# Live demo import data

This folder contains only synthetic, fictitious data for a traceable live demonstration of the Defender XDR Access Assurance Workbench. All tenant, object and assignment IDs are demo IDs. Names, people and the domain `nordlicht.example` have no relation to a real tenant.

## Recommended walkthrough

1. Open the application through `index.html`.
2. Activate editing in the header.
3. Under **Data import and output**, choose the file `01-nordlicht-werke-demo-project.json`.
4. In the import dialog, select **Create new local project from this file**. The application saves the previous state as a local version and thereby prevents a mixed remainder.
5. Review the guided import, apply it to the draft and then save globally.
6. Walk through the model using **Overview**, **Roles × permissions**, **Effective access**, **Relationship graph** and **Device scopes**.
7. Use the findings **Advanced live response without basic**, **direct user target**, **future data sources** and **Device scope without access group** as review examples.

The mode **Create new local project from this file** is intended for a clearly delimited demonstration. The additive mode safely keeps unobserved objects because of missing deletion authority. Roles with the same name are shown there as conflicts that require a deliberate decision.

The project contains seven custom Unified RBAC roles, two observed Entra roles, ten assignment targets and five device scopes. Several scope types, PIM, a direct user target and deliberately review-worthy configurations are included.

## Files

| File | Purpose | Expected result |
| --- | --- | --- |
| `01-nordlicht-werke-demo-project.json` | Complete working state for starting the demo | Project envelope v2, schema and semantics valid |
| `02-nordlicht-werke-valid-tenant-snapshot.json` | Complete read-only collector state | Snapshot valid, content hash valid, four required collections complete; the file is unsigned, so an import shows missing external signature trust and receives no deletion authority |
| `03-nordlicht-werke-graph-bundle.json` | Raw data import with Defender, Entra and PIM objects | Valid review bundle without deletion authority |
| `04-nordlicht-werke-portal-export.csv` | Flat, portal-like role export | Three roles with stable IDs, assignment targets, data sources and scopes |
| `05-nordlicht-werke-extended-tenant-snapshot.json` | Complete collector state with all optional sources | All eleven collections populated: Entra roles, active and eligible PIM instances, group memberships, device inventory and observed device scopes |
| `90-invalid-semantic-unresolved-assignment.json` | Recovery test for import robustness | Content hash valid, strict source semantics invalid, the user interface offers a controlled principal placeholder |
| `manifest.json` | File binding and expected check results | SHA-256, byte count and import contract per file |

## Show the snapshot live

The valid snapshot is suited to explaining schema, semantics, completeness, integrity, freshness and authority separately:

1. Save or discard an open draft first.
2. Under **Data import and output**, update the runtime data state from a file.
3. Choose `02-nordlicht-werke-valid-tenant-snapshot.json`.
4. In the review report, explain the valid content hash and the missing external signature trust.

A local file import safely keeps missing objects and does not receive deletion authority without an externally verified signature. This is expected security behavior.

## Show the extended snapshot with Entra, PIM and devices

`05-nordlicht-werke-extended-tenant-snapshot.json` corresponds to a collector run with `-AnalysisProfile Full` and an MDE access token. The profile covers Entra roles, PIM, transitive group memberships and the MDE device inventory. The complete device group rules remain a supplementary portal source. The snapshot is suited to showing the available functionality and this API boundary honestly:

1. Read the snapshot as the runtime data state, as above.
2. Under **Roles × permissions**, classify the two observed Entra roles. They are recognized in the local catalog through their template ID and receive its documented Defender effect; their technical directory actions stay unchanged in the source evidence and are not promoted to Defender permissions. Entra roles act additively to the Unified RBAC roles.
3. Under **Effective access**, select a member of `NW-SG-XDR-Tier0-Response`. The PIM-eligible assignment appears as **inactive** with the reason that eligibility is not active access; the active PIM instance of RBAC administration, by contrast, appears as an effective path.
4. Under **Device scopes**, review the two scopes observed from the device inventory. They carry their device count but deliberately leave rules, rank, restore level and access list empty: this information has no public API path and must be added as portal evidence.
5. The unassigned device does not create a scope but a notice in the findings of the data state.

The transitive group memberships of the snapshot are adopted as connection evidence with provenance and make indirect access paths traceable in Effective access.

## Show controlled error correction live

`90-invalid-semantic-unresolved-assignment.json` was correctly re-hashed after the deliberate change. The strict source check therefore detects a semantic reference error and not an integrity error. The user interface does not abort the import across the board but opens **Prepare data import**. There, the unknown assignment target can be adopted as a group or user placeholder, mapped to an existing local target, or excluded together with the affected assignments.

Without confirmation in the wizard, the existing project state stays unchanged. After the decision, the file can be adopted as a new local project state or additively. This creates no deletion authority in the tenant.

## Graph bundle and CSV

The graph bundle demonstrates the normalization of Defender role definitions, role assignments, custom app scopes, Entra roles, direct assignment and PIM eligibility. A deliberately unknown provider action stays visible as a raw value and does not create a silent permission.

The CSV demonstrates a flat, portal-like import. It contains stable role and assignment target IDs and separate columns for data sources and scopes. The CSV contract has no tenant deletion authority.

## Verify reproducibly

From the repository root:

```bash
node scripts/build-live-demo-data.mjs
```

The generator rewrites the corpus deterministically, computes the snapshot content hash and checks project, snapshot, graph bundle, failure case, required CSV columns and manifest binding.

The valid JSON imports can additionally be checked through the existing CLI:

```bash
npm run validate:import -- \
  demo-data/01-nordlicht-werke-demo-project.json \
  demo-data/02-nordlicht-werke-valid-tenant-snapshot.json \
  demo-data/03-nordlicht-werke-graph-bundle.json
```

The strict CLI check of the recovery fixture must still end with an
error code. The automatic working copy and the user decision are deliberately
functions of the user interface:

```bash
npm run validate:import -- \
  demo-data/90-invalid-semantic-unresolved-assignment.json
```

## Security boundary

The files trigger no tenant write access. Project, graph bundle and CSV are review imports. The snapshot is a read-only data state. Restore planning is read-only; the project has no tenant write path.
