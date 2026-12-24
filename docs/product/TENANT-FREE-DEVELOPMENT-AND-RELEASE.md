# Tenant-free development, support and release readiness

As of: 14 December 2026

Applies to: Defender XDR Access Assurance Workbench 0.4.3

## Goal and reliable boundary

The application is meant to be developed, reviewed and supported without an
individually adapted tenant. For this purpose the repository uses a
versioned snapshot contract, synthetic fixtures, a declarative
action catalog (technically: the Microsoft action definition pack; in the
interface: “Action catalog”) and five reproducible CLI review paths. These tools
need neither a tenant nor a network connection and do not change any Microsoft
resource.

This does not replace the final live tenant acceptance. Defender role management
partly uses Microsoft Graph beta contracts, cloud environments differ, and
portal-only values are not fully available through public APIs. The reliable
status is therefore: implemented on the basis of contracts and automatically
tested against a versioned corpus, but not yet accepted against a live tenant.
The exact delimitation of the evidence is described in [Status, assumptions,
references and open items](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md).

The GitHub owner `@gemujekt` is entered as release owner in `GOVERNANCE.md` and
in `.github/CODEOWNERS`, so `npm run release:check` passes. The check stays
fail-closed: it blocks a public tag again as soon as either owner entry is
removed.

Likewise, there is no automatic tenant adaptation. The preflight selection of
`--cloud` and `--connector` evaluates a snapshot against a known profile; it
configures neither the token audience nor the permission or deployment of a
collector. Separately, the PowerShell exporter has the fixed option
`-GraphEnvironment`: it binds the tenant-specific authority, fully qualified
scope URIs and the Graph origin to Microsoft's documented cloud allowlist.
Unknown profiles are rejected. A new tenant should either satisfy the published
contract or surface a clearly visible capability gap; it must never be made to
fit silently through tenant-specific code.

## What improves in concrete terms

| Effect | Risk without it | Tenant-free contract |
| --- | --- | --- |
| Feasibility | Provider changes only become visible with the next available tenant. | The contract lab checks compatible, additive and breaking shapes, partial states, migrations and semantic equivalence in every cycle. |
| Development time | A missing tenant blocks feedback and makes it harder to estimate impact. | Versioned fixtures, capability preflight and snapshot impact deliver deterministic local feedback. A tenant is not required for the daily loop. |
| Product quality | New Microsoft actions can tempt implicit or tenant-specific special rules. | Only exactly reviewed actions from the definition pack are mapped functionally. Unknown values stay unknown without loss. |
| Import safety | Missing or partial data can be mistaken for a genuine removal. | Shared schema, semantics and integrity checks plus source status treat missing evidence as unknown; a non-authoritative state has no deletion authority. |
| Collaboration | Bug reports often require raw snapshots or verbal tenant context. | The data-minimizing support bundle transmits reproducible contract, shape and capability metadata without direct tenant or entity values. |
| Release decision | A green build says little about the provider contract or functional impact. | Contract lab, preflight and impact report become explicit gates before the reproducible release build. |
| Open-source usability | Installation and error analysis risk depending on tenant-specific adaptations by a maintainer. | Cloud and connector profiles, machine-readable reports and a documented review process form a shared self-service contract. |

The tools therefore shorten the everyday feedback loop. They make the later live
run smaller and more focused: only genuine cloud, consent, beta and portal
assumptions remain to be verified there, rather than the entire application
logic for the first time.

## Five tenant-free review paths

All commands run read-only against local files. They only write an artifact when
`--output` is specified or, for the support bundle, required. Existing outputs
are only replaced with `--force`; without `--force`, an existing output file is a
usage error. Each command explains its usage, options, exit codes and examples
with `npm run <command> -- --help`. All commands use the same exit codes: `0`
success, `1` check failed or processing error, `2` usage error (unknown,
duplicate or missing option, invalid value or existing output file). `--json`
together with `--output` and `--force` without `--output` are usage errors.

Each report file is first written as a temporary file in the same directory and
secured with a file fsync, then published through an atomic link or rename. On
POSIX, the command only reports success after a successful directory fsync of
the target directory. If this final durability confirmation fails, it ends in a
fail-closed manner; the target path may nevertheless be visible because the
atomic publication has already completed. On Windows, file fsync and atomic
namespace operations are available, but no directory fsync that can be reliably
confirmed through Node. Namespace power-loss durability is therefore explicitly
`unavailable-best-effort` there.

### 1. Contract lab

```bash
npm run contract:lab
npm run contract:lab -- --json
npm run contract:lab -- --output var/reports/contract-lab.json
npm run contract:lab -- --manifest fixtures/tenant-snapshots/manifest.json
```

The default run uses the checked-in, versioned manifest. It checks:

- valid compatible shapes;
- additive provider fields that may be preserved;
- breaking missing, renamed or type-changed fields;
- schema and semantics rejection;
- partial, non-authoritative snapshots;
- source attestation and known Graph contracts;
- a review-only migration of older snapshots;
- semantic equivalence despite a changed set order;
- evidence coverage of the active definition pack.

The process ends with a failure status as soon as an expected result deviates, a
mandatory scenario is missing, an equivalence group drifts or the definition pack
contains no evidenced, reviewed actions. A green contract lab confirms the local
corpus. It claims neither the current reachability of a Microsoft endpoint nor a
successful consent or live tenant run.

### 2. Readiness (preflight)

```bash
npm run tenant:preflight -- \
  --input snapshot.json \
  --cloud global \
  --connector file-snapshot

npm run tenant:preflight -- \
  --input snapshot.json \
  --cloud global \
  --connector powershell-collector \
  --output var/reports/preflight.json
```

The preflight first runs the snapshot through the same strict import pipeline as
the application. It then evaluates cloud and connector maturity, core sources,
role inventory, exact Microsoft actions, principal resolution, group membership
and device scope evidence. The result distinguishes:

- `overall`: `ready`, `limited` or `blocked`;
- `safeToAnalyze`: the state may be analyzed conservatively;
- `safeForAuthoritativeBaseline`: the state additionally meets the authority,
  source and support maturity gates.

`safeToAnalyze` and `safeForAuthoritativeBaseline` are deliberately not
equivalent. A locally loaded file does not gain external trust or deletion
authority merely because its content is complete. If analysis is blocked, the
command ends with a failure status. Recommendations name the missing evidence
without guessing values or repairing the snapshot.

The console begins with “Readiness · <cloud> · <connector>” and shows “READY”,
“LIMITED” or “BLOCKED” for each check. The checks are named, among others,
“Cloud environment”, “Connection”, “Microsoft actions” and “Import check”. The
`connected-node` connection is only permitted for `global`; with `usgov`, `dod`
or `china`, analysis is blocked and the recommendation points to the PowerShell
exporter with `-GraphEnvironment` and `-AllowPartial`, which explicitly produces
non-authoritative partial states.

### 3. Snapshot impact

```bash
npm run snapshot:impact -- \
  --before accepted-snapshot.json \
  --after candidate-snapshot.json \
  --cloud global \
  --connector file-snapshot

npm run snapshot:impact -- \
  --before accepted-snapshot.json \
  --after candidate-snapshot.json \
  --output var/reports/impact.json
```

Both inputs must describe the same tenant and pass schema, semantics and
integrity checks. The report combines the semantic timeline diff with both
capability profiles. Among other things, it shows:

- added, removed and changed roles, assignments, principals, groups, devices and
  scopes;
- transitions of each capability and of source coverage;
- newly introduced or meanwhile resolved unknown actions;
- `no-change`, `review-required` or `blocked` as well as a risk level;
- whether an observed removal is confirmed by a complete source.

If an object is missing in a partial subsequent snapshot, this is explicitly
reported as an unconfirmed removal and not as a deletion. A report with
`review-required` can be produced successfully from a technical standpoint; it
requires a functional decision. A blocked candidate ends with a failure status.
The console output begins with “Impact report · <tenant>” and names the decision
for example as “Review required (review-required)”.

### 4. Data-minimizing support bundle

```bash
npm run support:bundle -- \
  --input snapshot.json \
  --output support-bundle.json \
  --cloud global \
  --connector file-snapshot
```

The bundle is only produced after the schema, semantics and integrity checks
have passed. It contains exclusively data-minimizing support metadata:

- schema, release, cloud and connector versions;
- trust and capability status without functional payload values;
- collection counts and safe source metrics such as status, pages, retries and
  technical error codes;
- redacted endpoint templates instead of tenant- or object-specific URLs;
- exclusively allowlisted technical field paths, JSON types and observation
  counts instead of entity values; unknown field names are aggregated per
  collection and structure path as `{redacted-field}`;
- the number of unknown Microsoft actions, but by default no exact action
  strings;
- redacted diagnostic codes and paths;
- a SHA-256-bound `bundleId` over the already sanitized document.

Direct tenant IDs, tenant names, verified domains, UPNs/email addresses, entity
values, request IDs, raw action values and raw error messages are not carried
over. Suspicious field names are redacted; if the final privacy check still
finds a direct identifier, the output is discarded.

On POSIX, the support bundle is created with file mode `0600`: only the owner may
read and write it. On Windows, no ACL is enforced or checked; the operator must
separately ensure a suitable directory and file ACL. For publication, the shared
fail-closed durability contract at the beginning of this chapter additionally
applies. Data-minimizing does not mean public: a human visual review remains
mandatory before any disclosure, because even technical shapes can reveal
product information. The support path changes neither the snapshot nor the
tenant.

For candidate discovery, the exact action text can only be included through the
explicit option `--include-unassessed-action-text`:

```bash
npm run support:bundle -- \
  --input snapshot.json \
  --output support-actions.json \
  --cloud global \
  --connector file-snapshot \
  --include-unassessed-action-text
```

Despite a formally canonical syntax, an action segment can contain a tenant,
project or organization slug. This option is therefore not a PII check. The bundle is
labeled `untrusted-self-attested-action-metadata` with
`directTenantIdentifiersIncluded: not-assessed`, `entityValuesIncluded: true` and
`rawActionTextIncluded: true`. It is a local review artifact and requires a human
privacy review before any disclosure.

### 5. Action candidate review

Action bundles explicitly produced for local review:

```bash
npm run support:bundle -- \
  --input snapshot-a.json \
  --output support-a.json \
  --include-unassessed-action-text

npm run support:bundle -- \
  --input snapshot-b.json \
  --output support-b.json \
  --include-unassessed-action-text

npm run definitions:candidates -- \
  --input support-a.json \
  --input support-b.json \
  --output action-candidates.json
```

Local Microsoft Word document without Office or network:

```bash
npm run definitions:candidates -- \
  --word-input microsoft-defender-actions.docx \
  --output action-candidates.json
```

Mixed evidence; both options may be repeated:

```bash
npm run definitions:candidates -- \
  --input support-a.json \
  --word-input microsoft-defender-actions.docx \
  --output action-candidates.json
```

For support bundles, the command checks schema, trust, privacy and SHA-256
binding. A normal low-disclosure bundle contains no exact actions and therefore
produces no candidates; only an explicitly unassessed action bundle can supply
exact values. Duplicate bundles do not increase the evidence strength. A
`--word-input` file, by contrast, is explicitly treated as a local, untrusted and
only self-attested candidate source: the process starts neither Word nor
LibreOffice, writes no archive parts to disk and performs no network query. It
extracts text from paragraphs and table cells, reconstructs action strings
spread across Word runs, and preserves the original spelling, normalized index
value, location, classification and diagnosis for every hit. `known` hits remain
traceable but are not included again as candidates. Ambiguous, formally invalid
or possibly identifying values remain as `rejected` with the raw text instead of
being silently interpreted or discarded.

Actions already present in the definition pack are excluded. The deterministic
report binds the definition pack, deduplicates identical source digests and is
written with mode `0600` on POSIX. On Windows, no ACL is enforced or checked; the
operator must use an output path that is already ACL-protected. Here, too, the
shared fail-closed durability contract at the beginning of this chapter applies.
The report invents no grants, does not change the definition pack and uses
neither tenant nor network access. Each candidate explicitly remains
`manual-review-required` until a primary source has been reviewed. Word prose,
descriptions or table relationships are not automatically reinterpreted as
functional definitions or permissions; this mapping remains a separate review
decision.

#### Local DOCX security boundary

The extraction accepts a macro-free `/word/document.xml` in a classic ZIP archive
with stored or deflate-compressed entries (methods 0 and 8). The following upper
limits apply per Word document:

| Limit | Maximum value |
| --- | ---: |
| Archive size | 32 MiB |
| ZIP entries | 512 |
| Unpacked size of one entry | 16 MiB |
| Declared total unpacked size | 64 MiB |
| Compression ratio | 200:1 |
| Size of an evaluated XML file | 16 MiB |
| Extracted paragraph/table blocks | 50,000 |
| Action observations | 10,000 |

Across all `--input` and `--word-input` options together, at most 1,000 arguments
and 128 MiB of actual input bytes additionally apply. The same resolved path is
deduplicated before the file is opened and parsed. The CLI reads the opened file
descriptor with an allocation of the actual size plus one growth byte; a file
that shrinks or grows in the meantime is rejected. As a result, repeated paths or
many small files cannot multiply the memory limit through maximum-size buffers.

Files with identical content under different paths are deduplicated by their byte
SHA-256 before JSON parsing or DOCX extraction. Across all unique Word sources,
the following cumulative limits also apply: at most 256 MiB of declared unpacked
ZIP bytes, 500,000 text blocks, 200,000 action observations and 10,000 archive
entries. The counters are checked immediately after each individual bounded
extraction and before the next source is retained; highly compressible DOCX
files therefore cannot trigger the memory and CPU budget only after millions of
observations have been built up.

Each support JSON is limited to 16 MiB and at most 10,000 disclosed actions. The
shared functional budget across support and Word sources comprises at most
200,000 action observations, 50,000 unique candidates and 10,000 raw spelling
variants per candidate. These limits apply in addition to the file, archive and
source budgets.

ZIP path traversal, absolute or ambiguous paths, duplicate names or names that
differ only in case, symlinks, encryption, disallowed compression methods,
overlapping entries as well as contradictory local/central headers, CRCs and
sizes are rejected in a fail-closed manner. The same applies to DTDs, custom
entities, CDATA, unbound namespaces, unbalanced XML, a missing or multiply
declared `/word/document.xml` override and a MacroEnabled main document.

ZIP64 and ZIP data descriptors are deliberately not part of this small parser
and are rejected even if another ZIP tool could open the archive. Such a
document must be re-exported in a controlled way as a conventional, macro-free
`.docx`; the limits must not be bypassed. Programmatic `limits` overrides may
also only lower published safety limits, never raise them. Existing VBA, ActiveX
or embedded parts are not executed or evaluated and appear only as a warning.
External relationships are counted; their targets are neither resolved nor
carried over into the report.

#### Privacy and provenance boundary

A report built exclusively from normal, fully redacted support bundles remains
`sanitized-action-contract-metadata` and contains no action candidates. As soon
as at least one unassessed action bundle or a Word document is involved,
however, the following applies to the entire report:

- `classification: untrusted-self-attested-action-metadata`;
- `directTenantIdentifiersIncluded: not-assessed`;
- `entityValuesIncluded: true`;
- `rawActionTextIncluded: true`;
- `inputPathsIncluded: false`.

The reason is deliberately conservative: even a formally valid action segment can
carry an organization-specific slug; raw and rejected Word hits can additionally
contain tenant- or person-related segments. The report is therefore a local
review artifact and not a privacy-safe support attachment. A human privacy review
is required before disclosure. The byte SHA-256 binding and the `word:` ID
derived from it show whether the same local Word file was evaluated; they prove
neither the publisher nor the authenticity or currency of the document.

The SHA-256 binding proves integrity but not provenance. The report therefore
marks every source bundle and every Word document in machine-readable form as
`self-attested` and `verified: false`, keeps authenticated and self-attested
counters separate and sets `evidenceCountsAreTrustScores: false`. Several
self-produced sources must therefore be interpreted neither as independent
confirmation nor as a reason for approval.

## Support matrix

The matrix describes the evaluation contract published in `tenant:preflight`. It
is not a commitment that every service in the named cloud has already been
tested live or configured automatically.

The executable source is versioned in
[`definitions/tenant-support-matrix.v1.json`](../../definitions/tenant-support-matrix.v1.json)
and is validated against
[`schemas/tenant-support-matrix.schema.json`](../../schemas/tenant-support-matrix.schema.json).
Preflight, support bundle and candidate review bind their matrix version, so that
a later re-evaluation does not silently use different cloud or connector
assumptions. The Graph origins correspond to the [Microsoft documentation on
national cloud deployments](https://learn.microsoft.com/en-us/graph/deployments);
the maturity levels, by contrast, are this project's cautious state of evidence.

### Cloud profiles

| Profile | Microsoft Graph origin in the profile | Maturity | Reliable statement |
| --- | --- | --- | --- |
| `global` | `https://graph.microsoft.com` | `supported` | Contract and definition pack are designed for the global cloud and automatically tested. A complete live tenant acceptance is still pending. |
| `usgov` | `https://graph.microsoft.us` | `experimental` | Only present as a separately visible evaluation assumption; a dedicated contract, permission, endpoint and live acceptance run is required. |
| `dod` | `https://dod-graph.microsoft.us` | `experimental` | Only present as a separately visible evaluation assumption; a dedicated contract, permission, endpoint and live acceptance run is required. |
| `china` | `https://microsoftgraph.chinacloudapi.cn` | `experimental` | Only present as a separately visible evaluation assumption; a dedicated contract, permission, endpoint and live acceptance run is required. |

The current Microsoft action definition pack lists `global` and Graph `beta` as
the reviewed support contract. Selecting USGov, DoD or China as a profile
therefore does not upgrade them to a supported collector path.

### Connector profiles

| Profile | Maturity | Reliable statement |
| --- | --- | --- |
| `file-snapshot` | `supported` | Default path for strictly validated local tenant snapshot files; no automatic authority or tenant change. |
| `portal-csv` | `limited` | Supplementary portal evidence for values without a complete public API path; not a complete tenant state. |
| `powershell-collector` | `preview` | Read-only collector with transport, paging, retry and data-minimization contracts verified locally and synthetically; real token, consent and cloud specifics remain to be accepted live. |
| `connected-node` | `preview` | Collection service and read service with fixed routes and fail-closed transport boundaries, only for `global`; with a national cloud the connection is blocked. The read service is a single-user tool on `127.0.0.1`; hosted multi-user operation with OIDC, TLS and tenant isolation is not provided by the project (scope frozen on 7 November 2026). |

The combined maturity always equals the weaker of the cloud and connector
profiles. `global` plus `connected-node` therefore remains `preview`, not
`supported`. An unknown profile is `blocked` and is not replaced by a generic
endpoint or proxy configuration.

## Review process for Microsoft action definitions

The versioned pack is located in
[`definitions/microsoft-defender-actions.v3.json`](../../definitions/microsoft-defender-actions.v3.json)
and is validated against
[`schemas/defender-action-definition-pack.schema.json`](../../schemas/defender-action-definition-pack.schema.json).
It is the only executable source for the functional mapping of technical
Defender actions.

1. An unknown action remains visible unchanged in the import and in the impact
   report. No permission is guessed from a name, substring or star segment; a `*`
   is part of the exact key and not a runtime pattern.
2. The normal low-disclosure support bundle redacts the technical value. Only
   `--include-unassessed-action-text` transports exact actions for local
   reproduction; the bundle and the candidate report generated from it are then
   explicitly not privacy-assessed. The tenant-free action candidate review
   condenses several such untrusted sources into a prioritized technical review
   list. The same applies to imported Word documents: all artifacts with raw
   action text require a privacy review before any disclosure.
3. An evidence source is added to `sources` with a stable ID, type, reference and
   observation date. Permitted are Microsoft documentation, sanitized tenant
   observation or community evidence; a mere assumption is not a source.
4. The action references its evidence explicitly and receives a reviewed local
   grant. Until the functional approval, its status remains `candidate`.
5. Only `status: reviewed` activates the exact runtime mapping. Superseded values
   are traceably recorded as `deprecated`, not silently reinterpreted.
6. Version and `reviewedAt` are updated. Afterwards, at least
   `npm run definitions:check`, `npm run contract:lab`, the affected
   preflight/impact cases and `npm run verify` must pass.
7. A change in the scope of meaning is made visible in the snapshot impact and in
   the release note. For new cloud or beta variants, a controlled live portal
   spot check follows before the support level is raised.

A definition changed by Microsoft is thereby handled as a versioned, reviewable
data change and not as an individual patch for the respective tenant.

## Reproducible path from change to release

```mermaid
flowchart LR
  A["Versioned definitions and fixtures"] --> B["Contract lab"]
  B --> C["Capability preflight"]
  C --> D["Snapshot impact"]
  D --> E["Project verification and browser matrix"]
  E --> F["Reproducible double build"]
  F --> H["Owner and governance decisions"]
  H --> I["Open-source release"]
  I --> G["Controlled read-only live acceptance (before a support level is raised)"]
```

### Gate 1 – Change contract

- Microsoft actions and provider assumptions are versioned data.
- Positive, partial and negative fixtures reproduce the expected semantics.
- `npm run definitions:check` and `npm run contract:lab` are green.

### Gate 2 – Usability of the candidate

- A representative snapshot passes `tenant:preflight` at least with
  `safeToAnalyze: true`.
- `snapshot:impact` shows no unresolved capability regression, new unknown action
  or unconfirmed removal.
- `npm run verify` and the relevant browser matrix are green; for import changes,
  large and partial data states are explicitly tested.

### Gate 3 – Reproducible delivery artifact

- `npm run verify:reproducible` builds the application twice with byte-identical
  results.
- With a fixed source epoch, `npm run verify:release-reproducible` produces the
  same release bundle twice and checks manifest, checksums, SBOM and the closed
  set of files.
- The candidate is not published from a local, tenant-specifically adapted
  branch.

### Gate 4 – Small, mandatory live tenant acceptance

Before a cloud or connector support level is raised, a controlled read-only run is
performed against a tenant designated for that purpose:

1. confirm documented least-privilege scopes, tenant context and cloud endpoints;
2. check all mandatory sources, pagination, partial/forbidden status and unknown
   actions in the preflight;
3. compare at least Defender role, assignment, principal, Entra/PIM reference,
   group assignment and scope with the portal;
4. separately evidence portal-only device group values where functionally
   relevant;
5. check the new snapshot against the accepted baseline with `snapshot:impact`;
6. handle deviations exclusively through a reviewed support bundle and separately
   protected acceptance evidence;
7. only after the deviation has been resolved, update the support matrix,
   fixtures and definition pack in a versioned manner.

This run evidences exactly the cloud, connector and provider combination used. It
is not a universal guarantee for all Azure tenants. USGov, DoD and China each
require their own acceptance before their status may be raised from
`experimental`.

### Gate 5 – Open-source and operations approval

- `npm run release:check` must pass without placeholders; it does.
- `CODEOWNERS`, release owner, security contact, contribution model and
  governance are decided and recorded in the [owner decision
  record](community-release-owner-decision-record.md).
- Publisher signature or provenance attestation and the manual accessibility,
  design partner and operations evidence named in the [strategic
  roadmap](strategic-roadmap.md) remain independent gates.
- A technical release candidate is neither a Microsoft approval nor evidence of
  successful multi-user operation or tenant isolation; neither is pursued by the
  project.

## Shared working rhythm

For every provider, import or mapping change, the same small artifact package is
used:

1. fixture or definition pack diff as the reproducible input;
2. contract lab report as the contract result;
3. preflight for usability and evidence gaps;
4. impact report for the functional change against the last accepted baseline;
5. for a defect that cannot be reproduced locally, a reviewed support bundle;
6. review decision with reference to pack, corpus and report version.

Developers, reviewers and later operators thereby discuss the same
machine-readable facts. Raw snapshots do not become the default support channel,
and a maintainer does not have to rewire the application per tenant. Where the
contract is not sufficient, a visible, generally solvable product gap arises: a
new fixture, a new capability or a new versioned definition.

## Still open

- A controlled global cloud live run and the documented portal spot check are
  pending.
- USGov, DoD and China are experimental profiles without live acceptance.
- The PowerShell and connected-node collectors remain `preview` until real token,
  consent, throttling, cloud and operations testing.
- Hosted operation with OIDC, TLS and multi-tenant isolation is not evidenced by
  the tenant-free test path and is not pursued (scope frozen on 7 November
  2026).
- Portal-only device group values still require separate evidence.
- External usability, manual accessibility and design partner evidence is still
  missing.
- A complete run against a real tenant is not confirmed. A first external attempt
  with version 0.4.1 stopped early; the problems found are fixed in 0.4.2.

These open items do not diminish the value of the tenant-free loop. They define
precisely which few risks still have to be accepted with a real environment and
responsible people before the tools can be called accepted against a tenant.
