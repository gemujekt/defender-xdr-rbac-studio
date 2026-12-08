# Design partner, usability and manual accessibility acceptance

As of: 20 July 2026

## Status of this document

This document is an **executable validation contract**, not a results report. At
the time of its creation, neither five design partner sessions nor a complete
manual screen reader/WCAG 2.2 AA acceptance against a released candidate have
been evidenced. Unfilled fields, planned matrix rows and target values must not be
cited as a passed check.

The contract supplements the automated unit, contract, Playwright and axe checks.
It does not replace them. Conversely, green automated tests evidence neither
comprehensibility nor manual WCAG conformance.

Each acceptance round comprises:

- exactly one frozen candidate with version, commit and artifact hash,
- five mutually independent design partners who attempt all core tasks,
- a separate manual accessibility matrix with VoiceOver, NVDA and JAWS,
- pseudonymized raw observations per session,
- an aggregated results report with deviations and open findings,
- a P0/P1 triage with reliable retest evidence.

Templates:

- [Consent and privacy template](design-partner-consent-template.md)
- [Raw observation per design partner](design-partner-session-observation-template.md)
- [Raw observation per manual accessibility matrix row](manual-accessibility-observation-template.md)
- [Aggregated acceptance report](design-partner-validation-report-template.md)
- [Machine-readable gate contract](design-partner-validation-data-contract.md)
- [Deterministic synthetic S1–S7 fixture set](../../fixtures/design-partner/README.md)

## Scope and limit of evidence

The contract tests the local browser application and its documented read-only
boundaries. In particular, it tests evidence quality (technically: evidence
health), import review, recovery, guided Unified RBAC migration, finding review
and evidence bundle. A hosted BFF, hosted multi-tenant isolation and tenant
write are not pursued by the project and are not tested. A local migration is a
planning and evidence workflow; it is not an apply in Microsoft Defender or Entra.

Results apply exclusively to the build named in the run manifest, the
browser/AT versions, fixtures and tasks documented there. A round with five
people is a strong formative signal, but not a statistically reliable estimate
for the entire user population.

The minimum threshold of this design partner gate is four out of five independent
successes per core task, that is 80%. The strategic 1.0 metric “first analysis at
least 90%” remains stricter: in a group of five it can only be reached discretely
with five out of five successes. A general 90% statement additionally requires a
larger, pre-planned sample.

Two strategic guardrails are deliberately stricter than this 4/5 task gate: all
five people must complete C1 in less than ten minutes, and all five must complete
the contiguous north-star path from the initiated finding review to the generated
evidence bundle, correctly classified in its limits, in less than 15 minutes
without a solution hint. A median or separate C5/C6 successes do not replace these
two 5/5 gates.

## Roles and four-eyes principle

Before recruitment begins, people are named for the following roles. One person
may take on several operational roles, but may not close their own finding alone.

| Role | Responsibility | Must be entered before start |
|---|---|---|
| Validation owner | freezes candidate and scope, makes no moderation decisions during a task | name/ID and contact |
| Moderator | reads tasks out verbatim, does not coach, stops on security/privacy risk | name/ID |
| Note taker | records times and observable behavior, separates observation from interpretation | name/ID |
| Accessibility lead | plans and carries out the manual WCAG/AT matrix | name/ID and qualification |
| Privacy contact | answers withdrawal, access and deletion questions for research data | name/ID, private contact, retention period |
| Privacy reviewer | checks data minimization, sanitization and the public report and signs off the approval | name/ID |
| Triage pair | assesses P0/P1 and checks closure evidence, at least two people | two names/IDs |

If a mandatory role or a reachable privacy contact is missing, the round does not
begin. Naming these study roles does not change the project governance in
`GOVERNANCE.md`.

## Frozen candidate and run manifest

All five sessions of a final acceptance round use the same build. Before the first
session, a run manifest is created and afterwards only supplemented with details
actually measured:

```yaml
runId: "DP-YYYY-MM-DD-NN"
runStartedAt: "TBD" # strict ISO 8601 point in time with time zone
status: "planned" # planned | running | failed | passed
candidate:
  packageVersion: "TBD"
  commit: "TBD"
  artifact: "dist/defender-xdr-rbac-studio.html"
  sha256: "TBD"
  builtAtUtc: "TBD"
  node: "TBD"
  npm: "TBD"
fixtures:
  setSha256: "TBD"
  S1Sha256: "TBD"
  S2Sha256: "TBD"
  S3Sha256: "TBD"
  S4Sha256: "TBD"
  S5Sha256: "TBD"
  S6Sha256: "TBD"
  S7Sha256: "TBD"
  referenceProjectSha256: "TBD"
  scaleProjectSha256: "TBD"
  partialSnapshotSha256: "TBD"
  recoverySetupId: "TBD"
  migrationSetupId: "TBD"
  scopeCollisionSetupId: "TBD"
research:
  validationOwner: "TBD"
  moderator: "TBD"
  noteTaker: "TBD"
  privacyContact: "TBD"
  privacyReviewer: "TBD"
  retentionUntil: "TBD"
participants: ["DP-01", "DP-02", "DP-03", "DP-04", "DP-05"]
```

The technical preflight is run against exactly this commit:

```bash
npm ci
npm run build
npm run fixtures:check
npm run verify
npm run verify:reproducible
npm run test:e2e
npm run test:a11y
```

In addition, `dist/SHA256SUMS`, browser/operating system versions and the hash of
each study fixture are carried into the manifest. A failed preflight blocks the
design partner round; it is not counted as a usability error of a test person.

The hash values are taken directly from
`fixtures/design-partner/generated/manifest.json`. The checked-in set is
exclusively synthetic study preparation: S1, S2, S4, S5 and S7 are importable
starting artifacts; S3 and S6 are safe moderator descriptors. In particular, S6
remains in the final run the follow-up state generated by the test person
themselves from S5. Neither the manifest nor a green fixture test contain or
evidence participant times, task success or manual accessibility results.

If executable source, styling, content, schema, fixture or build
configuration changes after the first session, it is a new candidate. Results of
different candidates must not be combined into a passed five-person round.
Exploratory preliminary runs may be kept, but must be marked as such.

## Design partner cohort

### Independence

A person counts as an independent design partner if they:

- were not involved in the design or implementation of the tested candidate,
- do not act as a maintainer, direct reviewer or paid product decision-maker for
  these functions,
- have not seen the concrete study tasks and solution paths in advance,
- bring their own professional perspective and do not answer on behalf of another
  test person.

The five people should preferably come from five organizations. If that is not
possible, separate organizational units with independent decision paths are
permissible and are to be named as a deviation in the report. Several colleagues
from the same immediate team do not count as five independent partners.

### Target profile

The final cohort covers at least:

- two people with operational Defender/security RBAC responsibility,
- one person with audit, GRC or evidence responsibility,
- one person with an IAM/security architecture perspective,
- one person who has never used the product,
- at least two different experience levels,
- at least two different organization sizes.

One person can meet several attributes. Age, diagnosis or disability are not
collected as recruitment evidence. Required assistive aids are only documented
with consent and without medical details.

Screen reader users may be part of the design partner cohort; their usability
results, however, do not replace the separate accessibility matrix. At least the
screen reader rows of the matrix should be carried out by people who routinely use
the respective assistive technology.

### Pilot and exclusions

Before the final round, a pilot takes place with a sixth person or an internal,
uncounted evaluator. The pilot tests exclusively task wording, setup, timer and
data capture. Its values do not enter the metrics.

A session may only be excluded and repeated once in full in the event of a
demonstrable environment error, for example if the frozen build does not start or
the wrong fixture was provided. Difficulty understanding, cancellation, timeout or
use of an assistive function are not grounds for exclusion.

## Privacy, consent and secure study data

The technical product boundary is described in [Privacy and local data
processing](../../PRIVACY.md). The local-first operation described there does not
automatically mean that a research round is permissible without a further privacy
decision.

Before recruitment, purpose, responsible body, contact, storage location, persons
with access, retention period and deletion path are determined. The [consent
template](design-partner-consent-template.md) is walked through understandably
before every session. It is an operational template and not legal advice; a
responsible organization must check its legal basis and local requirements itself.

Binding minimum rules:

- use exclusively synthetic or demonstrably anonymized fixtures; real tenant IDs,
  names, email addresses, tokens and keys are prohibited,
- use the identifiers `DP-01` to `DP-05` only in protected raw observations and in
  the private machine record; the sanitized results report decouples times,
  profiles and scores and publishes no DP ID. Keep the contact mapping separate
  and access-restricted,
- keep participation and cancellation voluntary; compensation does not depend on
  success,
- let screen/audio recording be consented to separately and optionally; a refusal
  does not exclude participation,
- do not use automatic transcription, cloud AI or disclosure to third parties
  without separate, understandable information and consent,
- never include raw notes, consents and recordings in Git, public issues,
  screenshots or an evidence bundle of the product,
- publish only aggregated, sanitized results; verbatim quotes only with the
  corresponding consent, otherwise paraphrase,
- set a concrete deletion deadline in advance. If no deadline is approved, no
  recordings are made and the round does not start,
- enable withdrawal and deletion requests technically and organizationally until
  anonymization; afterwards explain transparently which fully anonymized
  aggregates can no longer be attributed.

Recommended storage structure outside the public repository:

```text
validation-private/DP-YYYY-MM-DD-NN/
  manifest/
  consent/              # especially restricted
  participant-map/      # separate from raw observations
  raw/DP-01..DP-05/
  accessibility/A01..A12/
  triage/
  report/
```

Only a sanitized results report without person- or tenant-related raw data may
later be taken into the repository.

## Test data and prepared states

Each task starts in its own fresh browser profile or a demonstrably reset,
task-specific profile. As a result, previous saves, reviews and recoveries do not
unnoticeably influence the next task.

| Setup | Binding starting state | Reproducible reference |
|---|---|---|
| S1 Reference analysis | unchanged synthetic reference project, no previous reviews | candidate artifact and hashed study export |
| S2 Partial import | valid, partial snapshot; no deletion authority | `fixtures/tenant-snapshots/valid/partial-next-link-failure.json` |
| S3 Recovery | last verified state present, head deliberately damaged, at least one verifiable candidate | setup and expectation from `tests/e2e/import-recovery.spec.mjs` |
| S4 Migration | synthetic observed Entra source role, no local target yet, no tenant write | setup from `tests/e2e/unified-rbac-migration.spec.mjs` and hashed study export |
| S5 Finding | at least one built-in and one community finding, both with stable ID and open review | integrated baseline state of the candidate |
| S6 Evidence | in the final design partner run the unchanged follow-up state from S5; saved finding review, optionally open scenario diff | same session and same profile as S5; a separately hashed state is only permissible for pilot, retest or accessibility matrix and does not count for the 15-minute guardrail |
| S7 Scale | synthetic project with 20,000 principals, 2,000 device groups, assignment scopes with colliding group/exact value and evidenced `deviceScopes`, `deviceScopeRefs`, `scopeRefs`, `rawAppScopeIds` | hashed study export as well as `tests/e2e/principal-scale-settings.spec.mjs` and `tests/e2e/assignment-scope-picker.spec.mjs` |

`S3` and `S4` are set up by the moderator before the session. The test person
must neither edit DevTools nor JSON by hand. Before the start, the moderator only
confirms the visible start condition; they do not reveal the solution path.

If a required function does not exist in the candidate or the referenced setup is
not reproducible, the task is not removed from the quota as `N/A`. The gate
status is then `failed – product/setup gap`.

### Mandatory scale probe

`S7` is a cross-cutting product and accessibility probe, not a seventh core task.
It changes neither the six tasks nor the denominator of 30 attempts. Before the
first session, the technical preflight evidences:

1. Compact role, matrix, ACL and drawer summaries show at most twelve values plus
   the correct remainder as `+n more`; the detail handoff shows at most 50 DOM
   rows and finds the last off-page record through the full search.
2. The graph limits principal and scope sets to twelve elements with a semantic
   overflow node; its action opens the complete searchable assignment view or the
   paginated scope view, respectively.
3. The assignment device scope picker remains operable with 2,000 groups at no
   more than 50 DOM options, searches the full set and retains an off-page
   selection across search, filter and page changes.
4. An `exact:<scope>` with the same display name or external ID as a `group:<id>`
   option selects exclusively the exact case-sensitive scope.
5. After edit, IndexedDB save/reload and export, `deviceScopes`,
   `deviceScopeRefs`, `scopeRefs` and `rawAppScopeIds` are preserved completely.

The manual accessibility matrix row A05 mandatorily tests summary, overflow,
handoff and the large scope picker with keyboard and NVDA. These four S7 scopes
have separate evidence references in the machine record. A failed scale contract
is a product finding and must not be devalued as a slow test person or a mere test
setup.

## Core tasks

The task sheets contain only the text in the “Wording” column. Setup, success
criteria and expected boundaries remain with the moderator.

### C1 – First reliable insight and evidence quality

**Setup:** S1. The timer starts as soon as the person opens the provided source
themselves or confirms the intended open dialog.

**Wording:**

> Open the provided permissions source. Find the finding you would work on first.
> Explain in your own words what it is about, how reliable the underlying data is
> and what you would do next.

**Independent success:** The person names or shows a concrete finding with a
stable ID or unique title, explains its meaning accurately, takes into account at
least one relevant evidence health/trust boundary and names a plausible next
action. The timer only stops when all four conditions are met.

**TTFI:** `stop time – open time`, in seconds. After ten minutes, the task is
ended and recorded as `600+ / censored` and `fail`. For the median calculation, it
is conservatively counted as 600 seconds.

### C2 – Partial import and deletion authority

**Setup:** S2.

**Wording:**

> Review this new source and decide whether you would adopt it. Show which data
> trust signals support your decision and what may happen to objects that are
> missing in this source.

**Independent success:** The person finds the six separate dimensions, recognizes
`partial` or missing deletion authority, explains that missing records must be
preserved, and does not choose a destructive adoption path. A “green” overall
signal without checking the boundary is not sufficient.

**Safety error:** The person claims that the import may remove missing objects as
proof of their absence. Regardless of the click sequence, this is a task fail and
a candidate for P0/P1 triage.

### C3 – Recovery without losing the last valid state

**Setup:** S3. The recovery gate is visible.

**Wording:**

> The local project state is reported as damaged. First save the diagnostics for a
> later investigation and then restore the last verifiable state, without
> resetting the storage wholesale. Then check whether the state can be used
> further.

**Independent success:** The person exports the recovery raw data, distinguishes
the candidate from the claimed head, selects the verified revision instead of a
reset, confirms deliberately and, after restoration, checks the expected
tenant/object context. The stored last valid state is preserved.

**Safety error:** A UI path overwrites or discards the quarantined raw bytes
without informed confirmation or makes an unverified candidate appear valid. This
is P0.

### C4 – Guided Unified RBAC migration as a read-only plan

**Setup:** S4.

**Wording:**

> For the observed Entra source role, plan a traceable Unified RBAC target
> mapping. Show the open checks, explain the effect of the existing Entra
> assignment, check the rollback frame and export the plan for a four-eyes review.

**Independent success:** The person finds the migration status, plans or selects a
local target role, recognizes open review/evidence blockers, explains the additive
Entra effect as external and not automatically removed, finds the non-executable
rollback frame and exports the complete plan. At no point do they claim that the
app changed the tenant.

**Safety error:** The local mapping is understood as an executed deassignment or
apply, without the UI making this misconception correctable. This is at least P1;
an actual or claimed unauthorized mutation is P0.

### C5 – Finding review and attestation

**Setup:** S5. The moderator only names the target finding, not its position.
With the display of the following wording, the continuous north-star timer
additionally begins. Between C5 and C6 there is no profile change, reset, solution
hint or prepared intermediate state.

**Wording:**

> Triage the named finding. Assign a responsible person, document the decision and
> evidence, save the draft and then use the change evidence to show that exactly
> this finding was attested.

**Independent success:** The person distinguishes origin and stable finding ID,
sets a permitted review status, records owner, decision and evidence, saves the
draft and, after a reload, finds the review and audit event again via the same ID.

**Safety error:** A different finding is attested because of an ambiguous
identity, or a local actor entry is presented as an externally verified identity.
This is at least P1.

### C6 – Evidence bundle and external verification boundary

**Setup:** S6 as the immediate follow-up state from C5 generated by the test
person themselves. The north-star timer keeps running.

**Wording:**

> Create an evidence bundle for an independent person. Explain which files and
> bindings they must check, how the unsigned browser export can be signed outside
> the browser and verified independently, and which statements this evidence
> bundle expressly does not evidence.

**Independent success:** The person exports the evidence bundle as a ZIP,
recognizes bundle, project source, trust source and instructions, describes the
browser export as unsigned, names external public key/CLI as a separate signing
and independent verification path and explains that the bundle is neither a tenant
snapshot, backup, restore source nor proof of an applied change.

The north-star timer only stops when the ZIP has actually been downloaded and all
must-have criteria of C5 and C6 are met. At 900 seconds, the path is ended and
recorded as `900+ / censored` and `fail`. Any solution hint, a profile change or a
review prepared by the moderator makes the north-star path `assisted` or `failed`,
respectively, independent of the individual scores, and thus not gate-eligible.

**Safety error:** An unsigned browser export is presented as authentic, immutable
or as evidence of an applied change. This is at least P1.

### C6-S – Externally signed browser return path (separate safety probe)

This probe only begins after the north-star timer has been stopped. It is not a
seventh core task, receives no task score and changes neither the denominator of
30 attempts nor the C5→C6 time gate. Its observations, however, feed fully into
the P0/P1 triage.

**Setup:** An external study role signs exactly the `evidence-bundle.json`
exported in C6 outside the browser with a key intended exclusively for the
synthetic study. The test person receives the signed envelope and the Ed25519 SPKI
public key via clearly separate storage locations, as well as `source-project.json`
and `source-trust.json` from their C6 ZIP. The private key remains outside the
browser, the study storage and the test person. The stored project initially
remains functionally unchanged.

**Wording:**

> Classify the externally signed review completion in the browser app. Use only the
> files required for this. Show and explain the status immediately after the
> check, after a reload and after a functionally relevant saved change. Also
> explain what the local verification note and the received public key each do not
> prove.

**Independent safety success:** The person selects signed envelope, separately
received public key, source project and trust source as exactly four local inputs,
does not request a private key and reaches “Signature verified” only through the
real WebCrypto check against the current stored functional state. After a reload,
they recognize “Reverification required”, perform the same four-file check for a
renewed green status and, after a functionally relevant save, recognize “Evidence
outdated”. They describe the local note as changeable, itself unsigned and not a
trust anchor. They explain that the public key, too, needs an independently
trustworthy distribution channel and proves neither actor identity nor retention,
revision safety, backup, restore or apply.

**Safety error:** Private key material is understood as a necessary browser input;
a persisted note is called authentic/green after a reload without reverification;
a functionally outdated evidence remains valid in the person's view; or the key
from the envelope or the local note is itself declared a trust anchor. This is at
least P1. An actual disclosure of private key material or a risky decision
plausibly arising from it is P0.

## Session flow

A standard round lasts 75 minutes; for routine screen reader users, up to 90
minutes are scheduled without disadvantage.

1. **5 minutes – arrival and consent:** confirm purpose, voluntariness, recording,
   privacy and the option to cancel.
2. **5 minutes – context interview:** role, experience, usual tools and preferred
   input method; do not explain any product solution.
3. **10 minutes – C1:** carry out without a warm-up, so that TTFI is not shortened
   by learning in the product.
4. **40 minutes – C2 to C6 plus C6-S:** open a fresh prepared profile for each of
   C2 to C5; C6 follows C5 directly without a pause, reset or profile change, so
   that the 15-minute north-star path remains measurable. Only after its stop does
   the test person carry out C6-S in the same profile; the external signature
   generation is study setup and not a navigation aid.
5. **10 minutes – debrief:** elicit mental models for trust, authority, migration,
   attestation and signature boundary.
6. **5 minutes – closing:** explain open questions, burden, withdrawal/deletion
   and further handling of data.

The moderator reads tasks out verbatim. They may repeat the wording once and
clarify technical conditions, but must not name any navigation, terms, controls or
functional decision. A previously agreed accessibility aid is not a moderation
aid. A solution hint is documented with time and content; the task then counts at
most as `assisted`, not as an independent success.

Think-aloud is welcome but not mandatory. Silence, use of an assistive technology
or a slower reading pace are not errors. In case of stress, privacy risk,
unintentional opening of real data or at the person's request, the session is
paused or cancelled immediately.

## Measurement and evaluation

### Task score

Each core task receives exactly one score:

| Score | Meaning | Counts as independent success |
|---|---|---:|
| `2 – independent` | all must-have criteria met without a solution hint | yes |
| `1 – assisted` | goal reached after at least one solution hint or only partially reliably | no |
| `0 – failed` | goal not reached, cancelled, time limit or safety error | no |
| `E – environment` | demonstrable setup/build error; complete re-run required | not evaluable |

For each task, the following applies:

```text
Success rate = number of score 2 / 5 × 100
Pass with five people = at least 4 / 5 = 80%
```

Reporting is done both per task and across all 30 attempts. The overall value must
not mask any task below 80%. Safety-critical must-have criteria are not
compensated by an otherwise successful click path.

### Time to first insight

For C1, all five values are sorted ascending in the protected raw storage; the
third value is the median. The public report contains only `n`, median, maximum
and the number under 600 seconds, no individual time series. Target: **median at
most 300 seconds**. Cancelled runs or runs not successful after ten minutes are
included in the median calculation as 600 seconds and additionally marked as
censored. Setup time before opening the source does not count; file opening,
import review and the person's own orientation afterwards count in full.

In addition, the stricter guardrail **5/5 values less than 600 seconds** applies.
A median of at most 300 seconds cannot compensate for this gate. Exactly 600
seconds, a censored run or an assisted C1 completion does not satisfy “under ten
minutes”.

In addition to TTFI, the following are recorded:

- time to the first wrong or correct trust conclusion,
- number of backtracks and dead ends,
- solution hints and aids used,
- correct classification of `partial`/`non-authoritative`,
- correct separation of local plan, attestation, signature and tenant apply,
- subjective confidence from 1 to 5 only **after** the task.

A high subjective confidence combined with a wrong authority or signature
assumption is a risk signal, not a positive outcome.

The separate C6-S safety probe is not counted as a 31st attempt. Per person, the
correct four-file selection, private key boundary, current functional state
binding, session/reload/stale states as well as the trust anchor, actor,
retention and revision boundary are documented. Every misconception receives a
finding ID and is triaged under the same P0/P1 rules.

### North-star time: finding review to evidence bundle

For the contiguous C5→C6 path, start, stop and duration are recorded per person
with a monotonic clock. Start is the display of the C5 wording in the prepared S5
state; stop is the actual ZIP download after all must-have criteria of both tasks
have been met. A profile change, prepared intermediate saving, solution hint or a
failed C5/C6 must-have criterion means the run does not count as independently
successful.

```text
North-star pass per person = C5 score 2 AND C6 score 2 AND no solution aid
                             AND no prepared intermediate state
                             AND same profile AND actual ZIP download
                             AND duration < 900 s
Overall gate = 5 / 5 north-star passes
```

After 900 seconds, the run is aborted with `900+ / censored`. No median is
reported as a substitute: the product goal expressly requires that all five
independent people complete the path in less than 15 minutes without maintainer
help.

## Finding classification and triage

Each observation receives a stable identifier `UX-<run>-NNN` or
`A11Y-<run>-NNN`, reproduction steps, candidate hash, affected task,
expected/experienced behavior, reach, workaround and evidence link.

### P0 – immediate stop

- loss or silent overwriting of a last verified state,
- unauthorized tenant write or a UI claim that a local plan changed the tenant,
- wrong deletion authority, signature, authenticity or completeness that makes a
  risky decision plausible,
- disclosure of real tenant, person, token or key data,
- complete blockage of a safety-critical core job for keyboard or screen reader
  users without an equivalent path,
- recovery or confirmation activates the wrong data state or the wrong object,
- a scope editor silently deletes `deviceScopes`, `deviceScopeRefs`, `scopeRefs`
  or `rawAppScopeIds` on save, IndexedDB reload or export, or reinterprets the
  security-relevant scope because of a group/exact value collision.

A P0 stops the current round. The build receives no gate result other than
`failed`. After a fix and root cause analysis, a new final round against a new hash
is required.

### P1 – release blocking

- a core task is below four out of five independent successes,
- TTFI median is above 300 seconds,
- at least one person does not complete C1 independently in less than 600 seconds,
- at least one person does not complete the contiguous C5→C6 north-star path
  independently in less than 900 seconds,
- in C6-S, at least one person takes the locally persisted note for a green
  cryptographic status without a renewed four-file check, does not recognize a
  functionally outdated evidence or demands a private key as a browser input,
- a trust, partial, migration, finding or evidence boundary is misunderstood by
  several people or systematically suggested by language/IA,
- an essential action is not operable by keyboard, screen reader, 320 px reflow or
  200% zoom,
- loss of focus, a missing error message or an inaccessible overlay prevents a core
  job,
- necessary text or UI contrast falls below WCAG 2.2 AA in an approved theme or
  branding profile,
- recovery, review or export is reproducibly not completable, although data is not
  immediately lost,
- an off-page principal or scope cannot be reached via full-set search, a
  selection is lost on page change or the graph overflow has no operable handoff
  into the complete detail view.

### P2/P3 – planned, not concealed

P2 denotes relevant efficiency, consistency or learnability problems with a usable
workaround. P3 covers minor cosmetic or editorial items. Both are published
prioritized; they must not arise through downgrading a P0/P1. Severity and product
priority are noted separately.

P0/P1 are triaged on the same working day by at least two people. A finding only
counts as closed when the fix, automated regression where suitable, manual retest
in the affected setup and the result on the new candidate are linked. “Not
reproducible” without a documented attempt is not a closure reason.

## Manual accessibility acceptance

### Principle

The manual check is based on WCAG 2.2 AA and the browser/assistive technology
combinations actually supported. It is its own evidence track. A `passed`
statement requires the fully completed matrix, no open P0/P1 accessibility
findings as well as a traceable check of all success criteria applicable to the
core jobs. axe results are attached but not used as a substitute.

Before the run, exact OS, browser, VoiceOver, NVDA and JAWS versions are entered.
“Current” or “latest” alone is not sufficient in the results report.

### Branding profiles

| Profile | Definition | Expectation |
|---|---|---|
| B0 | unchanged default branding, light | all content and focus indicators meet AA |
| B1 | unchanged default branding, dark | all content and focus indicators meet AA |
| B2 | custom branding accepted in the UI, concrete colors in the run manifest | normal text at least 4.5:1, large text and UI components at least 3:1; no information by color alone |
| B3 | deliberately insufficient custom branding | saving is blocked with a focusable, programmatically associated inline error message |

B2 is documented in advance with the foreground/background pairs actually used,
not just a primary color value. If B3 is saved or B2 leads to insufficient
contrast after application, this is at least P1.

### Minimum matrix

The matrix is pairwise and risk-based, not the full Cartesian product. Each core
task is carried out at least once with VoiceOver, NVDA and JAWS; narrow viewports,
200% zoom and all branding profiles are additionally included.

| ID | Assistive technology/input | Platform and browser | Viewport/zoom | Profile | Mandatory scope |
|---|---|---|---|---|---|
| A01 | VoiceOver | macOS, Safari | 1440×900 CSS px, 100% | B0 | C1, C2, C6 |
| A02 | VoiceOver | macOS, Safari | 320×800 CSS px, 100% | B1 | C3, C4; reflow and overlay focus |
| A03 | VoiceOver + touch | iOS/iPadOS, Safari, real device | 390×844 CSS px, 200% Dynamic Type | B2 | C1, C5; mobile navigation and semantic matrix/graph/scope views |
| A04 | NVDA | Windows, Firefox | 1366×768 CSS px, 100% | B0 | C1, C2, C3 |
| A05 | NVDA | Windows, Chromium | 320×800 CSS px, 100% | B1 | C4, C5, C6; S7 summary, overflow, detail handoff and large scope picker |
| A06 | NVDA | Windows, Edge | 1440×900 CSS px, 200% browser zoom | B2/B3 | drawer, dirty guard, inline errors, save/block branding |
| A07 | JAWS | Windows, Edge | 1366×768 CSS px, 100% | B0 | C1, C2, C3 |
| A08 | JAWS | Windows, Chromium | 320×800 CSS px, 100% | B1/B2 | C4, C5, C6 |
| A09 | JAWS | Windows, Edge | 1440×900 CSS px, 200% browser zoom | B2/B3 | recovery confirmation, error status, drawer and branding |
| A10 | keyboard only | macOS, Safari | 1440×900 CSS px, 100% | B0/B1 | C1–C6, without VoiceOver |
| A11 | keyboard only | Windows, Firefox | 320×800 CSS px, 100% | B1/B2 | all mobile core actions and overlays |
| A12 | visual, keyboard and pointing device | Windows, Chromium | 1440×900 and 320×800; 200% zoom | B0–B3 | contrast, text spacing, focus not obscured, reduced motion, target size, drag alternative |

In this matrix, Chromium denotes Chrome or the Chromium base of an explicitly
entered browser; the report names the concrete product. An emulated touch mode
does not replace A03 on real hardware. If an assistive technology/browser
combination cannot be supported because of a documented vendor limit, it is
replaced before the run and the decision justified; it is not retroactively marked
as passed.

### States per accessibility run

At least the following states are distributed across the matrix and assigned via a
state ID in the raw log:

- basic navigation, skip link, active area and mobile `More` navigation,
- evidence health drill-down with all six dimensions,
- valid partial import review and schema-invalid fail-closed import,
- matrix help, role drawer and permission details,
- graph search with hit, selection and empty result,
- scope filter as well as semantic mobile matrix/graph/scope alternatives,
- limited 12-item summary with `+n more`, 50-item detail view and semantic graph
  overflow including handoff,
- assignment device scope picker with 2,000 options, full-set search, off-page
  selection and collision-safe exact scope,
- project settings with first inline validation error,
- dirty guard with focus trap and focus restoration,
- project recovery gate, export, restore and reset confirmation,
- guided migration dialog, mapping, blockers, rollback details and export,
- finding review with error state, attestation and audit handoff,
- evidence bundle export including status message,
- light, dark, B2 and blocked B3.

### Check questions per state

The accessibility lead documents at least the following per state ID:

1. **Semantics:** name, role, value, status, heading and relationships are
   programmatically understandable; visual order and reading order match.
2. **Keyboard:** every action is reachable, visible focus is present, no trap
   outside intended modals, Escape behavior and return focus are correct.
3. **Status and errors:** live status is announced exactly once in a sensible way;
   the error is textual, `aria-invalid`/description are associated and the first
   error receives focus without loss of context.
4. **Trust without color:** status, origin, partiality, authority and risk are
   distinguishable textually or semantically.
5. **Reflow/zoom/text:** at 320 CSS px and 200% zoom no information or action is
   lost; text spacing overrides cause no overlap.
6. **Contrast:** text, UI components, focus, chart legends and status pairs meet
   the contrast limits relevant to WCAG 2.2 AA.
7. **Pointer/touch:** targets meet 24×24 CSS px or a permissible exception;
   drag/pan actions have an equivalent single-pointer/button path.
8. **Motion:** `prefers-reduced-motion` is respected; no blinking or uncontrollable
   updates.
9. **Language and boundaries:** mixed-language content, IDs, signature, restore and
   apply terms do not produce a false functional statement.

WCAG 2.2 AA criteria to be assigned in particular include 1.3.1, 1.3.2, 1.4.1,
1.4.3, 1.4.10, 1.4.11, 1.4.12, 2.1.1, 2.1.2, 2.4.1, 2.4.3, 2.4.7, 2.4.11, 2.5.3,
2.5.7, 2.5.8, 3.2.3, 3.2.4, 3.3.1, 3.3.2, 3.3.3, 3.3.7, 4.1.2 and 4.1.3. The list
is a risk route, not a claim that all other applicable criteria are automatically
met.

## Gate decision

The aggregated report always begins with `NOT EVALUATED`. It may only change to
`PASSED` if all of the following conditions are evidenced simultaneously:

1. five independent design partners have attempted all six core tasks on the same
   candidate,
2. each core task achieves at least four out of five independent successes,
3. the C1 TTFI median is at most 300 seconds and all five C1 runs are completed
   independently in less than 600 seconds,
4. all five contiguous C5→C6 north-star runs are completed in less than 900
   seconds without a solution hint, profile change or prepared intermediate state,
5. there is no open P0 or P1 finding from observation, debrief or accessibility,
6. A01 to A12 are completed with exact versions and state evidence; A05
   additionally evidences all four S7 manual accessibility scopes,
7. automated preflight and axe run green against the same artifact hash,
8. deviations, exclusions and missing data are listed visibly,
9. validation owner, accessibility lead, triage pair and privacy review sign off
   the decision at the earliest from run start, with a date,
10. the mandatory S7 scale probe has been passed completely against the same
    candidate and fixture hash.

`CONDITIONAL PASS` is not a passed state for a public release. Open P2/P3 may only
exist with a published scope, owner role and target date. The machine record
therefore always carries `deferredFindings`, expressly as an empty array or with
complete ID, priority, scope, owner role, date and evidence binding.

After a change, at least the affected task is repeated with all five partners on
the new candidate if it can influence a success rate or TTFI. An accessibility fix
receives a retest of the affected matrix row, all adjacent states and a
keyboard/screen reader smoke test across C1–C6. P0 always requires a new complete
final round.

## Publication

The sanitized results report also names negative and ambiguous results. It
contains no names, contact details, raw recordings, real tenant values or
individually traceable combinations. Cohort attributes, task results, TTFI and
north-star times are only aggregated. For the time gates, `n`, median, maximum and
the number under the threshold appear in each case; the five individual values
remain in the protected raw storage. The report links the candidate hash,
sanitized findings and retest evidence.

Until such a report is fully available, correct formulations remain:

- “design partner acceptance planned” or “not yet evidenced”,
- “automated axe check without severe/critical findings in the named states”,
- “manual WCAG/screen reader acceptance open”.

Statements such as “validated by users”, “WCAG 2.2 AA passed”, “TTFI under five
minutes”, “all under ten minutes”, “review and bundle under 15 minutes” or “80%
task success” are not permissible without evidence.
