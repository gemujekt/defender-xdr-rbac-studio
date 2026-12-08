# Machine-readable design partner gate contract

As of: 27 September 2026 · Contract `1.0.0`

This contract converts the
[design partner, usability and accessibility validation contract](design-partner-validation-protocol.md)
into a JSON evidence document that is evaluated in a fail-closed manner. It
replaces neither observations nor human sign-off and cannot itself prove
independence, accessibility or test quality. It prevents incomplete tables,
deviating candidates or overly generous computed aggregates from counting as a
pass.

Execution:

```bash
npm run validation:check -- /protected/path/run.json
npm run validation:check -- /protected/path/run.json --json
```

The process only ends with code `0` if all gates have passed; code `1` means that
at least one criterion is not met or the file is not readable, code `2` a usage
error. The text output begins with “PASSED · Design partner validation run” or
“FAILED · Design partner validation run”; `npm run validation:check -- --help`
explains all options. Raw data
stays outside the public repository; evidence values are non-public,
pseudonymized references to the protected study storage.
Duplicate JSON keys are rejected before any evaluation.
Parse errors are reduced to static diagnostics; neither absolute input paths nor
fragments of private raw data appear in the text or JSON output.

## Root contract

```json
{
  "contractVersion": "1.0.0",
  "runId": "DP-YYYY-MM-DD-NN",
  "runStartedAt": "2026-07-20T09:00:00+02:00",
  "candidate": {
    "packageVersion": "0.4.0",
    "commit": "<complete 40- or 64-character lowercase Git OID>",
    "artifactSha256": "sha256:<64 lowercase hex>"
  },
  "fixtures": {
    "setSha256": "sha256:<hash of the frozen fixture set>",
    "S1": "sha256:<64 lowercase hex>",
    "S2": "sha256:<64 lowercase hex>",
    "S3": "sha256:<64 lowercase hex>",
    "S4": "sha256:<64 lowercase hex>",
    "S5": "sha256:<64 lowercase hex>",
    "S6": "sha256:<64 lowercase hex>",
    "S7": "sha256:<64 lowercase hex>"
  },
  "participants": [],
  "preflight": {},
  "scale": {},
  "accessibility": [],
  "triage": {},
  "signoffs": []
}
```

`participants` contains exactly `DP-01` to `DP-05`, `accessibility` exactly `A01`
to `A12`. If an ID is missing, occurs twice or an additional ID is smuggled in,
the contract fails.

`runId` follows exactly `DP-YYYY-MM-DD-NN` with a valid calendar date;
`runStartedAt` is a strict ISO 8601 point in time with a time zone. The package
version is fully valid SemVer 2.0.0; the commit is a complete Git OID.
Placeholders such as `TBD`, `unknown`, `N/A` or `<value>` are not frozen details.
All-zero Git OIDs and SHA-256 values, or those consisting of only one repeated hex
character, likewise count as obvious dummy values and are rejected.

## Participant record

Each person uses the same `candidateSha256` and evidences their confirmed
independence through at least one protected evidence reference:

```json
{
  "id": "DP-01",
  "independent": true,
  "independenceEvidence": ["private://DP-YYYY-MM-DD-NN/DP-01/independence"],
  "candidateSha256": "sha256:<64 lowercase hex>",
  "fixtureSetSha256": "sha256:<identical to fixtures.setSha256>",
  "tasks": {
    "C1": { "score": 2, "durationSeconds": 240, "censored": false, "evidence": ["private://DP-YYYY-MM-DD-NN/DP-01/C1"] },
    "C2": { "score": 2, "durationSeconds": 180, "censored": false, "evidence": ["private://DP-YYYY-MM-DD-NN/DP-01/C2"] },
    "C3": { "score": 2, "durationSeconds": 180, "censored": false, "evidence": ["private://DP-YYYY-MM-DD-NN/DP-01/C3"] },
    "C4": { "score": 2, "durationSeconds": 180, "censored": false, "evidence": ["private://DP-YYYY-MM-DD-NN/DP-01/C4"] },
    "C5": { "score": 2, "durationSeconds": 180, "censored": false, "evidence": ["private://DP-YYYY-MM-DD-NN/DP-01/C5"] },
    "C6": { "score": 2, "durationSeconds": 180, "censored": false, "evidence": ["private://DP-YYYY-MM-DD-NN/DP-01/C6"] }
  },
  "northStar": {
    "durationSeconds": 720,
    "censored": false,
    "noSolutionHint": true,
    "noPreparedIntermediate": true,
    "sameProfile": true,
    "zipDownloaded": true,
    "evidence": ["private://DP-YYYY-MM-DD-NN/DP-01/north-star"]
  }
}
```

Score `E` is not serialized: an environment error must be fully re-executed. The
evaluable file only knows `0`, `1` and `2`.

Each evidence reference begins exactly with `evidence://<runId>/` or
`private://<runId>/`: the run ID is the URI authority, not the query or fragment.
Query, fragment, percent-encoding and relative path segments are not permitted.
The reference designates a precise piece of evidence that is not reused within
the file. A blanket `TBD` or the same reference for several independent claims
fails. The reference may point to a protected storage location; the referenced
content does not belong in the JSON or repository.

## Technical and manual evidence

```json
{
  "preflight": {
    "verify": true,
    "reproducible": true,
    "e2e": true,
    "a11y": true,
    "candidateSha256": "sha256:<64 lowercase hex>",
    "evidence": ["private://DP-YYYY-MM-DD-NN/preflight"]
  },
  "scale": {
    "passed": true,
    "candidateSha256": "sha256:<64 lowercase hex>",
    "fixtureSha256": "sha256:<64 lowercase hex>",
    "evidence": ["private://DP-YYYY-MM-DD-NN/scale"]
  },
  "accessibility": [{
    "id": "A01",
    "candidateSha256": "sha256:<identical to the candidate>",
    "complete": true,
    "openP0P1": 0,
    "realDevice": false,
    "environment": {
      "os": "macOS 15.5",
      "browser": "Safari 18.5",
      "assistiveTechnology": "VoiceOver 15.5"
    },
    "configuration": {
      "viewport": "1440x900",
      "scale": "100%",
      "profiles": ["B0"]
    },
    "coverage": ["C1", "C2", "C6"],
    "scopeEvidence": {
      "C1": ["private://DP-YYYY-MM-DD-NN/accessibility/A01/C1"],
      "C2": ["private://DP-YYYY-MM-DD-NN/accessibility/A01/C2"],
      "C6": ["private://DP-YYYY-MM-DD-NN/accessibility/A01/C6"]
    },
    "evidence": ["private://DP-YYYY-MM-DD-NN/accessibility/A01/summary"]
  }],
  "triage": {
    "openP0": 0,
    "openP1": 0,
    "deferredFindings": [{
      "id": "UX-P2-001",
      "priority": "P2",
      "publicScope": "Sanitized description of the limited residual finding",
      "ownerRole": "maintainer",
      "targetDate": "2026-08-15",
      "evidence": ["private://DP-YYYY-MM-DD-NN/triage/deferred/UX-P2-001"]
    }],
    "evidence": ["private://DP-YYYY-MM-DD-NN/triage"]
  }
}
```

Without an open P2/P3, `deferredFindings: []` is explicitly required. Each entry
accepts only `P2` or `P3`; `publicScope`, `ownerRole`, target date and its own
evidence must neither be missing nor placeholders.

The example only shows the form of one matrix row; the real file must contain A01
to A12 completely. For each ID, the validator enforces the combination of
platform/browser/AT, viewport/zoom, branding and mandatory scope laid down in the
validation contract. Each mandatory coverage item has its own evidence reference.
`latest`, `current`, `aktuell` (German for “current”), `TBD`, bare product names
without a numeric version token and `unknown` do not count as exact version
details. Only A10 to A12 may name an input type that begins precisely with `none`
or `keine` (German for “none”) for assistive technology that is not applicable.
A03 requires `realDevice: true` regardless of other fields.

A05 additionally contains the four indispensable S7 manual accessibility scopes
`scale-summary`, `scale-overflow`, `scale-detail-handoff` and
`scale-scope-picker`. Each has its own `scopeEvidence`; a passed technical scale
probe can therefore not replace the required keyboard/screen reader evidence.

A substitute combination made necessary by a documented vendor limit is only
accepted if `deviation.replaces` explicitly names the replaced environment fields
from `os`, `browser` and `assistiveTechnology`, the deviation was already approved
before `runStartedAt`, and it contains a reason, approver, strict ISO date with
time zone and its own evidence. For A03, `os` is never replaceable. Viewport,
zoom, branding profiles, mandatory scope and A03's real touch device always remain
unchanged.

Example of a substitute combination approved in advance:

```json
{
  "replaces": ["browser", "assistiveTechnology"],
  "approvedBeforeRun": true,
  "reason": "Documented vendor limit",
  "approvedBy": "accessibility-owner",
  "approvedAt": "2026-07-19T12:00:00+02:00",
  "evidence": ["private://DP-YYYY-MM-DD-NN/accessibility/A04/deviation"]
}
```

## Sign-offs

Exactly these five roles must approve: `validation-owner`,
`accessibility-lead`, `triage-1`, `triage-2`, `privacy-review`.
`triage-1` and `triage-2` must have different owner IDs. `signedAt` is at the
earliest `runStartedAt` for each role. The owner IDs remain in the protected
machine record; the public report only names role, decision, date and sanitized
evidence.

```json
{
  "role": "validation-owner",
  "owner": "<verifiable internal ID>",
  "approved": true,
  "signedAt": "2026-07-20T12:00:00+02:00",
  "evidence": ["private://DP-YYYY-MM-DD-NN/signoff/validation-owner"]
}
```

## Computed pass conditions

- each C1–C6 task has score `2` at least four out of five times,
- C1 median at most 300 seconds and, in addition, 5/5 independent C1 passes
  strictly under 600 seconds,
- 5/5 C5→C6 paths with both scores `2`, without a solution hint and without a
  prepared intermediate state, in the same profile, with an actual ZIP download
  and strictly under 900 seconds,
- identical candidate hash in sessions, preflight and S7 scale probe,
- identical fixture set hash in all five sessions and individual hashes for S1 to
  S7; the scale probe uses exactly S7,
- green technical preflight and passed S7 probe,
- A01–A12 complete on the same candidate hash, each ID exactly in the prescribed
  matrix and mandatory coverage, no open P0/P1, exact versions, real touch device
  for A03 and the four S7 manual accessibility scopes in A05,
- no open P0/P1 in the shared triage; `deferredFindings` is always present and
  contains, for each open P2/P3, a unique ID, publishable scope, owner role, valid
  target date and evidence,
- all five sign-offs at the earliest from run start, with date and evidence.

The validator writes no file and does not echo the input document or its evidence
references. Its JSON output contains static diagnostics, task counters, the five
ascending-sorted conservative C1 time values that are not linked to DP IDs, and
gate metrics computed from them. This output is still to be treated like research
metadata. A green run is only as reliable as the human evidence it references.
