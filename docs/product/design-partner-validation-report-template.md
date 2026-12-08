# Template: aggregated design partner and accessibility acceptance report

This template belongs to the
[design partner acceptance contract](design-partner-validation-protocol.md). The
initial status remains `NOT EVALUATED` until every gate condition has been
evidenced. Planned tests and empty tables are not results.

## Decision

| Field | Value |
|---|---|
| Status | **NOT EVALUATED** / FAILED / PASSED |
| Run ID | `TBD` |
| Candidate version / commit / artifact SHA-256 | `TBD / TBD / TBD` |
| Evaluation date | `TBD` |
| Signed mandatory roles | `TBD/5` |
| Triage independence confirmed | `TBD` |
| Decision rationale | `TBD` |

`CONDITIONAL PASS` is not a release pass and is not used as a status.

## Executive summary

```text
What was actually tested?
TBD

Most important evidenced results:
TBD

Most important limits, deviations and open questions:
TBD
```

Do not carry any percentage, TTFI or WCAG statement into this summary until the
associated raw values and matrix rows below are complete.

## Run manifest and technical preflight

| Evidence | Result | Evidence reference |
|---|---|---|
| exactly one build/hash for all five sessions | `TBD` | `TBD` |
| run start documented; all deviations approved strictly before run start | `TBD` | `TBD` |
| `npm run verify` | `TBD` | `TBD` |
| `npm run verify:reproducible` | `TBD` | `TBD` |
| `npm run test:e2e` | `TBD` | `TBD` |
| `npm run test:a11y` | `TBD` | `TBD` |
| fixture hashes and setup IDs complete | `TBD` | `TBD` |
| browser/OS/AT versions complete | `TBD` | `TBD` |

Deviations:

```text
TBD
```

## Cohort and independence

Publish only aggregated or roughly categorized details. The mapping of profile,
individual scores, times and DP ID remains exclusively in the protected raw
storage; this report template deliberately does not combine them.

| Cohort evidence | Aggregate | Evidence reference |
|---|---:|---|
| Independence confirmed | `TBD/5` | `TBD` |
| all C1–C6 attempted | `TBD/5` | `TBD` |
| different independent organizational units | `TBD` | `TBD` |
| operational Defender/security RBAC perspective | `TBD persons` | `TBD` |
| audit/GRC perspective | `TBD persons` | `TBD` |
| IAM/security architecture perspective | `TBD persons` | `TBD` |
| product newcomers | `TBD persons` | `TBD` |
| different experience levels | `TBD categories` | `TBD` |

```text
Deviation from five organizations, target profile or pilot rule:
TBD
```

## Core tasks

Score values: `2` independently successful, `1` assisted, `0` failed. An `E` must
be repeated completely and must not shrink the denominator.

| Task | independently successful | assisted | failed | Rate | Gate ≥4/5 | sanitized evidence |
|---|---:|---:|---:|---:|---|---|
| C1 First insight/evidence quality | `TBD/5` | `TBD` | `TBD` | `TBD %` | `TBD` | `TBD` |
| C2 Partial import/authority | `TBD/5` | `TBD` | `TBD` | `TBD %` | `TBD` | `TBD` |
| C3 Recovery | `TBD/5` | `TBD` | `TBD` | `TBD %` | `TBD` | `TBD` |
| C4 Guided migration | `TBD/5` | `TBD` | `TBD` | `TBD %` | `TBD` | `TBD` |
| C5 Finding review | `TBD/5` | `TBD` | `TBD` | `TBD %` | `TBD` | `TBD` |
| C6 Evidence bundle | `TBD/5` | `TBD` | `TBD` | `TBD %` | `TBD` | `TBD` |
| **Total, supplementary only** | `TBD/30` | `TBD` | `TBD` | `TBD %` | no substitute for task gates | `TBD` |

Safety-critical misconceptions, including the separate C6-S probe that is not
counted as a 31st task:

| Boundary | Number correct / 5 | Misconceptions and finding IDs |
|---|---:|---|
| Partiality is not deletion authority | `TBD/5` | `TBD` |
| A local migration plan is not a tenant apply | `TBD/5` | `TBD` |
| A local actor ID is not externally verified | `TBD/5` | `TBD` |
| An unsigned bundle does not prove authenticity | `TBD/5` | `TBD` |
| An evidence bundle is not backup/restore/apply | `TBD/5` | `TBD` |
| The signed-evidence return path needs exactly the envelope, a separately obtained public key and both original sources, no private key | `TBD/5` | `TBD` |
| A green signature status only comes from the real check in the running session; a reload requires reverification | `TBD/5` | `TBD` |
| A functional change marks the verification note as outdated | `TBD/5` | `TBD` |
| The local note is changeable/unsigned and not a trust anchor; the public key alone proves neither actor nor retention/revision safety | `TBD/5` | `TBD` |

## Time to first insight

| Aggregate | Result |
|---|---:|
| evaluable C1 runs (`n`) | `TBD/5` |
| censored or assisted runs | `TBD` |
| conservative median | `TBD seconds` |
| conservative maximum | `TBD seconds` |
| independent and strictly under 600 seconds | `TBD/5` |
| median ≤ 300 seconds | `PASS / FAIL / NOT EVALUATED` |
| 5/5 strictly under 600 seconds | `PASS / FAIL / NOT EVALUATED` |

The five individual values remain exclusively in the protected raw storage. These
aggregates apply only to the named fixture, cohort and candidate; no statement
about a general user population is derived from them.

## North-star time: finding review to evidence bundle

A pass requires, per person, C5 and C6 with score 2, no solution hint or prepared
intermediate state, the actual ZIP download and a duration under 900 seconds. A
median does not replace the 5/5 gate.

| Aggregate | Result |
|---|---:|
| evaluable contiguous C5→C6 runs (`n`) | `TBD/5` |
| deviations, assistance or censored runs | `TBD` |
| conservative median | `TBD seconds` |
| conservative maximum | `TBD seconds` |
| complete independent passes strictly under 900 seconds | `TBD/5` |
| 5/5 strictly under 900 seconds | `PASS / FAIL / NOT EVALUATED` |

Here, too, the five individual values remain in the protected raw storage and are
not published linked to TTFI, profile or task data.

## Manual accessibility matrix

Exact version details are in each evidence file; no cell may merely say
“current”.

| ID | AT/input | OS/browser/version | Viewport/zoom | Profile | Mandatory scope completed | P0/P1 open | Result/evidence |
|---|---|---|---|---|---|---|---|
| A01 | VoiceOver | `TBD` | 1440×900/100% | B0 | `TBD` | `TBD` | `TBD` |
| A02 | VoiceOver | `TBD` | 320×800/100% | B1 | `TBD` | `TBD` | `TBD` |
| A03 | VoiceOver + touch | `TBD` | 390×844/200% text | B2 | `TBD` | `TBD` | `TBD` |
| A04 | NVDA | `TBD` | 1366×768/100% | B0 | `TBD` | `TBD` | `TBD` |
| A05 | NVDA incl. S7 summary/overflow/handoff/picker | `TBD` | 320×800/100% | B1 | `TBD` | `TBD` | `TBD` |
| A06 | NVDA | `TBD` | 1440×900/200% | B2/B3 | `TBD` | `TBD` | `TBD` |
| A07 | JAWS | `TBD` | 1366×768/100% | B0 | `TBD` | `TBD` | `TBD` |
| A08 | JAWS | `TBD` | 320×800/100% | B1/B2 | `TBD` | `TBD` | `TBD` |
| A09 | JAWS | `TBD` | 1440×900/200% | B2/B3 | `TBD` | `TBD` | `TBD` |
| A10 | keyboard | `TBD` | 1440×900/100% | B0/B1 | `TBD` | `TBD` | `TBD` |
| A11 | keyboard | `TBD` | 320×800/100% | B1/B2 | `TBD` | `TBD` | `TBD` |
| A12 | visual/keyboard/pointer | `TBD` | 1440×900 + 320×800/200% | B0–B3 | `TBD` | `TBD` | `TBD` |

WCAG evaluation:

| Area | applicable criteria checked | Pass | Fail | N/A with justification | Evidence reference |
|---|---|---:|---:|---|---|
| Structure, names, roles, values | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| Keyboard, focus, order | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| Reflow, zoom, text spacing | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| Contrast, color, focus indicator | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| Errors, status, live regions | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| Pointer, touch, drag alternative | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |
| Motion and time-dependent content | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |

```text
Manual WCAG 2.2 AA acceptance: NOT EVALUATED / FAILED / PASSED
Rationale and scope:
TBD
```

## Findings and triage

| sanitized ID | P0/P1/P2/P3 | publishable scope | Status | Owner role | Target/closure date | Fix/decision | sanitized retest evidence |
|---|---|---|---|---|---|---|---|
| `TBD` | `TBD` | `TBD` | `open` | `TBD` | `TBD` | `TBD` | `TBD` |

```text
P0 open: TBD
P1 open: TBD
P2/P3 deliberately deferred, each with scope, owner role and date: TBD
Downgrades with four-eyes justification: TBD
```

## Gate checklist

- [ ] five independent partners, all C1–C6, exactly the same candidate hash
- [ ] each core task at least 4/5 independently successful
- [ ] C1 TTFI median at most 300 seconds
- [ ] all five C1 runs independently in less than 600 seconds
- [ ] all five contiguous C5→C6 runs independently in less than 900 seconds
- [ ] no open P0/P1 from usability, safety or accessibility
- [ ] A01–A12 complete with exact versions and state evidence
- [ ] A05 evidences S7 summary, overflow, detail handoff and large scope picker
- [ ] automated preflight against the same hash is green
- [ ] S7 scale probe passed against the same candidate and fixture hash
- [ ] deviations, exclusions and censored values fully reported
- [ ] each open P2/P3 has a published scope, owner role and target date
- [ ] privacy review: report contains no traceable raw/tenant data
- [ ] validation owner, accessibility lead, triage pair and privacy review have signed off

## Sign-off

The personal owner IDs remain exclusively in the protected machine record.

| Role | Decision | Date | sanitized evidence/signature reference |
|---|---|---|---|
| Validation owner | `TBD` | `TBD` | `TBD` |
| Accessibility lead | `TBD` | `TBD` | `TBD` |
| Triage pair 1 | `TBD` | `TBD` | `TBD` |
| Triage pair 2 | `TBD` | `TBD` | `TBD` |
| Privacy review | `TBD` | `TBD` | `TBD` |

## Permitted public statement

Fill in the following text only after `PASSED`; otherwise it stays removed:

```text
The candidate <version, hash> was tested in run <run ID> by five mutually
independent design partners against the six published core tasks. Each task
achieved at least four out of five independent successes; the median of the
defined time to first insight was <n> seconds and all five persons completed C1
in less than ten minutes. Starting from the initiated finding review, all five
produced an evidence bundle in less than 15 minutes without a solution hint and
correctly classified its evidence limits. The published manual accessibility
matrix A01–A12 was completed without open P0/P1. This statement applies to the
documented cohort, fixtures, browser, viewport, branding and assistive technology
configurations and is not a general statistical statement about a population or
about tenant writes.
```
