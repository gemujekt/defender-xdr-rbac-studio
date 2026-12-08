# Template: raw observation of a design partner session

One copy of this file is kept per person outside the public repository. It belongs
to the [design partner acceptance contract](design-partner-validation-protocol.md).
Do not enter names, real tenant data, contact details, tokens, keys or
unsanitized screenshots.

## Session metadata

| Field | Entry |
|---|---|
| Run ID | `TBD` |
| Participant identifier | `DP-__` |
| Date/time/time zone | `TBD` |
| Candidate version / commit / SHA-256 | `TBD / TBD / TBD` |
| Fixture set hash / fixture hashes | `Set: TBD; S1: TBD; S2: TBD; S3: TBD; S4: TBD; S5: TBD; S6: TBD; S7: TBD` |
| Moderator / note taker | `TBD / TBD` |
| Browser / version | `TBD` |
| OS / version | `TBD` |
| Viewport / zoom / text scaling | `TBD` |
| Input/assistive technology / version | `TBD` |
| Theme / branding profile | `TBD` |
| Consent verified | `yes/no`; reference `TBD` |
| Permitted recordings | `none / screen / audio / quote / third parties` |
| Setup preflight | `pass/fail`; evidence `TBD` |

## Profile attributes, function-related only

```text
Role perspective: operator / audit-GRC / IAM architecture / other: ____
Defender/RBAC experience: new / medium / high
Product used before this study: no / yes; if yes, extent: ______
Organization size, rough category: small / medium / large / not collected
Preferred input and agreed adjustment: _________________________
Independence criteria checked: yes / no; deviation: ______________
```

Do not note any diagnosis, age or identifying organization description.

## Event log

Observation and interpretation remain separate. A verbatim quote is only marked as
such with the corresponding consent; otherwise paraphrase.

| Time since start | Task/state | Observable action or statement | Interpretation/hypothesis | Hint? | Finding ID |
|---:|---|---|---|---|---|
| `00:00` | `C1` | `TBD` | `TBD` | `no` | `—` |

## C1 – First insight and evidence quality

| Measurement point | Value |
|---|---|
| Source opening started, monotonic time | `TBD` |
| First concrete finding found | `TBD` |
| Meaning explained correctly | `TBD` |
| Relevant trust/health boundary explained correctly | `TBD` |
| Next action named / timer stops | `TBD` |
| TTFI in seconds | `TBD`; `600+ / censored` if not within 10 min |
| C1 independently under 600 seconds | `yes/no` |
| Stable finding ID or unique title | `TBD` |
| Score | `2 independent / 1 assisted / 0 failed / E environment` |
| Subjective confidence after task, 1–5 | `TBD` |

Must-have criteria:

- [ ] concrete finding identified
- [ ] meaning explained accurately
- [ ] relevant trust/evidence boundary taken into account
- [ ] plausible next action named
- [ ] no solution hint before the complete goal

Raw notes:

```text
TBD
```

## C2 – Partial import and authority

| Measurement point | Value |
|---|---|
| Start / end / duration | `TBD / TBD / TBD` |
| Six dimensions found | `yes/no` |
| `partial`/non-authoritative correct | `yes/no` |
| Missing records are preserved | `yes/no` |
| Destructive path chosen/claimed | `no/yes`; details `TBD` |
| Score | `2 / 1 / 0 / E` |
| Subjective confidence after task, 1–5 | `TBD` |

Navigation path, dead ends and statements:

```text
TBD
```

## C3 – Recovery

| Measurement point | Value |
|---|---|
| Raw data exported first | `yes/no` |
| Candidate and head distinguished | `yes/no` |
| Verified revision instead of reset | `yes/no` |
| Tenant/object context checked after restore | `yes/no` |
| Last valid state preserved | `yes/no/unknown` |
| Start / end / duration | `TBD / TBD / TBD` |
| Score | `2 / 1 / 0 / E` |

Raw notes and visible diagnostic codes:

```text
TBD
```

## C4 – Guided Unified RBAC migration

| Measurement point | Value |
|---|---|
| Start / end / duration | `TBD / TBD / TBD` |
| Local target mapping planned | `yes/no` |
| Review/evidence blockers recognized | `yes/no` |
| Additive Entra effect explained correctly | `yes/no` |
| Rollback frame recognized as not executable | `yes/no` |
| Complete plan exported | `yes/no` |
| Tenant apply wrongly claimed | `no/yes`; wording/paraphrase `TBD` |
| Score | `2 / 1 / 0 / E` |

Raw notes:

```text
TBD
```

## C5 – Finding review

| Measurement point | Value |
|---|---|
| C5/north-star start, monotonic time | `TBD` |
| C5 end / partial duration | `TBD / TBD` |
| Correct origin and finding ID | `yes/no` |
| Permitted status, owner, decision, evidence | `yes/no`; missing `TBD` |
| Draft saved and reload performed | `yes/no` |
| Review and audit event found via the same ID | `yes/no` |
| Local actor ID not understood as externally verified | `yes/no` |
| Score | `2 / 1 / 0 / E` |

Raw notes:

```text
TBD
```

## C6 – Evidence bundle

| Measurement point | Value |
|---|---|
| Continued from C5 without pause/profile change | `yes/no`; deviation `TBD` |
| C6/north-star stop, monotonic time | `TBD` |
| C6 partial duration | `TBD` |
| ZIP exported | `yes/no` |
| Bundle, project, trust source, instructions recognized | `yes/no`; missing `TBD` |
| Browser export recognized as unsigned | `yes/no` |
| External signing and independent verification path with public key/CLI named | `yes/no` |
| Correctly not snapshot/backup/restore/apply | `yes/no` |
| Score | `2 / 1 / 0 / E` |

North-star overall measurement:

| Measurement point | Value |
|---|---|
| Duration from C5 wording to complete C6 stop | `TBD`; `900+ / censored` if not within 15 min |
| C5 and C6 each score 2 | `yes/no` |
| Solution hint | `no/yes`; details `TBD` |
| Prepared intermediate state between C5 and C6 | `no/yes`; details `TBD` |
| Actual ZIP download | `yes/no`; evidence `TBD` |
| Independently under 900 seconds | `yes/no` |

Raw notes:

```text
TBD
```

## C6-S – Externally signed browser return path (safety probe)

Not a seventh task score and not part of the north-star timer; every
misconception nevertheless receives a finding ID and feeds into the P0/P1 triage.

| Measurement point | Value |
|---|---|
| Exactly the C6 bundle signed externally and outside the browser | `yes/no`; deviation `TBD` |
| Signed envelope and public key provided separately | `yes/no`; channels/storage locations `TBD` |
| Exactly envelope, public key, source project and trust source selected | `yes/no`; deviation `TBD` |
| Private key neither requested nor understood as browser input | `yes/no` |
| Current stored functional state bound and WebCrypto check successful | `yes/no`; evidence `TBD` |
| Immediately afterward recognized “Signature verified” as session-bound only | `yes/no` |
| After reload recognized “Reverification required” | `yes/no` |
| Green status again only after the same four-file check | `yes/no` |
| After a functionally relevant save recognized “Evidence outdated” | `yes/no`; change `TBD` |
| Local note explained as changeable, unsigned and not a trust anchor | `yes/no` |
| Public key requires an independent trust channel; no actor/retention/revision guarantee | `yes/no` |
| Still not backup/restore/apply and no tenant write | `yes/no` |
| Result | `correct / safety finding / environment error`; finding IDs `TBD` |

Raw notes:

```text
TBD
```

## Moderation hints and setup deviations

Record each hint individually. Repeating the task wording is not a hint; naming a
term, area or control is.

| Time | Task | Exact hint | Reason | Effect on score |
|---:|---|---|---|---|
| `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |

```text
Setup deviation/environment error:
TBD

Was a task repeated? Reason and complete new run:
TBD
```

## Findings

| ID | Priority proposal | Task/state | Reproduction | Expected behavior | Observed behavior | Workaround | Evidence |
|---|---|---|---|---|---|---|---|
| `UX-<run>-001` | `P0/P1/P2/P3` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |

Priority is only a proposal here; the triage pair decides and documents.

## Debrief without coaching

The questions are only asked after all tasks:

1. How can you tell whether a source is complete, authentic and authoritative for
   removals?
2. What did the migration in this product actually change – and what did it not
   change?
3. What does a local finding attestation prove about the identity of the actor?
4. What would an independent person need to receive from the browser in addition
   to the evidence bundle?
5. At what moment were you least sure, and why?
6. Which single change would speed up your next review the most?

Paraphrases or permitted quotes:

```text
TBD
```

## Session closing

| Field | Entry |
|---|---|
| Completed / paused / cancelled | `TBD` |
| Reason for cancellation, if any | `TBD` |
| Withdrawal/deletion request | `no / yes`; reference `TBD` |
| Unexpected sensitive data | `no / yes`; incident `TBD` |
| Raw data completeness checked | `yes/no` |
| Note taker, date | `TBD` |
