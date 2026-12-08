# Template: raw observation of a manual accessibility matrix row

One copy of this file is kept for each row A01 to A12 of the
[design partner acceptance contract](design-partner-validation-protocol.md). It
documents manual evidence; an axe report alone does not fill a row. If the run
contains observations of an external person, the study's consent and privacy
rules apply.

## Run and environment

| Field | Entry |
|---|---|
| Run ID / matrix ID | `TBD / A__` |
| Date/time/time zone | `TBD` |
| Candidate version / commit / artifact SHA-256 | `TBD / TBD / TBD` |
| Evaluator ID and role | `TBD` |
| Routine use of the assistive technology employed | `yes/no/not applicable`; explanation `TBD` |
| Hardware | `TBD` |
| Operating system / build | `TBD` |
| Browser / full version | `TBD` |
| Assistive technology / full version / settings | `TBD` |
| Input devices | `TBD` |
| Physical resolution / device pixel ratio | `TBD / TBD` |
| CSS viewport / browser zoom / OS text scaling | `TBD / TBD / TBD` |
| Theme / branding profile / concrete color values | `TBD` |
| `prefers-reduced-motion` / contrast mode | `TBD / TBD` |
| Fixture/setup hash | `TBD` |
| Precondition met | `yes/no`; evidence `TBD` |

## Mandatory scope of this row

```text
Tasks assigned by contract: TBD
States assigned by contract: TBD
Deviation or substitute combination, approved in advance by: TBD
```

## State log

Create one row or detail block per state. Verbatim screen reader output may be
noted as a technical observation; do not record any person- or tenant-related
content.

| State ID | Start condition | Input sequence | Name/role/value/status | Focus and order | Visible result | AT output/observation | Pass/fail | Finding ID |
|---|---|---|---|---|---|---|---|---|
| `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |

### Detail block for complex states

```text
State ID and URL/route:
TBD

Steps from the defined start condition:
1. TBD

Expected focus position and semantic output:
TBD

Actual focus position and semantic output:
TBD

Escape, close and return focus:
TBD

Status/error announcement; number and order of announcements:
TBD

Equivalent keyboard/button path for pointer, drag or graph:
TBD

Reflow, overflow, hidden content or actions:
TBD
```

## Core tasks in this matrix row

| Task | Completable independently with the intended input | Functional boundary conveyed correctly | Lost focus/blockage | Duration | Evidence/finding |
|---|---|---|---|---:|---|
| `C_` | `yes/no` | `yes/no` | `no/yes` | `TBD` | `TBD` |

A task pass in this table is accessibility evidence and is not mixed with the
separate five-person usability score.

## WCAG 2.2 AA test log

Every `N/A` needs a state-specific justification. “Not found automatically” is not
a manual pass justification.

| Criterion | State IDs checked | Method | Result | Evidence/finding |
|---|---|---|---|---|
| 1.3.1 Info and relationships | `TBD` | semantics/AT check | `pass/fail/N/A` | `TBD` |
| 1.3.2 Meaningful sequence | `TBD` | reading/focus order | `pass/fail/N/A` | `TBD` |
| 1.4.1 Use of color | `TBD` | visual + state comparison | `pass/fail/N/A` | `TBD` |
| 1.4.3 Contrast (minimum) | `TBD` | measured color pair values | `pass/fail/N/A` | `TBD` |
| 1.4.10 Reflow | `TBD` | 320 CSS px | `pass/fail/N/A` | `TBD` |
| 1.4.11 Non-text contrast | `TBD` | controls/focus/diagram | `pass/fail/N/A` | `TBD` |
| 1.4.12 Text spacing | `TBD` | WCAG text spacing override | `pass/fail/N/A` | `TBD` |
| 2.1.1 Keyboard | `TBD` | complete task without pointer | `pass/fail/N/A` | `TBD` |
| 2.1.2 No keyboard trap | `TBD` | modal/drawer/graph | `pass/fail/N/A` | `TBD` |
| 2.4.1 Bypass blocks | `TBD` | skip link/regions | `pass/fail/N/A` | `TBD` |
| 2.4.3 Focus order | `TBD` | forward/backward | `pass/fail/N/A` | `TBD` |
| 2.4.7 Focus visible | `TBD` | all interactive elements | `pass/fail/N/A` | `TBD` |
| 2.4.11 Focus not obscured | `TBD` | sticky UI/overlay/320 px | `pass/fail/N/A` | `TBD` |
| 2.5.3 Label in name | `TBD` | visible label vs. accessible name | `pass/fail/N/A` | `TBD` |
| 2.5.7 Dragging movements | `TBD` | graph/pan alternative | `pass/fail/N/A` | `TBD` |
| 2.5.8 Target size (minimum) | `TBD` | measurement/exceptions | `pass/fail/N/A` | `TBD` |
| 3.2.3 Consistent navigation | `TBD` | views/viewport | `pass/fail/N/A` | `TBD` |
| 3.2.4 Consistent identification | `TBD` | repeated controls | `pass/fail/N/A` | `TBD` |
| 3.3.1 Error identification | `TBD` | required/contrast errors | `pass/fail/N/A` | `TBD` |
| 3.3.2 Labels or instructions | `TBD` | forms/import/review | `pass/fail/N/A` | `TBD` |
| 3.3.3 Error suggestion | `TBD` | correctable inputs | `pass/fail/N/A` | `TBD` |
| 3.3.7 Redundant entry | `TBD` | multi-step flows | `pass/fail/N/A` | `TBD` |
| 4.1.2 Name, role, value | `TBD` | accessibility tree/AT | `pass/fail/N/A` | `TBD` |
| 4.1.3 Status messages | `TBD` | toast/progress/result | `pass/fail/N/A` | `TBD` |
| further applicable criteria | `TBD` | `TBD` | `pass/fail/N/A` | `TBD` |

## Contrast and branding measurement

| Profile/state | Foreground | Background | Element type | Measured ratio | Minimum | Pass/fail |
|---|---|---|---|---:|---:|---|
| `TBD` | `#TBD` | `#TBD` | normal text / large text / UI / focus | `TBD:1` | `4.5:1 / 3:1` | `TBD` |

```text
B3 save attempt blocked: yes/no
Inline error programmatically associated: yes/no
First error focused and announced understandably: yes/no
Information conveyed by color alone: no/yes; details TBD
```

## Findings

| ID | Proposed P0/P1/P2/P3 | WCAG/task/state | Reproduction | Impact | Workaround | Evidence |
|---|---|---|---|---|---|---|
| `A11Y-<run>-001` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` | `TBD` |

## Row result

```text
All mandatory states executed: yes/no
All assigned core tasks operable: yes/no
Open P0: TBD
Open P1: TBD
Result: NOT EVALUATED / FAILED / PASSED
Deviation/residual uncertainty: TBD

Evaluator ID and date: TBD
Four-eyes review by and date: TBD
```
