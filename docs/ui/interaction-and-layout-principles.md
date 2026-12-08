# UI/UX principles

Updated: 27 September 2026

Document type: Normative interaction and layout contract. The current technical
evidence and the manual acceptance items that are still open are in
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md).

These rules apply to new and revised interfaces of the Defender XDR Access Assurance Workbench. They are acceptance criteria and not non-binding design hints.

## 1. Space follows the task

- Information-rich editors use the available desktop space. Dialogs come in the sizes `default` (760 px), `wide` (980 px), and `workspace` (1,240 px), each limited by the viewport.
- Side working editors may be up to 940 px wide. Narrow drawers are permitted only for short detail views.
- Wide content wraps or is converted into a responsive grid. Truncation is permitted only for redundant table previews with accessible full text.

## 2. Navigation before long scrolling

- Long editors are divided into functional areas. Tabs switch independent areas; a fixed section navigation jumps within related content.
- Primary and cancel actions stay in the visible footer. Users do not have to scroll to the end of a form to recognize the next step.
- When an area is switched, its content starts at the top. Validation errors lead to the affected area.

## 3. Search and selection are different interactions

- Full-text search filters the entire index and is shown with a search icon.
- Selection filters use a filter icon, checkboxes, a visible selection counter, and an explicit “Apply” action.
- Native datalists are not used as multi-select. They convey neither the complete state nor multiple selection reliably.
- No selection means “all”. Multiple selected values within one filter dimension are treated as OR; different filter dimensions are combined as AND.
- Long option lists are fully searchable again within the selection window.
- Temporary search and selection windows close on outside click and with `Escape`. Only the result list scrolls; search field, bulk actions, and apply stay visible.

## 4. Copy is an identity function

- Copying is offered for exact names, IDs, UUIDs, UPNs, scope paths, technical actions, and other case-sensitive references.
- Status, counters, permission levels, categories, and purely explanatory texts receive no copy action.
- Composite copy controls form a geometric unit: value and button share height, outline, and radius. The entire value area can be copied; the button remains as the unambiguous keyboard action.
- Multiple copy controls sit in a left-aligned grid of equal-width units. A new row always starts at the same edge.

## 5. Geometry is consistent across components

- Related inputs and actions have the same height. An attached button may be neither smaller nor larger than its value field.
- Popover, dialog, drawer, and card use the same spacing, outline, and focus tokens.
- Legends use a responsive grid. Context information gets its own row and does not compete with legend entries for remaining width.
- An icon always has a visible label or an unambiguous accessible name. Icons must neither merely repeat an already visible value decoratively nor stand alone without a conveyed function.
- Progress shows the reference value and the current value together. Circle or bar indicators without a visible denominator are not permitted.

## 6. Responsiveness means reflow, not shrinking

- Supported checkpoints are at least 320, 430, 760, 1,280, and 1,600 px.
- Below 760 px, multi-column editors become single-column. Popovers move into the document flow below 520 px.
- Text, controls, and status must not overlap. The page must not produce unintended horizontal scroll width.

## 7. State stays unambiguous

- Selection, editability, status, and risk must not be conveyed by color alone.
- Filter summaries name the selected value or the number of selected items. Write protection and editing mode stay explicitly labeled.
- Empty results explain both the state and the way to reset.
- Technical model terms receive an action-oriented plain-language label; the technical term is added on first explanation. Example: “Assignment target (security principal)”.
- Info fields supplement terms that need explanation directly in context. The info icon has an accessible name and tooltip; essential definitions remain additionally available as visible text.

## 8. Scaling is a lossless contract

- Compact summaries show at most twelve values from large sets and the exact remainder visibly as `+n more`. The complete set remains reachable through a named detail action; truncation without a counter and handoff is not permitted.
- Detail views and pickers render at most 50 rows or options at the same time. Search and pagination still work over the complete collection; a selection outside the current page or search set is preserved across filter, page, and search changes and after saving.
- The graph renders at most twelve principals or scopes per assignment. A semantic, keyboard-operable overflow node names the remainder and opens the complete searchable assignment view or paginated scope view in the correct functional context.
- The assignment device scope picker must remain usable with 2,000 device groups at no more than 50 DOM options. Groups and case-sensitive exact scopes use collision-safe typed identities such as `group:<id>` and `exact:<scope>`; display name or external ID must not reinterpret an exact scope.
- An editor must not silently normalize or delete scope evidence that is not visible or unknown. `deviceScopes`, `deviceScopeRefs`, `scopeRefs`, and `rawAppScopeIds` remain fully preserved through edit, IndexedDB save/reload, and export.

## 9. Binding verification

A UI change is complete only when:

- all supported viewport widths have been checked without overflow,
- popovers have been checked with the longest realistic product names,
- outside click and `Escape` close every temporary selection window,
- dialogs remain operable with the maximum realistic amount of data,
- the 12-item summary with a correct `+n more`, the 50-item DOM limit, whole-set search, graph overflow/handoff, and off-page selection have been checked with the contractual maximum fixtures,
- colliding group/exact scope values as well as `deviceScopes`, `deviceScopeRefs`, `scopeRefs`, and `rawAppScopeIds` are unchanged after an IndexedDB reload and export, or extended only by the deliberately chosen addition,
- keyboard focus, Escape, visible labels, and ARIA states work,
- copy actions appear only on identity-relevant values, and
- `npm run verify` succeeds.

## 10. Design language for overviews

- An overview answers in this order: Is the data state reliable, what is risky or changed, and what action follows from it? Complete inventory and explanatory models come afterward.
- Equally weighted KPI cards are avoided. A few independent metrics sit in a shared, navigable strip; working content appears as structured lists or tables.
- At most two surface levels apply per view. Cards are not nested, pills mark only real states, and color is used only for interaction or semantics.
- The binding type scale uses system/Segoe UI fonts: page title 28–34 px, section title 16 px, content 13 px, and metadata 12 px. Numbers are set tabular; large display numbers without a decidable meaning are dropped.
- Neutral canvas, surface, and text tones carry the interface. Blue marks navigation and selection, teal the primary action, green a demonstrably healthy state, and amber/orange/red exclusively warning or risk. Status is always additionally marked by text and by shape or icon.
- Spacing follows 4, 8, 12, 16, 24, and 32 px. Panels use a 9 px radius, controls 6–9 px; decorative glows, gradients, and colorful peer surfaces are not part of the product language.
- Target numbers and scores without a reference are not permitted. Every denominator must come from a functional contract or the current catalog and be explained visibly.

## 11. Notices, locks, and errors

- Short notices appear at the bottom right and do not cover header actions. Success and information notices disappear after a few seconds but pause on hover or focus; errors and warnings stay visible until closed (“Close notice”). At most three notices are visible at the same time, and an identical message is not stacked.
- While a dialog or drawer is open, errors and warnings appear in the dialog itself; confirmations are delivered after it closes.
- A locked action stays focusable (`aria-disabled`) and explains on click or with the Enter key why it is not available. Additional info buttons next to header actions are dropped.
- Destructive confirmations set the initial focus on “Cancel”; forms focus the first input field, read-only dialogs their title.
- Error messages begin with the understandable cause and the next step. Error codes, HTTP status, request IDs, check steps, and data paths appear under “Technical details”. “Try again” is offered only if a new attempt can succeed.
- Save state and freshness of a data state are separate statements; a stale or incomplete data state is never shown in green.
- If the application cannot save permanently, it says so explicitly (“Session only”) and offers a way to back up the draft as a file. A safe lock without an action option is not permitted.
- Dates use the US format (for example, 11/7/2026) or an unambiguous long format; counts use the correct singular or plural.
