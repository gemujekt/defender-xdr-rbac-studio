# Architecture decision: bounded query-first lists instead of window virtualization

Status: accepted · 20 July 2026

## Context

The initial scaling requirement called for virtualization, searchable multi-select, and lazy expansion for up to 20,000 assignment targets and 2,000 device groups. The scaling requirement remains binding; the concrete rendering technique was re-evaluated after implementation and browser testing.

Window virtualization reduces the number of mounted rows, but in these mostly form- and review-oriented lists it creates additional risks: screen readers lose stable set and position semantics, browser search and focus restoration become fragile, off-screen checkboxes can lose their accessible name, and variable row heights make zoom and text enlargement harder. The product currently has no hierarchical structure with hundreds of thousands of nodes for which a general lazy-tree component would have a proven benefit.

## Decision

Interactive principal, ACL, assignment, and device scope selections use accessible, searchable query-first pagination instead of window virtualization. The contract is:

- at most 50 result rows or options in the DOM at the same time,
- search and the result counter operate over the complete data set,
- page navigation preserves the draft, the selection, and metadata that is not visible,
- typed `group:` and `exact:` keys prevent scope collisions,
- summaries show at most twelve values plus an exact `+n more` counter,
- graph overflow nodes lead to the complete, searchable source view,
- details of large data sets are built only on explicit user action, not rendered invisibly in the background.

This decision does not change data retention: import, persistence, scenario analysis, and export always keep the complete set.

## Evidence

The browser cases `principal-scale-settings.spec.mjs`, `assignment-scope-picker.spec.mjs`, `import-review-scale.spec.mjs`, `import-trust-and-scope-pagination.spec.mjs`, and `indexeddb-large-project.spec.mjs` verify 20,000 assignment targets, 2,000 device groups, whole-set search, DOM limits, off-page selection, reload, and export. Mobile and keyboard contracts are additionally verified in `mobile-semantic-alternatives.spec.mjs` and `accessibility.spec.mjs`.

## Reopening

A virtualized or server-side incremental list will be re-evaluated if at least one of the following conditions occurs:

- approved profiles exceed 100,000 entities,
- data is no longer held completely locally,
- a measured browser P95 exceeds the respective interaction budget,
- a real hierarchical data source needs multi-level expansion,
- accessibility tests show that paginated operation itself limits the task success rate.

Before the current contract is replaced, a later virtualization must demonstrate VoiceOver, NVDA, and JAWS support, 200% zoom, keyboard focus, off-screen selection, and lossless export. Until then, pagination is the intentional product architecture and not an unfinished performance workaround.
