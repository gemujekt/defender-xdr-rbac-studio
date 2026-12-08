import assert from "node:assert/strict";

import { CONTEXTUAL_HELP_TOPICS } from "../src/application/contextual-help.mjs";
import {
  MANUAL_GUIDE_SECTIONS,
  MANUAL_ROUTE_TARGETS,
  manualGuideSectionById
} from "../src/application/manual-guide.mjs";

const expectedRoutes = ["overview", "access", "matrix", "scopes", "entra", "plan", "graph", "io", "audit"];
const ids = MANUAL_GUIDE_SECTIONS.map(section => section.id);

assert.equal(Object.isFrozen(MANUAL_GUIDE_SECTIONS), true);
assert.equal(MANUAL_GUIDE_SECTIONS.length, 12);
assert.equal(new Set(ids).size, ids.length);
assert.deepEqual(MANUAL_GUIDE_SECTIONS.map(section => section.index), Array.from({ length: 12 }, (_, index) => index + 1));
assert.deepEqual(Object.keys(MANUAL_ROUTE_TARGETS).sort(), expectedRoutes.sort());
assert.equal(MANUAL_ROUTE_TARGETS.overview, "manual-orientation");
assert.equal(MANUAL_ROUTE_TARGETS.audit, "manual-audit");

for (const section of MANUAL_GUIDE_SECTIONS) {
  assert.match(section.id, /^manual-[a-z-]+$/u);
  assert.ok(section.label.length >= 10);
  assert.ok(section.title.length >= 18);
  assert.ok(section.summary.length >= 100);
  assert.ok(section.prerequisites.length >= 60);
  assert.ok(section.steps.length >= 3);
  assert.ok(section.steps.every(step => step.title.length >= 8 && step.body.length >= 70));
  assert.ok(section.statusInterpretation.length >= 80);
  assert.ok(section.safetyBoundary.length >= 60);
  assert.ok(section.commonError.length >= 50);
  assert.equal(Object.isFrozen(section), true);
}

for (const topic of Object.values(CONTEXTUAL_HELP_TOPICS)) {
  assert.ok(manualGuideSectionById(topic.manualTarget), `missing manual target ${topic.manualTarget}`);
}

assert.equal(manualGuideSectionById("missing"), null);

const visibleCopy = MANUAL_GUIDE_SECTIONS
  .flatMap(section => [
    section.label,
    section.title,
    section.summary,
    section.prerequisites,
    section.statusInterpretation,
    section.safetyBoundary,
    section.commonError,
    ...section.steps.flatMap(step => [step.title, step.body])
  ])
  .join("\n");

const searchDocument = section => [
  section.searchTerms,
  section.label,
  section.title,
  section.summary,
  section.prerequisites,
  section.statusInterpretation,
  section.safetyBoundary,
  section.commonError,
  ...section.steps.flatMap(step => [step.title, step.body])
].join(" ").toLocaleLowerCase("en-US");

for (const [query, expectedChapter] of [
  ["Tenant overview", "manual-data"],
  ["Read file", "manual-data"],
  ["single-file HTML", "manual-data"],
  ["Delete all local data", "manual-audit"],
  ["Storage conflict", "manual-audit"],
  ["Restore a version", "manual-audit"],
  ["Public key", "manual-audit"]
]) {
  const normalizedQuery = query.toLocaleLowerCase("en-US");
  const matches = MANUAL_GUIDE_SECTIONS.filter(section => searchDocument(section).includes(normalizedQuery));
  assert.ok(matches.some(section => section.id === expectedChapter), `${query} must find ${expectedChapter}`);
}

const orientationChapter = manualGuideSectionById("manual-orientation");
assert.ok(orientationChapter.steps.some(step => step.title === "Open the working context"));
assert.ok(orientationChapter.steps.some(step => step.body.includes("Function catalog")));
assert.ok(orientationChapter.steps.some(step => step.title === "Interpret review success correctly"));
assert.ok(manualGuideSectionById("manual-matrix").steps.some(step => step.title === "Search the central inventory"));
assert.ok(manualGuideSectionById("manual-data").steps.some(step => step.title === "Configure the appearance"));
assert.ok(manualGuideSectionById("manual-data").steps.some(step => step.title === "Create the single-file HTML"));

const entraChapter = manualGuideSectionById("manual-entra");
assert.match(entraChapter.summary, /Privileged Identity Management \(PIM\)/u);

const auditChapterCopy = searchDocument(manualGuideSectionById("manual-audit"));
assert.match(auditChapterCopy, /restore a version[^.]*editing mode/u);
assert.match(auditChapterCopy, /manage a version[^.]*rename a version[^.]*json file[^.]*delete it/u);
assert.match(auditChapterCopy, /delete all local data[^.]*removes only[^.]*browser storage/u);
assert.match(auditChapterCopy, /embedded baseline data[^.]*physical part[^.]*single-file html/u);
assert.match(auditChapterCopy, /deleting that file or[^.]*new single-file html/u);

assert.doesNotMatch(visibleCopy, /\bsections?\b/iu, "manual-guide copy must consistently call its units chapters");

for (const discouraged of [
  "Finding Review",
  "Evidence Health",
  "Community Policy Pack",
  "Read-only contract",
  "Tenant write",
  "Restore plan",
  "Dry run",
  "Writeback",
  "Owner ID",
  "Re review",
  "Browser tabs",
  "Offline application"
]) assert.equal(visibleCopy.includes(discouraged), false, `manual copy must avoid ${discouraged}`);

console.log("manual guide tests ok");
