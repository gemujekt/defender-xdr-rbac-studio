import assert from "node:assert/strict";

import {
  CONTEXTUAL_HELP_TOPICS,
  contextualHelpById
} from "../src/application/contextual-help.mjs";

const requiredTopics = [
  "work-context",
  "north-star-metric",
  "effective-access",
  "permission-matrix",
  "relationship-graph",
  "editing-session",
  "data-trust",
  "change-plan",
  "device-scopes",
  "entra-additive",
  "community-rules",
  "signed-evidence",
  "migration-plan",
  "read-only-source",
  "local-evidence"
];

assert.deepEqual(Object.keys(CONTEXTUAL_HELP_TOPICS), requiredTopics);
assert.equal(Object.isFrozen(CONTEXTUAL_HELP_TOPICS), true);

for (const id of requiredTopics) {
  const topic = contextualHelpById(id);
  assert.equal(Object.isFrozen(topic), true, `${id} must be immutable`);
  assert.ok(topic.title.length >= 20, `${id} needs a descriptive title`);
  assert.ok(topic.description.length >= 120, `${id} needs an explanatory description`);
  assert.ok(topic.rows.length >= 4, `${id} needs structured detail rows`);
  assert.ok(topic.rows.every(row => row.label && row.value), `${id} rows need labels and values`);
  assert.ok(topic.note.length >= 80, `${id} needs a decision-oriented note`);
  assert.match(topic.manualTarget, /^manual-[a-z-]+$/u, `${id} needs a manual destination`);
}

assert.equal(contextualHelpById("missing"), null);

const northStarTopic = contextualHelpById("north-star-metric");
assert.match(northStarTopic.description, /active projects and UTC calendar months/u);
assert.ok(northStarTopic.rows.some(row => row.label === "Not evaluable"));

const primaryCopy = Object.values(CONTEXTUAL_HELP_TOPICS)
  .flatMap(topic => [topic.title, topic.description, topic.note, ...topic.rows.flatMap(row => [row.label, row.value])])
  .join("\n");
for (const discouraged of [
  "Finding Review",
  "Evidence Health",
  "Policy Pack",
  "Read-only contract",
  "Tenant write",
  "Dry run",
  "Writeback",
  "Browser tabs"
]) assert.equal(primaryCopy.includes(discouraged), false, `primary help copy must avoid ${discouraged}`);

console.log("contextual help tests ok");
