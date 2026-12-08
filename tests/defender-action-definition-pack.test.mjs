import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import {
  DEFENDER_ACTION_DEFINITION_PACK,
  DEFENDER_ACTION_DEFINITION_PACK_API_VERSION,
  validateDefenderActionDefinitionPack
} from "../src/domain/defender-action-definition-pack.mjs";
import { DEFENDER_GRAPH_ACTION_MAPPING } from "../src/domain/graph-action-mapping.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";

const definitionText = readFileSync(new URL("../definitions/microsoft-defender-actions.v3.json", import.meta.url), "utf8");
const schema = JSON.parse(readFileSync(new URL("../schemas/defender-action-definition-pack.schema.json", import.meta.url), "utf8"));
const definition = parseJsonRejectingDuplicateKeys(definitionText);

const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv, { mode: "full" });
assert.equal(ajv.validate(schema, definition), true, JSON.stringify(ajv.errors, null, 2));

assert.equal(DEFENDER_ACTION_DEFINITION_PACK_API_VERSION, "1.0.0");
assert.deepEqual(validateDefenderActionDefinitionPack(definition), { valid: true, diagnostics: [] });
assert.equal(Object.isFrozen(DEFENDER_ACTION_DEFINITION_PACK), true);
assert.equal(Object.isFrozen(DEFENDER_ACTION_DEFINITION_PACK.actions), true);
assert.equal(Object.isFrozen(DEFENDER_ACTION_DEFINITION_PACK.actions[0].grants[0]), true);

const actionIds = DEFENDER_ACTION_DEFINITION_PACK.actions.map(entry => entry.action);
assert.equal(new Set(actionIds).size, actionIds.length, "action keys must be unique");
assert.ok(DEFENDER_ACTION_DEFINITION_PACK.actions.every(entry => entry.sourceRefs.length > 0));
assert.ok(DEFENDER_ACTION_DEFINITION_PACK.actions.every(entry => entry.sourceRefs.every(sourceRef =>
  DEFENDER_ACTION_DEFINITION_PACK.sources.some(source => source.id === sourceRef))));

const reviewedActions = DEFENDER_ACTION_DEFINITION_PACK.actions.filter(entry => entry.status === "reviewed");
assert.deepEqual(
  Object.keys(DEFENDER_GRAPH_ACTION_MAPPING.actions),
  reviewedActions.map(entry => entry.action),
  "only reviewed definition entries may become executable mappings"
);
for (const entry of reviewedActions) {
  assert.deepEqual(
    DEFENDER_GRAPH_ACTION_MAPPING.actions[entry.action].grants,
    entry.grants,
    `mapping grants must stay data-pack exact for ${entry.action}`
  );
}

const unresolvedSource = structuredClone(definition);
unresolvedSource.actions[0].sourceRefs = ["missing-source"];
assert.ok(validateDefenderActionDefinitionPack(unresolvedSource).diagnostics.some(item => item.code === "definition-pack.source-ref-unresolved"));

const duplicateAction = structuredClone(definition);
duplicateAction.actions.push(structuredClone(duplicateAction.actions[0]));
assert.ok(validateDefenderActionDefinitionPack(duplicateAction).diagnostics.some(item => item.code === "definition-pack.action-duplicate"));

const deceptiveAction = structuredClone(definition);
deceptiveAction.actions[0].action = "microsoft.xdr/secops/**/read";
assert.ok(validateDefenderActionDefinitionPack(deceptiveAction).diagnostics.some(item => item.code === "definition-pack.action-name-invalid"));

const duplicateGrant = structuredClone(definition);
duplicateGrant.actions[0].grants.push(structuredClone(duplicateGrant.actions[0].grants[0]));
assert.ok(validateDefenderActionDefinitionPack(duplicateGrant).diagnostics.some(item => item.code === "definition-pack.grant-duplicate"));

const unexpectedField = structuredClone(definition);
unexpectedField.actions[0].runtimePattern = true;
assert.ok(validateDefenderActionDefinitionPack(unexpectedField).diagnostics.some(item => item.code === "definition-pack.unexpected-field"));

console.log(`defender action definition pack tests ok: ${actionIds.length} reviewed actions · ${DEFENDER_ACTION_DEFINITION_PACK.sources.length} evidence sources`);
