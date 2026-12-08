import assert from "node:assert/strict";
import test from "node:test";

import {
  applyEditHistoryPatch,
  createEditHistoryPatch,
  editHistoryPatchIsEmpty
} from "../src/app/edit-history.mjs";

function largeModel(roleCount = 2_000) {
  return {
    schemaVersion: "1.0.0",
    meta: { tenantName: "Contoso", updatedAt: "2026-09-01T10:00:00.000Z" },
    settings: { activeView: "matrix" },
    roles: Array.from({ length: roleCount }, (_, index) => ({
      id: `role-${index}`,
      name: `Role ${index}`,
      permissions: { "sec.data.basic": "read" },
      assignments: [{ id: `as-${index}`, name: `Zuweisung ${index}`, principalIds: [`p-${index}`], scopeNotes: [] }]
    })),
    principals: Array.from({ length: roleCount }, (_, index) => ({ id: `p-${index}`, type: "group", displayName: `Gruppe ${index}` })),
    deviceGroups: [],
    importedEntraRoles: [],
    audit: []
  };
}

function commit(model, mutate) {
  const before = structuredClone(model);
  mutate(model);
  return createEditHistoryPatch(before, model);
}

test("keeps only the changed value of a top-level key", () => {
  const model = largeModel();
  const patch = commit(model, draft => { draft.meta.tenantName = "Fabrikam"; });
  assert.deepEqual(Object.keys(patch.keys), ["meta"]);
  assert.equal(patch.keys.meta.value.tenantName, "Contoso");
  // The patch must stay tiny even for a large model: it may not retain the
  // role or principal collections at all.
  assert.ok(JSON.stringify(patch).length < 500, "a tenant rename must not retain the whole model");
});

test("keeps only changed, removed and reordered entities of a collection", () => {
  const model = largeModel();
  const patch = commit(model, draft => {
    draft.roles[5].name = "Umbenannt";
    draft.roles.splice(9, 1);
    draft.roles.push({ id: "role-new", name: "Neu", permissions: {}, assignments: [] });
  });
  assert.deepEqual(Object.keys(patch.keys), ["roles"]);
  assert.equal(patch.keys.roles.type, "entities");
  assert.deepEqual(Object.keys(patch.keys.roles.entities).sort(), ["role-5", "role-9"]);
  assert.equal(patch.keys.roles.order.length, 2_000);
});

test("undo and redo restore the exact models and share unchanged entities", () => {
  const model = largeModel(50);
  const original = structuredClone(model);
  const patch = commit(model, draft => {
    draft.roles[1].assignments[0].principalIds.push("p-7");
    draft.roles.splice(3, 1);
    draft.roles.unshift({ id: "role-first", name: "Zuerst", permissions: {}, assignments: [] });
    draft.meta.tenantName = "Fabrikam";
    draft.newKey = { enabled: true };
    delete draft.importedEntraRoles;
  });
  const edited = structuredClone(model);

  const undone = applyEditHistoryPatch(model, patch);
  assert.deepEqual(undone.state, original);
  assert.equal(Object.hasOwn(undone.state, "newKey"), false);
  assert.equal(undone.state.roles[10], model.roles[10], "unchanged entities are shared, not copied");
  assert.deepEqual(model, edited, "applying a patch never mutates the current model");

  const redone = applyEditHistoryPatch(undone.state, undone.inverse);
  assert.deepEqual(redone.state, edited);
  const undoneAgain = applyEditHistoryPatch(redone.state, redone.inverse);
  assert.deepEqual(undoneAgain.state, original);
});

test("falls back to a whole-value entry when entities have no unique IDs", () => {
  const model = largeModel(3);
  model.deviceGroups = [{ name: "without ID" }, { name: "also without ID" }];
  const original = structuredClone(model);
  const patch = commit(model, draft => { draft.deviceGroups[0].name = "changed"; });
  assert.equal(patch.keys.deviceGroups.type, "value");
  assert.deepEqual(applyEditHistoryPatch(model, patch).state, original);
});

test("a patch that no longer fits the draft is rejected instead of guessed", () => {
  const model = largeModel(5);
  const patch = commit(model, draft => { draft.roles[2].name = "x"; });
  model.roles.splice(0, 1);
  assert.throws(() => applyEditHistoryPatch(model, patch), error => error.code === "edit-history-mismatch");
  assert.throws(() => applyEditHistoryPatch(model, { keys: { roles: { type: "unknown" } }, absent: [] }), error => error.code === "edit-history-mismatch");
});

test("an unchanged model yields an empty patch", () => {
  const model = largeModel(10);
  assert.equal(editHistoryPatchIsEmpty(createEditHistoryPatch(structuredClone(model), model)), true);
});

test("retained history stays far below full clones for a large model", () => {
  const model = largeModel(5_000);
  const fullCloneBytes = JSON.stringify(model).length;
  const history = [];
  for (let step = 0; step < 40; step += 1) {
    history.push(commit(model, draft => { draft.roles[step].name = `Schritt ${step}`; }));
  }
  const retainedBytes = history.reduce((sum, patch) => sum + JSON.stringify(patch).length, 0);
  // 40 full clones would retain 40 × the model; the patches keep one order
  // list and one role per step.
  assert.ok(retainedBytes < fullCloneBytes * 4, `retained ${retainedBytes} bytes, one clone is ${fullCloneBytes}`);
  let restored = model;
  for (const patch of history.reverse()) restored = applyEditHistoryPatch(restored, patch).state;
  assert.deepEqual(restored.roles.slice(0, 40).map(role => role.name), Array.from({ length: 40 }, (_, index) => `Role ${index}`));
});
