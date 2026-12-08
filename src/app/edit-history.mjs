// Undo and redo entries of the protected draft as structural patches.
//
// A history entry used to be a full structuredClone of the project model. For
// large tenants that is several megabytes per trivial change (40 entries, up
// to half a gigabyte). A patch keeps only what an action changed: the previous
// value of each changed top-level key and, for entity collections with stable
// IDs, only the changed or removed entities plus the previous order. Applying
// a patch returns the restored model and the inverse patch for the opposite
// direction, so undo and redo share one mechanism.

export const EDIT_HISTORY_ENTITY_COLLECTIONS = Object.freeze(["roles", "principals", "deviceGroups", "importedEntraRoles"]);

export class EditHistoryPatchError extends Error {
  constructor(message) {
    super(message);
    this.name = "EditHistoryPatchError";
    this.code = "edit-history-mismatch";
  }
}

const serialize = value => {
  const text = JSON.stringify(value);
  return text === undefined ? "\u0000undefined" : text;
};

const isRecord = value => !!value && typeof value === "object" && !Array.isArray(value);

// IDs of an entity collection, or null when the collection cannot be patched
// per entity (not an array, entries without a unique string ID).
function entityIds(value) {
  if (!Array.isArray(value)) return null;
  const ids = [];
  const seen = new Set();
  for (const item of value) {
    if (!isRecord(item) || typeof item.id !== "string" || !item.id || seen.has(item.id)) return null;
    seen.add(item.id);
    ids.push(item.id);
  }
  return ids;
}

function entityChange(previous, next) {
  const previousIds = entityIds(previous);
  const nextIds = entityIds(next);
  if (!previousIds || !nextIds) return null;
  const nextById = new Map(next.map(item => [item.id, item]));
  const entities = {};
  let changed = previousIds.length !== nextIds.length || previousIds.some((id, index) => id !== nextIds[index]);
  for (const item of previous) {
    const current = nextById.get(item.id);
    if (current === item) continue;
    if (!current || serialize(current) !== serialize(item)) {
      entities[item.id] = item;
      changed = true;
    }
  }
  return { changed, change: { type: "entities", order: previousIds, entities } };
}

/**
 * Patch that turns `after` back into `before`. `before` must be a model that
 * `after` no longer references (for example a structuredClone taken before a
 * mutation); its values are kept by reference.
 */
export function createEditHistoryPatch(before, after, { entityCollections = EDIT_HISTORY_ENTITY_COLLECTIONS } = {}) {
  if (!isRecord(before) || !isRecord(after)) throw new TypeError("Edit history patches need two model objects");
  const collections = new Set(entityCollections);
  const keys = {};
  const absent = [];
  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (!Object.hasOwn(before, key)) {
      absent.push(key);
      continue;
    }
    const previous = before[key];
    if (Object.hasOwn(after, key)) {
      const next = after[key];
      if (previous === next) continue;
      if (collections.has(key)) {
        const entity = entityChange(previous, next);
        if (entity) {
          if (entity.changed) keys[key] = entity.change;
          continue;
        }
      }
      if (serialize(previous) === serialize(next)) continue;
    }
    keys[key] = { type: "value", value: previous };
  }
  return { keys, absent };
}

export function editHistoryPatchIsEmpty(patch) {
  return !!patch && Object.keys(patch.keys || {}).length === 0 && (patch.absent || []).length === 0;
}

/**
 * Applies a patch to the current model without mutating it. Returns the
 * restored model and the inverse patch. Unchanged entities are shared between
 * the current and the restored model; nothing else is copied.
 */
export function applyEditHistoryPatch(current, patch) {
  if (!isRecord(current) || !isRecord(patch) || !isRecord(patch.keys) || !Array.isArray(patch.absent)) {
    throw new EditHistoryPatchError("The edit history entry is not a valid patch");
  }
  const next = { ...current };
  const inverseKeys = {};
  const inverseAbsent = [];
  for (const [key, change] of Object.entries(patch.keys)) {
    const present = Object.hasOwn(current, key);
    if (change?.type === "entities") {
      const currentIds = present ? entityIds(current[key]) : null;
      if (!currentIds) throw new EditHistoryPatchError(`The draft collection ${key} no longer matches its history`);
      const currentById = new Map(current[key].map(item => [item.id, item]));
      const restored = change.order.map(id => Object.hasOwn(change.entities, id) ? change.entities[id] : currentById.get(id));
      if (restored.some(item => !item)) throw new EditHistoryPatchError(`The draft collection ${key} no longer matches its history`);
      const previousOrder = new Set(change.order);
      const inverseEntities = {};
      for (const item of current[key]) {
        if (Object.hasOwn(change.entities, item.id) || !previousOrder.has(item.id)) inverseEntities[item.id] = item;
      }
      inverseKeys[key] = { type: "entities", order: currentIds, entities: inverseEntities };
      next[key] = restored;
      continue;
    }
    if (change?.type !== "value") throw new EditHistoryPatchError(`Unknown edit history change for ${key}`);
    if (present) inverseKeys[key] = { type: "value", value: current[key] };
    else inverseAbsent.push(key);
    next[key] = change.value;
  }
  for (const key of patch.absent) {
    if (!Object.hasOwn(current, key)) continue;
    inverseKeys[key] = { type: "value", value: current[key] };
    delete next[key];
  }
  return { state: next, inverse: { keys: inverseKeys, absent: inverseAbsent } };
}
