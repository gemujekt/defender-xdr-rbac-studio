const clone = value => structuredClone(value);

function safeObservationText(value, field, maxLength) {
  if (typeof value !== "string"
      || value !== value.trim()
      || value.length < 1
      || value.length > maxLength
      || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new TypeError(`observation.${field} must be a safe non-empty string`);
  }
  return value;
}

function canonicalTimestampOrNull(value) {
  if (typeof value !== "string" || value.length > 64 || /[\u0000-\u001f\u007f]/u.test(value)) return null;
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) ? new Date(milliseconds).toISOString() : null;
}

function normalizeObservation(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("observation must be an object when provided");
  }
  const allowed = new Set(["observedAt", "sourceName", "sourceRevision", "snapshotId"]);
  const unsupported = Reflect.ownKeys(value).find(key => typeof key !== "string" || !allowed.has(key));
  if (unsupported !== undefined) throw new TypeError(`observation contains unsupported field ${String(unsupported)}`);
  const normalized = {};
  if (Object.hasOwn(value, "observedAt")) {
    const observedAt = safeObservationText(value.observedAt, "observedAt", 64);
    const canonicalObservedAt = canonicalTimestampOrNull(observedAt);
    if (!canonicalObservedAt) throw new TypeError("observation.observedAt must be a valid timestamp");
    normalized.observedAt = canonicalObservedAt;
  }
  if (Object.hasOwn(value, "sourceName")) {
    normalized.sourceName = safeObservationText(value.sourceName, "sourceName", 240);
  }
  if (Object.hasOwn(value, "sourceRevision")) {
    if (!Number.isSafeInteger(value.sourceRevision) || value.sourceRevision < 0) {
      throw new TypeError("observation.sourceRevision must be a non-negative safe integer");
    }
    normalized.sourceRevision = value.sourceRevision;
  }
  if (Object.hasOwn(value, "snapshotId")) {
    normalized.snapshotId = safeObservationText(value.snapshotId, "snapshotId", 240);
  }
  return Object.freeze(normalized);
}

/** Resolution of an ambiguous entry: the record at this index of the current collection is meant. */
export const matchResolution = currentIndex => `match:${currentIndex}`;

const referencesPrincipal = (model, id) =>
  [...(model.roles || []), ...(model.importedEntraRoles || [])].some(role => (role.assignments || []).some(assignment => (assignment.principalIds || []).includes(id)))
  || (model.deviceGroups || []).some(group => (group.accessGroupIds || []).includes(id));

export function applyImportPlan({ current, incoming, plan, resolutions = new Map(), authoritative = false, observation = null }) {
  const model = clone(current);
  const normalizedObservation = normalizeObservation(observation);
  const source = {
    principals: clone(incoming.principals || []),
    roles: clone(incoming.roles || []),
    deviceGroups: clone(incoming.deviceGroups || []),
    importedEntraRoles: clone(incoming.importedEntraRoles || [])
  };
  const principalMap = new Map();
  const undecidedPrincipals = [];
  const resolutionFor = (entry, index) => resolutions.get(index) || entry.defaultResolution || "existing";
  const markSourcePresence = (item, status) => {
    if (!normalizedObservation || !item || typeof item !== "object" || Array.isArray(item)) return;
    if (status === "observed") {
      item.sourcePresence = { status, ...normalizedObservation };
      return;
    }
    const previousObservedAt = ["observed", "absent-non-authoritative"].includes(item.sourcePresence?.status)
      ? canonicalTimestampOrNull(item.sourcePresence?.observedAt)
      : null;
    const { observedAt: absentAt, ...sourceContext } = normalizedObservation;
    item.sourcePresence = {
      status,
      ...(previousObservedAt ? { observedAt: previousObservedAt } : {}),
      // A data state that is older than the last observation does not show since
      // when the object is missing.
      ...(absentAt && !(previousObservedAt && absentAt < previousObservedAt) ? { absentAt } : {}),
      ...sourceContext
    };
  };

  const unresolvedId = imported => {
    const taken = new Set([...(model.principals || []), ...undecidedPrincipals].map(principal => principal.id));
    const base = `unresolved-${imported.externalId || imported.id}`;
    let id = base;
    for (let suffix = 2; taken.has(id); suffix += 1) id = `${base}-${suffix}`;
    return id;
  };

  const applyCollection = collection => {
    const target = model[collection] || [];
    const candidates = source[collection];

    plan.entries.forEach((entry, entryIndex) => {
      if (entry.collection !== collection) return;

      // An object absent from a non-authoritative source is evidence of an
      // incomplete observation, never deletion authority. Keep it even if a
      // caller supplies an "incoming" resolution or marks the overall import
      // authoritative for other collections.
      if (entry.status === "retained" || entry.reason === "absent-non-authoritative") {
        if (entry.currentIndex != null) {
          Object.assign(target[entry.currentIndex], entry.released);
          markSourcePresence(target[entry.currentIndex], "absent-non-authoritative");
        }
        return;
      }
      const resolution = resolutionFor(entry, entryIndex);

      // Several existing targets fit the imported one. Its references follow the
      // choice; without a choice they point to an unresolved target, because
      // the imported ID exists only in the file.
      if (collection === "principals" && entry.reason === "multiple-matches" && resolution !== "incoming") {
        const imported = candidates[entry.incomingIndex];
        const chosen = (entry.matchIndexes || []).find(index => matchResolution(index) === resolution);
        const targetId = chosen === undefined ? unresolvedId(imported) : target[chosen].id;
        if (chosen === undefined) {
          const name = imported.displayName || imported.externalId || imported.id;
          undecidedPrincipals.push({ id: targetId, type: imported.type === "user" ? "user" : "group", displayName: `Unresolved assignment target: ${name}`, unresolved: true, resolutionReason: "ambiguous-import-match" });
        }
        [imported.id, imported.externalId].filter(Boolean).forEach(id => principalMap.set(String(id), targetId));
        return;
      }

      if (entry.status === "rejected" || entry.status === "unchanged" || resolution === "existing") {
        // Same content, but observed again: keep the local identity and take
        // over the evidence with its new capture time.
        if (entry.status === "unchanged" && entry.currentIndex != null && entry.incomingIndex != null) {
          const existing = target[entry.currentIndex];
          const observed = clone(candidates[entry.incomingIndex]);
          for (const key of ["id", "createdAt", "updatedAt", "sourcePresence"]) {
            if (existing[key] === undefined) delete observed[key];
            else observed[key] = existing[key];
          }
          target[entry.currentIndex] = observed;
        }
        if (collection === "principals" && entry.currentIndex != null && entry.incomingIndex != null) {
          const imported = candidates[entry.incomingIndex];
          const existing = target[entry.currentIndex];
          [imported?.id, imported?.externalId].filter(Boolean).forEach(id => principalMap.set(String(id), existing?.id));
        }
        if (["unchanged", "updated"].includes(entry.status) && entry.currentIndex != null && entry.incomingIndex != null) {
          markSourcePresence(target[entry.currentIndex], "observed");
        }
        return;
      }

      if (entry.status === "removed") {
        if (authoritative && resolution === "incoming" && entry.currentIndex != null) target[entry.currentIndex] = null;
        return;
      }

      const chosenRole = collection === "roles" ? entry.matchIndexes?.find(index => matchResolution(index) === resolution) : undefined;
      if (resolution !== "incoming" && chosenRole === undefined || entry.incomingIndex == null) return;
      const item = clone(candidates[entry.incomingIndex]);
      markSourcePresence(item, "observed");
      const replacedIndex = chosenRole ?? entry.currentIndex;
      if (replacedIndex != null) {
        const { id, externalId } = target[replacedIndex];
        item.id = id;
        // A file without the ID of the source does not take it away.
        if (externalId && !item.externalId) item.externalId = externalId;
        target[replacedIndex] = item;
      } else {
        // A new role gives up its name only if a role without an ID still has it.
        if (entry.separateName && (entry.reason === "multiple-matches" || target.some(role => role?.name === item.name && !role.externalId))) item.name = entry.separateName;
        target.push(item);
      }
      if (collection === "principals") {
        [candidates[entry.incomingIndex]?.id, candidates[entry.incomingIndex]?.externalId]
          .filter(Boolean)
          .forEach(id => principalMap.set(String(id), item.id));
      }
    });

    model[collection] = target.filter(Boolean);
  };

  applyCollection("principals");
  ["roles", "deviceGroups", "importedEntraRoles"].forEach(collection => {
    source[collection].forEach(item => {
      (item.assignments || []).forEach(assignment => {
        assignment.principalIds = (assignment.principalIds || []).map(id => principalMap.get(String(id)) || id);
      });
      if (collection === "deviceGroups") {
        item.accessGroupIds = (item.accessGroupIds || []).map(id => principalMap.get(String(id)) || id);
      }
    });
    applyCollection(collection);
  });
  model.principals.push(...undecidedPrincipals.filter(principal => referencesPrincipal(model, principal.id)));

  return model;
}
