export const IMPORT_REVIEW_API_VERSION = "1.0.0";

const DEFAULT_COLLECTIONS = [
  "principals",
  "roles",
  "deviceGroups",
  "importedEntraRoles"
];

const asText = value => String(value ?? "").trim();
const normalizedName = value => asText(value).toLocaleLowerCase("en").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/\s+/g, " ");

function versionParts(value) {
  const match = asText(value).match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  return match ? match.slice(1, 4).map(part => Number(part || 0)) : null;
}

export function assessSchemaCompatibility(incomingVersion, currentVersion) {
  const incoming = versionParts(incomingVersion);
  const current = versionParts(currentVersion);
  if (!incoming) {
    return {
      level: "legacy",
      compatible: true,
      requiresConfirmation: false,
      message: "The data state contains no schema version and is treated as an older file format."
    };
  }
  if (!current || incoming[0] === current[0]) {
    const level = !current || incoming[1] === current[1]
      ? "current"
      : incoming[1] < current[1] ? "upgrade" : "forward-minor";
    const messages = {
      current: "The major version of the data schema is compatible.",
      upgrade: "An older compatible data state is migrated to the current version on import.",
      "forward-minor": "The data state comes from a newer compatible intermediate version; unknown fields are preserved as evidence."
    };
    return { level, compatible: true, requiresConfirmation: false, message: messages[level] };
  }
  return {
    level: "different-major",
    compatible: false,
    requiresConfirmation: true,
    message: `Schema ${incomingVersion} uses a different major version than ${currentVersion}. Only recognized areas may be accepted after explicit confirmation.`
  };
}

function descriptorFor(collection) {
  if (collection === "principals") return {
    name: item => item?.displayName || item?.userPrincipalName || item?.upn,
    primary: item => [item?.externalId, item?.id]
  };
  if (collection === "deviceGroups") return {
    name: item => item?.name,
    primary: item => [item?.externalId, item?.id]
  };
  if (collection === "importedEntraRoles") return {
    name: item => item?.displayName || item?.name,
    primary: item => [item?.externalId, item?.templateId, item?.id]
  };
  return {
    name: item => item?.name || item?.displayName,
    primary: item => [item?.externalId, item?.id]
  };
}

function identity(item, descriptor) {
  const primary = descriptor.primary(item).map(asText).filter(Boolean);
  const name = normalizedName(descriptor.name(item));
  return { primary, name };
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value)
      // Captured raw data and its provenance are part of the evidence.
      // Bookkeeping timestamps and the time and reference of the capture
      // differ in every export and must not mark a record as changed.
      .filter(key => !["createdAt", "updatedAt", "capturedAt", "rawRef"].includes(key) && value[key] !== undefined)
      .sort()
      .map(key => [key, canonical(value[key])]));
  }
  return value;
}

function equalEntity(left, right, leftIdentity, rightIdentity) {
  const leftValue = canonical(left);
  const rightValue = canonical(right);
  // `sourcePresence` is locally derived review metadata. It must survive in
  // the project model without turning an otherwise identical source entity
  // into a semantically changed record on the next observation.
  delete leftValue.sourcePresence;
  delete rightValue.sourcePresence;
  if (leftIdentity.primary.some(value => rightIdentity.primary.includes(value))) {
    delete leftValue.id;
    delete rightValue.id;
  }
  return JSON.stringify(leftValue) === JSON.stringify(rightValue);
}

// Directory objects and roles may share a display name, for example the regular
// and the admin account of one person. Different source IDs rule out a name
// match. The names of device groups are unique in Defender for Endpoint.
function distinctSourceObjects(collection, left, right) {
  const leftId = asText(left?.externalId);
  const rightId = asText(right?.externalId);
  return collection !== "deviceGroups" && leftId !== "" && rightId !== "" && leftId !== rightId;
}

// Names and ranks of device groups are unique in the project. A retained group
// must not block the data state that was read, so it gives up a name or a rank
// that this data state gives to another group.
const deviceGroupName = group => asText(group?.name).normalize("NFKC").replace(/\s+/g, " ").toLowerCase();
const deviceGroupRank = group => asText(group?.rank);

function releasedAttributes(group, taken) {
  return {
    ...(taken.names.has(deviceGroupName(group)) ? { name: `${asText(group.name)} (ID ${group.externalId || group.id})` } : {}),
    ...(taken.ranks.has(deviceGroupRank(group)) ? { rank: null } : {})
  };
}

// Role names are unique unless the IDs of the source tell the roles apart.
function freeRoleName(name, roles) {
  const taken = new Set(roles.map(role => normalizedName(role?.name)));
  for (let suffix = 1; ; suffix += 1) {
    const free = `${name} (imported${suffix > 1 ? ` ${suffix}` : ""})`;
    if (!taken.has(normalizedName(free))) return free;
  }
}

function addMatch(index, key, currentIndex) {
  if (!index.has(key)) index.set(key, []);
  index.get(key).push(currentIndex);
}

export function buildImportPlan({ current, incoming, collections = DEFAULT_COLLECTIONS, authoritativeCollections = [] }) {
  const entries = [];
  const issues = [];

  for (const collection of collections) {
    const existing = Array.isArray(current?.[collection]) ? current[collection] : [];
    const candidates = Array.isArray(incoming?.[collection]) ? incoming[collection] : [];
    const descriptor = descriptorFor(collection);
    const existingIdentities = existing.map(item => identity(item, descriptor));
    const byPrimary = new Map();
    const byName = new Map();
    existingIdentities.forEach((item, currentIndex) => {
      for (const id of new Set(item.primary)) addMatch(byPrimary, id, currentIndex);
      if (item.name) addMatch(byName, item.name, currentIndex);
    });
    const seenIncoming = new Set();
    const matchedExisting = new Set();
    // Records without an ID that one incoming record already took by its name.
    const claimedByName = new Set();

    candidates.forEach((candidate, incomingIndex) => {
      if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
        issues.push({
          severity: "error",
          code: "invalid-entity",
          collection,
          incomingIndex,
          message: `${collection}[${incomingIndex}] is not an object and was isolated.`
        });
        entries.push({ collection, incomingIndex, currentIndex: null, status: "rejected", defaultResolution: "existing", reason: "invalid-entity" });
        return;
      }

      const candidateIdentity = identity(candidate, descriptor);
      const incomingKey = candidateIdentity.primary[0]
        ? `id:${candidateIdentity.primary[0]}`
        : candidateIdentity.name ? `name:${candidateIdentity.name}` : `index:${incomingIndex}`;

      if (seenIncoming.has(incomingKey)) {
        issues.push({
          severity: "error",
          code: "duplicate-incoming",
          collection,
          incomingIndex,
          message: `${collection}[${incomingIndex}] duplicates an already imported record and was isolated.`
        });
        entries.push({ collection, incomingIndex, currentIndex: null, status: "rejected", defaultResolution: "existing", reason: "duplicate-incoming" });
        return;
      }
      seenIncoming.add(incomingKey);

      // Preserve the review contract: ID matches in source order. The name counts only without an ID match.
      const primaryMatches = [...new Set(candidateIdentity.primary.flatMap(id => byPrimary.get(id) || []))]
        .sort((left, right) => left - right);
      const sameName = primaryMatches.length ? [] : byName.get(candidateIdentity.name) || [];
      const nameMatches = sameName.filter(index => !claimedByName.has(index) && !distinctSourceObjects(collection, existing[index], candidate));

      const matches = primaryMatches.length ? primaryMatches : nameMatches;
      const displayName = descriptor.name(candidate) || candidate.id || `${collection} ${incomingIndex + 1}`;

      // An unresolved target is known only by a name that is not unique, so one
      // match by name does not identify it either.
      if (matches.length > 1 || (sameName.length && matches.length && candidate.unresolved === true)) {
        matches.forEach(index => matchedExisting.add(index));
        entries.push({ collection, incomingIndex, currentIndex: null, status: "conflict", defaultResolution: null, displayName, reason: "multiple-matches", matchIndexes: matches, ...(collection === "roles" ? { separateName: freeRoleName(displayName, [...existing, ...candidates]) } : {}) });
        issues.push({ severity: "warning", code: "multiple-matches", collection, incomingIndex, message: `${displayName} matches ${matches.length > 1 ? "multiple existing records" : "an existing record only by its name"}.` });
        return;
      }

      if (!matches.length) {
        if (sameName.length && collection !== "principals") {
          issues.push({ severity: "warning", code: "name-with-different-id", collection, incomingIndex, message: `${displayName} has the same name as an existing role but a different source ID. Both roles are kept.` });
        }
        // Next to a role without an ID the same name would be ambiguous.
        const separateName = collection === "roles" && sameName.some(index => claimedByName.has(index)) ? { separateName: freeRoleName(displayName, [...existing, ...candidates]) } : {};
        entries.push({ collection, incomingIndex, currentIndex: null, status: "added", defaultResolution: "incoming", displayName, ...separateName });
        return;
      }

      const currentIndex = matches[0];
      matchedExisting.add(currentIndex);
      if (!primaryMatches.length) claimedByName.add(currentIndex);
      const currentIdentity = existingIdentities[currentIndex];
      const primaryCollision = primaryMatches.length === 0
        && candidateIdentity.primary.length > 0
        && currentIdentity.primary.length > 0;

      if (primaryCollision) {
        entries.push({ collection, incomingIndex, currentIndex, status: "conflict", defaultResolution: null, displayName, reason: "name-with-different-id" });
        issues.push({ severity: "warning", code: "name-with-different-id", collection, incomingIndex, message: `${displayName} has the same name but a different source ID.` });
        return;
      }

      const unchanged = equalEntity(existing[currentIndex], candidate, currentIdentity, candidateIdentity);
      entries.push({
        collection,
        incomingIndex,
        currentIndex,
        status: unchanged ? "unchanged" : "updated",
        defaultResolution: unchanged ? "existing" : "incoming",
        displayName
      });
    });

    const collectionIsAuthoritative = authoritativeCollections.includes(collection);
    const taken = collection === "deviceGroups" ? {
      names: new Set(candidates.map(deviceGroupName).filter(Boolean)),
      ranks: new Set(candidates.map(deviceGroupRank).filter(Boolean))
    } : null;
    let retainedCount = 0;
    existing.forEach((item, currentIndex) => {
      if (matchedExisting.has(currentIndex)) return;
      if (collectionIsAuthoritative) {
        entries.push({
          collection,
          incomingIndex: null,
          currentIndex,
          status: "removed",
          defaultResolution: "incoming",
          displayName: descriptor.name(item) || item?.id || `${collection} ${currentIndex + 1}`
        });
        return;
      }
      retainedCount += 1;
      const displayName = descriptor.name(item) || item?.id || `${collection} ${currentIndex + 1}`;
      const released = taken ? releasedAttributes(item, taken) : {};
      if (Object.keys(released).length) {
        issues.push({
          severity: "warning",
          code: "retained-device-group-released",
          collection,
          message: `The retained device scope “${displayName}” (ID ${item.externalId || item.id}) is not in this data state, but another device scope now has ${released.name && "rank" in released ? "its name and rank" : released.name ? "its name" : `its rank ${item.rank}`}. ${released.name ? `It is kept as “${released.name}”` : "It is kept"}${"rank" in released ? " without a rank" : ""}.`
        });
      }
      entries.push({
        collection,
        incomingIndex: null,
        currentIndex,
        status: "retained",
        defaultResolution: "existing",
        reason: "absent-non-authoritative",
        deletionAuthoritative: false,
        displayName,
        ...(Object.keys(released).length ? { released } : {})
      });
    });
    if (retainedCount > 0) {
      issues.push({
        severity: "info",
        code: "absent-non-authoritative",
        collection,
        count: retainedCount,
        message: `${retainedCount} existing ${retainedCount === 1 ? "record" : "records"} in ${collection} ${retainedCount === 1 ? "is" : "are"} missing from the source without deletion authority and ${retainedCount === 1 ? "is" : "are"} safely retained.`
      });
    }
  }

  // Keep the established count shape unchanged when no retained entry exists;
  // the reducer adds `retained` only for plans that actually need it.
  const counts = entries.reduce((result, entry) => {
    result[entry.status] = (result[entry.status] || 0) + 1;
    return result;
  }, { added: 0, updated: 0, unchanged: 0, removed: 0, conflict: 0, rejected: 0 });

  return { apiVersion: IMPORT_REVIEW_API_VERSION, entries, issues, counts };
}
