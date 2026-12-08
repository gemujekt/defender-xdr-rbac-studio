export const PROJECT_ENVELOPE_KIND = "defender-rbac-project";
export const PROJECT_ENVELOPE_VERSION = 2;

const COLLECTIONS = ["principals", "roles", "deviceGroups", "importedEntraRoles"];

export function unwrapProjectPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new TypeError("Project file must be a JSON object.");
  }

  let project = payload;
  let format = "legacy-project";
  let release = "";

  if (payload.kind === PROJECT_ENVELOPE_KIND) {
    if (!payload.project || typeof payload.project !== "object" || Array.isArray(payload.project)) {
      throw new TypeError("Project envelope contains no project object.");
    }
    project = payload.project;
    format = "project-envelope";
    release = String(payload.producer?.release || "");
  } else if (payload.kind === "defender-rbac-app-seed" && payload.model) {
    project = payload.model;
    format = "app-seed";
    release = String(payload.sourceRelease || payload.producer?.release || "");
  }

  const issues = [];
  const presentCollections = COLLECTIONS.filter(collection => {
    if (Array.isArray(project[collection])) return true;
    issues.push({ severity: "warning", code: "missing-collection", collection });
    return false;
  });

  return {
    format,
    project,
    schemaVersion: String(project.schemaVersion || payload.sourceSchemaVersion || ""),
    release,
    presentCollections,
    issues
  };
}

export function createProjectEnvelope(project, { release, schemaVersion, exportedAt = new Date().toISOString() }) {
  if (!project || typeof project !== "object" || Array.isArray(project)) {
    throw new TypeError("Project must be an object.");
  }
  return {
    kind: PROJECT_ENVELOPE_KIND,
    envelopeVersion: PROJECT_ENVELOPE_VERSION,
    exportedAt,
    producer: {
      name: "Defender XDR Access Assurance Workbench",
      release: String(release || ""),
      schemaVersion: String(schemaVersion || project.schemaVersion || "")
    },
    project
  };
}
