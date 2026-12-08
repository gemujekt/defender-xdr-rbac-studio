import assert from "node:assert/strict";
import {
  createProjectEnvelope,
  PROJECT_ENVELOPE_KIND,
  PROJECT_ENVELOPE_VERSION,
  unwrapProjectPayload
} from "../src/infrastructure/importers/project-envelope.mjs";

const project = {
  schemaVersion: "1.1.0",
  meta: { tenantName: "Test" },
  principals: [],
  roles: [],
  deviceGroups: [],
  importedEntraRoles: []
};

const envelope = createProjectEnvelope(project, {
  release: "0.2.0",
  schemaVersion: "1.1.0",
  exportedAt: "2026-07-17T10:00:00.000Z"
});
assert.equal(envelope.kind, PROJECT_ENVELOPE_KIND);
assert.equal(envelope.envelopeVersion, PROJECT_ENVELOPE_VERSION);
assert.equal(envelope.producer.release, "0.2.0");
assert.equal(unwrapProjectPayload(envelope).format, "project-envelope");
assert.equal(unwrapProjectPayload(project).format, "legacy-project");

const partial = unwrapProjectPayload({ schemaVersion: "1.0.0", meta: {}, roles: [] });
assert.deepEqual(partial.presentCollections, ["roles"]);
assert.equal(partial.issues.length, 3);
assert.throws(() => unwrapProjectPayload([]), /JSON object/);

console.log("project envelope tests ok");
