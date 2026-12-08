import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const cliPath = join(projectRoot, "scripts", "validate-import.mjs");
const temporaryDirectory = mkdtempSync(join(tmpdir(), "defender-rbac-import-cli-"));

const baseProject = {
  schemaVersion: "1.1.0",
  meta: { tenantName: "CLI classification" },
  principals: [],
  roles: [],
  deviceGroups: [],
  importedEntraRoles: []
};

const writeDocument = (name, document) => {
  const path = join(temporaryDirectory, name);
  writeFileSync(path, JSON.stringify(document));
  return path;
};

try {
  const explicitProject = writeDocument("explicit-project.json", {
    kind: "defender-rbac-project",
    envelopeVersion: 2,
    exportedAt: "2026-07-17T09:00:00.000Z",
    producer: { name: "Test", release: "1.0.0", schemaVersion: "1.1.0" },
    project: baseProject,
    snapshotId: "project-with-snapshot-markers",
    tenant: {},
    sources: [],
    data: {}
  });
  const rawProjectWithLegacySnapshotShape = writeDocument("raw-project.json", {
    ...baseProject,
    snapshotId: "raw-project-with-legacy-snapshot-shape",
    tenant: {},
    sources: [],
    data: {}
  });
  const appSeed = writeDocument("app-seed.json", {
    kind: "defender-rbac-app-seed",
    envelopeVersion: 1,
    model: baseProject,
    snapshotId: "seed-with-snapshot-markers",
    tenant: {},
    sources: [],
    data: {}
  });
  const explicitSnapshot = writeDocument("explicit-snapshot.json", {
    kind: "defender-rbac-tenant-snapshot",
    project: baseProject,
    snapshotId: "snapshot-discriminator-wins",
    privateSentinel: "must-not-be-serialized"
  });
  const structuralSnapshot = writeDocument("structural-snapshot.json", {
    snapshotId: "snapshot-without-discriminator",
    tenant: {},
    sources: [],
    data: {}
  });
  const legacySnapshot = join(projectRoot, "fixtures", "tenant-snapshots", "legacy", "legacy-1.1-template.json");
  const duplicateKeyJson = join(temporaryDirectory, "duplicate-key.json");
  writeFileSync(duplicateKeyJson, "{\"kind\":\"defender-rbac-tenant-snapshot\",\"\\u006bind\":\"defender-rbac-project\"}");

  // Guard the test setup: this fixture is intentionally recognizable by the
  // legacy migrator but also carries none of the raw-project markers above.
  assert.equal(JSON.parse(readFileSync(legacySnapshot, "utf8")).schemaVersion, "1.1.0");

  const execution = spawnSync(process.execPath, [
    cliPath,
    explicitProject,
    rawProjectWithLegacySnapshotShape,
    appSeed,
    explicitSnapshot,
    structuralSnapshot,
    legacySnapshot,
    duplicateKeyJson,
    "--json"
  ], {
    cwd: projectRoot,
    encoding: "utf8"
  });

  assert.equal(execution.status, 1, execution.stderr || execution.stdout);
  assert.equal(execution.stderr, "");
  assert.doesNotMatch(execution.stdout, /must-not-be-serialized/, "--json must not leak the validated document payload");

  const results = JSON.parse(execution.stdout);
  assert.equal(results.length, 7);
  assert.equal(results[0].contract, "project-envelope", "the explicit project discriminator must win over snapshot-like fields");
  assert.equal(results[0].valid, true);
  assert.equal(results[1].contract, "project", "clear raw-project markers must win over the legacy snapshot shape");
  assert.equal(results[1].valid, true);
  assert.equal(results[2].contract, "project", "app seeds belong to the project import family");
  assert.equal(results[2].valid, true, "the project model inside a valid app seed must be validated");
  assert.equal(results[3].schema.contract, "tenant-snapshot", "the explicit snapshot discriminator must win over a project property");
  assert.equal(results[4].schema.contract, "tenant-snapshot", "a discriminator-less malformed snapshot must still receive snapshot diagnostics");
  assert.equal(results[5].schema.contract, "tenant-snapshot", "legacy snapshots must route through snapshot migration");
  assert.equal(results[5].migrated, true);
  assert.equal(results[5].authoritative, false);
  assert.equal(results[6].valid, false);
  assert.equal(results[6].diagnostics[0].code, "json.duplicate-key", "escape-equivalent duplicate keys must fail before import classification");
  results.forEach(result => assert.equal(Object.hasOwn(result, "document"), false, "CLI summaries must omit validated documents"));

  console.log("validate import CLI tests ok");
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}
