import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  createImportTextAssessment,
  IMPORT_MAX_VALUES,
  IMPORT_TRUST_DIMENSIONS
} from "../src/application/import-text-assessment.mjs";
import { classifyImportDocument } from "../src/infrastructure/importers/import-classification.mjs";
import { createImportSchemaValidation } from "../src/infrastructure/importers/import-schema-validation-core.mjs";
import { migrateTenantSnapshotDocument } from "../src/infrastructure/importers/tenant-snapshot-migration.mjs";
import {
  computeTenantSnapshotContentHash as computeNodeContentHash,
  verifyTenantSnapshotContentHash as verifyNodeContentHash,
  withRecomputedTenantSnapshotContentHash as withNodeContentHash
} from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import {
  createTenantSnapshotContentHashWebCrypto
} from "../src/infrastructure/integrity/tenant-snapshot-content-hash-webcrypto.mjs";
import { createSignedEvidenceVerificationReceiptId } from "../src/domain/signed-evidence-bundle.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const readJson = path => JSON.parse(readFileSync(join(projectRoot, path), "utf8"));
const schemaValidation = createImportSchemaValidation({
  projectEnvelopeSchema: readJson("schemas/project-envelope.schema.json"),
  tenantSnapshotSchema: readJson("schemas/tenant-snapshot.schema.json")
});
const assessment = createImportTextAssessment({
  schemaValidation,
  migrateTenantSnapshotDocument,
  verifyTenantSnapshotContentHash: verifyNodeContentHash,
  clock: () => Date.parse("2026-07-17T11:00:00.000Z")
});

const validProject = {
  schemaVersion: "1.1.0",
  meta: {
    tenantName: "Contoso",
    updatedAt: "2026-07-17T10:00:00.000Z"
  },
  principals: [],
  roles: [],
  deviceGroups: [],
  importedEntraRoles: []
};

{
  const result = await assessment.assessImportText(`{
    "schemaVersion":"1.1.0",
    "meta":{"tenantName":"Contoso","tenantName":"Shadow"},
    "principals":[],"roles":[],"deviceGroups":[],"importedEntraRoles":[]
  }`);
  assert.equal(result.valid, false, "duplicate JSON members must fail before classification");
  assert.equal(result.contract, "unclassified");
  assert.equal(result.diagnostics[0].code, "json.duplicate-key");
  assert.equal(result.diagnostics[0].phase, "parse");
  assert.equal(result.document, null);
}

{
  const invalidEntities = {
    ...structuredClone(validProject),
    principals: [{}],
    roles: [{}],
    deviceGroups: [{}],
    importedEntraRoles: [{}]
  };
  const result = await assessment.assessImportDocument(invalidEntities, {
    maxAgeMs: 24 * 60 * 60 * 1000
  });
  assert.equal(result.contract, "project");
  assert.equal(result.valid, false);
  assert.equal(result.trust.schema.status, "fail");
  assert.equal(result.trust.semantics.status, "fail");
  assert.ok(result.diagnostics.some(diagnostic => diagnostic.phase === "schema" && diagnostic.path === "/principals/0/id"));
  assert.ok(result.diagnostics.some(diagnostic => diagnostic.phase === "semantics" && diagnostic.code === "missing-entity-id"));
}

{
  const dangling = structuredClone(validProject);
  dangling.roles.push({
    id: "role-1",
    name: "Responder",
    permissions: {},
    assignments: [{
      id: "assignment-1",
      name: "Dangling assignment",
      principalIds: ["missing-principal"],
      dataSources: []
    }]
  });
  const result = await assessment.assessImportDocument(dangling);
  assert.equal(result.trust.schema.status, "pass", "dangling references are semantic, not structural");
  assert.equal(result.trust.semantics.status, "fail");
  assert.equal(result.valid, false);
  assert.ok(result.diagnostics.some(diagnostic => diagnostic.code === "unresolved-principal-reference"));
}

{
  const receiptProject = structuredClone(validProject);
  const bundleHash = `sha256:${"a".repeat(64)}`;
  const keyId = `ed25519:${"A".repeat(43)}`;
  receiptProject.evidenceVerifications = [{
    kind: "defender-rbac-signed-evidence-verification",
    schemaVersion: "1.0.0",
    id: createSignedEvidenceVerificationReceiptId(bundleHash, keyId),
    status: "verified",
    verifiedAt: "2026-07-17T10:05:00.000Z",
    tenantId: "tenant-1",
    projectId: "project-1",
    bundleHash,
    signedAt: "2026-07-17T10:00:00.000Z",
    keyId,
    projectHash: `sha256:${"b".repeat(64)}`,
    trustHash: `sha256:${"c".repeat(64)}`,
    reviewStateHash: `sha256:${"d".repeat(64)}`,
    sourceProjectUpdatedAt: "2026-07-17T10:00:00.000Z",
    findingCount: 0,
    reviewedFindingCount: 0,
    evidenceStatus: "healthy"
  }];
  receiptProject.evidenceVerifications[0].id = "forged-receipt-id";
  const result = await assessment.assessImportDocument(receiptProject);
  assert.equal(result.trust.schema.status, "pass", "the schema validates receipt shape while derived identity remains semantic");
  assert.equal(result.trust.semantics.status, "fail");
  assert.equal(result.valid, false, "a forged Evidence receipt ID must block the strict project import boundary");
  assert.ok(result.diagnostics.some(diagnostic => diagnostic.phase === "semantics" && diagnostic.code === "evidence-verification-id-mismatch"));
}

const canonicalSnapshot = withNodeContentHash(
  readJson("fixtures/tenant-snapshots/valid/complete-empty-collections.json")
);

{
  const invalidHash = { ...canonicalSnapshot, contentHash: `sha256:${"0".repeat(64)}` };
  const result = await assessment.assessImportDocument(invalidHash, {
    maxAgeMs: 24 * 60 * 60 * 1000
  });
  assert.equal(result.contract, "tenant-snapshot");
  assert.equal(result.trust.schema.status, "pass");
  assert.equal(result.trust.semantics.status, "pass");
  assert.equal(result.trust.integrity.status, "fail");
  assert.equal(result.valid, false);
  assert.equal(result.authoritative, false);
  assert.ok(result.diagnostics.some(diagnostic => diagnostic.code === "content-hash.mismatch"));
  const trustedButCorrupt = await assessment.assessImportDocument(invalidHash, {
    externallyTrusted: true,
    allowDeletionAuthority: true
  });
  assert.equal(trustedButCorrupt.authoritative, false, "invalid integrity must veto deletion authority");
}

{
  const result = await assessment.assessImportDocument(canonicalSnapshot, {
    maxAgeMs: 24 * 60 * 60 * 1000
  });
  assert.equal(result.valid, true);
  assert.equal(result.trust.schema.status, "pass");
  assert.equal(result.trust.semantics.status, "pass");
  assert.equal(result.trust.integrity.status, "pass");
  assert.equal(result.trust.completeness.status, "pass");
  assert.equal(result.trust.freshness.status, "pass");
  assert.equal(result.trust.authority.eligible, true, "semantic eligibility must remain visible");
  assert.equal(result.authoritative, false, "an unchecked file must never become deletion-authoritative by default");
  assert.deepEqual(result.authoritativeCollections, []);
  assert.deepEqual(Object.keys(result.trust), IMPORT_TRUST_DIMENSIONS);

  const explicitlyTrusted = await assessment.assessImportDocument(canonicalSnapshot, {
    maxAgeMs: 24 * 60 * 60 * 1000,
    externallyTrusted: true,
    allowDeletionAuthority: true
  });
  assert.equal(explicitlyTrusted.authoritative, true);
  assert.deepEqual(explicitlyTrusted.authoritativeCollections, [
    "defenderRoleDefinitions",
    "defenderRoleAssignments",
    "defenderCustomAppScopes"
  ]);
}

{
  const graphBundle = {
    defender: {
      roleDefinitions: { value: [] },
      roleAssignments: { value: [] }
    }
  };
  assert.equal(classifyImportDocument(graphBundle), "graph-bundle");
  const result = await assessment.assessImportText(JSON.stringify(graphBundle));
  assert.equal(result.contract, "graph-bundle");
  assert.equal(result.valid, true, "parse-valid raw Graph must remain available for review normalization");
  assert.equal(result.authoritative, false);
  assert.equal(result.trust.schema.status, "not-applicable");
  assert.equal(result.trust.authority.status, "fail");
}

{
  const signedWithoutTrust = {
    kind: "defender-rbac-signed-tenant-snapshot",
    schemaVersion: "1.0.0",
    tenantId: canonicalSnapshot.tenant.id,
    snapshotId: canonicalSnapshot.snapshotId,
    contentHash: canonicalSnapshot.contentHash,
    signedAt: "2026-07-17T10:31:00.000Z",
    snapshot: canonicalSnapshot,
    signature: {
      algorithm: "Ed25519",
      canonicalization: "RFC8785-JCS",
      keyId: "ed25519:untrusted",
      value: "untrusted"
    }
  };
  const result = await assessment.assessImportDocument(signedWithoutTrust);
  assert.equal(result.contract, "signed-snapshot");
  assert.equal(result.valid, false, "signed input must fail closed without an external trust verifier");
  assert.equal(result.trust.integrity.authenticity, "fail");
  assert.equal(result.authoritative, false);
  assert.ok(result.diagnostics.some(diagnostic => diagnostic.code === "signed-snapshot.external-trust-required"));
}

{
  assert.equal(classifyImportDocument({ kind: "defender-rbac-app-seed", model: validProject }), "app-seed");
  assert.equal(classifyImportDocument({ kind: "defender-rbac-project", project: validProject }), "project");
  assert.equal(classifyImportDocument(canonicalSnapshot), "tenant-snapshot");
}

{
  const webCryptoHash = createTenantSnapshotContentHashWebCrypto();
  assert.equal(
    await webCryptoHash.computeTenantSnapshotContentHash(canonicalSnapshot),
    computeNodeContentHash(canonicalSnapshot),
    "Node and browser adapters must hash the same canonical bytes"
  );
  assert.equal((await webCryptoHash.verifyTenantSnapshotContentHash(canonicalSnapshot)).valid, true);
  assert.equal((await webCryptoHash.verifyTenantSnapshotContentHash({
    ...canonicalSnapshot,
    contentHash: `sha256:${"f".repeat(64)}`
  })).valid, false);
}

{
  const tooMany = await assessment.assessImportText(`{"data":[${"0,".repeat(IMPORT_MAX_VALUES)}0]}`);
  assert.equal(tooMany.valid, false);
  assert.deepEqual(tooMany.diagnostics.map(item => [item.phase, item.code]), [["parse", "json.value-limit"]]);
  assert.equal(tooMany.document, null, "the value limit must apply before the document is built");
}

{
  const manyErrors = 200_000;
  const failing = createImportTextAssessment({
    schemaValidation: {
      validateProject: () => ({ valid: true, errors: [] }),
      validateProjectDocument: () => ({ valid: true, errors: [] }),
      validateTenantSnapshot: () => ({ valid: false, errors: Array.from({ length: manyErrors }, (_, index) => ({ code: "schema.type", path: `/data/principals/${index}`, message: "must be object" })) })
    }
  });
  const result = await failing.assessImportDocument(canonicalSnapshot);
  assert.equal(result.diagnostics.filter(item => item.code === "schema.type").length, manyErrors, "one error per record must not exceed the call stack");
}

// The time at which a file was saved says nothing about the age of the tenant data.
{
  const now = Date.parse("2026-12-28T10:31:00.000Z"), options = { maxAgeMs: 24 * 60 * 60 * 1000, now };
  const envelope = (project, extra = {}) => ({ kind: "defender-rbac-project", envelopeVersion: 2, exportedAt: new Date(now).toISOString(), producer: { name: "Studio", release: "0.5.0", schemaVersion: "1.1.0" }, ...extra, project: { ...structuredClone(validProject), ...project } });
  const sync = {
    mode: "file", status: "stale", lastUpdatedAt: "2026-07-20T09:30:00.000Z", sourceName: "tenant.json",
    trust: { integrity: { status: "pass" }, completeness: { status: "pass", complete: true, declaredStatus: "complete" }, freshness: { status: "fail", timestamp: "2026-07-20T09:31:00.000Z" } }
  };
  const old = await assessment.assessImportDocument(envelope({ sync }), options);
  assert.equal(old.valid, true);
  assert.equal(old.trust.freshness.status, "fail");
  assert.equal(old.trust.freshness.timestamp, "2026-07-20T09:30:00.000Z");
  assert.deepEqual(old.trust.completeness, sync.trust.completeness, "the source states whether the data are complete");

  const partial = await assessment.assessImportDocument(envelope({ sync: { ...sync, trust: { ...sync.trust, completeness: { status: "fail", complete: false, declaredStatus: "partial" } } } }), options);
  assert.equal(partial.trust.completeness.status, "fail");

  for (const document of [envelope({}), envelope({ sync: { mode: "local", status: "complete", lastUpdatedAt: new Date(now).toISOString() } }), structuredClone(validProject)]) {
    const local = await assessment.assessImportDocument(document, options);
    assert.equal(local.trust.freshness.status, "unverified", "a local model has no capture time");
    assert.equal(local.trust.freshness.timestamp, null);
    assert.equal(local.trust.completeness.status, "pass");
  }

  const csv = await assessment.assessImportDocument(envelope({}, { sourceFormat: "text/csv" }), options);
  assert.equal(csv.trust.freshness.status, "unverified");
  assert.equal(csv.trust.freshness.timestamp, null);
  assert.equal(csv.trust.completeness.status, "unverified", "a CSV does not say whether it is complete");
  const again = await assessment.assessImportDocument(envelope({ sync: { mode: "local", status: "partial", lastUpdatedAt: new Date(now).toISOString(), trust: csv.trust } }), options);
  assert.deepEqual([again.trust.freshness.status, again.trust.completeness.status], ["unverified", "unverified"], "unknown stays unknown when the project is passed on");
  assert.equal(Object.hasOwn(again.trust.completeness, "requiredCollections"), false);

  // Projects saved by 0.5.0 after a CSV or project import carry the import time.
  const legacy = await assessment.assessImportDocument(envelope({ sync: { mode: "local", status: "partial", lastUpdatedAt: new Date(now).toISOString(), trust: { integrity: { status: "not-applicable" }, completeness: { status: "pass", complete: true, requiredCollections: ["roles"], presentCollections: ["roles"] }, freshness: { status: "pass", timestamp: new Date(now).toISOString() } } } }), options);
  assert.deepEqual([legacy.trust.freshness.status, legacy.trust.completeness.status], ["unverified", "unverified"]);

  const bundle = await assessment.assessImportDocument({ kind: "defender-rbac-graph-bundle", schemaVersion: "1.1.0", importedAt: new Date(now).toISOString(), defender: { roleDefinitions: { value: [] } } }, options);
  assert.equal(bundle.trust.freshness.timestamp, null, "the import time of a Graph bundle is no capture time");
}

console.log("import text assessment tests ok");
