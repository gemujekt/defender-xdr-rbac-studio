import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";

import { nodeImportTrust } from "../src/app/node-import-trust.mjs";
import { assessTenantCapabilityPreflight } from "../src/domain/tenant-capability-preflight.mjs";
import { TENANT_SUPPORT_MATRIX } from "../src/domain/tenant-support-matrix.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import { build } from "../scripts/build.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const temporaryRoot = mkdtempSync(join(tmpdir(), "defender-rbac-browser-node-parity-"));
const assessmentOptions = Object.freeze({
  now: Date.parse("2026-07-17T11:00:00.000Z"),
  maxAgeMs: 24 * 60 * 60 * 1000,
  maxFutureSkewMs: 5 * 60 * 1000,
  externallyTrusted: true,
  allowDeletionAuthority: true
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

const invalidProject = {
  ...structuredClone(validProject),
  principals: [{}],
  roles: [{}],
  deviceGroups: [{}],
  importedEntraRoles: [{}]
};

const duplicateKeyProject = `{
  "schemaVersion":"1.1.0",
  "meta":{"tenantName":"Contoso","tenantName":"Shadow"},
  "principals":[],
  "roles":[],
  "deviceGroups":[],
  "importedEntraRoles":[]
}`;

const graphBundle = {
  importedAt: "2026-07-17T10:15:00.000Z",
  defender: {
    roleDefinitions: {
      value: [{
        id: "role-graph-1",
        displayName: "Security Reader",
        rolePermissions: [{ allowedResourceActions: ["microsoft.security/alerts/read"] }]
      }]
    },
    roleAssignments: { value: [] }
  }
};

const snapshotFixture = JSON.parse(readFileSync(
  join(projectRoot, "fixtures/tenant-snapshots/valid/complete-empty-collections.json"),
  "utf8"
));
const validSnapshot = withRecomputedTenantSnapshotContentHash(snapshotFixture);

const corpus = Object.freeze([
  {
    name: "valid-project",
    expectedContract: "project",
    expectedValid: true,
    text: JSON.stringify(validProject)
  },
  {
    name: "schema-invalid-project",
    expectedContract: "project",
    expectedValid: false,
    text: JSON.stringify(invalidProject)
  },
  {
    name: "duplicate-json-key",
    expectedContract: "unclassified",
    expectedValid: false,
    text: duplicateKeyProject
  },
  {
    name: "raw-graph-bundle",
    expectedContract: "graph-bundle",
    expectedValid: true,
    text: JSON.stringify(graphBundle)
  },
  {
    name: "content-hash-valid-tenant-snapshot",
    expectedContract: "tenant-snapshot",
    expectedValid: true,
    text: JSON.stringify(validSnapshot)
  }
]);

function extractSharedRuntime(html) {
  const match = html.match(/<script id="sharedRuntime">([\s\S]*?)<\/script>/u);
  assert.ok(match?.[1]?.trim(), "The generated HTML must contain the shared browser runtime bundle");
  return match[1];
}

function createBrowserRuntime(source) {
  // Web Crypto returns host-realm ArrayBuffers. Supplying the related constructors
  // makes the VM behave like one browser realm for the content-hash adapter.
  const context = {
    ArrayBuffer,
    Uint8Array,
    TextDecoder,
    TextEncoder,
    crypto: webcrypto,
    console,
    structuredClone
  };
  runInNewContext(source, context, { filename: "generated-shared-runtime.js" });
  const runtime = context.DefenderRbacRuntime;
  assert.equal(typeof runtime?.importTrust?.assessImportText, "function");
  assert.equal(typeof runtime?.assessTenantCapabilityPreflight, "function");
  assert.equal(JSON.stringify(runtime?.tenantSupportMatrix), JSON.stringify(TENANT_SUPPORT_MATRIX));
  assert.equal(runtime.importTrust.apiVersion, nodeImportTrust.apiVersion);
  return runtime;
}

try {
  await build({ outputRoot: temporaryRoot });
  const generatedHtml = readFileSync(join(temporaryRoot, "index.html"), "utf8");
  const browserRuntime = createBrowserRuntime(extractSharedRuntime(generatedHtml));

  for (const testCase of corpus) {
    const nodeResult = await nodeImportTrust.assessImportText(testCase.text, assessmentOptions);
    const browserResult = await browserRuntime.importTrust.assessImportText(testCase.text, assessmentOptions);

    assert.equal(nodeResult.contract, testCase.expectedContract, `${testCase.name}: unexpected contract`);
    assert.equal(nodeResult.valid, testCase.expectedValid, `${testCase.name}: unexpected validity`);
    assert.equal(
      JSON.stringify(browserResult),
      JSON.stringify(nodeResult),
      `${testCase.name}: generated browser and Node import-trust assessments diverged`
    );
  }
  const assessedSnapshot = await nodeImportTrust.assessImportDocument(validSnapshot, assessmentOptions);
  assert.equal(
    JSON.stringify(browserRuntime.assessTenantCapabilityPreflight({ snapshot: validSnapshot, assessment: assessedSnapshot })),
    JSON.stringify(assessTenantCapabilityPreflight({ snapshot: validSnapshot, assessment: assessedSnapshot })),
    "generated browser and Node capability preflight must stay identical"
  );
  const browserUsGovPreflight = browserRuntime.assessTenantCapabilityPreflight({
    snapshot: validSnapshot,
    assessment: assessedSnapshot,
    cloud: "usgov",
    connector: "file-snapshot"
  });
  const nodeUsGovPreflight = assessTenantCapabilityPreflight({
    snapshot: validSnapshot,
    assessment: assessedSnapshot,
    cloud: "usgov",
    connector: "file-snapshot"
  });
  assert.equal(JSON.stringify(browserUsGovPreflight), JSON.stringify(nodeUsGovPreflight));
  assert.equal(browserUsGovPreflight.profile.cloud, "usgov");
  assert.equal(browserUsGovPreflight.profile.maturity, "experimental");
} finally {
  rmSync(temporaryRoot, { force: true, recursive: true });
}

console.log(`browser/node import trust parity ok · ${corpus.length} corpus cases`);
