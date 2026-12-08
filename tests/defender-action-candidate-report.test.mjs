import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import {
  createDefenderActionCandidateReport,
  verifyDefenderActionCandidateReportIntegrity
} from "../src/domain/defender-action-candidate-report.mjs";
import { DEFENDER_ACTION_DEFINITION_PACK } from "../src/domain/defender-action-definition-pack.mjs";
import { assessTenantCapabilityPreflight } from "../src/domain/tenant-capability-preflight.mjs";
import { createTenantSupportBundle } from "../src/domain/tenant-support-bundle.mjs";
import { canonicalizeJson } from "../src/infrastructure/integrity/canonical-json.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import {
  extractWordDefinitionCandidateSource,
  WORD_DEFINITION_SOURCE_LIMITS,
  WordDefinitionSourceError
} from "../scripts/word-definition-candidate-source.mjs";

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const reportSchema = JSON.parse(readFileSync(join(repoRoot, "schemas/defender-action-candidate-report.schema.json"), "utf8"));
const fixture = JSON.parse(readFileSync(join(repoRoot, "fixtures/tenant-snapshots/valid/complete-canonical.json"), "utf8"));
const sha256 = value => createHash("sha256").update(value, "utf8").digest("hex");
const digest = value => `sha256:${sha256(canonicalizeJson(value, { maxDepth: 64, maxNodes: 250_000 }))}`;

const zipCrcTable = (() => {
  const table = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1) value = (value & 1) ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
    table[index] = value >>> 0;
  }
  return table;
})();

function zipCrc32(bytes) {
  let value = 0xffffffff;
  for (const byte of bytes) value = zipCrcTable[(value ^ byte) & 0xff] ^ (value >>> 8);
  return (value ^ 0xffffffff) >>> 0;
}

function createStoredZip(entries) {
  const localParts = [];
  const centralParts = [];
  let localOffset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, "utf8");
    const bytes = Buffer.isBuffer(entry.bytes) ? entry.bytes : Buffer.from(entry.bytes, "utf8");
    const method = entry.method === 8 ? 8 : 0;
    const compressed = method === 8 ? deflateRawSync(bytes) : bytes;
    const checksum = zipCrc32(bytes);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(bytes.length, 22);
    local.writeUInt16LE(name.length, 26);
    localParts.push(local, name, compressed);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x0314, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(bytes.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    central.writeUInt32LE(localOffset, 42);
    centralParts.push(central, name);
    localOffset += local.length + name.length + compressed.length;
  }
  const localBytes = Buffer.concat(localParts);
  const centralBytes = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBytes.length, 12);
  eocd.writeUInt32LE(localBytes.length, 16);
  return Buffer.concat([localBytes, centralBytes, eocd]);
}

const wordMainContentType = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
const macroWordMainContentType = "application/vnd.ms-word.document.macroEnabled.main+xml";

function createDocx(documentXml, {
  contentType = wordMainContentType,
  contentTypesXml = null,
  relationshipXml = "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"/>",
  method = 0,
  extraEntries = []
} = {}) {
  return createStoredZip([
    {
      name: "[Content_Types].xml",
      bytes: contentTypesXml || `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="${contentType}"/></Types>`,
      method
    },
    { name: "_rels/.rels", bytes: relationshipXml, method },
    { name: "word/document.xml", bytes: documentXml, method },
    ...extraEntries.map(entry => ({ ...entry, method: entry.method ?? method }))
  ]);
}

function withSupportBundleIntegrity(value) {
  const document = structuredClone(value);
  delete document.bundleId;
  delete document.integrity;
  const integrityDigest = digest(document);
  return {
    ...document,
    bundleId: `support:${integrityDigest.slice("sha256:".length, "sha256:".length + 24)}`,
    integrity: {
      algorithm: "SHA-256",
      canonicalization: "RFC8785",
      digest: integrityDigest
    }
  };
}

function withCandidateReportIntegrity(value) {
  const document = structuredClone(value);
  delete document.reportId;
  delete document.integrity;
  const integrityDigest = digest(document);
  return {
    ...document,
    reportId: `candidate-report:${integrityDigest.slice("sha256:".length, "sha256:".length + 24)}`,
    integrity: {
      algorithm: "SHA-256",
      canonicalization: "RFC8785",
      profile: "defender-action-candidate-report-base-v2",
      digest: integrityDigest
    }
  };
}

const snapshotSource = structuredClone(fixture);
snapshotSource.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.push(
  "microsoft.xdr/lab/candidate-shared/read"
);
const snapshot = withRecomputedTenantSnapshotContentHash(snapshotSource);
const assessment = await assessImportDocument(snapshot, {
  maxAgeMs: 365 * 24 * 60 * 60 * 1000,
  externallyTrusted: false,
  allowDeletionAuthority: false
});
assert.equal(assessment.valid, true);
const preflight = assessTenantCapabilityPreflight({
  snapshot,
  assessment,
  cloud: "global",
  connector: "file-snapshot"
});
const supportTemplate = await createTenantSupportBundle({
  snapshot,
  assessment,
  preflight,
  applicationRelease: "0.3.0",
  sha256
});
const unassessedActionPrivacy = {
  classification: "untrusted-self-attested-action-metadata",
  directTenantIdentifiersIncluded: "not-assessed",
  entityValuesIncluded: true,
  requestIdsIncluded: false,
  rawErrorsIncluded: false,
  rawActionTextIncluded: true
};

const sharedAction = "microsoft.xdr/lab/candidate-shared/read";
const firstOnlyAction = "microsoft.xdr/lab/candidate-first/read";
const secondOnlyAction = "microsoft.xdr/lab/candidate-second/manage";
const alreadyDefinedAction = DEFENDER_ACTION_DEFINITION_PACK.actions[0].action;

const firstBundle = withSupportBundleIntegrity({
  ...structuredClone(supportTemplate),
  privacy: structuredClone(unassessedActionPrivacy),
  unknownActions: {
    count: 3,
    exposed: [alreadyDefinedAction, firstOnlyAction, sharedAction].sort(),
    redactedCount: 0
  }
});
const secondBundle = withSupportBundleIntegrity({
  ...structuredClone(supportTemplate),
  privacy: structuredClone(unassessedActionPrivacy),
  createdAt: "2026-07-18T10:00:00.000Z",
  profile: {
    ...supportTemplate.profile,
    cloud: "usgov",
    connector: "connected-node",
    maturity: "experimental",
    definitionPackVersion: "2.0.0"
  },
  snapshot: {
    ...supportTemplate.snapshot,
    capturedAt: "2026-07-18T10:00:00.000Z",
    publishedAt: "2026-07-18T10:00:05.000Z"
  },
  unknownActions: {
    count: 3,
    exposed: [secondOnlyAction, sharedAction].sort(),
    redactedCount: 1
  }
});

const packBefore = structuredClone(DEFENDER_ACTION_DEFINITION_PACK);
const report = await createDefenderActionCandidateReport({ bundles: [firstBundle, secondBundle], sha256 });
const reordered = await createDefenderActionCandidateReport({ bundles: [secondBundle, firstBundle], sha256 });
assert.deepEqual(reordered, report, "input order must not affect the deterministic candidate report");
assert.deepEqual(DEFENDER_ACTION_DEFINITION_PACK, packBefore, "candidate review must never mutate the embedded definition pack");

const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv, { mode: "full" });
assert.equal(ajv.validate(reportSchema, report), true, JSON.stringify(ajv.errors, null, 2));
assert.deepEqual(await verifyDefenderActionCandidateReportIntegrity(report, { sha256 }), { valid: true, diagnostics: [] });

assert.equal(report.inputs.providedBundleCount, 2);
assert.equal(report.inputs.validatedBundleCount, 2);
assert.equal(report.inputs.uniqueBundleCount, 2);
assert.equal(report.inputs.duplicateBundleCount, 0);
assert.deepEqual(report.summary, {
  unknownActionObservations: 6,
  exposedActionObservations: 5,
  redactedActionObservations: 1,
  knownActionObservationsExcluded: 1,
  candidateActionObservations: 4,
  candidateCount: 3,
  authenticatedBundleCount: 0,
  selfAttestedBundleCount: 2,
  selfAttestedDocumentCount: 0,
  wordRawObservationCount: 0,
  wordCandidateObservationCount: 0,
  wordKnownObservationCount: 0,
  wordRejectedObservationCount: 0
});
assert.deepEqual(report.sourceDocuments, []);
assert.deepEqual(report.candidates.map(candidate => candidate.action), [
  sharedAction,
  firstOnlyAction,
  secondOnlyAction
]);
assert.equal(report.candidates[0].evidenceBundleCount, 2);
assert.equal(report.candidates[0].authenticatedEvidenceBundleCount, 0);
assert.equal(report.candidates[0].selfAttestedEvidenceBundleCount, 2);
assert.equal(report.candidates[0].evidenceDocumentCount, 0);
assert.deepEqual(report.candidates[0].sourceDocumentIds, []);
assert.deepEqual(report.candidates[0].rawActions, [sharedAction]);
assert.ok(report.sourceBundles.every(bundle => bundle.supportMatrixVersion === preflight.profile.supportMatrixVersion));
assert.ok(report.sourceBundles.every(bundle => bundle.authenticity.classification === "self-attested"));
assert.ok(report.sourceBundles.every(bundle => bundle.authenticity.verified === false));
assert.equal(report.candidates.some(candidate => candidate.action === alreadyDefinedAction), false);
assert.ok(report.candidates.every(candidate => candidate.reviewState === "manual-review-required"));
assert.ok(report.candidates.every(candidate => !Object.hasOwn(candidate, "grants")));
assert.equal(report.workflow.grantsInferred, false);
assert.equal(report.workflow.inputAuthenticity, "self-attested-not-verified");
assert.equal(report.workflow.evidenceCountsAreTrustScores, false);
assert.equal(report.workflow.definitionPackMutationPerformed, false);
assert.equal(report.workflow.tenantConnectionUsed, false);
assert.equal(report.workflow.networkRequestsPerformed, false);
assert.equal(report.workflow.source, "unassessed-action-support-bundles");
assert.equal(report.privacy.classification, "untrusted-self-attested-action-metadata");
assert.equal(report.privacy.directTenantIdentifiersIncluded, "not-assessed");
assert.equal(report.privacy.entityValuesIncluded, true);
assert.equal(report.privacy.rawActionTextIncluded, true);

const serialized = JSON.stringify(report);
for (const forbidden of [
  snapshot.tenant.id,
  snapshot.tenant.displayName,
  ...snapshot.tenant.verifiedDomains,
  ...snapshot.sources.flatMap(source => source.requestIds),
  repoRoot
]) {
  assert.equal(serialized.includes(forbidden), false, `candidate report leaked ${forbidden}`);
}

const duplicateReport = await createDefenderActionCandidateReport({
  bundles: [firstBundle, firstBundle],
  sha256
});
assert.equal(duplicateReport.inputs.validatedBundleCount, 2);
assert.equal(duplicateReport.inputs.uniqueBundleCount, 1);
assert.equal(duplicateReport.inputs.duplicateBundleCount, 1);
assert.equal(duplicateReport.candidates.find(candidate => candidate.action === sharedAction).evidenceBundleCount, 1);

const tamperedBundle = structuredClone(firstBundle);
tamperedBundle.profile.maturity = "limited";
await assert.rejects(
  () => createDefenderActionCandidateReport({ bundles: [tamperedBundle], sha256 }),
  error => error.code === "candidate-support-bundle.integrity-invalid"
);

const schemaInvalidBundle = structuredClone(firstBundle);
schemaInvalidBundle.tenant = { id: snapshot.tenant.id };
await assert.rejects(
  () => createDefenderActionCandidateReport({ bundles: [schemaInvalidBundle], sha256 }),
  error => error.code === "candidate-support-bundle.schema-invalid"
);

const unsafeActionBundle = withSupportBundleIntegrity({
  ...structuredClone(firstBundle),
  unknownActions: {
    count: 1,
    exposed: ["microsoft.xdr/lab/00000000-0000-4000-8000-000000000001/read"],
    redactedCount: 0
  }
});
await assert.rejects(
  () => createDefenderActionCandidateReport({ bundles: [unsafeActionBundle], sha256 }),
  error => error.code === "candidate-support-bundle.action-invalid"
);

const unrecognizedProfileBundle = withSupportBundleIntegrity({
  ...structuredClone(firstBundle),
  profile: { ...firstBundle.profile, cloud: "contoso", connector: "tenant-export" }
});
const profileSafeReport = await createDefenderActionCandidateReport({ bundles: [unrecognizedProfileBundle], sha256 });
assert.equal(profileSafeReport.sourceBundles[0].cloud, "other");
assert.equal(profileSafeReport.sourceBundles[0].connector, "other");
assert.equal(JSON.stringify(profileSafeReport).includes("contoso"), false);
assert.equal(JSON.stringify(profileSafeReport).includes("tenant-export"), false);

const tamperedReport = structuredClone(report);
tamperedReport.candidates[0].action = "microsoft.xdr/lab/other/read";
const tamperedVerification = await verifyDefenderActionCandidateReportIntegrity(tamperedReport, { sha256 });
assert.equal(tamperedVerification.valid, false);
assert.ok(tamperedVerification.diagnostics.some(item => item.code === "candidate-report.integrity-invalid"));

const selfHashedKnownAction = structuredClone(report);
selfHashedKnownAction.candidates[1].action = alreadyDefinedAction;
const semanticVerification = await verifyDefenderActionCandidateReportIntegrity(
  withCandidateReportIntegrity(selfHashedKnownAction),
  { sha256 }
);
assert.equal(semanticVerification.valid, false);
assert.ok(semanticVerification.diagnostics.some(item => item.code === "candidate-report.known-action-included"));

const wordCandidateAction = "microsoft.xdr/lab/word-candidate/read";
const tableCandidateAction = "microsoft.xdr/lab/table-candidate/manage";
const wordDocumentXml = `<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>
  <w:p><w:r><w:t>Microsoft.XDR/lab/word-</w:t></w:r><w:r><w:t>candidate/read</w:t></w:r></w:p>
  <w:p><w:r><w:t>${alreadyDefinedAction}</w:t></w:r></w:p>
  <w:tbl><w:tr><w:tc><w:p><w:r><w:t>${tableCandidateAction}</w:t></w:r></w:p></w:tc></w:tr></w:tbl>
  <w:p><w:r><w:t>microsoft.xdr/lab/trailing/read.</w:t></w:r></w:p>
  <w:p><w:r><w:t>microsoft.xdr/lab/00000000-0000-4000-8000-000000000001/read</w:t></w:r></w:p>
</w:body></w:document>`;
const externalRelationshipTarget = "https://tenant.example.invalid/private-definition";
const wordBytes = createDocx(wordDocumentXml, {
  relationshipXml: `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="test" Target="${externalRelationshipTarget}" TargetMode="External"/></Relationships>`,
  extraEntries: [
    { name: "word/vbaProject.bin", bytes: "not-executed" },
    { name: "word/embeddings/object1.bin", bytes: "not-executed" }
  ]
});
const wordSource = extractWordDefinitionCandidateSource({
  bytes: wordBytes,
  knownActions: DEFENDER_ACTION_DEFINITION_PACK.actions.map(entry => entry.action)
});
const deflatedWordSource = extractWordDefinitionCandidateSource({
  bytes: createDocx(wordDocumentXml, { method: 8 }),
  knownActions: DEFENDER_ACTION_DEFINITION_PACK.actions.map(entry => entry.action)
});
assert.deepEqual(
  deflatedWordSource.observations,
  wordSource.observations,
  "classic ZIP method 8 must extract the same Word observations as stored entries"
);
assert.equal(wordSource.authenticity.classification, "self-attested");
assert.equal(wordSource.authenticity.verified, false);
assert.equal(wordSource.extraction.actionObservationCount, 5);
assert.ok(Object.values(wordSource.safety).every(value => value === false));
assert.ok(wordSource.diagnostics.some(item => item.code === "word.macro-parts-ignored"));
assert.ok(wordSource.diagnostics.some(item => item.code === "word.embedded-parts-ignored"));
assert.ok(wordSource.diagnostics.some(item => item.code === "word.external-relationships-ignored"));
assert.equal(JSON.stringify(wordSource).includes(externalRelationshipTarget), false, "external relationship targets must not enter review evidence");

const splitRunObservation = wordSource.observations.find(item => item.normalizedAction === wordCandidateAction);
assert.equal(splitRunObservation.rawAction, "Microsoft.XDR/lab/word-candidate/read");
assert.equal(splitRunObservation.classification, "candidate");
assert.ok(splitRunObservation.diagnosticCodes.includes("word.action-case-normalized-for-index"));
const tableObservation = wordSource.observations.find(item => item.normalizedAction === tableCandidateAction);
assert.equal(tableObservation.location.kind, "table-cell");
assert.equal(tableObservation.location.tableIndex, 0);
assert.equal(wordSource.observations.find(item => item.normalizedAction === alreadyDefinedAction).classification, "known");
assert.ok(wordSource.observations.some(item =>
  item.rawAction.endsWith("read.")
  && item.classification === "rejected"
  && item.normalizedAction === null
  && item.diagnosticCodes.includes("word.action-terminal-punctuation-review-required")));
assert.ok(wordSource.observations.some(item =>
  item.rawAction.includes("00000000-0000-4000-8000-000000000001")
  && item.classification === "rejected"
  && item.diagnosticCodes.includes("word.action-privacy-review-required")));

const wordReport = await createDefenderActionCandidateReport({ wordSources: [wordSource], sha256 });
const duplicateWordReport = await createDefenderActionCandidateReport({ wordSources: [wordSource, wordSource], sha256 });
assert.equal(ajv.validate(reportSchema, wordReport), true, JSON.stringify(ajv.errors, null, 2));
assert.deepEqual(await verifyDefenderActionCandidateReportIntegrity(wordReport, { sha256 }), { valid: true, diagnostics: [] });
assert.deepEqual(wordReport.observationWindow, { first: null, last: null });
assert.deepEqual(wordReport.sourceBundles, []);
assert.equal(wordReport.inputs.providedBundleCount, 0);
assert.equal(wordReport.inputs.uniqueDocumentCount, 1);
assert.equal(duplicateWordReport.inputs.providedDocumentCount, 2);
assert.equal(duplicateWordReport.inputs.uniqueDocumentCount, 1);
assert.equal(duplicateWordReport.inputs.duplicateDocumentCount, 1);
assert.deepEqual(wordReport.summary, {
  unknownActionObservations: 0,
  exposedActionObservations: 0,
  redactedActionObservations: 0,
  knownActionObservationsExcluded: 0,
  candidateActionObservations: 0,
  candidateCount: 2,
  authenticatedBundleCount: 0,
  selfAttestedBundleCount: 0,
  selfAttestedDocumentCount: 1,
  wordRawObservationCount: 5,
  wordCandidateObservationCount: 2,
  wordKnownObservationCount: 1,
  wordRejectedObservationCount: 2
});
assert.equal(wordReport.workflow.source, "microsoft-word-documents");
assert.equal(wordReport.privacy.classification, "untrusted-self-attested-action-metadata");
assert.equal(wordReport.privacy.directTenantIdentifiersIncluded, "not-assessed");
assert.equal(wordReport.privacy.entityValuesIncluded, true);
assert.equal(wordReport.privacy.rawActionTextIncluded, true);
assert.equal(wordReport.candidates.some(item => item.action === alreadyDefinedAction), false);
assert.equal(wordReport.candidates.length, 2);
const splitRunCandidate = wordReport.candidates.find(item => item.action === wordCandidateAction);
assert.equal(splitRunCandidate.evidenceBundleCount, 0);
assert.equal(splitRunCandidate.evidenceDocumentCount, 1);
assert.deepEqual(splitRunCandidate.sourceDocumentIds, [wordSource.documentId]);
assert.deepEqual(splitRunCandidate.rawActions, ["Microsoft.XDR/lab/word-candidate/read"]);
assert.ok(wordReport.sourceDocuments[0].observations.some(item => item.classification === "rejected"), "rejected raw observations must remain reviewable");

const mixedReport = await createDefenderActionCandidateReport({ bundles: [firstBundle], wordSources: [wordSource], sha256 });
assert.equal(mixedReport.workflow.source, "unassessed-action-support-bundles-and-microsoft-word-documents");
assert.equal(mixedReport.privacy.classification, "untrusted-self-attested-action-metadata");
assert.equal(mixedReport.privacy.directTenantIdentifiersIncluded, "not-assessed");
assert.equal(mixedReport.privacy.rawActionTextIncluded, true);
assert.equal(mixedReport.inputs.uniqueBundleCount, 1);
assert.equal(mixedReport.inputs.uniqueDocumentCount, 1);
assert.deepEqual(await verifyDefenderActionCandidateReportIntegrity(mixedReport, { sha256 }), { valid: true, diagnostics: [] });
assert.deepEqual(DEFENDER_ACTION_DEFINITION_PACK, packBefore, "Word review must never mutate the embedded definition pack");

const selfHashedRawEvidenceMismatch = structuredClone(wordReport);
const rawEvidenceCandidate = selfHashedRawEvidenceMismatch.candidates.find(item => item.action === wordCandidateAction);
rawEvidenceCandidate.rawActions = [rawEvidenceCandidate.action];
const rawEvidenceVerification = await verifyDefenderActionCandidateReportIntegrity(
  withCandidateReportIntegrity(selfHashedRawEvidenceMismatch),
  { sha256 }
);
assert.equal(rawEvidenceVerification.valid, false);
assert.ok(rawEvidenceVerification.diagnostics.some(item => item.code === "candidate-report.raw-action-evidence-invalid"));

const assertWordFailure = (callback, code) => assert.throws(
  callback,
  error => error instanceof WordDefinitionSourceError && error.code === code,
  `expected ${code}`
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: createStoredZip([{ name: "../word/document.xml", bytes: "x" }]) }),
  "word.zip-entry-path-unsafe"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createStoredZip([
      { name: "[Content_Types].xml", bytes: "first" },
      { name: "[Content_Types].xml", bytes: "second" }
    ])
  }),
  "word.zip-entry-duplicate"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: wordBytes, limits: { maxEntries: 2 } }),
  "word.zip-entry-limit"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: wordBytes, limits: { maxTotalUncompressedBytes: 128 } }),
  "word.zip-total-size-limit"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createDocx(`<!DOCTYPE w:document [<!ENTITY x "unsafe">]><w:document xmlns:w="urn:test"><w:body><w:p><w:r><w:t>&x;</w:t></w:r></w:p></w:body></w:document>`)
  }),
  "word.xml-dtd-forbidden"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: createDocx(wordDocumentXml, { contentType: macroWordMainContentType }) }),
  "word.docx-content-type-invalid"
);
const contentTypesNamespace = "http://schemas.openxmlformats.org/package/2006/content-types";
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createDocx(wordDocumentXml, {
      contentTypesXml: `<Types xmlns="${contentTypesNamespace}"><!-- ${wordMainContentType} --><Override PartName="/word/document.xml" ContentType="${macroWordMainContentType}"/></Types>`
    })
  }),
  "word.docx-content-type-invalid"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createDocx(wordDocumentXml, {
      contentTypesXml: `<Types xmlns="${contentTypesNamespace}"><Override PartName="/word/document.xml" ContentType="${macroWordMainContentType}"/><Override PartName="/word/document.xml" ContentType="${wordMainContentType}"/></Types>`
    })
  }),
  "word.docx-content-type-invalid"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createDocx(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>${wordCandidateAction}</w:t></w:r></w:body></w:document>`)
  }),
  "word.xml-unbalanced"
);
const localHeaderMismatch = Buffer.from(wordBytes);
localHeaderMismatch.writeUInt32LE((localHeaderMismatch.readUInt32LE(14) ^ 0x01) >>> 0, 14);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: localHeaderMismatch }),
  "word.zip-local-header-invalid"
);
const dataDescriptorArchive = Buffer.from(wordBytes);
const dataDescriptorCentralOffset = dataDescriptorArchive.readUInt32LE(dataDescriptorArchive.length - 22 + 16);
dataDescriptorArchive.writeUInt16LE(dataDescriptorArchive.readUInt16LE(6) | 0x0008, 6);
dataDescriptorArchive.writeUInt16LE(dataDescriptorArchive.readUInt16LE(dataDescriptorCentralOffset + 8) | 0x0008, dataDescriptorCentralOffset + 8);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: dataDescriptorArchive }),
  "word.zip-data-descriptor-unsupported"
);
const crcCorruptedWordBytes = Buffer.from(wordBytes);
const corruptOffset = crcCorruptedWordBytes.indexOf(Buffer.from("Microsoft.XDR", "utf8"));
assert.ok(corruptOffset >= 0);
crcCorruptedWordBytes[corruptOffset] ^= 0x01;
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: crcCorruptedWordBytes }),
  "word.zip-entry-integrity-invalid"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({ bytes: wordBytes, limits: { undocumentedLimit: 1 } }),
  "word.limit-unknown"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: wordBytes,
    limits: { maxArchiveBytes: WORD_DEFINITION_SOURCE_LIMITS.maxArchiveBytes + 1 }
  }),
  "word.limit-relaxation-forbidden"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createDocx(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>${wordCandidateAction} & raw</w:t></w:r></w:p></w:body></w:document>`)
  }),
  "word.xml-entity-invalid"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createDocx(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t xml:space="preserve & raw">${wordCandidateAction}</w:t></w:r></w:p></w:body></w:document>`)
  }),
  "word.xml-entity-invalid"
);
assertWordFailure(
  () => extractWordDefinitionCandidateSource({
    bytes: createDocx(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>${wordCandidateAction} &AMP; invalid</w:t></w:r></w:p></w:body></w:document>`)
  }),
  "word.xml-entity-unsupported"
);

const workDirectory = mkdtempSync(join(tmpdir(), "definition-candidates-"));
const firstPath = join(workDirectory, "first.support.json");
const secondPath = join(workDirectory, "second.support.json");
const outputPath = join(workDirectory, "candidates.json");
const reverseOutputPath = join(workDirectory, "candidates-reversed.json");
const wordPath = join(workDirectory, "definition.docx");
const duplicateWordPath = join(workDirectory, "definition-copy.docx");
const wordOutputPath = join(workDirectory, "word-candidates.json");
writeFileSync(firstPath, `${JSON.stringify(firstBundle, null, 2)}\n`);
writeFileSync(secondPath, `${JSON.stringify(secondBundle, null, 2)}\n`);
writeFileSync(wordPath, wordBytes);
writeFileSync(duplicateWordPath, wordBytes);
const firstInputBefore = readFileSync(firstPath, "utf8");
const cli = join(repoRoot, "scripts/create-defender-action-candidate-report.mjs");
const helpResult = spawnSync(process.execPath, [cli, "--help"], { encoding: "utf8" });
assert.equal(helpResult.status, 0, helpResult.stderr);
assert.match(helpResult.stdout, /--word-input <definition\.docx>/u);
const cliResult = spawnSync(process.execPath, [
  cli,
  "--input", firstPath,
  "--input", secondPath,
  "--output", outputPath
], { encoding: "utf8" });
assert.equal(cliResult.status, 0, cliResult.stderr);
assert.equal(readFileSync(firstPath, "utf8"), firstInputBefore, "CLI must not mutate a support bundle");
assert.equal(statSync(outputPath).mode & 0o777, 0o600, "candidate report output must be owner-only");
const cliReport = JSON.parse(readFileSync(outputPath, "utf8"));
assert.deepEqual(cliReport, report);
assert.equal(ajv.validate(reportSchema, cliReport), true, JSON.stringify(ajv.errors, null, 2));

const reverseResult = spawnSync(process.execPath, [
  cli,
  "--input", secondPath,
  "--input", firstPath,
  "--output", reverseOutputPath
], { encoding: "utf8" });
assert.equal(reverseResult.status, 0, reverseResult.stderr);
assert.deepEqual(JSON.parse(readFileSync(reverseOutputPath, "utf8")), cliReport);

const wordCliResult = spawnSync(process.execPath, [
  cli,
  "--word-input", wordPath,
  "--output", wordOutputPath
], { encoding: "utf8" });
assert.equal(wordCliResult.status, 0, wordCliResult.stderr);
assert.equal(statSync(wordOutputPath).mode & 0o777, 0o600, "Word candidate report output must be owner-only");
assert.deepEqual(JSON.parse(readFileSync(wordOutputPath, "utf8")), wordReport);

const repeatedWordOutputPath = join(workDirectory, "word-candidates-repeated.json");
const repeatedWordArguments = Array.from({ length: 1_000 }, () => ["--word-input", wordPath]).flat();
const repeatedWordResult = spawnSync(process.execPath, [
  cli,
  ...repeatedWordArguments,
  "--output", repeatedWordOutputPath
], { encoding: "utf8" });
assert.equal(repeatedWordResult.status, 0, repeatedWordResult.stderr);
assert.deepEqual(JSON.parse(readFileSync(repeatedWordOutputPath, "utf8")), wordReport,
  "repeated paths must be deduplicated before bounded allocation and parsing");

const duplicateContentWordOutputPath = join(workDirectory, "word-candidates-duplicate-content.json");
const duplicateContentWordResult = spawnSync(process.execPath, [
  cli,
  "--word-input", wordPath,
  "--word-input", duplicateWordPath,
  "--output", duplicateContentWordOutputPath
], { encoding: "utf8" });
assert.equal(duplicateContentWordResult.status, 0, duplicateContentWordResult.stderr);
assert.deepEqual(JSON.parse(readFileSync(duplicateContentWordOutputPath, "utf8")), wordReport,
  "byte-identical Word inputs must be deduplicated before extraction");

const tooManyInputArguments = Array.from({ length: 1_001 }, () => ["--input", firstPath]).flat();
const tooManyInputsResult = spawnSync(process.execPath, [
  cli,
  ...tooManyInputArguments,
  "--output", join(workDirectory, "too-many-inputs.json")
], { encoding: "utf8" });
assert.equal(tooManyInputsResult.status, 2);
assert.match(tooManyInputsResult.stderr, /At most 1000 combined/u);

const overwriteWordInput = spawnSync(process.execPath, [
  cli,
  "--word-input", wordPath,
  "--output", wordPath,
  "--force"
], { encoding: "utf8" });
assert.equal(overwriteWordInput.status, 2);
assert.deepEqual(readFileSync(wordPath), wordBytes);

const overwriteInput = spawnSync(process.execPath, [
  cli,
  "--input", firstPath,
  "--output", firstPath,
  "--force"
], { encoding: "utf8" });
assert.equal(overwriteInput.status, 2);
assert.equal(readFileSync(firstPath, "utf8"), firstInputBefore);

if (process.platform !== "win32") {
  const supportLinkPath = join(workDirectory, "linked.support.json");
  const wordLinkPath = join(workDirectory, "linked.docx");
  symlinkSync(firstPath, supportLinkPath);
  symlinkSync(wordPath, wordLinkPath);
  const linkedSupportResult = spawnSync(process.execPath, [
    cli,
    "--input", supportLinkPath,
    "--output", join(workDirectory, "linked-support-output.json")
  ], { encoding: "utf8" });
  assert.equal(linkedSupportResult.status, 2);
  assert.match(linkedSupportResult.stderr, /symbolic link/u);
  const linkedWordResult = spawnSync(process.execPath, [
    cli,
    "--word-input", wordLinkPath,
    "--output", join(workDirectory, "linked-word-output.json")
  ], { encoding: "utf8" });
  assert.equal(linkedWordResult.status, 2);
  assert.match(linkedWordResult.stderr, /symbolic link/u);
}

const corruptPath = join(workDirectory, "corrupt.support.json");
const corruptOutputPath = join(workDirectory, "corrupt-output.json");
writeFileSync(corruptPath, `${JSON.stringify(tamperedBundle, null, 2)}\n`);
const corruptResult = spawnSync(process.execPath, [
  cli,
  "--input", corruptPath,
  "--output", corruptOutputPath
], { encoding: "utf8" });
assert.equal(corruptResult.status, 1);
assert.match(corruptResult.stderr, /integrity-invalid/u);
assert.equal(existsSync(corruptOutputPath), false);

console.log(`defender action candidate report tests ok: ${report.summary.candidateCount} manual-review candidates from ${report.inputs.uniqueBundleCount} bundles`);
