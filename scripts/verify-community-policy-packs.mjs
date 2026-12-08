import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import {
  evaluateCommunityPolicyPack,
  validateCommunityPolicyPack
} from "../src/domain/community-policy-pack.mjs";
import {
  assessCommunityPolicyPackUpgrade,
  validateCommunityPolicyPackPublication
} from "../src/domain/community-policy-pack-compatibility.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";

export const COMMUNITY_POLICY_PACK_STARTER_NAMESPACE = "community.defender-xdr.";
export const COMMUNITY_POLICY_PACK_STARTER_SCHEMA_VERSION = "1.0.0";

const defaultPackDirectory = new URL("../community/policy-packs/packs/", import.meta.url);
const schema = parseJsonRejectingDuplicateKeys(readFileSync(new URL("../schemas/community-policy-pack.schema.json", import.meta.url), "utf8"));
const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv);
const validateSchema = ajv.compile(schema);
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export const COMMUNITY_POLICY_PACK_SYNTHETIC_PROJECT = Object.freeze({
  schemaVersion: "1.1.0",
  meta: {
    tenantId: "synthetic-community-policy-starter",
    tenantName: "SYNTHETIC · Community Policy Pack Verifier",
    contextKind: "demo",
    mode: "review"
  },
  principals: [
    { id: "group-soc", type: "group", displayName: "Synthetic SOC" },
    { id: "user-direct", type: "user", displayName: "Synthetic Direct User", userPrincipalName: "direct@synthetic.invalid" }
  ],
  roles: [
    {
      id: "role-safe",
      name: "Synthetic Scoped Reader",
      assignments: [{ id: "assignment-safe", principalIds: ["group-soc"], dataSources: ["endpoint"] }],
      unknownResourceActions: []
    },
    {
      id: "role-review",
      name: "Synthetic Review Candidate",
      assignments: [
        { id: "assignment-review-1", principalIds: ["group-soc"], dataSources: ["endpoint"] },
        { id: "assignment-review-2", principalIds: ["group-soc"], dataSources: ["identity"] },
        { id: "assignment-review-3", principalIds: ["user-direct"], dataSources: ["office"] }
      ],
      unknownResourceActions: ["microsoft.xdr/synthetic/futureAction/read"]
    }
  ],
  deviceGroups: [
    {
      id: "device-group-scoped",
      name: "Synthetic Scoped Devices",
      rank: 1,
      rules: [{ property: "tag", operator: "equals", values: ["SCOPED"] }],
      accessGroupIds: ["group-soc"],
      deviceCount: 200
    },
    {
      id: "device-group-fallback",
      name: "Synthetic Large Fallback",
      rank: 99,
      rules: [],
      accessGroupIds: [],
      deviceCount: 12000,
      isDefault: true,
      locked: true
    }
  ],
  importedEntraRoles: [
    {
      id: "entra-security-reader",
      templateId: "synthetic-security-reader",
      displayName: "Synthetic Security Reader",
      category: "Security"
    },
    {
      id: "entra-global-admin",
      templateId: "synthetic-global-admin",
      displayName: "Synthetic Global Administrator",
      category: "Privileged"
    }
  ],
  sync: {
    mode: "file",
    status: "partial",
    sourceName: "Synthetic starter verifier",
    sourceSchemaVersion: "1.1.0",
    issues: [{ severity: "warning", code: "synthetic-partial", message: "Synthetic partial source" }]
  },
  audit: [],
  findingReviews: []
});

function invariant(condition, message) {
  if (!condition) throw new TypeError(message);
}

function schemaErrorSummary(errors) {
  return (errors || [])
    .map(error => `${error.instancePath || "/"} ${error.keyword}: ${error.message}`)
    .sort(compareText)
    .join("; ");
}

function patchVersion(pack, version, mutate = value => value) {
  const candidate = structuredClone(pack);
  candidate.version = version;
  mutate(candidate);
  return candidate;
}

function verifyCompatibilityContract(referencePack) {
  const same = assessCommunityPolicyPackUpgrade(referencePack, structuredClone(referencePack));
  const sameVersionChanged = assessCommunityPolicyPackUpgrade(referencePack, {
    ...structuredClone(referencePack),
    description: `${referencePack.description || referencePack.name} · changed without a version bump`
  });
  const patch = assessCommunityPolicyPackUpgrade(referencePack, patchVersion(referencePack, "1.0.1", candidate => {
    candidate.description = `${candidate.description || candidate.name} · editorial clarification`;
  }));
  const minor = assessCommunityPolicyPackUpgrade(referencePack, patchVersion(referencePack, "1.1.0", candidate => {
    candidate.rules.push({
      id: "starter-verifier-additive-rule",
      title: "Synthetic additive verifier rule",
      severity: "info",
      target: "project",
      condition: { path: "/schemaVersion", operator: "exists" },
      message: "Synthetic compatibility verifier rule."
    });
  }));
  const insufficient = assessCommunityPolicyPackUpgrade(referencePack, patchVersion(referencePack, "1.1.0", candidate => {
    candidate.rules[0].condition = { path: "/id", operator: "not-exists" };
  }));
  const major = assessCommunityPolicyPackUpgrade(referencePack, patchVersion(referencePack, "2.0.0", candidate => {
    candidate.rules[0].condition = { path: "/id", operator: "not-exists" };
  }));
  const downgradeCurrent = patchVersion(referencePack, "1.1.0");
  const downgrade = assessCommunityPolicyPackUpgrade(downgradeCurrent, referencePack);
  const schemaMismatch = assessCommunityPolicyPackUpgrade(referencePack, {
    ...structuredClone(referencePack),
    schemaVersion: "2.0.0",
    version: "2.0.0"
  });
  const idMismatch = assessCommunityPolicyPackUpgrade(referencePack, {
    ...structuredClone(referencePack),
    id: `${referencePack.id}-renamed`,
    version: "2.0.0"
  });

  const decisions = {
    downgrade: downgrade.decision,
    idMismatch: idMismatch.decision,
    insufficientRuleChange: insufficient.decision,
    majorRuleChange: major.decision,
    metadataPatch: patch.decision,
    additiveMinor: minor.decision,
    sameVersion: same.decision,
    sameVersionChanged: sameVersionChanged.decision,
    schemaMismatch: schemaMismatch.decision
  };
  invariant(same.compatible && decisions.sameVersion === "same-version", "Compatibility self-check did not accept identical versions.");
  invariant(!sameVersionChanged.compatible && decisions.sameVersionChanged === "same-version-content-changed", "Compatibility self-check did not reject mutable same-version content.");
  invariant(patch.compatible && decisions.metadataPatch === "compatible-upgrade", "Compatibility self-check did not accept a metadata-only patch.");
  invariant(minor.compatible && decisions.additiveMinor === "compatible-upgrade", "Compatibility self-check did not accept an additive minor version.");
  invariant(!insufficient.compatible && decisions.insufficientRuleChange === "version-bump-insufficient", "Compatibility self-check did not reject a breaking minor rule change.");
  invariant(!major.compatible && major.requiresExplicitReview && decisions.majorRuleChange === "major-upgrade-review-required", "Compatibility self-check did not gate a major rule change.");
  invariant(!downgrade.compatible && decisions.downgrade === "downgrade-rejected", "Compatibility self-check did not reject a downgrade.");
  invariant(!schemaMismatch.compatible && decisions.schemaMismatch === "schema-incompatible", "Compatibility self-check did not reject a schema change.");
  invariant(!idMismatch.compatible && decisions.idMismatch === "id-incompatible", "Compatibility self-check did not reject an id change.");
  return decisions;
}

export function verifyCommunityPolicyPackStarterKit({ packDirectory = defaultPackDirectory } = {}) {
  const directoryEntries = readdirSync(packDirectory, { withFileTypes: true });
  const unexpectedEntries = directoryEntries.filter(entry => !entry.isFile() || !entry.name.endsWith(".json"));
  invariant(!unexpectedEntries.length, `Starter pack directory contains unsupported entries: ${unexpectedEntries.map(entry => entry.name).sort(compareText).join(", ")}`);
  const fileNames = directoryEntries.map(entry => entry.name).sort(compareText);
  invariant(fileNames.length >= 3, "Community starter kit must contain at least three policy packs.");

  const ids = new Set();
  const summaries = [];
  const documents = [];
  for (const fileName of fileNames) {
    const document = parseJsonRejectingDuplicateKeys(readFileSync(new URL(fileName, packDirectory), "utf8"));
    invariant(validateSchema(document), `${fileName} violates the 1.0.0 JSON Schema: ${schemaErrorSummary(validateSchema.errors)}`);

    const domain = validateCommunityPolicyPack(document);
    invariant(domain.valid, `${fileName} violates the policy-pack domain contract: ${JSON.stringify(domain.diagnostics)}`);
    const publication = validateCommunityPolicyPackPublication(document, { idPrefix: COMMUNITY_POLICY_PACK_STARTER_NAMESPACE });
    invariant(publication.valid, `${fileName} violates the starter publication contract: ${JSON.stringify(publication.diagnostics)}`);
    invariant(document.schemaVersion === COMMUNITY_POLICY_PACK_STARTER_SCHEMA_VERSION, `${fileName} does not use schema 1.0.0.`);
    invariant(!ids.has(document.id), `Duplicate starter policy pack id ${JSON.stringify(document.id)}.`);
    ids.add(document.id);

    const projectBefore = structuredClone(COMMUNITY_POLICY_PACK_SYNTHETIC_PROJECT);
    const first = evaluateCommunityPolicyPack(document, structuredClone(COMMUNITY_POLICY_PACK_SYNTHETIC_PROJECT));
    const second = evaluateCommunityPolicyPack(structuredClone(document), structuredClone(COMMUNITY_POLICY_PACK_SYNTHETIC_PROJECT));
    invariant(first.evaluated && !first.diagnostics.length, `${fileName} could not be evaluated against the synthetic project.`);
    invariant(first.findings.length > 0, `${fileName} must produce at least one synthetic verifier finding.`);
    invariant(JSON.stringify(first) === JSON.stringify(second), `${fileName} evaluation is not deterministic.`);
    invariant(JSON.stringify(COMMUNITY_POLICY_PACK_SYNTHETIC_PROJECT) === JSON.stringify(projectBefore), `${fileName} mutated the synthetic project.`);

    const extended = structuredClone(document);
    extended.xStarterKitVerification = { retained: true };
    extended.publisher.xStarterKitVerification = "retained";
    extended.rules[0].xStarterKitVerification = ["retained"];
    extended.rules[0].condition.xStarterKitVerification = { retained: true };
    const extendedDomain = validateCommunityPolicyPack(extended);
    const extendedPublication = validateCommunityPolicyPackPublication(extended, { idPrefix: COMMUNITY_POLICY_PACK_STARTER_NAMESPACE });
    invariant(extendedDomain.valid && extendedPublication.valid, `${fileName} did not accept harmless unknown metadata.`);
    invariant(extendedDomain.document.xStarterKitVerification?.retained === true, `${fileName} lost unknown pack metadata.`);
    invariant(extendedDomain.document.publisher.xStarterKitVerification === "retained", `${fileName} lost unknown publisher metadata.`);
    invariant(extendedDomain.document.rules[0].xStarterKitVerification?.[0] === "retained", `${fileName} lost unknown rule metadata.`);
    invariant(extendedDomain.document.rules[0].condition.xStarterKitVerification?.retained === true, `${fileName} lost unknown expression metadata.`);
    const extendedEvaluation = evaluateCommunityPolicyPack(extended, structuredClone(COMMUNITY_POLICY_PACK_SYNTHETIC_PROJECT));
    invariant(
      JSON.stringify(extendedEvaluation.findings) === JSON.stringify(first.findings),
      `${fileName} harmless unknown metadata changed evaluation behavior.`
    );

    summaries.push({
      file: fileName,
      id: document.id,
      version: document.version,
      ruleCount: document.rules.length,
      findingIds: first.findings.map(finding => finding.id)
    });
    documents.push(document);
  }

  return {
    apiVersion: "1.0.0",
    schemaVersion: COMMUNITY_POLICY_PACK_STARTER_SCHEMA_VERSION,
    packCount: summaries.length,
    packs: summaries,
    compatibility: verifyCompatibilityContract(documents[0])
  };
}

const invokedPath = process.argv[1] ? resolve(process.argv[1]) : "";
if (invokedPath && invokedPath === fileURLToPath(import.meta.url)) {
  try {
    const result = verifyCommunityPolicyPackStarterKit();
    if (process.argv.includes("--json")) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      const findingCount = result.packs.reduce((sum, pack) => sum + pack.findingIds.length, 0);
      console.log(`community policy pack starter kit ok · ${result.packCount} packs · ${findingCount} deterministic synthetic findings · schema ${result.schemaVersion}`);
    }
  } catch (error) {
    console.error(`community policy pack starter kit failed: ${error.message}`);
    process.exitCode = 1;
  }
}
