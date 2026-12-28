import assert from "node:assert/strict";
import {
  DEFAULT_EVIDENCE_HEALTH_POLICY,
  EVIDENCE_HEALTH_API_VERSION,
  EVIDENCE_HEALTH_DIMENSIONS,
  evaluateEvidenceHealth
} from "../src/domain/evidence-health.mjs";

assert.equal(EVIDENCE_HEALTH_API_VERSION, "1.0.0");
assert.deepEqual(EVIDENCE_HEALTH_DIMENSIONS, [
  "schema",
  "semantics",
  "authenticity",
  "completeness",
  "authority",
  "freshness"
]);
assert.equal(DEFAULT_EVIDENCE_HEALTH_POLICY.maxAgeMs, 900_000);

const now = "2026-07-19T12:00:00.000Z";
const healthyEvidence = {
  schema: {
    valid: true,
    diagnostics: [{
      severity: "info",
      code: "schema-contract-recorded",
      message: "Schema contract recorded.",
      providerExtension: { validator: "ajv", draft: "2020-12" }
    }]
  },
  semantics: { valid: true, diagnostics: [] },
  authenticity: { verified: true, signer: "collector-key-1", algorithm: "Ed25519" },
  completeness: {
    requiredCollections: ["roles", "principals"],
    completeCollections: ["principals", "roles"]
  },
  authority: {
    authoritative: true,
    authoritativeCollections: ["roles", "principals"]
  },
  freshness: { capturedAt: "2026-07-19T11:55:00.000Z" }
};
const untouchedHealthyEvidence = structuredClone(healthyEvidence);
const healthy = evaluateEvidenceHealth(healthyEvidence, { now });

assert.equal(healthy.status, "healthy");
assert.equal(healthy.readyForAuthoritativeUse, true);
assert.deepEqual(healthy.counts, { pass: 6, warning: 0, fail: 0, unknown: 0 });
assert.deepEqual(healthy.dimensions.map(dimension => dimension.id), EVIDENCE_HEALTH_DIMENSIONS);
assert.deepEqual(healthy.dimensions.map(dimension => dimension.label), [
  "Schema",
  "Semantics",
  "Authenticity and integrity",
  "Completeness",
  "Deletion authority",
  "Freshness"
]);
assert.equal(healthy.dimensions.find(dimension => dimension.id === "freshness").metrics.ageMs, 300_000);
assert.equal(
  healthy.dimensions.find(dimension => dimension.id === "freshness").summary,
  "The evidence is within the permitted freshness period."
);
assert.deepEqual(
  healthy.findings[0].providerExtension,
  { draft: "2020-12", validator: "ajv" },
  "diagnostic extension fields must survive normalization"
);
assert.deepEqual(healthyEvidence, untouchedHealthyEvidence, "health evaluation must not mutate evidence signals");

const degraded = evaluateEvidenceHealth({
  schema: { valid: true, diagnostics: [{ severity: "warning", code: "forward-minor", message: "Forward minor schema." }] },
  semantics: { valid: true },
  authenticity: null,
  completeness: {
    requiredCollections: ["roles", "principals"],
    availableCollections: ["principals"]
  },
  authority: { authoritativeCollections: ["principals"] },
  freshness: { capturedAt: "2026-07-19T11:47:00.000Z" }
}, { now });

assert.equal(degraded.status, "degraded");
assert.equal(degraded.readyForAuthoritativeUse, false);
assert.equal(degraded.dimensions.find(dimension => dimension.id === "schema").status, "warning");
assert.equal(degraded.dimensions.find(dimension => dimension.id === "authenticity").status, "unknown");
assert.equal(degraded.dimensions.find(dimension => dimension.id === "completeness").status, "warning");
assert.equal(degraded.dimensions.find(dimension => dimension.id === "authority").status, "warning");
assert.equal(degraded.dimensions.find(dimension => dimension.id === "freshness").status, "warning");
assert.equal(
  degraded.dimensions.find(dimension => dimension.id === "completeness").summary,
  "1 required data collection is not completely available."
);
assert.equal(
  degraded.dimensions.find(dimension => dimension.id === "authority").summary,
  "1 required data collection has no deletion authority."
);
assert.equal(
  degraded.dimensions.find(dimension => dimension.id === "freshness").summary,
  "The evidence is approaching the defined freshness limit."
);
assert.ok(degraded.findings.some(item => item.code === "required-collection-missing" && item.details.collection === "roles"));
assert.ok(degraded.findings.some(item => item.code === "collection-authority-missing" && item.details.collection === "roles"));
assert.equal(
  degraded.findings.find(item => item.code === "required-collection-missing")?.message,
  "The required data collection with the technical identifier \"roles\" is not completely available."
);
assert.equal(
  degraded.findings.find(item => item.code === "collection-authority-missing")?.message,
  "For the data collection with the technical identifier \"roles\", neither deletion authority nor reliable evidence of the absence of data is documented."
);

const unhealthyInput = {
  schema: {
    valid: false,
    diagnostics: [
      { severity: "warning", code: "z-warning", path: "/z", message: "Warning" },
      { severity: "error", code: "a-error", path: "/a", message: "Error", unknownEvidence: [3, 2, 1] }
    ]
  },
  semantics: { valid: false },
  authenticity: { verified: false },
  completeness: { requiredCollections: ["roles", "principals"], completeCollections: [] },
  authority: { requiredCollections: ["principals", "roles"], authoritativeCollections: [] },
  freshness: { capturedAt: "2026-07-19T11:00:00.000Z" }
};
const unhealthy = evaluateEvidenceHealth(unhealthyInput, { now });
assert.equal(unhealthy.status, "unhealthy");
assert.equal(unhealthy.counts.fail, 6);
assert.equal(unhealthy.readyForAuthoritativeUse, false);
assert.ok(unhealthy.findings.some(item => item.code === "evidence-stale"));
assert.equal(
  unhealthy.findings.find(item => item.code === "evidence-stale")?.message,
  "The evidence is older than the permitted freshness period."
);
assert.deepEqual(
  unhealthy.findings.find(item => item.code === "a-error").unknownEvidence,
  [3, 2, 1]
);

const reorderedUnhealthy = structuredClone(unhealthyInput);
reorderedUnhealthy.schema.diagnostics.reverse();
reorderedUnhealthy.completeness.requiredCollections.reverse();
reorderedUnhealthy.authority.requiredCollections.reverse();
assert.deepEqual(
  evaluateEvidenceHealth(reorderedUnhealthy, { now }),
  unhealthy,
  "diagnostic and collection input order must not affect the report"
);

const future = evaluateEvidenceHealth({
  schema: true,
  semantics: true,
  authenticity: true,
  completeness: true,
  authority: true,
  freshness: { capturedAt: "2026-07-19T12:06:00.001Z" }
}, { now });
assert.equal(future.dimensions.find(dimension => dimension.id === "freshness").status, "fail");
assert.ok(future.findings.some(item => item.code === "evidence-in-future"));
assert.equal(
  future.findings.find(item => item.code === "evidence-in-future")?.message,
  "The evidence time is further in the future than the permitted time skew allows."
);

const declaredPartialAndStale = evaluateEvidenceHealth({
  schema: true,
  semantics: true,
  authenticity: true,
  completeness: { status: "partial" },
  authority: true,
  freshness: { status: "stale" }
});
assert.ok(declaredPartialAndStale.findings.some(item => item.code === "completeness-declared-partial"));
assert.ok(declaredPartialAndStale.findings.some(item => item.code === "freshness-declared-stale"));

const precomputedAge = evaluateEvidenceHealth({
  schema: true,
  semantics: true,
  authenticity: true,
  completeness: true,
  authority: true,
  freshness: { ageMs: 120_000 }
});
assert.equal(precomputedAge.status, "healthy", "precomputed age keeps evaluation browser- and clock-neutral");

const explicitClockRequired = evaluateEvidenceHealth({
  schema: true,
  semantics: true,
  authenticity: true,
  completeness: true,
  authority: true,
  freshness: { capturedAt: "2026-07-19T11:55:00.000Z" }
});
assert.equal(explicitClockRequired.status, "degraded");
assert.equal(explicitClockRequired.dimensions.at(-1).status, "unknown");
assert.ok(explicitClockRequired.findings.some(item => item.code === "freshness-evaluation-time-missing"));

const cachedFresh = evaluateEvidenceHealth({
  ...healthyEvidence,
  freshness: { capturedAt: "2026-07-19T11:00:00.000Z", ageMs: 0, status: "fresh" }
}, { now });
assert.equal(cachedFresh.dimensions.at(-1).status, "fail", "import-time age must not freeze freshness forever");
assert.equal(cachedFresh.dimensions.at(-1).metrics.ageMs, 3_600_000);
const invalidCachedTime = evaluateEvidenceHealth({
  ...healthyEvidence, freshness: { capturedAt: "invalid", ageMs: 0, status: "fresh" }
}, { now });
assert.equal(invalidCachedTime.dimensions.at(-1).status, "fail", "cached age must not hide an invalid explicit timestamp");
const futureCachedTime = evaluateEvidenceHealth({
  ...healthyEvidence, freshness: { capturedAt: "2026-07-19T13:00:00.000Z", ageMs: 0, status: "fresh" }
}, { now });
assert.ok(futureCachedTime.findings.some(item => item.code === "evidence-in-future"));

const unknown = evaluateEvidenceHealth();
assert.equal(unknown.status, "unknown");
assert.deepEqual(unknown.counts, { pass: 0, warning: 0, fail: 0, unknown: 6 });

// A matching checksum of an unsigned file is no confirmed origin.
{
  const authenticity = value => evaluateEvidenceHealth({ ...healthyEvidence, authenticity: value }, { now }).dimensions.find(dimension => dimension.id === "authenticity");
  const unsigned = authenticity({ status: "pass", valid: true, trusted: false, authenticity: "unverified", verified: undefined });
  assert.equal(unsigned.status, "warning");
  assert.equal(unsigned.summary, "The imported data are unchanged since their checksum was calculated. The origin is not verified because they are not signed.");
  assert.deepEqual([unsigned.metrics.verified, unsigned.metrics.checksumMatches], [null, true]);
  assert.deepEqual(unsigned.findings.map(finding => finding.code), ["origin-not-verified"]);
  assert.equal(evaluateEvidenceHealth({ ...healthyEvidence, authenticity: { valid: true, trusted: false } }, { now }).readyForAuthoritativeUse, false);

  const signed = authenticity({ status: "pass", valid: true, trusted: true, verified: true });
  assert.deepEqual([signed.status, Object.hasOwn(signed.metrics, "checksumMatches")], ["pass", false]);
  assert.equal(authenticity({ valid: false, trusted: false, verified: false }).status, "fail");
  assert.equal(authenticity(true).status, "pass", "a caller that states only the result keeps its meaning");
}

console.log("evidence health domain tests ok");
