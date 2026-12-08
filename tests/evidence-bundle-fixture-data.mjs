import { evaluateEvidenceHealth } from "../src/domain/evidence-health.mjs";
import { applyFindingReviewAction, createFindingReview } from "../src/domain/finding-review.mjs";
import { buildScenarioDiff } from "../src/domain/project-scenario-diff.mjs";
import { createEvidenceBundle } from "../src/infrastructure/integrity/evidence-bundle.mjs";

export const evidenceProject = {
  schemaVersion: "1.1.0",
  meta: {
    tenantId: "11111111-1111-4111-8111-111111111111",
    tenantName: "Contoso",
    mode: "review"
  },
  principals: [{ id: "group-soc", type: "group", displayName: "SOC Operators", members: 12 }],
  roles: [{
    id: "role-responder",
    name: "Security Responder",
    permissions: { alerts: "read" },
    assignments: [{
      id: "assignment-eu",
      name: "EU response",
      principalIds: ["group-soc"],
      dataSources: ["endpoint", "office"]
    }]
  }],
  importedEntraRoles: [],
  deviceGroups: [{
    id: "devices-eu",
    name: "EU endpoints",
    rank: 1,
    rules: [],
    accessGroupIds: ["group-soc"]
  }]
};

export const evidenceTrust = {
  schema: { valid: true, diagnostics: [] },
  semantics: { valid: true, diagnostics: [] },
  authenticity: {
    verified: true,
    keyId: "ed25519:collector-key-reference",
    algorithm: "Ed25519"
  },
  completeness: {
    requiredCollections: ["roles", "principals", "deviceGroups"],
    completeCollections: ["principals", "deviceGroups", "roles"]
  },
  authority: {
    authoritative: true,
    authoritativeCollections: ["roles", "deviceGroups", "principals"]
  },
  freshness: { capturedAt: "2026-07-19T12:00:00.000Z" }
};

const reviewedFindingId = "community-policy/community.baseline@1.2.3/direct-user/principals/user-1";
const review = applyFindingReviewAction(createFindingReview({
  findingId: reviewedFindingId,
  finding: { title: "Direct user assignment", subject: { id: "user-1", label: "Alex" } }
}), {
  action: "triage",
  at: "2026-07-19T12:04:00.000Z",
  actor: { id: "reviewer-1", displayName: "Review Lead" },
  owner: { id: "owner-soc", displayName: "SOC Lead" },
  decision: "Assigned for remediation analysis"
});

const scenarioProject = structuredClone(evidenceProject);
scenarioProject.roles[0].permissions.alerts = "manage";

export const evidenceBundleInput = {
  generatedAt: "2026-07-19T12:05:00.000Z",
  tenant: {
    id: "11111111-1111-4111-8111-111111111111",
    displayName: "Contoso"
  },
  projectIdentity: {
    id: "project-contoso-baseline",
    name: "Contoso RBAC baseline",
    schemaVersion: evidenceProject.schemaVersion
  },
  project: evidenceProject,
  trust: evidenceTrust,
  evidenceHealth: evaluateEvidenceHealth(evidenceTrust, { now: "2026-07-19T12:05:00.000Z" }),
  findings: [
    {
      id: "built-in/broad-response/role-responder",
      severity: "medium",
      title: "Broad response surface",
      message: "The responder role spans multiple data sources.",
      origin: { kind: "built-in-analysis", artifactVersion: "1.0.0" },
      tags: ["scope", "response", "scope"],
      subject: { target: "roles", id: "role-responder", label: "Security Responder" }
    },
    {
      id: reviewedFindingId,
      source: "community-policy-pack",
      policyPackId: "community.baseline",
      policyPackVersion: "1.2.3",
      ruleId: "direct-user",
      severity: "high",
      title: "Direct user assignment",
      message: "Use a group-based assignment for stable governance.",
      recommendation: "Replace the direct assignment with a reviewed group.",
      tags: ["identity", "governance"],
      subject: { target: "principals", id: "user-1", label: "Alex" },
      evidence: {
        type: "policy-evaluation",
        observations: [
          { path: "/type", exists: true, value: "user" },
          { path: "/id", exists: true, value: "user-1" }
        ]
      }
    }
  ],
  reviews: [review],
  scenarioDiff: buildScenarioDiff({ baseline: evidenceProject, scenario: scenarioProject })
};

export function buildFixtureEvidenceBundle() {
  return createEvidenceBundle(structuredClone(evidenceBundleInput));
}
