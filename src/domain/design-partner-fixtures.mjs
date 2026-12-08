import { evaluateCommunityPolicyPack } from "./community-policy-pack.mjs";
import { createFindingReview } from "./finding-review.mjs";

export const DESIGN_PARTNER_FIXTURE_API_VERSION = "1.0.0";
export const DESIGN_PARTNER_FIXTURE_SET_VERSION = "1.0.0";
export const DESIGN_PARTNER_FIXTURE_FIXED_AT = "2026-07-20T00:00:00.000Z";
export const DESIGN_PARTNER_FIXTURE_CLASSIFICATION = "synthetic-study-preparation-only";

export const DESIGN_PARTNER_FIXTURE_FILES = Object.freeze({
  S1: "S1-reference-analysis.project.json",
  S2: "S2-partial-import.snapshot.json",
  S3: "S3-recovery.setup.json",
  S4: "S4-migration.project.json",
  S5: "S5-finding-review.project.json",
  S6: "S6-evidence-continuity.setup.json",
  S7: "S7-scale.project.json"
});

export const DESIGN_PARTNER_SCALE_COUNTS = Object.freeze({
  principals: 20_000,
  deviceGroups: 2_000
});

export const DESIGN_PARTNER_SCOPE_COLLISION = Object.freeze({
  exactScope: "/DeviceGroup/synthetic-collision",
  groupId: "device-group-scale-0001",
  groupOptionKey: "group:device-group-scale-0001",
  exactOptionKey: "exact:/DeviceGroup/synthetic-collision"
});

const PROJECT_SCHEMA_VERSION = "1.1.0";
const PRODUCER_RELEASE = "0.3.0";
const SETUP_IDS = Object.freeze(Object.keys(DESIGN_PARTNER_FIXTURE_FILES));

const cloneJson = value => structuredClone(value);
const sequence = (value, width) => String(value).padStart(width, "0");

function syntheticMarker(setupId, purpose) {
  return {
    classification: DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
    setupId,
    purpose,
    realTenantData: false,
    participantData: false,
    recordedOutcomes: false,
    warning: "Synthetic study preparation; not a tenant export and not a design partner result."
  };
}

function baseProject(setupId, tenantName, purpose) {
  return {
    schemaVersion: PROJECT_SCHEMA_VERSION,
    meta: {
      tenantId: `synthetic-study-${setupId.toLowerCase()}`,
      tenantName: `SYNTHETIC · ${tenantName}`,
      contextKind: "file",
      mode: "snapshot-readonly",
      catalogDate: "2026-07-20",
      createdAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
      updatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT
    },
    appearance: {
      appName: "SYNTHETIC · Access Assurance Study",
      subtitle: "Design partner study preparation without real tenant data",
      colorPreset: "enterprise",
      defaultTheme: "light",
      lightAction: "#245846",
      lightInteraction: "#0f6cbd",
      darkAction: "#7bc8a3",
      darkInteraction: "#60a5fa",
      logoDataUrl: "",
      logoFileName: ""
    },
    settings: {
      activeView: "overview",
      theme: "light"
    },
    workloads: {
      endpoint: { active: true, status: "active" },
      identity: { active: true, status: "active" },
      email: { active: true, status: "active" },
      collaboration: { active: true, status: "active" },
      cloud: { active: true, status: "active" },
      sentinel: { active: true, status: "active" }
    },
    catalogOverrides: { permissions: {}, dataSources: {} },
    principals: [],
    roles: [],
    deviceGroups: [],
    importedEntraRoles: [],
    communityPolicyPacks: [],
    findingReviews: [],
    sync: {
      mode: "file",
      status: "complete",
      lastUpdatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
      sourceName: "Synthetic design-partner fixture generator",
      sourceSchemaVersion: PROJECT_SCHEMA_VERSION,
      sourceRelease: PRODUCER_RELEASE,
      snapshotId: null,
      parentSnapshotId: null,
      issues: [{
        severity: "info",
        code: "synthetic-study-preparation",
        message: "This data state contains only deterministic synthetic study data."
      }]
    },
    graphImports: {
      roleDefinitions: [],
      roleAssignments: [],
      importedAt: null
    },
    audit: [{
      id: `${setupId.toLowerCase()}-fixture-created`,
      at: DESIGN_PARTNER_FIXTURE_FIXED_AT,
      type: "synthetic-fixture",
      title: "Synthetic study fixture generated",
      detail: purpose
    }],
    studyFixture: syntheticMarker(setupId, purpose)
  };
}

function projectEnvelope(project) {
  return {
    kind: "defender-rbac-project",
    envelopeVersion: 2,
    exportedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    producer: {
      name: "Defender XDR Access Assurance synthetic fixture generator",
      release: PRODUCER_RELEASE,
      schemaVersion: PROJECT_SCHEMA_VERSION
    },
    project
  };
}

function assignment({ id, name, principalIds, dataSources = ["endpoint"], ...extensions }) {
  return {
    id,
    name,
    principalIds,
    dataSources,
    includeFutureSources: false,
    dataCollections: [],
    deviceScopes: [],
    identityScopes: [],
    cloudScopes: [],
    scopeNotes: [],
    assignmentType: "direct",
    validFrom: null,
    validTo: null,
    reviewRequired: false,
    ...extensions
  };
}

function studyPolicyPack({ id, name, ruleId, ruleTitle }) {
  return {
    kind: "defender-rbac-community-policy-pack",
    schemaVersion: "1.0.0",
    id,
    version: "1.0.0",
    name,
    publisher: {
      name: "Synthetic Design-Partner Fixture Generator"
    },
    rules: [{
      id: ruleId,
      title: ruleTitle,
      severity: "medium",
      target: "principals",
      condition: {
        all: [
          { path: "/type", operator: "equals", value: "user" },
          { path: "/enabled", operator: "equals", value: true }
        ]
      },
      message: "Active direct user references require a traceable review decision.",
      recommendation: "Document the owner, evidence, and next review step.",
      evidencePaths: ["/displayName", "/type", "/enabled"],
      tags: ["synthetic-study", "identity"]
    }]
  };
}

function createS1ReferenceProject() {
  const project = baseProject(
    "S1",
    "Reference analysis",
    "Reference project for first insight and an explanation of evidence quality; without prior reviews."
  );
  project.principals = [
    { id: "group-reference-soc", type: "group", displayName: "Synthetic SOC Reviewers", members: 12 },
    {
      id: "user-reference-direct",
      type: "user",
      displayName: "Synthetic Direct Analyst",
      userPrincipalName: "direct.analyst@synthetic.invalid",
      enabled: true
    }
  ];
  project.roles = [{
    id: "role-reference-response",
    source: "unified",
    kind: "custom",
    name: "Synthetic Response Operator",
    description: "Reference role that intentionally requires review, for the synthetic study.",
    permissions: {
      "sec.live.advanced": "manage",
      "sec.data.basic": "read"
    },
    assignments: [assignment({
      id: "assignment-reference-direct",
      name: "Synthetic direct response assignment",
      principalIds: ["user-reference-direct", "group-reference-soc"],
      includeFutureSources: true,
      scopeNotes: ["synthetic://S1/reference-assignment"]
    })],
    unknownResourceActions: ["microsoft.xdr/synthetic/futureAction/read"],
    createdAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    updatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    raw: {
      fixtureProvenance: "synthetic://design-partner/S1",
      allowedResourceActions: ["microsoft.xdr/synthetic/futureAction/read"]
    }
  }];
  project.deviceGroups = [{
    id: "device-group-reference-unassigned",
    name: "Synthetic Unassigned Devices",
    description: "Intentionally empty ACL as an explainable reference finding.",
    rank: 1,
    remediation: "Semi - approval required for all folders",
    rules: [{ property: "tag", operator: "equals", values: ["SYNTHETIC-S1"] }],
    accessGroupIds: [],
    deviceCount: 17,
    locked: false,
    isDefault: false
  }];
  const policyPack = studyPolicyPack({
    id: "study.reference.baseline",
    name: "Synthetic Reference Baseline",
    ruleId: "enabled-direct-user",
    ruleTitle: "Synthetic active user reference"
  });
  project.communityPolicyPacks = [policyPack];
  project.studyFixture.expectedOpenFindingIds = [
    "built-in/direct-user-assignment/assignment-principals/role-reference-response%2Fassignment-reference-direct%2Fuser-reference-direct",
    "built-in/advanced-live-response-without-basic/roles/role-reference-response",
    "built-in/future-data-sources/assignments/role-reference-response%2Fassignment-reference-direct",
    "built-in/device-group-without-access-group/deviceGroups/device-group-reference-unassigned",
    "community-policy/study.reference.baseline@1.0.0/enabled-direct-user/principals/user-reference-direct"
  ];
  project.studyFixture.previousReviewCount = 0;
  return projectEnvelope(project);
}

function createS3RecoveryDescriptor() {
  return {
    kind: "defender-rbac-design-partner-setup-descriptor",
    schemaVersion: "1.0.0",
    setupId: "S3",
    classification: DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
    generatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    title: "Synthetic recovery starting state",
    purpose: "Moderator setup for a corrupted head with a still verifiable A/B revision.",
    sourceReferences: [
      DESIGN_PARTNER_FIXTURE_FILES.S1,
      "tests/e2e/import-recovery.spec.mjs"
    ],
    moderatorProcedure: [
      {
        step: 1,
        action: "Import S1 and save at least one verified project revision through the normal application."
      },
      {
        step: 2,
        action: "Using the test harness from tests/e2e/import-recovery.spec.mjs, syntactically corrupt only the repository head; leave the A/B slots unchanged."
      },
      {
        step: 3,
        action: "Reload the application and, before handover, only confirm that the visible recovery gate offers a revision and a raw data export."
      }
    ],
    handoffContract: {
      recoveryGateVisible: true,
      verifiedCandidateAvailable: true,
      rawBytesStillExportable: true,
      participantUsesDeveloperTools: false,
      moderatorRevealsSolution: false
    },
    safety: {
      realTenantData: false,
      participantData: false,
      recordedOutcomes: false,
      note: "This descriptor does not produce a passed run and contains no user observation."
    }
  };
}

function createS4MigrationProject() {
  const project = baseProject(
    "S4",
    "Migration without local target",
    "Observed synthetic Entra source role without a local Unified RBAC target role and without an apply path."
  );
  project.principals = [{
    id: "group-migration-security-readers",
    type: "group",
    displayName: "Synthetic Security Readers",
    members: 8
  }];
  project.roles = [];
  project.importedEntraRoles = [{
    id: "entra-observation-security-reader",
    externalId: "synthetic-directory-role-security-reader",
    displayName: "Security Reader",
    templateId: "5d6b6bb7-de71-4623-b4af-96380a352509",
    category: "Security",
    effect: "Synthetic additive source effect; not yet mapped to a local target.",
    permissions: { "sec.data.basic": "read" },
    assignments: [{
      id: "entra-assignment-security-readers",
      name: "Synthetic Security Reader assignment",
      kind: "direct",
      principalIds: ["group-migration-security-readers"],
      directoryScopeId: "/",
      appScopeId: null,
      startDateTime: null,
      endDateTime: null,
      raw: { fixtureProvenance: "synthetic://design-partner/S4/assignment" }
    }],
    unknownResourceActions: ["microsoft.directory/synthetic/futureAction/read"],
    imported: true,
    sourcePresence: {
      status: "observed",
      observedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
      sourceName: "Synthetic migration observation",
      sourceRevision: 1,
      snapshotId: "synthetic-s4-observation"
    },
    raw: { fixtureProvenance: "synthetic://design-partner/S4/role" }
  }];
  project.studyFixture.migrationContract = {
    observedSourceRoleId: "entra-observation-security-reader",
    expectedLocalTargetRoleId: null,
    tenantWriteAvailable: false,
    planOnly: true,
    externalDeactivationMustRemainOperatorControlled: true
  };
  return projectEnvelope(project);
}

function findingRecord({ id, title, subject, evidence, origin }) {
  return {
    id,
    source: origin.kind,
    severity: "medium",
    title,
    message: "Synthetic open finding for the review workflow.",
    recommendation: "Record the owner, decision, and evidence in the session.",
    subject,
    evidence,
    origin,
    tags: ["synthetic-study"]
  };
}

function createS5FindingProject() {
  const project = baseProject(
    "S5",
    "Review decision",
    "Open synthetic built-in and community findings with stable IDs, but without attestation."
  );
  project.principals = [
    { id: "group-finding-owner", type: "group", displayName: "Synthetic Finding Owners", members: 5 },
    {
      id: "user-finding-direct",
      type: "user",
      displayName: "Synthetic Finding Subject",
      userPrincipalName: "finding.subject@synthetic.invalid",
      enabled: true
    }
  ];
  project.roles = [{
    id: "role-finding-response",
    source: "unified",
    kind: "custom",
    name: "Synthetic Finding Response Role",
    description: "Direct user reference as a reproducible built-in finding.",
    permissions: { "sec.response": "manage" },
    assignments: [assignment({
      id: "assignment-finding-direct",
      name: "Synthetic direct finding assignment",
      principalIds: ["user-finding-direct"],
      scopeNotes: ["synthetic://S5/direct-user"]
    })],
    unknownResourceActions: [],
    createdAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    updatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT
  }];
  project.deviceGroups = [{
    id: "device-group-finding-scoped",
    name: "Synthetic Scoped Devices",
    description: "Control group without an additional ACL finding.",
    rank: 1,
    remediation: "Semi - approval required for all folders",
    rules: [],
    accessGroupIds: ["group-finding-owner"],
    deviceCount: 9,
    locked: false,
    isDefault: false
  }];
  const policyPack = studyPolicyPack({
    id: "study.finding.baseline",
    name: "Synthetic Finding Baseline",
    ruleId: "enabled-user-review",
    ruleTitle: "Synthetic active user requires review"
  });
  project.communityPolicyPacks = [policyPack];

  const builtInId = "built-in/direct-user-assignment/assignment-principals/role-finding-response%2Fassignment-finding-direct%2Fuser-finding-direct";
  const builtIn = findingRecord({
    id: builtInId,
    title: "Direct user assignment",
    subject: {
      target: "assignment-principals",
      id: "role-finding-response/assignment-finding-direct/user-finding-direct",
      label: "Synthetic Finding Subject · Synthetic Finding Response Role",
      sourcePath: "/roles/0/assignments/0/principalIds/0"
    },
    evidence: {
      type: "built-in-analysis",
      ruleId: "direct-user-assignment",
      subject: {
        target: "assignment-principals",
        id: "role-finding-response/assignment-finding-direct/user-finding-direct",
        sourcePath: "/roles/0/assignments/0/principalIds/0"
      },
      observations: [{
        path: "/roles/0/assignments/0/principalIds/0",
        exists: true,
        value: "user-finding-direct"
      }]
    },
    origin: {
      kind: "built-in-analysis",
      artifactId: "studio.built-in.assurance",
      artifactVersion: PRODUCER_RELEASE,
      ruleId: "direct-user-assignment"
    }
  });
  const policyEvaluation = evaluateCommunityPolicyPack(policyPack, project);
  if (!policyEvaluation.evaluated || policyEvaluation.findings.length !== 1) {
    throw new TypeError("S5 synthetic Community Policy Pack must produce exactly one stable finding.");
  }
  const community = policyEvaluation.findings[0];
  project.findingReviews = [
    createFindingReview({ findingId: builtIn.id, finding: builtIn }),
    createFindingReview({ findingId: community.id, finding: community })
  ];
  project.studyFixture.expectedOpenFindingIds = [builtIn.id, community.id];
  project.studyFixture.expectedReviewStatuses = ["open", "open"];
  return projectEnvelope(project);
}

function createS6EvidenceDescriptor() {
  return {
    kind: "defender-rbac-design-partner-setup-descriptor",
    schemaVersion: "1.0.0",
    setupId: "S6",
    classification: DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
    generatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    title: "S5-to-S6 evidence continuity",
    purpose: "Connects the evidence task to the unchanged follow-up state that the test participant creates in S5.",
    sourceReferences: [DESIGN_PARTNER_FIXTURE_FILES.S5],
    finalRunContract: {
      separatePresetAllowed: false,
      sameSessionAsS5: true,
      sameBrowserProfileAsS5: true,
      reviewMustBeCreatedByParticipantInS5: true,
      optionalOpenScenarioDiffAllowed: true
    },
    pilotRetestContract: {
      separatePresetAllowed: true,
      mustBeDeclaredAsPilotRetestOrAccessibilityOnly: true,
      mustNotCountForFifteenMinuteGuardrail: true
    },
    safety: {
      realTenantData: false,
      participantData: false,
      recordedOutcomes: false,
      note: "This description is neither a pre-passed check nor an evidence bundle."
    }
  };
}

function createS7ScaleProject() {
  const project = baseProject(
    "S7",
    "Scale profile 20k/2k",
    "Boundary profile for bounded rendering, full search, and collision-safe scope selection."
  );
  const principals = Array.from(
    { length: DESIGN_PARTNER_SCALE_COUNTS.principals },
    (_, index) => {
      const id = `principal-scale-${sequence(index + 1, 5)}`;
      return {
        id,
        externalId: `synthetic-scale-object-${sequence(index + 1, 5)}`,
        type: "group",
        displayName: `Synthetic Scale Group ${sequence(index + 1, 5)}`,
        members: index % 997
      };
    }
  );
  const principalIds = principals.map(principal => principal.id);
  const deviceGroups = Array.from(
    { length: DESIGN_PARTNER_SCALE_COUNTS.deviceGroups },
    (_, index) => {
      const id = `device-group-scale-${sequence(index + 1, 4)}`;
      const collision = index === 0;
      return {
        id,
        ...(collision ? { externalId: DESIGN_PARTNER_SCOPE_COLLISION.exactScope } : {}),
        name: collision
          ? DESIGN_PARTNER_SCOPE_COLLISION.exactScope
          : `Synthetic Device Group ${sequence(index + 1, 4)}`,
        description: collision
          ? "The display name and the external ID intentionally collide with an exact custom app scope; the stable model ID remains different."
          : "Deterministic synthetic scale dataset.",
        rank: index + 1,
        remediation: "Semi - approval required for all folders",
        rules: [],
        accessGroupIds: collision ? principalIds : [principalIds[0]],
        deviceCount: index + 1,
        locked: false,
        isDefault: false
      };
    }
  );
  const lastDeviceGroupId = deviceGroups.at(-1).id;
  const structuredScope = "/DeviceGroup/synthetic-structured-preserved";
  const typedScope = "/DeviceGroup/synthetic-typed-preserved";
  const rawScope = "/DeviceGroup/synthetic-raw-preserved";
  const scaleAssignment = assignment({
    id: "assignment-scale-complete",
    name: "Synthetic 20k principal assignment",
    principalIds,
    deviceScopes: [DESIGN_PARTNER_SCOPE_COLLISION.exactScope, lastDeviceGroupId],
    deviceScopeRefs: [{
      id: structuredScope,
      label: "Synthetic structured preserved scope",
      raw: { contract: "deviceScopeRefs", synthetic: true },
      provenance: { source: "synthetic://design-partner/S7" }
    }],
    scopeRefs: [{
      id: typedScope,
      label: "Synthetic typed preserved scope",
      kind: "device",
      raw: { contract: "scopeRefs", synthetic: true },
      provenance: { source: "synthetic://design-partner/S7" }
    }],
    rawAppScopeIds: [rawScope],
    scopeNotes: [
      "synthetic://S7/scope-collision",
      "group and exact keys must remain distinct"
    ]
  });
  project.principals = principals;
  project.roles = [{
    id: "role-scale-review",
    source: "unified",
    kind: "custom",
    name: "Synthetic Scale Review Role",
    description: "20,000 assignment targets and fully documented scope evidence.",
    permissions: { "sec.data.basic": "read" },
    assignments: [scaleAssignment],
    unknownResourceActions: ["microsoft.xdr/synthetic/scaleAction/read"],
    createdAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    updatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    raw: { fixtureProvenance: "synthetic://design-partner/S7/role" }
  }];
  project.deviceGroups = deviceGroups;
  project.settings.selectedGraphRoleId = "role-scale-review";
  project.settings.selectedGraphRoleIds = ["role-scale-review"];
  project.settings.selectedGraphNodeId = null;
  project.studyFixture.scaleContract = {
    principalCount: DESIGN_PARTNER_SCALE_COUNTS.principals,
    deviceGroupCount: DESIGN_PARTNER_SCALE_COUNTS.deviceGroups,
    assignmentPrincipalCount: DESIGN_PARTNER_SCALE_COUNTS.principals,
    firstDeviceGroupAclCount: DESIGN_PARTNER_SCALE_COUNTS.principals,
    lastPrincipalId: principalIds.at(-1),
    lastDeviceGroupId,
    collision: {
      exactScope: DESIGN_PARTNER_SCOPE_COLLISION.exactScope,
      groupId: DESIGN_PARTNER_SCOPE_COLLISION.groupId,
      groupOptionKey: DESIGN_PARTNER_SCOPE_COLLISION.groupOptionKey,
      exactOptionKey: DESIGN_PARTNER_SCOPE_COLLISION.exactOptionKey,
      mustRemainDistinct: true
    },
    preservedScopeFields: ["deviceScopes", "deviceScopeRefs", "scopeRefs", "rawAppScopeIds"]
  };
  return projectEnvelope(project);
}

function assertPartialSnapshot(snapshot) {
  if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)) {
    throw new TypeError("S2 requires a tenant-snapshot JSON object.");
  }
  if (snapshot.kind !== "defender-rbac-tenant-snapshot" || snapshot.status !== "partial") {
    throw new TypeError("S2 requires the valid partial tenant-snapshot fixture.");
  }
}

/**
 * Builds the complete, deterministic S1-S7 input set. The returned records are
 * setup inputs only: they deliberately contain neither participant observations
 * nor success scores. Hashing and persistence belong to the Node packaging
 * script so this domain factory stays free of clocks, I/O, and runtime state.
 */
export function createDesignPartnerFixtureDocuments({ partialSnapshot }) {
  assertPartialSnapshot(partialSnapshot);
  const documents = {
    S1: createS1ReferenceProject(),
    S2: cloneJson(partialSnapshot),
    S3: createS3RecoveryDescriptor(),
    S4: createS4MigrationProject(),
    S5: createS5FindingProject(),
    S6: createS6EvidenceDescriptor(),
    S7: createS7ScaleProject()
  };
  return SETUP_IDS.map(setupId => ({
    setupId,
    fileName: DESIGN_PARTNER_FIXTURE_FILES[setupId],
    contract: setupId === "S2"
      ? "tenant-snapshot"
      : ["S3", "S6"].includes(setupId)
        ? "setup-descriptor"
        : "project-envelope",
    classification: DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
    document: documents[setupId]
  }));
}
