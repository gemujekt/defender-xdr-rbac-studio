import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { runInNewContext } from "node:vm";

const requiredFiles = [
  ".node-version",
  ".github/workflows/ci.yml",
  ".github/workflows/release.yml",
  "index.html",
  "playwright.bff-no-server.config.mjs",
  "README.md",
  "PRIVACY.md",
  "SECURITY.md",
  "CODE_OF_CONDUCT.md",
  "GOVERNANCE.md",
  ".github/CODEOWNERS",
  "THIRD_PARTY_NOTICES.txt",
  "RESEARCH.md",
  "docs/architecture/current-state.md",
  "docs/architecture/large-list-rendering-decision.md",
  "docs/architecture/modularization-roadmap.md",
  "docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md",
  "docs/reference.md",
  "docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html",
  "docs/current-evidence-baseline.json",
  "community/policy-packs/README.md",
  "community/policy-packs/CONTRIBUTING.md",
  "community/policy-packs/packs/change-evidence-hygiene.json",
  "community/policy-packs/packs/device-scope-hygiene.json",
  "community/policy-packs/packs/identity-least-privilege.json",
  "docs/product/design-partner-consent-template.md",
  "docs/product/design-partner-session-observation-template.md",
  "docs/product/design-partner-validation-protocol.md",
  "docs/product/design-partner-validation-data-contract.md",
  "docs/product/design-partner-validation-report-template.md",
  "docs/product/manual-accessibility-observation-template.md",
  "docs/product/defender-coverage-validation-2026-12.md",
  "docs/product/strategic-roadmap.md",
  "docs/product/TENANT-FREE-DEVELOPMENT-AND-RELEASE.md",
  "docs/ui/interaction-and-layout-principles.md",
  "docs/adr/0002-resilient-runtime-snapshots.md",
  "docs/adr/0003-assisted-defender-rbac-restore.md",
  "docs/backup-and-restore.md",
  "docs/deployment.md",
  "docs/connectors/read-only-tenant.md",
  "schemas/project-envelope.schema.json",
  "schemas/community-policy-pack.schema.json",
  "schemas/evidence-bundle.schema.json",
  "schemas/finding-review.schema.json",
  "schemas/signed-evidence-bundle-envelope.schema.json",
  "schemas/tenant-snapshot.schema.json",
  "schemas/defender-action-definition-pack.schema.json",
  "schemas/defender-action-candidate-report.schema.json",
  "schemas/tenant-support-matrix.schema.json",
  "schemas/tenant-support-bundle.schema.json",
  "definitions/microsoft-defender-actions.v3.json",
  "definitions/tenant-support-matrix.v1.json",
  "schemas/signed-tenant-snapshot-envelope.schema.json",
  "fixtures/tenant-snapshots/manifest.json",
  "fixtures/tenant-snapshots/README.md",
  "fixtures/evidence-bundles/README.md",
  "fixtures/evidence-bundles/valid/community-policy-review.json",
  "scripts/build.mjs",
  "scripts/build-release-bundle.mjs",
  "scripts/check-environment.mjs",
  "scripts/check-generated-artifacts-clean.mjs",
  "scripts/check-release-readiness.mjs",
  "scripts/e2e-run-lock.mjs",
  "scripts/run-playwright-e2e.mjs",
  "scripts/update-manual-screenshots.mjs",
  "scripts/validate-design-partner-run.mjs",
  "scripts/build-design-partner-fixtures.mjs",
  "scripts/verify-community-policy-packs.mjs",
  "scripts/validate-import.mjs",
  "scripts/verify-reproducible-build.mjs",
  "scripts/verify-reproducible-release-bundle.mjs",
  "scripts/verify-release-bundle.mjs",
  "scripts/generate-snapshot-signing-key.mjs",
  "scripts/create-evidence-bundle.mjs",
  "scripts/generate-evidence-bundle-signing-key.mjs",
  "scripts/generate-third-party-notices.mjs",
  "scripts/integrity-cli-helpers.mjs",
  "scripts/sign-evidence-bundle.mjs",
  "scripts/sign-tenant-snapshot.mjs",
  "scripts/snapshot-signing-cli-helpers.mjs",
  "scripts/verify-signed-tenant-snapshot.mjs",
  "scripts/verify-signed-evidence-bundle.mjs",
  "scripts/plan-defender-rbac-restore.mjs",
  "scripts/diff-tenant-snapshots.mjs",
  "scripts/report-tenant-snapshot-impact.mjs",
  "scripts/check-tenant-capabilities.mjs",
  "scripts/run-tenant-contract-lab.mjs",
  "scripts/create-tenant-support-bundle.mjs",
  "scripts/create-defender-action-candidate-report.mjs",
  "scripts/word-definition-candidate-source.mjs",
  "scripts/serve-static.mjs",
  "scripts/serve-live-readonly.mjs",
  "scripts/local-loopback-http-security.mjs",
  "scripts/run-tenant-snapshot-sync.mjs",
  "scripts/build-live-demo-data.mjs",
  "scripts/build-html-user-guide.mjs",
  "scripts/build-html-application-manual.mjs",
  "scripts/build-html-usage-guides.mjs",
  "scripts/check-documentation-baseline.mjs",
  "scripts/html-guide-renderer.mjs",
  "docs/APPLICATION-MANUAL.html",
  "docs/SETUP-AND-DEPLOYMENT-STAGES.md",
  "docs/SETUP-AND-DEPLOYMENT-STAGES.html",
  "docs/GUIDE-SNAPSHOT-AND-APPLICATION.md",
  "docs/GUIDE-SNAPSHOT-AND-APPLICATION.html",
  "scripts/build-technical-delivery.mjs",
  "scripts/verify-reproducible-technical-delivery.mjs",
  "src/app/browser-import-trust.mjs",
  "src/app/browser-runtime.mjs",
  "src/app/node-import-trust.mjs",
  "src/application/apply-import-plan.mjs",
  "src/application/browser-recovery-mode.mjs",
  "src/application/contextual-help.mjs",
  "src/application/csv-import.mjs",
  "src/application/export-rows.mjs",
  "src/application/ui-labels.mjs",
  "src/application/import-text-assessment.mjs",
  "src/application/manual-guide.mjs",
  "src/application/read-only-bff-browser-client.mjs",
  "src/application/read-only-bff-query-service.mjs",
  "src/application/run-tenant-snapshot-sync.mjs",
  "src/application/tenant-contract-lab.mjs",
  "src/domain/community-policy-pack.mjs",
  "src/domain/community-policy-pack-compatibility.mjs",
  "src/domain/defender-rbac-restore-planner.mjs",
  "src/domain/design-partner-validation.mjs",
  "src/domain/design-partner-fixtures.mjs",
  "src/domain/access-holders.mjs",
  "src/domain/app-scope.mjs",
  "src/domain/defender-access-rules.mjs",
  "src/domain/effective-access-explorer.mjs",
  "src/domain/project-change-report.mjs",
  "src/domain/north-star-metrics.mjs",
  "src/domain/evidence-health.mjs",
  "src/domain/source-statement.mjs",
  "src/application/import-merge.mjs",
  "src/domain/evidence-bundle.mjs",
  "src/domain/signed-evidence-bundle.mjs",
  "src/domain/finding-review.mjs",
  "src/domain/import-review.mjs",
  "src/domain/sensitive-material.mjs",
  "src/domain/object-id.mjs",
  "src/domain/polling-sync-state.mjs",
  "src/domain/project-scenario-diff.mjs",
  "src/domain/project-semantics.mjs",
  "src/domain/tenant-snapshot-drift.mjs",
  "src/domain/tenant-snapshot-semantics.mjs",
  "src/domain/tenant-snapshot-timeline-diff.mjs",
  "src/domain/tenant-snapshot-impact-report.mjs",
  "src/domain/tenant-snapshot-project-mapping.mjs",
  "src/domain/unified-rbac-migration-plan.mjs",
  "src/domain/graph-index.mjs",
  "src/domain/graph-assignment-status.mjs",
  "src/domain/graph-action-mapping.mjs",
  "src/domain/defender-action-definition-pack.mjs",
  "src/domain/defender-action-candidate-report.mjs",
  "src/domain/tenant-support-matrix.mjs",
  "src/domain/tenant-capability-preflight.mjs",
  "src/domain/tenant-support-bundle.mjs",
  "src/infrastructure/importers/import-classification.mjs",
  "src/infrastructure/importers/project-envelope.mjs",
  "src/infrastructure/importers/import-schema-validation-core.mjs",
  "src/infrastructure/importers/import-schema-validation-api.mjs",
  "src/infrastructure/importers/import-schema-validation-browser.mjs",
  "src/infrastructure/importers/import-schema-validation.mjs",
  "src/infrastructure/importers/strict-json.mjs",
  "src/infrastructure/importers/tenant-snapshot-migration-core.mjs",
  "src/infrastructure/importers/tenant-snapshot-migration.mjs",
  "src/infrastructure/importers/tenant-snapshot-validation.mjs",
  "src/infrastructure/integrity/canonical-json.mjs",
  "src/infrastructure/integrity/evidence-bundle.mjs",
  "src/infrastructure/integrity/evidence-bundle-webcrypto.mjs",
  "src/infrastructure/integrity/evidence-bundle-schema-validation.mjs",
  "src/infrastructure/integrity/evidence-bundle-schema-validation-browser.mjs",
  "src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs",
  "src/infrastructure/integrity/signed-evidence-bundle-webcrypto.mjs",
  "src/infrastructure/integrity/ed25519-key-material.mjs",
  "src/infrastructure/integrity/signed-tenant-snapshot-envelope.mjs",
  "src/infrastructure/integrity/signed-tenant-snapshot-schema-validation.mjs",
  "src/infrastructure/integrity/tenant-snapshot-content-hash-core.mjs",
  "src/infrastructure/integrity/tenant-snapshot-content-hash-webcrypto.mjs",
  "src/infrastructure/integrity/tenant-snapshot-content-hash.mjs",
  "tests/signed-evidence-bundle-webcrypto.test.mjs",
  "tests/e2e/signed-evidence-roundtrip.spec.mjs",
  "tests/e2e/import-self-service.spec.mjs",
  "tests/e2e/startup-guard-and-import-entry.spec.mjs",
  "tests/e2e/manual-screenshot-capture.spec.mjs",
  "tests/e2e/defender-coverage-catalog.spec.mjs",
  "tests/e2e/workload-role-mappings.spec.mjs",
  "src/infrastructure/persistence/browser-project-repository.mjs",
  "src/infrastructure/persistence/browser-version-repository.mjs",
  "src/infrastructure/persistence/indexeddb-project-storage.mjs",
  "src/infrastructure/http/read-only-bff-http-server.mjs",
  "src/infrastructure/http/microsoft-get-transport.mjs",
  "src/infrastructure/auth/entra-client-credentials-token-provider.mjs",
  "src/infrastructure/collector/graph-tenant-snapshot-collector.mjs",
  "src/infrastructure/locks/file-lease-lock.mjs",
  "src/infrastructure/persistence/file-tenant-snapshot-store.mjs",
  "src/presentation/index.template.html",
  "src/application/snapshot-import-recovery.mjs",
  "docs/architecture/resilient-snapshot-import.md",
  "tests/import-review.test.mjs",
  "tests/csv-import.test.mjs",
  "tests/apply-import-plan.test.mjs",
  "tests/browser-recovery-mode.test.mjs",
  "src/app/edit-history.mjs",
  "tests/edit-history.test.mjs",
  "tests/contextual-help.test.mjs",
  "tests/ui-labels.test.mjs",
  "tests/manual-guide.test.mjs",
  "tests/html-guide-renderer.test.mjs",
  "tests/project-envelope.test.mjs",
  "tests/import-schema-validation.test.mjs",
  "tests/import-text-assessment.test.mjs",
  "tests/snapshot-import-recovery.test.mjs",
  "tests/browser-node-import-parity.test.mjs",
  "tests/import-performance-budget.test.mjs",
  "tests/e2e-run-lock.test.mjs",
  "tests/release-bundle.test.mjs",
  "tests/release-workflow.test.mjs",
  "tests/technical-delivery.test.mjs",
  "tests/project-semantics.test.mjs",
  "tests/browser-project-repository.test.mjs",
  "tests/browser-version-repository.test.mjs",
  "tests/indexeddb-project-storage.test.mjs",
  "tests/read-only-bff-query-service.test.mjs",
  "tests/read-only-bff-http-server.test.mjs",
  "tests/read-only-bff-browser-client.test.mjs",
  "tests/live-readonly-preview.test.mjs",
  "tests/microsoft-get-transport.test.mjs",
  "tests/entra-client-credentials-token-provider.test.mjs",
  "tests/file-lease-lock.test.mjs",
  "tests/file-tenant-snapshot-store.test.mjs",
  "tests/graph-tenant-snapshot-collector.test.mjs",
  "tests/live-sync-composition.test.mjs",
  "tests/live-sync-large-tenant.test.mjs",
  "tests/run-tenant-snapshot-sync-cli.test.mjs",
  "tests/community-policy-pack.test.mjs",
  "tests/community-policy-pack-starter-kit.test.mjs",
  "tests/evidence-health.test.mjs",
  "tests/source-statement.test.mjs",
  "tests/import-merge.test.mjs",
  "tests/evidence-bundle.test.mjs",
  "tests/evidence-bundle-webcrypto.test.mjs",
  "tests/signed-evidence-bundle.test.mjs",
  "tests/signed-evidence-bundle-cli.test.mjs",
  "tests/access-holders.test.mjs",
  "tests/app-scope.test.mjs",
  "tests/defender-access-rules.test.mjs",
  "tests/effective-access-explorer.test.mjs",
  "tests/project-change-report.test.mjs",
  "tests/e2e/access-answers.spec.mjs",
  "tests/e2e/support/access-answers.mjs",
  "tests/e2e/support/access-oracle.mjs",
  "tests/e2e/access-holders.spec.mjs",
  "tests/e2e/data-state-changes.spec.mjs",
  "tests/e2e/data-provenance.spec.mjs",
  "tests/e2e/import-merge-safety.spec.mjs",
  "tests/e2e/support/data-state-files.mjs",
  "tests/north-star-metrics.test.mjs",
  "tests/finding-review.test.mjs",
  "tests/project-scenario-diff.test.mjs",
  "tests/project-scenario-diff-performance.test.mjs",
  "tests/project-scenario-diff-equivalence.test.mjs",
  "tests/tenant-snapshot-semantics.test.mjs",
  "tests/tenant-snapshot-fixtures.test.mjs",
  "tests/validate-import-cli.test.mjs",
  "tests/data-cli-contract.test.mjs",
  "tests/canonical-json.test.mjs",
  "tests/signed-tenant-snapshot.test.mjs",
  "tests/signed-tenant-snapshot-cli.test.mjs",
  "tests/tenant-snapshot-drift.test.mjs",
  "tests/tenant-snapshot-timeline-diff.test.mjs",
  "tests/tenant-snapshot-impact-report.test.mjs",
  "tests/tenant-contract-lab.test.mjs",
  "tests/tenant-snapshot-project-mapping.test.mjs",
  "tests/run-tenant-snapshot-sync.test.mjs",
  "tests/defender-rbac-restore-planner.test.mjs",
  "tests/defender-rbac-restore-planner-cli.test.mjs",
  "tests/design-partner-validation.test.mjs",
  "tests/design-partner-fixtures.test.mjs",
  "tests/export-rows.test.mjs",
  "tests/export-fixture-project.mjs",
  "tests/graph-index.test.mjs",
  "tests/graph-action-mapping.test.mjs",
  "tests/graph-contract-check.test.mjs",
  "tests/npm-audit-record.test.mjs",
  "scripts/check-npm-audit.mjs",
  "docs/security/npm-audit-summary.json",
  "docs/security/vex.cdx.json",
  "SUPPLY-CHAIN.md",
  "scripts/graph-contract-check.mjs",
  "scripts/check-graph-contract.mjs",
  ".github/workflows/graph-contract.yml",
  ".github/workflows/macos.yml",
  "tests/defender-action-definition-pack.test.mjs",
  "tests/defender-action-candidate-report.test.mjs",
  "tests/tenant-support-matrix.test.mjs",
  "tests/tenant-capability-preflight.test.mjs",
  "tests/tenant-support-bundle.test.mjs",
  "tests/powershell-exporter-static.test.mjs",
  "Initialize-DefenderRbacAccess.ps1",
  "tests/powershell/InitializeDefenderRbacAccess.Tests.ps1",
  "tests/powershell/PrincipalResolution.Tests.ps1",
  "tests/powershell/CanonicalJsonParity.Tests.ps1",
  "tests/powershell/SignIn.Tests.ps1",
  "fixtures/canonical-json/rfc8785-vectors.json",
  "tests/check-environment.test.mjs",
  "tests/unified-rbac-migration-plan.test.mjs",
  "tests/e2e/cross-browser-core.spec.mjs",
  "tests/e2e/browser-import-slo.spec.mjs",
  "tests/e2e/community-policy-pack-upgrade.spec.mjs",
  "tests/e2e/guided-core-workflow.spec.mjs",
  "tests/e2e/snapshot-repair-and-replace.spec.mjs",
  "tests/e2e/snapshot-import-regression.spec.mjs",
  "tests/e2e/multitab-persistence-conflict.spec.mjs",
  "tests/e2e/storage-failure-resilience.spec.mjs",
  "tests/e2e/notices-and-header.spec.mjs",
  "tests/e2e/ui-polish.spec.mjs",
  "tests/e2e/multitab-version-persistence.spec.mjs",
  "tests/e2e/read-only-bff-live.spec.mjs",
  "tests/e2e/terminology.spec.mjs",
  "tests/e2e/report-exports.spec.mjs",
  "tests/e2e/graph-paths.spec.mjs",
  "tests/e2e/export-content.spec.mjs",
  "tests/e2e/visual-regression.spec.mjs",
  "tests/e2e/visual-regression.spec.mjs-snapshots/overview-light-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/effective-access-principal-path-light-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/plan-active-local-diff-light-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/overview-workflow-320-light-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/matrix-draft-light-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/appearance-error-dark-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/file-snapshot-read-only-dark-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/scopes-mobile-read-only-dark-darwin.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/overview-light-linux.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/effective-access-principal-path-light-linux.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/plan-active-local-diff-light-linux.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/overview-workflow-320-light-linux.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/matrix-draft-light-linux.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/appearance-error-dark-linux.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/file-snapshot-read-only-dark-linux.png",
  "tests/e2e/visual-regression.spec.mjs-snapshots/scopes-mobile-read-only-dark-linux.png",
  "tests/layout-e2e.mjs",
  "fixtures/design-partner/README.md",
  "fixtures/design-partner/generated/S1-reference-analysis.project.json",
  "fixtures/design-partner/generated/S2-partial-import.snapshot.json",
  "fixtures/design-partner/generated/S3-recovery.setup.json",
  "fixtures/design-partner/generated/S4-migration.project.json",
  "fixtures/design-partner/generated/S5-finding-review.project.json",
  "fixtures/design-partner/generated/S6-evidence-continuity.setup.json",
  "fixtures/design-partner/generated/S7-scale.project.json",
  "fixtures/design-partner/generated/manifest.json"
];

for (const file of requiredFiles) {
  assert.ok(existsSync(file), `Required project file is missing: ${file}`);
}

const html = readFileSync("index.html", "utf8");
const offlineHtml = readFileSync("dist/defender-xdr-rbac-studio.html", "utf8");
const htmlTemplate = readFileSync("src/presentation/index.template.html", "utf8");
assert.match(htmlTemplate, /\/\*__DEFENDER_RBAC_RUNTIME_BUNDLE__\*\//, "Presentation template must declare the shared-runtime build marker.");
assert.match(htmlTemplate, /\/\*__DEFENDER_RBAC_LEGAL_NOTICES__\*\//, "Presentation template must declare the legal-notices build marker.");
assert.doesNotMatch(html, /\/\*__DEFENDER_RBAC_RUNTIME_BUNDLE__\*\//, "Generated HTML must contain the bundled shared runtime, not its source marker.");
assert.doesNotMatch(html, /\/\*__DEFENDER_RBAC_LEGAL_NOTICES__\*\//, "Generated HTML must contain embedded legal notices, not its source marker.");
assert.match(html, /connect-src 'self'/, "Hosted HTML must allow only same-origin BFF requests.");
assert.doesNotMatch(html, /connect-src 'none'/, "Hosted HTML must not intersect its same-origin BFF policy with an offline network ban.");
assert.match(offlineHtml, /connect-src 'none'/, "Offline HTML must retain the hard no-network CSP boundary.");
assert.doesNotMatch(offlineHtml, /connect-src 'self'/, "Offline HTML must not enable same-origin network access.");
assert.match(html, /<template id="legalNotices"><pre>PROJECT LICENSE[\s\S]*Third-Party Notices/);
const sharedRuntime = html.match(/<script id="sharedRuntime">([\s\S]*?)<\/script>/);
assert.ok(sharedRuntime?.[1]?.trim(), "The generated shared browser runtime is missing.");
new Function(sharedRuntime[1]);
assert.doesNotMatch(sharedRuntime[1], /\bnew\s+Function\b|\bFunction\s*\(/, "Shared browser runtime must remain compatible with the no-unsafe-eval CSP.");
const offlineRuntimeContext = { console, TextEncoder, TextDecoder, structuredClone };
runInNewContext(sharedRuntime[1], offlineRuntimeContext, { filename: "sharedRuntime.js" });
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.validateCommunityPolicyPack,
  "function",
  "Shared browser runtime must initialize without Web Crypto so file:// can boot."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.validateCommunityPolicyPackPublication,
  "function",
  "Shared browser runtime must expose the fail-closed Community Policy Pack publication contract."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.assessCommunityPolicyPackUpgrade,
  "function",
  "Shared browser runtime must expose the deterministic Community Policy Pack upgrade contract."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.exploreEffectiveAccess,
  "function",
  "Shared browser runtime must expose the tested Effective Access domain."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.mapGraphActions,
  "function",
  "Shared browser runtime must expose the fail-closed Graph action mapping domain."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.createEvidenceBundle,
  "function",
  "Shared browser runtime must expose the deterministic Evidence Bundle builder."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.verifySignedEvidenceBundle,
  "function",
  "Shared browser runtime must expose the fail-closed WebCrypto signed Evidence Bundle verifier."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.computeEvidenceReviewStateHash,
  "function",
  "Shared browser runtime must expose the domain-separated review-state binding."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.evidenceReviewStateProjection,
  "function",
  "Shared browser runtime must expose the stable fachliche Evidence review projection."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.createSignedEvidenceVerificationReceiptId,
  "function",
  "Shared browser runtime must expose the derived signed Evidence receipt identity."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.signedEvidenceVerificationReceiptFingerprint,
  "function",
  "Shared browser runtime must expose the session-only signed Evidence receipt equality token."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.buildUnifiedRbacMigrationPlan,
  "function",
  "Shared browser runtime must expose the read-only Unified RBAC migration planner."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.openBrowserVersionRepository,
  "function",
  "Shared browser runtime must expose the strict version repository."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.createBrowserRecoveryMode,
  "function",
  "Shared browser runtime must expose the explicit recovery-only state policy."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.browserRecoveryActionAllowed,
  "function",
  "Shared browser runtime must expose the fail-closed recovery action allowlist."
);
assert.equal(
  typeof offlineRuntimeContext.DefenderRbacRuntime?.createReadOnlyBffClient,
  "function",
  "Shared browser runtime must expose the fixed same-origin read-only BFF client."
);
const runtime = html.match(/<script id="appRuntime">([\s\S]*?)<\/script>/);
assert.ok(runtime, "The self-contained application runtime is missing.");
new Function(runtime[1]);
assert.doesNotMatch(html, /text-transform\s*:\s*uppercase/i);

const packageDocument = JSON.parse(readFileSync("package.json", "utf8"));
const buildManifest = JSON.parse(readFileSync("dist/build-manifest.json", "utf8"));
assert.equal(buildManifest.reproducible, true);
assert.ok(Array.isArray(buildManifest.inputs) && buildManifest.inputs.length > 0, "Build manifest must attest hashed source inputs.");
for (const path of [".node-version", "scripts/build.mjs", "src/presentation/index.template.html", "src/app/browser-runtime.mjs", "schemas/project-envelope.schema.json", "schemas/tenant-snapshot.schema.json", "package-lock.json"]) {
  const input = buildManifest.inputs.find(item => item.path === path);
  assert.ok(input, `Build manifest is missing input provenance for ${path}.`);
  assert.match(input.sha256, /^[a-f0-9]{64}$/);
  assert.ok(Number.isSafeInteger(input.bytes) && input.bytes > 0);
}
assert.equal(packageDocument.packageManager, "npm@11.11.0");
assert.equal(packageDocument.scripts.test, "npm run test:e2e", "The default test command must execute the real browser E2E contract.");
assert.equal(packageDocument.scripts["test:static"], "node tests/layout-e2e.mjs", "The static layout regression must remain explicitly available without masquerading as E2E.");
assert.equal(
  packageDocument.scripts["test:ui-content"],
  "node tests/contextual-help.test.mjs && node tests/ui-labels.test.mjs && node tests/manual-guide.test.mjs",
  "The UI content, contextual help, and manual contracts must remain available as one focused test command."
);
assert.equal(packageDocument.scripts["usage:html"], "node scripts/build-html-usage-guides.mjs");
assert.equal(
  packageDocument.scripts["usage:html:check"],
  "node scripts/build-html-usage-guides.mjs --check",
  "The usage documentation must stay drift-checked."
);
assert.ok(
  packageDocument.scripts.verify.includes("npm run usage:html:check"),
  "The verify chain must keep the usage documentation in sync."
);
assert.equal(packageDocument.scripts.doctor, "node scripts/check-environment.mjs", "Operators must be able to diagnose the local environment before the first start.");
assert.equal(packageDocument.scripts["generated:check-clean"], "node scripts/check-generated-artifacts-clean.mjs");
assert.equal(packageDocument.scripts["notices:generate"], "node scripts/generate-third-party-notices.mjs");
assert.equal(packageDocument.scripts["release:check"], "node scripts/check-release-readiness.mjs");
assert.equal(packageDocument.scripts["release:bundle"], "node scripts/build-release-bundle.mjs");
assert.equal(packageDocument.scripts["release:bundle:check"], "node scripts/verify-release-bundle.mjs");
assert.equal(packageDocument.scripts["delivery:package"], "npm run guide:html && npm run usage:html && npm run manual:html && node scripts/verify-reproducible-technical-delivery.mjs");
assert.equal(packageDocument.scripts["test:release-bundle"], "node tests/release-bundle.test.mjs");
assert.equal(packageDocument.scripts["test:release-workflow"], "node tests/release-workflow.test.mjs");
assert.equal(packageDocument.scripts["test:technical-delivery"], "node tests/technical-delivery.test.mjs");
assert.equal(packageDocument.scripts["verify:release-reproducible"], "node scripts/verify-reproducible-release-bundle.mjs");
assert.equal(packageDocument.scripts["verify:technical-delivery-reproducible"], "node scripts/verify-reproducible-technical-delivery.mjs");
assert.equal(packageDocument.scripts["evidence:create"], "node scripts/create-evidence-bundle.mjs");
assert.equal(packageDocument.scripts["evidence:keygen"], "node scripts/generate-evidence-bundle-signing-key.mjs");
assert.equal(packageDocument.scripts["evidence:sign"], "node scripts/sign-evidence-bundle.mjs");
assert.equal(packageDocument.scripts["evidence:verify"], "node scripts/verify-signed-evidence-bundle.mjs");
assert.equal(packageDocument.scripts["validation:check"], "node scripts/validate-design-partner-run.mjs");
assert.equal(packageDocument.scripts["fixtures:build"], "node scripts/build-design-partner-fixtures.mjs");
assert.equal(packageDocument.scripts["fixtures:check"], "node scripts/build-design-partner-fixtures.mjs --check");
assert.equal(packageDocument.scripts["test:design-partner-fixtures"], "node tests/design-partner-fixtures.test.mjs");
assert.equal(packageDocument.scripts["test:persistence"], "node tests/browser-recovery-mode.test.mjs && node tests/browser-project-repository.test.mjs && node tests/indexeddb-project-storage.test.mjs && node tests/browser-version-repository.test.mjs");
assert.equal(packageDocument.scripts["test:bff"], "node tests/read-only-bff-query-service.test.mjs && node tests/read-only-bff-http-server.test.mjs && node tests/read-only-bff-browser-client.test.mjs");
assert.equal(
  packageDocument.scripts["test:live-sync"],
  "node tests/entra-client-credentials-token-provider.test.mjs && node tests/microsoft-get-transport.test.mjs && node tests/file-lease-lock.test.mjs && node tests/file-tenant-snapshot-store.test.mjs && node tests/graph-tenant-snapshot-collector.test.mjs && node tests/run-tenant-snapshot-sync.test.mjs && node tests/live-sync-composition.test.mjs && node tests/run-tenant-snapshot-sync-cli.test.mjs && node tests/live-sync-large-tenant.test.mjs",
  "The live sync building blocks must stay wired into one dedicated test entry point."
);
assert.equal(packageDocument.scripts["sync:tenant"], "node scripts/run-tenant-snapshot-sync.mjs");
assert.equal(
  packageDocument.scripts["dev:live:connected"],
  "npm run build && node scripts/serve-live-readonly.mjs --port 8765 --root . --store-dir var/live-store",
  "The connected live preview must serve the durable sync store, not the snapshot directory."
);
assert.equal(packageDocument.scripts["test:microsoft-read"], "node tests/microsoft-get-transport.test.mjs");
assert.equal(packageDocument.scripts["community-packs:check"], "node scripts/verify-community-policy-packs.mjs");
assert.equal(packageDocument.scripts["test:community-packs"], "node tests/community-policy-pack.test.mjs && node tests/community-policy-pack-starter-kit.test.mjs");
assert.equal(packageDocument.scripts["test:north-star"], "node tests/north-star-metrics.test.mjs");
// The tenant-free development and support chain is pinned like every other contract:
// without these assertions its steps could be dropped from verify without a failing check.
assert.equal(packageDocument.scripts["docs:baseline:check"], "node scripts/check-documentation-baseline.mjs");
assert.equal(packageDocument.scripts["notices:check"], "node scripts/generate-third-party-notices.mjs --check");
assert.ok(packageDocument.scripts.verify.includes("npm run notices:check"), "verify must re-derive the third-party notices instead of only checking git cleanliness.");
assert.equal(packageDocument.scripts["definitions:check"], "node tests/defender-action-definition-pack.test.mjs && node tests/tenant-support-matrix.test.mjs && node tests/defender-action-candidate-report.test.mjs");
assert.equal(packageDocument.scripts["definitions:candidates"], "node scripts/create-defender-action-candidate-report.mjs");
assert.equal(packageDocument.scripts["contract:lab"], "node scripts/run-tenant-contract-lab.mjs");
assert.equal(packageDocument.scripts["tenant:preflight"], "node scripts/check-tenant-capabilities.mjs");
assert.equal(packageDocument.scripts["support:bundle"], "node scripts/create-tenant-support-bundle.mjs");
assert.equal(packageDocument.scripts["snapshot:impact"], "node scripts/report-tenant-snapshot-impact.mjs");
for (const requiredVerifyStep of ["npm run docs:baseline:check", "npm run definitions:check", "npm run contract:lab"]) {
  assert.ok(
    packageDocument.scripts.verify.includes(requiredVerifyStep),
    `verify must keep running ${requiredVerifyStep}.`
  );
}
const expectedPlaywrightScripts = {
  "test:e2e": "node scripts/run-playwright-e2e.mjs",
  "test:e2e:chromium": "node scripts/run-playwright-e2e.mjs --project=chromium",
  "test:e2e:bff:no-server": "node scripts/run-playwright-e2e.mjs --config=playwright.bff-no-server.config.mjs",
  "test:e2e:cross-browser": "node scripts/run-playwright-e2e.mjs tests/e2e/cross-browser-core.spec.mjs",
  "test:e2e:workflow": "node scripts/run-playwright-e2e.mjs tests/e2e/guided-core-workflow.spec.mjs --project=chromium",
  "test:e2e:evidence-roundtrip": "node scripts/run-playwright-e2e.mjs tests/e2e/signed-evidence-roundtrip.spec.mjs --project=chromium",
  "test:e2e:import-slo": "node scripts/run-playwright-e2e.mjs tests/e2e/browser-import-slo.spec.mjs --project=chromium",
  "test:e2e:community-packs": "node scripts/run-playwright-e2e.mjs tests/e2e/assurance-workflow.spec.mjs tests/e2e/community-policy-pack-upgrade.spec.mjs --project=chromium",
  "test:a11y": "node scripts/run-playwright-e2e.mjs tests/e2e/accessibility.spec.mjs"
};
const configuredPlaywrightScripts = Object.keys(packageDocument.scripts)
  .filter(name => name === "test:e2e" || name.startsWith("test:e2e:") || name === "test:a11y")
  .sort();
assert.deepEqual(
  configuredPlaywrightScripts,
  Object.keys(expectedPlaywrightScripts).sort(),
  "Every package-level Playwright entry point must be enumerated by the shared E2E lock contract."
);
for (const [name, command] of Object.entries(expectedPlaywrightScripts)) {
  assert.equal(packageDocument.scripts[name], command, `${name} must acquire the shared worktree lock before build and Playwright.`);
}
assert.equal(packageDocument.scripts["test:playwright-lock"], "node tests/e2e-run-lock.test.mjs");
const e2eRunnerSource = readFileSync("scripts/run-playwright-e2e.mjs", "utf8");
const runBoundary = e2eRunnerSource.slice(e2eRunnerSource.indexOf("export async function runPlaywrightE2e"));
assert.ok(
  runBoundary.indexOf("acquireE2eRunLock") >= 0
    && runBoundary.indexOf("acquireE2eRunLock") < runBoundary.indexOf("runChild(buildScript"),
  "The shared E2E lock must be acquired before the generated build starts."
);
const playwrightConfig = readFileSync("playwright.config.mjs", "utf8");
assert.match(playwrightConfig, /reuseExistingServer:\s*false/, "Each guarded invocation must retain exclusive ownership of its Playwright server.");
assert.match(playwrightConfig, /process\.env\.DEFENDER_E2E_PORT \?\? "8766"/, "The Playwright server port must be overrideable for parallel worktrees and occupied developer ports.");
assert.match(playwrightConfig, /e2ePort < 1024 \|\| e2ePort > 65_535/, "The overrideable Playwright port must be range-checked before it enters the server command.");
assert.match(playwrightConfig, /command: `node scripts\/serve-static\.mjs --port \$\{e2ePort\} --root \.`/, "The validated Playwright port must configure the owned static server.");
assert.match(playwrightConfig, /baseURL: e2eOrigin/, "Browser clients must use the same validated Playwright origin.");
for (const testPath of [
  "tests/e2e/entity-inventory-deeplinks.spec.mjs",
  "tests/e2e/multitab-version-persistence.spec.mjs"
]) {
  const testSource = readFileSync(testPath, "utf8");
  assert.doesNotMatch(testSource, /https?:\/\/127\.0\.0\.1:8766/, `${testPath} must not hard-code the Playwright server origin.`);
  assert.match(testSource, /new URL\(baseURL\)\.origin/, `${testPath} must derive permission origins from the configured baseURL.`);
}
assert.match(packageDocument.scripts.dev, /node scripts\/serve-static\.mjs/);
assert.doesNotMatch(packageDocument.scripts.dev, /python/i);
assert.equal(readFileSync(".node-version", "utf8").trim(), "24.14.1");
const ciWorkflow = readFileSync(".github/workflows/ci.yml", "utf8");
assert.match(ciWorkflow, /node-version-file:\s*\.node-version/);
assert.match(ciWorkflow, /npm install --global npm@11\.11\.0/);
assert.equal([...ciWorkflow.matchAll(/npm audit --omit=dev --audit-level=high/g)].length, 1);
assert.match(ciWorkflow, /npm ci --ignore-scripts[\s\S]*?npm audit --omit=dev --audit-level=high[\s\S]*?Build generated artifacts/);
assert.match(ciWorkflow, /Build generated artifacts[\s\S]*?npm run build[\s\S]*?Require tracked generated artifacts to be current[\s\S]*?npm run generated:check-clean[\s\S]*?Verify project[\s\S]*?npm run verify/);
assert.match(ciWorkflow, /powershell-windows:[\s\S]*?runs-on:\s*windows-2025[\s\S]*?npm ci --omit=dev --ignore-scripts[\s\S]*?4799A560B7C312FBC1AE5209724A5CDDD3F1E626257685AF43B6BB57112758E3[\s\S]*?PowerShell-7\.4\.16-win-x64\.zip[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/);
// Linux x64/arm64 catch platform-specific file-system and HTTP paths. macOS has
// its own workflow, because GitHub does not always assign a macOS runner.
assert.match(ciWorkflow, /powershell-unix:[\s\S]*?ubuntu-24\.04-arm[\s\S]*?powershell-7\.4\.16-linux-arm64\.tar\.gz[\s\S]*?9ef15313aff603031a7d6d62324da5f742f98e1c09172c93b0965f6b4e343f06[\s\S]*?npm ci --omit=dev --ignore-scripts[\s\S]*?PowerShell 7\.4\.16 archive digest mismatch[\s\S]*?Install-Module Pester -RequiredVersion 5\.7\.1[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/);
assert.doesNotMatch(ciWorkflow, /macos/i);
const macosWorkflow = readFileSync(".github/workflows/macos.yml", "utf8");
assert.match(macosWorkflow, /runs-on:\s*macos-15[\s\S]*?d1372333e44fae9fa1613f694e363fb2c714e1fc2fee08ee7a376da9b97365b8[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/);
const releaseWorkflow = readFileSync(".github/workflows/release.yml", "utf8");
const releaseBundleBuilder = readFileSync("scripts/build-release-bundle.mjs", "utf8");
assert.match(releaseBundleBuilder, /\["sbom", "--sbom-format", "cyclonedx", "--omit=dev"\]/);
assert.match(releaseBundleBuilder, /delete sbomBase\.serialNumber;[\s\S]*?delete sbomBase\.metadata\.timestamp;/);
assert.match(releaseBundleBuilder, /sourceDateIso\(sourceDateEpoch\)/);
assert.match(releaseBundleBuilder, /deterministicUuid\(inputSha256\)/);
assert.match(releaseWorkflow, /- "v\*\.\*\.\*"/);
assert.match(releaseWorkflow, /Require tag and package version parity/);
assert.match(releaseWorkflow, /stable vX\.Y\.Z version/);
assert.equal([...releaseWorkflow.matchAll(/npm audit --omit=dev --audit-level=high/g)].length, 1);
assert.match(releaseWorkflow, /npm ci --ignore-scripts[\s\S]*?npm audit --omit=dev --audit-level=high[\s\S]*?Require tag and package version parity/);
assert.match(releaseWorkflow, /Enforce community release decisions[\s\S]*?npm run release:check[\s\S]*?Build generated artifacts[\s\S]*?npm run generated:check-clean[\s\S]*?Verify project/);
assert.match(releaseWorkflow, /git show -s --format=%ct "\$GITHUB_SHA"/);
assert.match(releaseWorkflow, /npm run verify:release-reproducible -- --source-date-epoch "\$SOURCE_DATE_EPOCH" --require-license --match-build-root \./);
assert.match(releaseWorkflow, /powershell-windows:[\s\S]*?runs-on:\s*windows-2025[\s\S]*?npm ci --omit=dev --ignore-scripts[\s\S]*?4799A560B7C312FBC1AE5209724A5CDDD3F1E626257685AF43B6BB57112758E3[\s\S]*?PowerShell-7\.4\.16-win-x64\.zip[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/);
// GitHub does not always assign a macOS runner, so macOS is tested in macos.yml only.
assert.doesNotMatch(releaseWorkflow, /runs-on:\s*macos|os:\s*macos/);
assert.match(releaseWorkflow, /powershell-unix:[\s\S]*?ubuntu-24\.04-arm[\s\S]*?powershell-7\.4\.16-linux-arm64\.tar\.gz[\s\S]*?9ef15313aff603031a7d6d62324da5f742f98e1c09172c93b0965f6b4e343f06[\s\S]*?npm ci --omit=dev --ignore-scripts[\s\S]*?PowerShell 7\.4\.16 archive digest mismatch[\s\S]*?Install-Module Pester -RequiredVersion 5\.7\.1[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/);
assert.match(releaseWorkflow, /publish:[\s\S]*?needs:\s*\[verify, powershell-windows, powershell-unix\]/);
assert.match(releaseWorkflow, /actions\/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\.0\.2/);
assert.match(releaseWorkflow, /artifact_id:\s*\$\{\{ steps\.upload_release_bundle\.outputs\.artifact-id \}\}/);
assert.match(releaseWorkflow, /actions\/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\.0\.2/);
assert.match(releaseWorkflow, /artifact-ids:\s*\$\{\{ needs\.verify\.outputs\.artifact_id \}\}[\s\S]*?digest-mismatch:\s*error/);
assert.match(releaseWorkflow, /gh api "repos\/\$GITHUB_REPOSITORY\/actions\/artifacts\/\$EXPECTED_ARTIFACT_ID"[\s\S]*?server_digest#sha256:[\s\S]*?EXPECTED_ARTIFACT_DIGEST#sha256:/);
assert.match(releaseWorkflow, /EXPECTED_ARTIFACT_DIGEST:[\s\S]*?EXPECTED_MANIFEST_SHA256:[\s\S]*?EXPECTED_PAYLOAD_SHA256:/);
assert.match(releaseWorkflow, /sha256sum -c RELEASE-SHA256SUMS/);
assert.match(releaseWorkflow, /assets=\([^\n]*\$bundle\/defender-xdr-rbac-studio\.html[^\n]*\$bundle\/release-bundle-manifest\.json[^\n]*\$bundle\/RELEASE-SHA256SUMS/);
assert.match(releaseWorkflow, /gh release create/);
const publishWorkflow = releaseWorkflow.slice(releaseWorkflow.indexOf("\n  publish:"));
assert.ok(publishWorkflow.length > 0, "Release workflow must define a publish job.");
assert.doesNotMatch(publishWorkflow, /actions\/checkout|actions\/setup-node|\bnpm\b|\bnpx\b|npm sbom|Build release assets/, "Publish must promote without checkout, install, or rebuild.");
const staticServer = readFileSync("scripts/serve-static.mjs", "utf8");
for (const header of ["Content-Security-Policy", "Permissions-Policy", "Referrer-Policy", "X-Frame-Options"]) {
  assert.match(staticServer, new RegExp(header), `Static server must emit ${header}.`);
}

const schema = JSON.parse(readFileSync("schemas/tenant-snapshot.schema.json", "utf8"));
assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
assert.equal(schema.title, "Defender XDR RBAC tenant snapshot");
assert.equal(schema.properties.schemaVersion.const, "1.0.0");
assert.ok(schema.required.includes("contentHash"));
const projectSchema = JSON.parse(readFileSync("schemas/project-envelope.schema.json", "utf8"));
assert.equal(projectSchema.title, "Defender XDR RBAC project envelope");
assert.equal(projectSchema.properties.envelopeVersion.const, 2);
const appRelease = htmlTemplate.match(/const APP_RELEASE\s*=\s*"([^"]+)";/);
assert.ok(appRelease, "Presentation template must declare APP_RELEASE.");
assert.equal(appRelease[1], packageDocument.version, "APP_RELEASE must match package.json version.");
const exporterModule = readFileSync("src/powershell/DefenderRbacSnapshot.psm1", "utf8");
assert.equal(exporterModule.match(/\$script:ExporterRelease = '([^']+)'/u)?.[1], packageDocument.version, "ExporterRelease must match package.json version.");
const importAssessment = readFileSync("src/application/import-text-assessment.mjs", "utf8");
const exporterLimit = name => Number(exporterModule.match(new RegExp(`\\$script:${name} = (\\d+)L?\\n`, "u"))?.[1]);
const mebibytes = Number(importAssessment.match(/IMPORT_FILE_MAX_BYTES = (\d+) \* 1024 \* 1024;/u)?.[1]);
assert.equal(exporterLimit("ApplicationImportMaxBytes"), mebibytes * 1024 * 1024, "The exporter must warn at the file size limit of the application.");
assert.equal(exporterLimit("ApplicationImportMaxValues"), Number(importAssessment.match(/IMPORT_MAX_VALUES = ([\d_]+);/u)?.[1].replaceAll("_", "")), "The exporter must warn at the value limit of the application.");
assert.equal(exporterLimit("ApplicationProjectMaxPrincipals"), Number(htmlTemplate.match(/PROJECT_PRINCIPAL_LIMIT = (\d+);/u)?.[1]), "The exporter must warn at the principal limit of the application.");
const signedSchema = JSON.parse(readFileSync("schemas/signed-tenant-snapshot-envelope.schema.json", "utf8"));
assert.equal(signedSchema.title, "Signed Defender XDR RBAC tenant snapshot envelope");
assert.equal(signedSchema.properties.signature.properties.algorithm.const, "Ed25519");
assert.equal(signedSchema.properties.signature.properties.canonicalization.const, "RFC8785");

const testSuites = [
  ["scripts/build.mjs", "Generated build artifact freshness suite", ["--check", "--quiet"]],
  ["scripts/verify-reproducible-build.mjs", "Reproducible build suite"],
  ["tests/layout-e2e.mjs", "Layout and editability regression suite"],
  ["tests/import-review.test.mjs", "Import review domain suite"],
  ["tests/csv-import.test.mjs", "CSV role list import suite"],
  ["tests/project-envelope.test.mjs", "Project envelope suite"],
  ["tests/import-schema-validation.test.mjs", "Import schema validation suite"],
  ["tests/import-text-assessment.test.mjs", "Shared import text assessment suite"],
  ["tests/snapshot-import-recovery.test.mjs", "Tenant snapshot controlled recovery suite"],
  ["tests/browser-node-import-parity.test.mjs", "Generated browser and Node import trust parity suite"],
  ["tests/import-performance-budget.test.mjs", "Large import performance budget suite"],
  ["tests/contextual-help.test.mjs", "Contextual help content contract suite"],
  ["tests/ui-labels.test.mjs", "UI label and source-value preservation suite"],
  ["tests/manual-guide.test.mjs", "Manual structure and contextual-help target suite"],
  ["tests/html-guide-renderer.test.mjs", "HTML guide renderer safe-link contract suite"],
  ["tests/e2e-run-lock.test.mjs", "Atomic per-worktree E2E run lock suite"],
  ["tests/release-bundle.test.mjs", "Deterministic release bundle and fail-closed verification suite"],
  ["tests/release-workflow.test.mjs", "Build-once release workflow contract suite"],
  ["tests/technical-delivery.test.mjs", "Closed-source reproducible technical delivery suite"],
  ["tests/project-semantics.test.mjs", "Project semantic validation suite"],
  ["tests/browser-project-repository.test.mjs", "Browser project repository suite"],
  ["tests/browser-version-repository.test.mjs", "Browser version repository suite"],
  ["tests/indexeddb-project-storage.test.mjs", "IndexedDB project storage and migration suite"],
  ["tests/read-only-bff-query-service.test.mjs", "Read-only BFF query service and trust parity suite"],
  ["tests/read-only-bff-http-server.test.mjs", "Read-only BFF HTTP security boundary suite"],
  ["tests/read-only-bff-browser-client.test.mjs", "Read-only BFF browser transport and trust parity suite"],
  ["tests/local-loopback-http-security.test.mjs", "Local loopback HTTP boundary suite"],
  ["tests/live-readonly-preview.test.mjs", "Live read-only preview composition suite"],
  ["tests/microsoft-get-transport.test.mjs", "Strict allowlisted Microsoft read transport suite"],
  ["tests/entra-client-credentials-token-provider.test.mjs", "App-only Entra client credentials token provider suite"],
  ["tests/file-lease-lock.test.mjs", "File lease lock suite"],
  ["tests/file-tenant-snapshot-store.test.mjs", "Durable tenant snapshot store suite"],
  ["tests/graph-tenant-snapshot-collector.test.mjs", "GET-only Graph tenant snapshot collector suite"],
  ["tests/live-sync-composition.test.mjs", "Live sync end-to-end composition suite"],
  ["tests/live-sync-large-tenant.test.mjs", "Live sync large-tenant load suite"],
  ["tests/run-tenant-snapshot-sync-cli.test.mjs", "Tenant snapshot sync CLI suite"],
  ["tests/community-policy-pack.test.mjs", "Community policy pack suite"],
  ["scripts/verify-community-policy-packs.mjs", "Community policy pack starter publication suite"],
  ["tests/community-policy-pack-starter-kit.test.mjs", "Community policy pack compatibility and starter kit suite"],
  ["tests/evidence-health.test.mjs", "Evidence health suite"],
  ["tests/source-statement.test.mjs", "Source statement suite"],
  ["tests/import-merge.test.mjs", "Import merge suite"],
  ["tests/evidence-bundle.test.mjs", "Evidence bundle domain and integrity suite"],
  ["tests/evidence-bundle-webcrypto.test.mjs", "Evidence bundle Web Crypto parity suite"],
  ["tests/signed-evidence-bundle.test.mjs", "Signed evidence bundle integrity suite"],
  ["tests/signed-evidence-bundle-webcrypto.test.mjs", "Signed evidence bundle Web Crypto verification suite"],
  ["tests/signed-evidence-bundle-cli.test.mjs", "Signed evidence bundle CLI suite"],
  ["tests/app-scope.test.mjs", "Application scope and object ID suite"],
  ["tests/defender-access-rules.test.mjs", "Documented Defender access rules suite"],
  ["tests/effective-access-explorer.test.mjs", "Effective access explorer suite"],
  ["tests/access-holders.test.mjs", "Reverse access search and two-direction equivalence suite"],
  ["tests/project-change-report.test.mjs", "Data state change report suite"],
  ["tests/north-star-metrics.test.mjs", "Privacy-safe North Star metrics suite"],
  ["tests/finding-review.test.mjs", "Finding review workflow suite"],
  ["tests/project-scenario-diff.test.mjs", "Project scenario diff suite"],
  ["tests/project-scenario-diff-performance.test.mjs", "Project scenario diff linear performance suite"],
  ["tests/project-scenario-diff-equivalence.test.mjs", "Project scenario diff output equivalence suite"],
  ["tests/tenant-snapshot-semantics.test.mjs", "Tenant snapshot semantic validation suite"],
  ["tests/tenant-snapshot-fixtures.test.mjs", "Tenant snapshot fixture corpus"],
  ["tests/validate-import-cli.test.mjs", "Validate import CLI suite"],
  ["tests/graph-contract-check.test.mjs", "Microsoft Graph metadata contract checker suite"],
  ["tests/npm-audit-record.test.mjs", "Recorded dependency audit and VEX statement suite"],
  ["tests/data-cli-contract.test.mjs", "Data CLI help, option and output contract suite"],
  ["tests/canonical-json.test.mjs", "Canonical JSON suite"],
  ["tests/signed-tenant-snapshot.test.mjs", "Signed tenant snapshot suite"],
  ["tests/signed-tenant-snapshot-cli.test.mjs", "Signed tenant snapshot CLI suite"],
  ["tests/tenant-snapshot-drift.test.mjs", "Tenant snapshot drift suite"],
  ["tests/tenant-snapshot-timeline-diff.test.mjs", "Tenant snapshot timeline diff suite"],
  ["tests/tenant-snapshot-impact-report.test.mjs", "Tenant snapshot semantic impact report suite"],
  ["tests/tenant-contract-lab.test.mjs", "Tenant-free contract lab suite"],
  ["tests/tenant-snapshot-project-mapping.test.mjs", "Tenant snapshot project mapping suite"],
  ["tests/run-tenant-snapshot-sync.test.mjs", "Tenant snapshot polling sync suite"],
  ["tests/defender-rbac-restore-planner.test.mjs", "Defender RBAC restore planner suite"],
  ["tests/defender-rbac-restore-planner-cli.test.mjs", "Defender RBAC restore planner CLI suite"],
  ["tests/design-partner-validation.test.mjs", "Design partner validation gate suite"],
  ["tests/design-partner-fixtures.test.mjs", "Deterministic synthetic design-partner fixture suite"],
  ["tests/apply-import-plan.test.mjs", "Apply import plan suite"],
  ["tests/browser-recovery-mode.test.mjs", "Browser recovery-only action policy suite"],
  ["tests/edit-history.test.mjs", "Draft undo/redo structural patch suite"],
  ["tests/graph-index.test.mjs", "Graph index suite"],
  ["tests/export-rows.test.mjs", "Export content suite"],
  ["tests/graph-action-mapping.test.mjs", "Graph action exact mapping suite"],
  ["tests/defender-action-definition-pack.test.mjs", "Defender action definition pack suite"],
  ["tests/defender-action-candidate-report.test.mjs", "Defender action candidate and untrusted DOCX review suite"],
  ["tests/tenant-support-matrix.test.mjs", "Versioned tenant support matrix suite"],
  ["tests/tenant-capability-preflight.test.mjs", "Tenant capability preflight suite"],
  ["tests/tenant-support-bundle.test.mjs", "Sanitized tenant support bundle suite"],
  ["tests/powershell-exporter-static.test.mjs", "PowerShell exporter static contract suite"],
  ["tests/check-environment.test.mjs", "Environment diagnosis suite"],
  ["tests/unified-rbac-migration-plan.test.mjs", "Unified RBAC migration plan suite"]
];

// An npm alias in package.json never runs in CI on its own: only this list is executed.
// A new tests/*.test.mjs that is not registered here would silently never run.
const registeredSuiteFiles = new Set(testSuites.map(([file]) => file));
const unregisteredNodeSuites = readdirSync("tests", { withFileTypes: true })
  .filter(entry => entry.isFile() && entry.name.endsWith(".test.mjs"))
  .map(entry => `tests/${entry.name}`)
  .filter(file => !registeredSuiteFiles.has(file))
  .sort();
assert.deepEqual(
  unregisteredNodeSuites,
  [],
  "Every tests/*.test.mjs suite must be registered in testSuites; an npm alias alone never runs in CI."
);

for (const [file, label, arguments_ = []] of testSuites) {
  const result = spawnSync(process.execPath, [file, ...arguments_], { encoding: "utf8", stdio: "pipe" });
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  assert.equal(result.status, 0, `${label} failed.`);
}

console.log("project verification ok");
