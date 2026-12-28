import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFENDER_GRAPH_ACTION_MAPPING_VERSION } from "../src/domain/graph-action-mapping.mjs";

const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const readText = relativePath => readFileSync(join(projectRoot, relativePath), "utf8");
const baseline = JSON.parse(readText("docs/current-evidence-baseline.json"));
const packageDocument = JSON.parse(readText("package.json"));
const failures = [];

const baselineDate = new Date(`${baseline.statusAt}T00:00:00.000Z`);
const validBaselineDate = /^\d{4}-\d{2}-\d{2}$/u.test(baseline.statusAt || "")
  && !Number.isNaN(baselineDate.valueOf())
  && baselineDate.toISOString().slice(0, 10) === baseline.statusAt;
// Documents write dates day-first with the month spelled out ("7 November 2026")
// and numbers in the en-US form ("2,827.83").
const formatDate = value => new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })
  .format(new Date(`${value}T00:00:00.000Z`));
const statusDate = validBaselineDate ? formatDate(baseline.statusAt) : "invalid date";
const isIsoDate = value => /^\d{4}-\d{2}-\d{2}$/u.test(value || "")
  && !Number.isNaN(new Date(`${value}T00:00:00.000Z`).valueOf())
  && new Date(`${value}T00:00:00.000Z`).toISOString().slice(0, 10) === value;
const formatNumber = value => new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(value);

function requireValue(condition, message) {
  if (!condition) failures.push(message);
}

requireValue(baseline.schemaVersion === "1.0.0", "baseline.schema-version");
requireValue(validBaselineDate, "baseline.status-date");
requireValue(baseline.application.version === packageDocument.version, "baseline.package-version");
requireValue(baseline.application.packageName === packageDocument.name, "baseline.package-name");
requireValue(baseline.application.actionMappingVersion === DEFENDER_GRAPH_ACTION_MAPPING_VERSION, "baseline.mapping-version");
requireValue(baseline.validation.externalTenant === "not-performed-no-test-tenant", "baseline.live-tenant-boundary");

const authorityDocument = readText("docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md");
for (const assumptionId of baseline.assumptionIds) {
  requireValue(authorityDocument.includes(`\`${assumptionId}\``), `authority.missing-assumption:${assumptionId}`);
}
for (const referenceUrl of baseline.referenceUrls) {
  requireValue(authorityDocument.includes(referenceUrl), `authority.missing-reference:${referenceUrl}`);
}

requireValue(authorityDocument.includes(`Updated: ${statusDate}`), "authority.status-date");

// The recorded figures carry their own run date. As long as a revalidation is
// pending, the status document must say so; afterwards the marker must go.
const validation = baseline.validation;
requireValue(isIsoDate(validation.recordedAt), "baseline.validation.recorded-at");
requireValue(!isIsoDate(validation.recordedAt) || validation.recordedAt <= baseline.statusAt, "baseline.validation.recorded-after-status");
const revalidationRequired = validation.revalidation?.required === true;
requireValue(typeof validation.revalidation?.required === "boolean", "baseline.validation.revalidation-flag");

// A PowerShell figure below the number of Pester cases cannot describe the
// current suite. It is only acceptable while it is explicitly marked superseded.
const pesterCases = readdirSync(join(projectRoot, "tests", "powershell"))
  .filter(name => name.endsWith(".Tests.ps1"))
  .map(name => readText(`tests/powershell/${name}`).split("\n").filter(line => /^\s*It\s+['"]/u.test(line)).length)
  .reduce((sum, count) => sum + count, 0);
const powershellSuperseded = validation.powershell.superseded === true;
requireValue(isIsoDate(validation.powershell.recordedAt), "baseline.powershell.recorded-at");
requireValue(
  powershellSuperseded || validation.powershell.passed >= pesterCases,
  `baseline.powershell.below-suite-size:${validation.powershell.passed}<${pesterCases}`
);

const requiredAuthorityPhrases = [
  `${baseline.validation.chromiumE2e.passed} passed, ${baseline.validation.chromiumE2e.skipped} intentionally skipped, ${baseline.validation.chromiumE2e.failed} failed`,
  `${baseline.validation.crossBrowserCore.passed} passed, ${baseline.validation.crossBrowserCore.failed} failed`,
  `${baseline.validation.powershell.passed} passed, ${baseline.validation.powershell.failed} failed`,
  `p95 ${formatNumber(baseline.validation.browserImportSlo.p95Ms)} ms`,
  "not accepted against a live tenant",
  "Required before first productive use",
  "Product and operational maturity still open"
];
for (const phrase of requiredAuthorityPhrases) {
  requireValue(authorityDocument.includes(phrase), `authority.missing-phrase:${phrase}`);
}
if (isIsoDate(validation.recordedAt)) {
  requireValue(authorityDocument.includes(formatDate(validation.recordedAt)), "authority.missing-recorded-date");
}
requireValue(/revalidation pending/iu.test(authorityDocument) === revalidationRequired, "authority.revalidation-marker");
requireValue(!powershellSuperseded || authorityDocument.includes("superseded"), "authority.powershell-superseded-marker");

// Primary references must have been reviewed recently relative to the status date.
const MAX_REFERENCE_REVIEW_AGE_DAYS = 90;
const monthNames = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const referenceReview = /References were last reviewed on (\d{1,2}) (\p{L}+) (\d{4})\./u.exec(authorityDocument);
if (!referenceReview || !monthNames.includes(referenceReview[2])) {
  failures.push("authority.reference-review-date");
} else if (validBaselineDate) {
  const reviewedAt = Date.UTC(Number(referenceReview[3]), monthNames.indexOf(referenceReview[2]), Number(referenceReview[1]));
  const ageDays = (baselineDate.valueOf() - reviewedAt) / 86_400_000;
  requireValue(ageDays >= 0 && ageDays <= MAX_REFERENCE_REVIEW_AGE_DAYS, `authority.reference-review-age:${ageDays}`);
}

const activeDocuments = [
  "CHANGELOG.md",
  "README.md",
  "PRIVACY.md",
  "SUPPORT.md",
  "SECURITY.md",
  "CONTRIBUTING.md",
  "GOVERNANCE.md",
  "docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md",
  "docs/GUIDE-SNAPSHOT-AND-APPLICATION.md",
  "docs/SETUP-AND-DEPLOYMENT-STAGES.md",
  "docs/backup-and-restore.md",
  "docs/architecture/current-state.md",
  "docs/architecture/modularization-roadmap.md",
  "docs/architecture/resilient-snapshot-import.md",
  "docs/connectors/export-defender-rbac-snapshot.md",
  "docs/connectors/local-live-readonly-preview.md",
  "docs/connectors/read-only-tenant.md",
  "docs/deployment.md",
  "docs/reference.md",
  "docs/evidence-bundles.md",
  "docs/product/strategic-roadmap.md"
];
const staleCurrentPatterns = [
  /delivery-202607(?:22|25|29|30)\b/u,
  /delivery-20260804\b/u,
  /\b118 passed\b/iu,
  /\b116 Chromium(?: flows)?\b/iu,
  /\bAll 24 tests\b/iu,
  /Mapping 2\.0\.0/iu
];
for (const relativePath of activeDocuments) {
  const content = readText(relativePath);
  for (const pattern of staleCurrentPatterns) {
    requireValue(!pattern.test(content), `active-document.stale:${relativePath}:${pattern}`);
  }
}

// Interface labels that no longer exist. Documenting a click path with one of these
// makes the step unexecutable. The list covers superseded English names and German
// labels, which must not appear in the English-only documentation.
const supersededInterfaceLabelPatterns = [
  /Versions & Audit/iu,
  /Import & Export/iu,
  /(?<!technical(?:ly)?: )Evidence Health/u,
  /Interface language: German/iu,
  /Pr\u00fcfwerkstatt/u,
  /Daten\u00fcbernahme und Ausgabe/u,
  /Effektiver Zugriff/u,
  /Rollen \u00d7 Rechte/u,
  /Ger\u00e4tebereiche/u,
  /\u00c4nderungsplan/u,
  /Beziehungsgraph/u,
  /Versionen und Pr\u00fcfprotokoll/u,
  /Benutzerhandbuch/u,
  /Bearbeitungsmodus/u,
  /Nachweispaket/u,
  /Datenstand/u
];
for (const relativePath of activeDocuments) {
  const content = readText(relativePath);
  for (const pattern of supersededInterfaceLabelPatterns) {
    requireValue(!pattern.test(content), `active-document.superseded-label:${relativePath}:${pattern}`);
  }
}

const currentDateDocuments = [
  "docs/GUIDE-SNAPSHOT-AND-APPLICATION.md",
  "docs/SETUP-AND-DEPLOYMENT-STAGES.md",
  "docs/backup-and-restore.md",
  "docs/architecture/current-state.md",
  "docs/architecture/modularization-roadmap.md",
  "docs/deployment.md",
  "docs/connectors/local-live-readonly-preview.md",
  "docs/connectors/read-only-tenant.md",
  "docs/product/strategic-roadmap.md"
];
// A document stamped with the current status date must not present the figures of
// a superseded run as the latest evidence. Dated validation records keep them.
const supersededRunFigurePatterns = [
  /\b129 (?:Chromium|passed)\b/u,
  /2,709\.04 ms|2,750\.18 ms|2,751\.69 ms/u,
  /\b132 (?:Chromium|passed)\b/u,
  /2,699\.64 ms|2,725\.41 ms|2,726\.18 ms/u,
  /\b155 (?:Chromium|passed)\b/u,
  /2,641\.41 ms|2,681\.99 ms|2,683\.16 ms/u,
  /\b158 (?:Chromium|passed)\b/u,
  /2,661\.32 ms|2,680\.86 ms|2,685\.37 ms/u,
  /\b162 (?:Chromium|passed)\b/u,
  /2,646\.66 ms|2,657\.54 ms|2,661\.29 ms/u,
  /\b163 (?:Chromium|passed)\b/u,
  /\b165 (?:Chromium|passed)\b/u,
  /\b168 (?:Chromium|passed)\b/u,
  /\b208 (?:Chromium|passed)\b/u,
  /\b(?:177|206|238|304|350|353) passed\b|\b(?:206|238) Chromium\b/u,
  /3,783\.06 ms/u
];
for (const relativePath of currentDateDocuments) {
  const content = readText(relativePath);
  requireValue(content.includes(`Updated: ${statusDate}`), `active-document.date:${relativePath}`);
  for (const pattern of supersededRunFigurePatterns) {
    requireValue(!pattern.test(content), `active-document.superseded-run-figures:${relativePath}:${pattern}`);
  }
  requireValue(/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS\.(?:md|html)/u.test(content), `active-document.authority-link:${relativePath}`);
}

// The generated application manual carries the status date of this baseline.
requireValue(
  readText("docs/APPLICATION-MANUAL.html").includes(`<span class="meta-value">${statusDate}</span>`),
  "application-manual.status-date"
);

const guideDocuments = [
  "docs/GUIDE-SNAPSHOT-AND-APPLICATION.md"
];
for (const relativePath of guideDocuments) {
  const content = readText(relativePath);
  requireValue(content.includes("delivery-YYYYMMDD"), `guide.generic-package-name:${relativePath}`);
}

if (failures.length > 0) {
  console.error(`DOCUMENTATION BASELINE FAILED (${failures.length})`);
  for (const failure of failures) console.error(`- ${failure}`);
  process.exitCode = 1;
} else {
  console.log(`documentation baseline ok: ${activeDocuments.length} active documents · ${baseline.referenceUrls.length} primary references · ${pesterCases} Pester cases${revalidationRequired ? " · revalidation pending" : ""}`);
}
