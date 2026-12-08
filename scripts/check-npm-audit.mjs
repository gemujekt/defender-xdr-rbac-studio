#!/usr/bin/env node
// Keeps the recorded dependency audit (docs/security/npm-audit-summary.json)
// and the maintainer's VEX statement (docs/security/vex.cdx.json) in step with
// `npm audit --omit=dev`. Both files ship in the release bundle; they are
// reviewed, dated records rather than build output, so the bundle stays
// reproducible while new advisories still stop a release until reviewed.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const AUDIT_SUMMARY_PATH = "docs/security/npm-audit-summary.json";
export const VEX_PATH = "docs/security/vex.cdx.json";
export const AUDIT_COMMAND = "npm audit --omit=dev --json";
const SEVERITIES = Object.freeze(["info", "low", "moderate", "high", "critical"]);
// CycloneDX 1.5 impact analysis states a statement may use.
const VEX_STATES = new Set(["resolved", "resolved_with_pedigree", "exploitable", "in_triage", "false_positive", "not_affected"]);

const isRecord = value => Boolean(value) && typeof value === "object" && !Array.isArray(value);

/** Reduces raw `npm audit --json` output to a stable, reviewable summary body. */
export function summarizeAudit(raw) {
  if (!isRecord(raw) || !isRecord(raw.metadata) || !isRecord(raw.metadata.vulnerabilities)) {
    throw new Error("npm audit did not return the expected JSON report.");
  }
  const advisories = [];
  for (const [packageName, entry] of Object.entries(raw.vulnerabilities ?? {})) {
    for (const via of Array.isArray(entry?.via) ? entry.via : []) {
      if (!isRecord(via) || typeof via.url !== "string") continue;
      advisories.push({
        id: via.url.replace(/^https:\/\/github\.com\/advisories\//u, ""),
        package: packageName,
        severity: SEVERITIES.includes(via.severity) ? via.severity : "info",
        range: typeof via.range === "string" ? via.range : "",
        url: via.url
      });
    }
  }
  const unique = new Map(advisories.map(advisory => [`${advisory.id}|${advisory.package}`, advisory]));
  return {
    vulnerabilities: Object.fromEntries(SEVERITIES.map(severity => [severity, Number(raw.metadata.vulnerabilities[severity] ?? 0)])),
    productionDependencies: Number(raw.metadata.dependencies?.prod ?? 0),
    advisories: [...unique.values()].sort((left, right) => `${left.id}|${left.package}`.localeCompare(`${right.id}|${right.package}`, "en"))
  };
}

const deterministicUuid = text => {
  const bytes = Buffer.from(createHash("sha256").update(text).digest("hex").slice(0, 32), "hex");
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
};

export function buildAuditSummary({ packageDocument, summary, reviewedOn, npmVersion }) {
  return {
    schemaVersion: "1.0.0",
    package: { name: packageDocument.name, version: packageDocument.version },
    reviewedOn,
    command: AUDIT_COMMAND,
    npmVersion,
    scope: "Production dependencies as resolved by package-lock.json. Development tools do not ship in the application.",
    ...summary
  };
}

/**
 * Builds the VEX document. Existing statements are kept; every advisory without
 * a statement is added as in_triage, which a maintainer must then decide.
 */
export function buildVex({ packageDocument, summary, reviewedOn, previous }) {
  const reference = `${packageDocument.name}@${packageDocument.version}`;
  const kept = new Map((Array.isArray(previous?.vulnerabilities) ? previous.vulnerabilities : []).map(entry => [entry.id, entry]));
  const vulnerabilities = summary.advisories.map(advisory => kept.get(advisory.id) ?? {
    id: advisory.id,
    source: { name: "GitHub Advisory Database", url: advisory.url },
    ratings: [{ severity: advisory.severity === "moderate" ? "medium" : advisory.severity }],
    affects: [{ ref: reference }],
    analysis: { state: "in_triage", detail: `Reported by ${AUDIT_COMMAND} for ${advisory.package} ${advisory.range}; awaiting maintainer review.` }
  });
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${deterministicUuid(`${reference}|vex|${reviewedOn}`)}`,
    version: 1,
    metadata: {
      timestamp: `${reviewedOn}T00:00:00Z`,
      component: {
        "bom-ref": reference,
        type: "application",
        name: packageDocument.name,
        version: packageDocument.version,
        purl: `pkg:npm/${packageDocument.name}@${packageDocument.version}`
      },
      properties: [
        { name: "vex:scope", value: "Production npm dependencies (npm audit --omit=dev). The PowerShell exporter has no package dependencies." },
        { name: "vex:review-record", value: AUDIT_SUMMARY_PATH }
      ]
    },
    vulnerabilities
  };
}

/** Offline consistency check of the recorded documents. Returns a list of problems. */
export function validateSecurityRecords({ packageDocument, auditSummary, vex }) {
  const problems = [];
  if (auditSummary?.schemaVersion !== "1.0.0") problems.push(`${AUDIT_SUMMARY_PATH}: unsupported schemaVersion.`);
  if (auditSummary?.package?.name !== packageDocument.name || auditSummary?.package?.version !== packageDocument.version) {
    problems.push(`${AUDIT_SUMMARY_PATH}: records ${auditSummary?.package?.name}@${auditSummary?.package?.version}, package.json is ${packageDocument.name}@${packageDocument.version}. Run npm run security:audit -- --write.`);
  }
  if (!/^\d{4}-\d{2}-\d{2}$/u.test(auditSummary?.reviewedOn ?? "")) problems.push(`${AUDIT_SUMMARY_PATH}: reviewedOn must be YYYY-MM-DD.`);
  if (auditSummary?.command !== AUDIT_COMMAND) problems.push(`${AUDIT_SUMMARY_PATH}: command must be ${AUDIT_COMMAND}.`);
  const total = SEVERITIES.reduce((sum, severity) => sum + Number(auditSummary?.vulnerabilities?.[severity] ?? NaN), 0);
  if (!Number.isInteger(total)) problems.push(`${AUDIT_SUMMARY_PATH}: vulnerability counts are incomplete.`);
  if (!Array.isArray(auditSummary?.advisories)) problems.push(`${AUDIT_SUMMARY_PATH}: advisories must be a list.`);
  else if (total > 0 && auditSummary.advisories.length === 0) problems.push(`${AUDIT_SUMMARY_PATH}: vulnerabilities are counted but no advisory is listed.`);

  if (vex?.bomFormat !== "CycloneDX" || vex?.specVersion !== "1.5") problems.push(`${VEX_PATH}: must be a CycloneDX 1.5 document like the SBOM.`);
  if (!/^urn:uuid:[0-9a-f-]{36}$/u.test(vex?.serialNumber ?? "")) problems.push(`${VEX_PATH}: serialNumber must be a urn:uuid.`);
  const component = vex?.metadata?.component;
  if (component?.purl !== `pkg:npm/${packageDocument.name}@${packageDocument.version}`) problems.push(`${VEX_PATH}: metadata.component does not name ${packageDocument.name}@${packageDocument.version}.`);
  if (vex?.metadata?.timestamp !== `${auditSummary?.reviewedOn}T00:00:00Z`) problems.push(`${VEX_PATH}: timestamp must match the review date of ${AUDIT_SUMMARY_PATH}.`);
  const statements = new Map((Array.isArray(vex?.vulnerabilities) ? vex.vulnerabilities : []).map(entry => [entry?.id, entry]));
  for (const advisory of Array.isArray(auditSummary?.advisories) ? auditSummary.advisories : []) {
    const statement = statements.get(advisory.id);
    if (!statement) problems.push(`${VEX_PATH}: no statement for ${advisory.id} (${advisory.package}).`);
    else if (!VEX_STATES.has(statement.analysis?.state)) problems.push(`${VEX_PATH}: ${advisory.id} has no valid analysis.state.`);
    else if (statement.analysis.state === "in_triage") problems.push(`${VEX_PATH}: ${advisory.id} is still in_triage; record a maintainer decision before a release.`);
  }
  return problems;
}

/** Compares a live audit with the recorded summary. Returns a list of problems. */
export function compareWithRecorded({ live, recorded }) {
  const problems = [];
  const known = new Set((recorded?.advisories ?? []).map(advisory => `${advisory.id}|${advisory.package}`));
  for (const advisory of live.advisories) {
    if (!known.has(`${advisory.id}|${advisory.package}`)) problems.push(`New advisory ${advisory.id} (${advisory.severity}) for ${advisory.package} is not reviewed yet.`);
  }
  for (const severity of SEVERITIES) {
    if (live.vulnerabilities[severity] > Number(recorded?.vulnerabilities?.[severity] ?? 0)) {
      problems.push(`npm audit now reports ${live.vulnerabilities[severity]} ${severity} finding(s); the record has ${recorded?.vulnerabilities?.[severity] ?? 0}.`);
    }
  }
  return problems;
}

const USAGE = `Check the recorded dependency audit and VEX statement against npm audit.

Usage:
  npm run security:audit -- [--offline] [--write [--date YYYY-MM-DD]]

  (default)   Run ${AUDIT_COMMAND} (needs the npm registry) and fail on any advisory
              that ${AUDIT_SUMMARY_PATH} and ${VEX_PATH} do not cover yet.
  --offline   Only check that both records are consistent with each other and package.json.
  --write     Record the current audit as reviewed today (or on --date) and add
              in_triage VEX statements for new advisories.

Exit codes: 0 ok, 1 findings, 2 invalid invocation, 3 npm audit unavailable.`;

function runAudit() {
  const npm = process.platform === "win32" ? "npm.cmd" : "npm";
  const result = spawnSync(npm, ["audit", "--omit=dev", "--json"], { cwd: projectRoot, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  let raw;
  try {
    raw = JSON.parse(result.stdout);
  } catch {
    throw new Error((result.stderr || "npm audit returned no JSON").trim().split("\n").slice(-1)[0]);
  }
  if (raw?.error) throw new Error(raw.error.summary || raw.error.code || "npm audit failed");
  const version = spawnSync(npm, ["--version"], { encoding: "utf8" }).stdout.trim();
  return { summary: summarizeAudit(raw), npmVersion: version };
}

const readJson = relativePath => JSON.parse(readFileSync(path.join(projectRoot, relativePath), "utf8"));

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const options = { offline: false, write: false, date: null };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "-h" || argument === "--help") {
      console.log(USAGE);
      process.exit(0);
    } else if (argument === "--offline") options.offline = true;
    else if (argument === "--write") options.write = true;
    else if (argument === "--date" && /^\d{4}-\d{2}-\d{2}$/u.test(argv[index + 1] ?? "")) options.date = argv[++index];
    else {
      console.error(`Invalid option ${argument}.\n\n${USAGE}`);
      process.exit(2);
    }
  }
  if (options.offline && options.write) {
    console.error(`--offline and --write cannot be combined.\n\n${USAGE}`);
    process.exit(2);
  }
  const packageDocument = readJson("package.json");
  let live = null;
  if (!options.offline) {
    try {
      live = runAudit();
    } catch (error) {
      console.error(`npm audit is unavailable: ${error.message}`);
      process.exit(3);
    }
  }
  if (options.write) {
    const reviewedOn = options.date ?? new Date().toISOString().slice(0, 10);
    let previous = null;
    try {
      previous = readJson(VEX_PATH);
    } catch {
      previous = null;
    }
    const auditSummary = buildAuditSummary({ packageDocument, summary: live.summary, reviewedOn, npmVersion: live.npmVersion });
    const vex = buildVex({ packageDocument, summary: live.summary, reviewedOn, previous });
    writeFileSync(path.join(projectRoot, AUDIT_SUMMARY_PATH), `${JSON.stringify(auditSummary, null, 2)}\n`);
    writeFileSync(path.join(projectRoot, VEX_PATH), `${JSON.stringify(vex, null, 2)}\n`);
    console.log(`Recorded ${live.summary.advisories.length} advisories for ${packageDocument.name}@${packageDocument.version} as reviewed on ${reviewedOn}.`);
  }
  const auditSummary = readJson(AUDIT_SUMMARY_PATH);
  const problems = validateSecurityRecords({ packageDocument, auditSummary, vex: readJson(VEX_PATH) });
  if (live) problems.push(...compareWithRecorded({ live: live.summary, recorded: auditSummary }));
  if (problems.length) {
    console.error(`Dependency audit record is not current:\n${problems.map(problem => `  - ${problem}`).join("\n")}`);
    process.exitCode = 1;
  } else {
    const total = Object.values(auditSummary.vulnerabilities).reduce((sum, count) => sum + count, 0);
    console.log(`dependency audit record ok: ${auditSummary.productionDependencies} production dependencies, ${total} known vulnerabilities, reviewed on ${auditSummary.reviewedOn}${live ? ", matches npm audit now" : " (offline)"}`);
  }
}
