import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  AUDIT_COMMAND,
  buildAuditSummary,
  buildVex,
  compareWithRecorded,
  summarizeAudit,
  validateSecurityRecords
} from "../scripts/check-npm-audit.mjs";

// Offline suite for the recorded dependency audit and the VEX statement that
// ship in the release bundle. The live comparison with the npm registry runs
// with `npm run security:audit` and as a gate in the release workflow.

const read = path => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));
const packageDocument = read("package.json");
const auditSummary = read("docs/security/npm-audit-summary.json");
const vex = read("docs/security/vex.cdx.json");

// The committed records are consistent with each other and with package.json.
assert.deepEqual(validateSecurityRecords({ packageDocument, auditSummary, vex }), []);
assert.equal(auditSummary.command, AUDIT_COMMAND);

// A version bump without a new review is caught.
assert.ok(
  validateSecurityRecords({ packageDocument: { ...packageDocument, version: "9.9.9" }, auditSummary, vex }).join("\n")
    .includes(`records defender-xdr-rbac-studio@${packageDocument.version}, package.json is defender-xdr-rbac-studio@9.9.9`)
);

// npm audit output is reduced to stable counts and advisories.
const raw = {
  auditReportVersion: 2,
  vulnerabilities: {
    "example-lib": {
      name: "example-lib",
      severity: "moderate",
      via: [
        { source: 1, name: "example-lib", title: "Prototype pollution", url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc", severity: "moderate", range: "<2.0.0" },
        "transitive-name-only"
      ]
    }
  },
  metadata: {
    vulnerabilities: { info: 0, low: 0, moderate: 1, high: 0, critical: 0, total: 1 },
    dependencies: { prod: 3, dev: 10, optional: 0, peer: 0, peerOptional: 0, total: 13 }
  }
};
const summary = summarizeAudit(raw);
assert.deepEqual(summary, {
  vulnerabilities: { info: 0, low: 0, moderate: 1, high: 0, critical: 0 },
  productionDependencies: 3,
  advisories: [{ id: "GHSA-aaaa-bbbb-cccc", package: "example-lib", severity: "moderate", range: "<2.0.0", url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc" }]
});
assert.throws(() => summarizeAudit({ error: { code: "ENOTFOUND" } }), /expected JSON report/u);

// A new advisory is added to the VEX statement as in_triage and blocks until decided.
const recorded = buildAuditSummary({ packageDocument, summary, reviewedOn: "2026-12-08", npmVersion: "11.11.0" });
const triage = buildVex({ packageDocument, summary, reviewedOn: "2026-12-08", previous: vex });
assert.equal(triage.vulnerabilities[0].analysis.state, "in_triage");
assert.equal(triage.vulnerabilities[0].ratings[0].severity, "medium");
assert.match(validateSecurityRecords({ packageDocument, auditSummary: recorded, vex: triage }).join("\n"), /still in_triage/u);

// A maintainer decision is kept on the next review and satisfies the check.
const decided = structuredClone(triage);
decided.vulnerabilities[0].analysis = { state: "not_affected", justification: "code_not_reachable", detail: "Only used by a development script." };
const reReviewed = buildVex({ packageDocument, summary, reviewedOn: "2026-12-08", previous: decided });
assert.equal(reReviewed.vulnerabilities[0].analysis.state, "not_affected");
assert.deepEqual(validateSecurityRecords({ packageDocument, auditSummary: recorded, vex: reReviewed }), []);
assert.equal(buildVex({ packageDocument, summary, reviewedOn: "2026-12-08", previous: null }).serialNumber, triage.serialNumber, "the VEX identity is deterministic");

// Missing statements and mismatched review dates are reported.
assert.match(validateSecurityRecords({ packageDocument, auditSummary: recorded, vex }).join("\n"), /no statement for GHSA-aaaa-bbbb-cccc/u);
assert.match(validateSecurityRecords({ packageDocument, auditSummary: { ...auditSummary, reviewedOn: "2026-12-09" }, vex }).join("\n"), /timestamp must match/u);

// A live audit with an advisory the record does not know fails the gate.
assert.deepEqual(compareWithRecorded({ live: summary, recorded }), []);
assert.deepEqual(compareWithRecorded({ live: summary, recorded: auditSummary }), [
  "New advisory GHSA-aaaa-bbbb-cccc (moderate) for example-lib is not reviewed yet.",
  "npm audit now reports 1 moderate finding(s); the record has 0."
]);

console.log("npm audit record suite ok");
