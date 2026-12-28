import assert from "node:assert/strict";

import {
  UI_LABELS,
  auditEventPresentation,
  deviceRemediationPresentation,
  deviceRuleOperatorPresentation,
  deviceRulePropertyPresentation
} from "../src/application/ui-labels.mjs";

assert.equal(Object.isFrozen(UI_LABELS), true);
assert.equal(
  deviceRemediationPresentation("Semi - approval required for all folders").label,
  "Remediation in all folders only after approval"
);
assert.equal(deviceRemediationPresentation("Full remediation").label, "Fully automated remediation");
assert.equal(deviceRulePropertyPresentation("osPlatform").label, "Operating system");
assert.equal(deviceRuleOperatorPresentation("startsWith").label, "starts with");

for (const [presenter, raw] of [
  [deviceRemediationPresentation, "Tenant-specific remediation value"],
  [deviceRulePropertyPresentation, "customProperty"],
  [deviceRuleOperatorPresentation, "customOperator"]
]) {
  const result = presenter(raw);
  assert.equal(result.label, raw);
  assert.equal(result.sourceValue, raw);
  assert.equal(result.known, false);
  assert.equal(Object.isFrozen(result), true);
}

assert.deepEqual(deviceRemediationPresentation(""), {
  label: "Not specified",
  sourceValue: "",
  known: false
});

const legacyAuditEvent = {
  title: "Device Group gelöscht",
  detail: "Loaded 27 permissions and 5 Geräte-Scopes."
};
assert.deepEqual(auditEventPresentation(legacyAuditEvent), {
  title: "Device scope deleted",
  detail: "Loaded 27 permissions and 5 device scopes.",
  sourceTitle: legacyAuditEvent.title,
  sourceDetail: legacyAuditEvent.detail,
  translated: true
});
assert.deepEqual(legacyAuditEvent, {
  title: "Device Group gelöscht",
  detail: "Loaded 27 permissions and 5 Geräte-Scopes."
});
assert.deepEqual(auditEventPresentation({ title: "Project name changed", detail: "Team Device Group" }), {
  title: "Project name changed",
  detail: "Team Device Group",
  sourceTitle: "Project name changed",
  sourceDetail: "Team Device Group",
  translated: false
});

console.log("UI label tests ok");

// Import diagnostics: format labels instead of contract codes, JSON syntax
// errors with line and column, concrete missing fields.
{
  const {
    importContractPresentation,
    importDiagnosticPresentation,
    isUnsupportedImportDocument,
    jsonSyntaxErrorLocation
  } = await import("../src/application/ui-labels.mjs");
  assert.equal(importContractPresentation("unclassified").label, "not recognized");
  assert.equal(importContractPresentation("project").label, "Project file");
  assert.equal(importContractPresentation("tenant-snapshot").label, "Tenant data state");
  assert.equal(importContractPresentation("graph-bundle").label, "Microsoft Graph data package");
  assert.equal(importContractPresentation("project", { fileName: "Rollen.CSV" }).label, "Portal CSV");
  assert.equal(importContractPresentation("new-contract").label, "not recognized", "unknown contract codes must never be shown raw");
  assert.equal(importContractPresentation("new-contract").sourceValue, "new-contract");

  assert.deepEqual(jsonSyntaxErrorLocation("Expected a JSON string at character 7", '{"a":1,}'), { line: 1, column: 8, offset: 7 });
  assert.deepEqual(jsonSyntaxErrorLocation("Unexpected token in JSON at position 12 (line 2 column 5)", '{\n"a":1,\n}'), { line: 2, column: 5, offset: 6 });
  assert.equal(jsonSyntaxErrorLocation('Unexpected token \'o\', "not" is not valid JSON', "not json"), null);

  const parse = importDiagnosticPresentation({ code: "json.parse", phase: "parse", message: "Expected a JSON string at character 7" }, { text: '{"a":1,}' });
  assert.match(parse.message, /^The file is not valid JSON \(line 1, column 8\)\./u);
  assert.deepEqual(parse.location, { line: 1, column: 8, offset: 7 });
  const unlocated = importDiagnosticPresentation({ code: "json.parse", phase: "parse", message: "Unexpected token" });
  assert.equal(unlocated.message, "The file is not valid JSON. Check commas, brackets, and quotation marks, for example in the correction editor.");
  assert.equal(importDiagnosticPresentation({ code: "schema.required", path: "/roles", message: "must have required property 'roles'" }).message, "Required field “roles” is missing.");
  assert.equal(importDiagnosticPresentation({ code: "schema.required", path: "/project/meta", message: "must have required property 'meta'" }).message, "Required field “meta” is missing in “/project”.");
  assert.equal(importDiagnosticPresentation({ code: "schema.type", path: "", message: "must be object" }).message, "The data state must be an object.");
  assert.equal(importDiagnosticPresentation({ code: "schema.type", path: "/roles", message: "must be array" }).message, "“/roles” must be a list.");
  assert.equal(importDiagnosticPresentation({ code: "semantic.custom", message: "Anything" }), null);
  assert.equal(importDiagnosticPresentation({ code: "content-hash.mismatch", phase: "integrity", message: "raw" }).message, "The content does not match the checksum in the file.");
  assert.equal(
    importDiagnosticPresentation({ code: "canonical.node-limit", phase: "integrity", message: "Canonical JSON input exceeds the 1000000 node limit" }).message,
    "The data state contains more than 1,000,000 data values. The checksum of larger data states cannot be verified."
  );
  assert.equal(
    importDiagnosticPresentation({ code: "json.value-limit", phase: "parse", message: "JSON contains more than 1000000 values" }).message,
    "The file contains more than 1,000,000 data values. That is the limit of the data import."
  );

  // The correction editor is a text area, which counts a Windows line break as one character.
  assert.deepEqual(
    importDiagnosticPresentation({ code: "csv.column-count", phase: "file", message: "Line 3 has 1 column.", details: { line: 3 } }, { text: "a;b\r\n1;2\r\n3\r\n" }),
    { message: "Line 3 has 1 column.", location: { line: 3, column: 1, offset: 8 } }
  );
  assert.equal(importDiagnosticPresentation({ code: "csv.no-rows", phase: "file", message: "The file contains no data rows." }, { text: "a" }), null);

  assert.equal(isUnsupportedImportDocument({ hello: "world" }), true);
  assert.equal(isUnsupportedImportDocument({ roles: [] }), false);
  assert.equal(isUnsupportedImportDocument({ kind: "defender-rbac-project" }), false);
  assert.equal(isUnsupportedImportDocument([1, 2]), false);
  assert.equal(isUnsupportedImportDocument(null), false);
}
console.log("UI import diagnostic label tests ok");
