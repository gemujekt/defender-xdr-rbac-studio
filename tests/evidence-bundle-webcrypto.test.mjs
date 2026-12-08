import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

import { createEvidenceBundle } from "../src/infrastructure/integrity/evidence-bundle.mjs";
import {
  computeEvidenceProjectHashWebCrypto,
  computeEvidenceTrustHashWebCrypto,
  createEvidenceBundleWebCrypto
} from "../src/infrastructure/integrity/evidence-bundle-webcrypto.mjs";
import { evidenceBundleInput, evidenceProject, evidenceTrust } from "./evidence-bundle-fixture-data.mjs";

const options = { cryptoProvider: webcrypto };
const expected = createEvidenceBundle(structuredClone(evidenceBundleInput));
const browserBundle = await createEvidenceBundleWebCrypto(structuredClone(evidenceBundleInput), options);

assert.deepEqual(browserBundle, expected, "browser and Node Evidence Bundle builders must be byte-equivalent after JSON serialization");
assert.equal(await computeEvidenceProjectHashWebCrypto(evidenceProject, options), expected.integrity.projectHash.value);
assert.equal(await computeEvidenceTrustHashWebCrypto(evidenceTrust, options), expected.integrity.trustHash.value);
assert.equal(JSON.stringify(browserBundle), JSON.stringify(expected));

await assert.rejects(
  () => createEvidenceBundleWebCrypto(structuredClone(evidenceBundleInput), { cryptoProvider: {} }),
  error => error?.code === "evidence-bundle.webcrypto-unavailable"
);

console.log("evidence bundle browser/Node parity tests ok");
