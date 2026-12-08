import { chmodSync, existsSync, unlinkSync } from "node:fs";
import { resolve } from "node:path";

import { generateEd25519SigningKeyPair } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  requireOption,
  runCli,
  writeTextFile
} from "./integrity-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run evidence:keygen --",
  summary: "Generate an Ed25519 key pair for signing evidence bundles.",
  synopsis: "npm run evidence:keygen -- --private-key <new-private-key.pem> --public-key <new-public-key.pem>",
  description: [
    "Both paths must be new: existing key files are never overwritten.",
    "Use separate keys for snapshots and evidence bundles; the private key gets file mode 0600."
  ],
  options: [
    ["--private-key <file>", "New path for the private key (PEM). Required."],
    ["--public-key <file>", "New path for the public key (PEM). Required."]
  ],
  exitCodes: [
    ["0", "Key pair created; key ID and paths are printed as JSON."],
    ["1", "Keys could not be written."],
    ["2", "Invocation error, e.g. existing key file or identical paths."]
  ]
});

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--private-key", "--public-key"]
  });
  const privatePath = resolve(requireOption(options, "--private-key"));
  const publicPath = resolve(requireOption(options, "--public-key"));
  if (privatePath === publicPath) throw new CliUsageError("The private and public key need different paths.");
  for (const path of [privatePath, publicPath]) {
    if (existsSync(path)) {
      throw new CliUsageError(`Key file already exists: ${path}. Existing keys are never overwritten; choose new paths for a key rotation.`, { code: "cli.output-exists" });
    }
  }

  const generated = generateEd25519SigningKeyPair();
  let privateCreated = false;
  let publicCreated = false;
  try {
    writeTextFile(privatePath, generated.privateKeyPem, { mode: 0o600, overwriteOption: null });
    privateCreated = true;
    chmodSync(privatePath, 0o600);
    writeTextFile(publicPath, generated.publicKeyPem, { mode: 0o644, overwriteOption: null });
    publicCreated = true;
    chmodSync(publicPath, 0o644);
  } catch (error) {
    if (publicCreated) unlinkSync(publicPath);
    if (privateCreated) unlinkSync(privatePath);
    throw error;
  }

  console.log(JSON.stringify({
    algorithm: "Ed25519",
    purpose: "defender-rbac-evidence-bundle-signing",
    keyId: generated.keyId,
    privateKey: privatePath,
    publicKey: publicPath
  }, null, 2));
});
