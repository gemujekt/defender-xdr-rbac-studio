import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { build } from "./build.mjs";

const digest = content => createHash("sha256").update(content).digest("hex");
const listFiles = (directory, prefix = "") => readdirSync(join(directory, prefix), { withFileTypes: true })
  .flatMap(entry => {
    const relativePath = join(prefix, entry.name);
    return entry.isDirectory() ? listFiles(directory, relativePath) : [relativePath];
  })
  .sort();

const first = mkdtempSync(join(tmpdir(), "defender-rbac-build-a-"));
const second = mkdtempSync(join(tmpdir(), "defender-rbac-build-b-"));

try {
  await build({ outputRoot: first });
  await build({ outputRoot: second });
  const firstFiles = listFiles(first);
  const secondFiles = listFiles(second);
  if (JSON.stringify(firstFiles) !== JSON.stringify(secondFiles)) {
    throw new Error("Repeated builds produced different file sets.");
  }
  for (const fileName of firstFiles) {
    const leftPath = join(first, fileName);
    const rightPath = join(second, fileName);
    const left = readFileSync(leftPath);
    const right = readFileSync(rightPath);
    if (!left.equals(right)) throw new Error(`Repeated builds differ at ${fileName}.`);
    if (statSync(leftPath).size !== statSync(rightPath).size) throw new Error(`Repeated build sizes differ at ${fileName}.`);
  }
  const combined = firstFiles.map(fileName => `${digest(readFileSync(join(first, fileName)))}  ${fileName}`).join("\n");
  console.log(`reproducible build ok: ${firstFiles.length} byte-identical files · sha256:${digest(combined)}`);
} finally {
  rmSync(first, { recursive: true, force: true });
  rmSync(second, { recursive: true, force: true });
}
