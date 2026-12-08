import { existsSync, readFileSync } from "node:fs";

const issues = [];
const requiredOwnerArtifacts = [
  ["LICENSE", "open-source license"],
  ["SECURITY.md", "private security reporting channel and response process"],
  [".github/CODEOWNERS", "maintainer and review ownership"],
  ["CODE_OF_CONDUCT.md", "code of conduct and moderation path"],
  ["GOVERNANCE.md", "governance and decision model"]
];

for (const [file, purpose] of requiredOwnerArtifacts) {
  if (!existsSync(file) || !readFileSync(file, "utf8").trim()) {
    issues.push(`${file} is missing (${purpose}).`);
  }
}

const packageDocument = JSON.parse(readFileSync("package.json", "utf8"));
const allowedLicenses = new Set(["Apache-2.0", "MIT"]);
if (!allowedLicenses.has(packageDocument.license)) {
  issues.push("package.json requires the agreed SPDX identifier Apache-2.0 or MIT.");
} else if (existsSync("LICENSE")) {
  const licenseText = readFileSync("LICENSE", "utf8");
  const signature = packageDocument.license === "MIT"
    ? /MIT License[\s\S]*Permission is hereby granted, free of charge/
    : /Apache License[\s\S]*Version 2\.0, January 2004[\s\S]*http:\/\/www\.apache\.org\/licenses\//;
  if (!signature.test(licenseText)) issues.push(`LICENSE does not match the package license ${packageDocument.license}.`);
}

const contributionGuide = readFileSync("CONTRIBUTING.md", "utf8");
if (!/^Contribution-Model:\s*(?:DCO-1\.1|CLA:https:\/\/\S+)\s*$/m.test(contributionGuide)) {
  issues.push("CONTRIBUTING.md requires the agreed machine-readable marker for DCO-1.1 or a concrete HTTPS CLA URL.");
}

if (existsSync("SECURITY.md") && !/^Security-Contact:\s*(?:mailto:|https:\/\/)\S+\s*$/m.test(readFileSync("SECURITY.md", "utf8"))) {
  issues.push("SECURITY.md requires a concrete Security-Contact marker with a mailto: or HTTPS target.");
}
if (existsSync(".github/CODEOWNERS")) {
  const codeowners = readFileSync(".github/CODEOWNERS", "utf8");
  if (!codeowners.split("\n").some(line => line.trim() && !line.trim().startsWith("#") && /(?:^|\s)@[A-Za-z0-9][A-Za-z0-9_/-]*/.test(line))) {
    issues.push(".github/CODEOWNERS requires at least one effective rule with a concrete GitHub owner.");
  }
}
if (existsSync("GOVERNANCE.md") && !/^Release-Owners:\s*@\S+(?:\s+@\S+)*\s*$/m.test(readFileSync("GOVERNANCE.md", "utf8"))) {
  issues.push("GOVERNANCE.md requires a concrete Release-Owners marker.");
}
if (existsSync("CODE_OF_CONDUCT.md") && !/^Enforcement-Contact:\s*(?:mailto:|https:\/\/)\S+\s*$/m.test(readFileSync("CODE_OF_CONDUCT.md", "utf8"))) {
  issues.push("CODE_OF_CONDUCT.md requires a concrete Enforcement-Contact marker.");
}

if (issues.length) {
  console.error(`Release readiness blocked:\n- ${issues.join("\n- ")}`);
  process.exitCode = 1;
} else {
  console.log("release readiness ok");
}
