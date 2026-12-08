import { spawnSync } from "node:child_process";

const generatedArtifacts = [
  "index.html",
  "THIRD_PARTY_NOTICES.txt",
  "docs/APPLICATION-MANUAL.html",
  "docs/SETUP-AND-DEPLOYMENT-STAGES.html",
  "docs/GUIDE-SNAPSHOT-AND-APPLICATION.html",
  "docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html"
];

const tracked = spawnSync("git", ["ls-files", "--error-unmatch", "--", ...generatedArtifacts], {
  encoding: "utf8",
  stdio: "pipe"
});
if (tracked.status !== 0) {
  console.error(`Generated artifacts must be tracked before CI or release:\n${tracked.stderr || tracked.stdout}`);
  process.exit(1);
}

const status = spawnSync("git", ["status", "--porcelain=v1", "--untracked-files=all", "--", ...generatedArtifacts], {
  encoding: "utf8",
  stdio: "pipe"
});
if (status.status !== 0) {
  console.error(status.stderr || "Unable to inspect generated artifact status.");
  process.exit(1);
}
if (status.stdout.trim()) {
  console.error(`Generated artifacts differ from the tagged source. Run npm run build and commit them:\n${status.stdout.trim()}`);
  process.exit(1);
}

console.log("tracked generated artifacts are current");
