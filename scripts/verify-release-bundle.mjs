import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { verifyReleaseBundle } from "./build-release-bundle.mjs";

const parseArguments = argv => {
  const options = { directory: resolve("dist/release-bundle"), requireLicense: false, verifyLocalGenerator: true };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--directory") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) throw new Error("--directory requires a path.");
      options.directory = resolve(argv[++index]);
    } else if (argument === "--source-date-epoch") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) throw new Error("--source-date-epoch requires Unix seconds.");
      options.expectedSourceDateEpoch = argv[++index];
    } else if (argument === "--match-build-root") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) throw new Error("--match-build-root requires a path.");
      options.matchBuildRoot = resolve(argv[++index]);
    } else if (argument === "--require-license") options.requireLicense = true;
    else if (argument === "--no-local-generator-check") options.verifyLocalGenerator = false;
    else throw new Error(`Unknown release-bundle verification argument: ${argument}`);
  }
  return options;
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const result = verifyReleaseBundle(parseArguments(process.argv.slice(2)));
    console.log(
      `release bundle verified: ${result.files.length} files · sha256:${result.bundleSha256} · ${result.createdAt}`
    );
  } catch (error) {
    console.error(`RELEASE BUNDLE VERIFY FAILED · ${error.code || error.name}: ${error.message}`);
    process.exitCode = 1;
  }
}
