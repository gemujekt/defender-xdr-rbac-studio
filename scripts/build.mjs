import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuildBuild, transform as esbuildTransform } from "esbuild";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import standaloneCode from "ajv/dist/standalone/index.js";
import { createThirdPartyNotices } from "./generate-third-party-notices.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const sourcePath = join(projectRoot, "src", "presentation", "index.template.html");
const runtimeEntryPath = join(projectRoot, "src", "app", "browser-runtime.mjs");
const OFFLINE_FILE_NAME = "defender-xdr-rbac-studio.html";
const OFFLINE_CONNECT_SOURCE = "connect-src 'none'";
const HOSTED_CONNECT_SOURCE = "connect-src 'self'";
const RUNTIME_BUNDLE_MARKER = "/*__DEFENDER_RBAC_RUNTIME_BUNDLE__*/";
const LEGAL_NOTICES_MARKER = "/*__DEFENDER_RBAC_LEGAL_NOTICES__*/";
export const MANUAL_SCREENSHOT_MARKERS = Object.freeze({
  "__MANUAL_SCREENSHOT_OVERVIEW__": "overview.webp",
  "__MANUAL_SCREENSHOT_ACCESS__": "effective-access.webp",
  "__MANUAL_SCREENSHOT_MATRIX__": "roles-permissions.webp",
  "__MANUAL_SCREENSHOT_IO__": "import-export.webp"
});
const manualScreenshotDirectory = join(projectRoot, "src", "presentation", "manual-screenshots");
const MANUAL_SCREENSHOT_MIN_BYTES = 20 * 1024;
const MANUAL_SCREENSHOT_TOTAL_MAX_BYTES = 1536 * 1024;
const MANUAL_SCREENSHOT_MIN_WIDTH = 1280;
const MANUAL_SCREENSHOT_MIN_HEIGHT = 720;
const COMPILED_SCHEMA_VALIDATORS = "virtual:defender-rbac-import-schema-validators";
const COMPILED_SCHEMA_NAMESPACE = "defender-rbac-compiled-schema";
const PROJECT_VALIDATION_SCHEMA_ID = "urn:defender-rbac-studio:validation:project";

const parseArguments = argv => {
  const options = { outputRoot: projectRoot, check: false, quiet: false };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--check") options.check = true;
    else if (argument === "--quiet") options.quiet = true;
    else if (argument === "--output-root") {
      const value = argv[index + 1];
      if (!value || value.startsWith("--")) throw new Error("--output-root requires a directory path");
      options.outputRoot = resolve(value);
      index += 1;
    } else {
      throw new Error(`Unknown build option: ${argument}`);
    }
  }
  return options;
};

const normalizeText = value => value.replaceAll("\r\n", "\n").replaceAll("\r", "\n").replace(/\n*$/, "\n");
const escapeHtmlText = value => value.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const sha256 = value => createHash("sha256").update(value).digest("hex");

function listFilesRecursively(directory) {
  if (!existsSync(directory)) return [];
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? listFilesRecursively(path) : entry.isFile() ? [path] : [];
  });
}

function createBuildInputManifest() {
  const candidates = [
    ...listFilesRecursively(join(projectRoot, "src")).filter(path => /\.(?:mjs|html|png|jpe?g|webp)$/.test(path)),
    ...listFilesRecursively(join(projectRoot, "definitions")).filter(path => /\.json$/.test(path)),
    join(projectRoot, "schemas", "project-envelope.schema.json"),
    join(projectRoot, "schemas", "tenant-snapshot.schema.json"),
    join(projectRoot, "schemas", "finding-review.schema.json"),
    join(projectRoot, "schemas", "evidence-bundle.schema.json"),
    join(projectRoot, "schemas", "signed-evidence-bundle-envelope.schema.json"),
    join(projectRoot, "schemas", "defender-action-definition-pack.schema.json"),
    join(projectRoot, "schemas", "defender-action-candidate-report.schema.json"),
    join(projectRoot, "schemas", "tenant-support-matrix.schema.json"),
    join(projectRoot, "schemas", "tenant-support-bundle.schema.json"),
    join(projectRoot, ".node-version"),
    join(projectRoot, "package.json"),
    join(projectRoot, "package-lock.json"),
    join(projectRoot, "scripts", "build.mjs"),
    join(projectRoot, "scripts", "generate-third-party-notices.mjs"),
    join(projectRoot, "LICENSE"),
    join(projectRoot, "NOTICE")
  ].filter(existsSync);
  return [...new Set(candidates)].map(path => {
    const content = readFileSync(path);
    return {
      path: path.slice(projectRoot.length + 1).replaceAll("\\", "/"),
      bytes: statSync(path).size,
      sha256: sha256(content)
    };
  }).sort((left, right) => left.path.localeCompare(right.path, "en"));
}

function createCompiledSchemaValidatorSource() {
  const projectSchema = JSON.parse(readFileSync(join(projectRoot, "schemas", "project-envelope.schema.json"), "utf8"));
  const tenantSnapshotSchema = JSON.parse(readFileSync(join(projectRoot, "schemas", "tenant-snapshot.schema.json"), "utf8"));
  const findingReviewSchema = JSON.parse(readFileSync(join(projectRoot, "schemas", "finding-review.schema.json"), "utf8"));
  const evidenceBundleSchema = JSON.parse(readFileSync(join(projectRoot, "schemas", "evidence-bundle.schema.json"), "utf8"));
  const signedEvidenceEnvelopeSchema = JSON.parse(readFileSync(join(projectRoot, "schemas", "signed-evidence-bundle-envelope.schema.json"), "utf8"));
  const ajv = new Ajv2020({
    allErrors: true,
    strict: true,
    validateFormats: true,
    code: { source: true, esm: true }
  });
  addFormats(ajv, { mode: "full" });
  ajv.addSchema(projectSchema);
  ajv.addSchema(tenantSnapshotSchema);
  ajv.addSchema(findingReviewSchema);
  ajv.addSchema(evidenceBundleSchema);
  ajv.addSchema(signedEvidenceEnvelopeSchema);
  ajv.addSchema({ $ref: `${projectSchema.$id}#/$defs/project` }, PROJECT_VALIDATION_SCHEMA_ID);
  const validators = standaloneCode(ajv, {
    validateProjectSchema: PROJECT_VALIDATION_SCHEMA_ID,
    validateProjectEnvelopeSchema: projectSchema.$id,
    validateTenantSnapshotSchema: tenantSnapshotSchema.$id,
    validateEvidenceBundleSchema: evidenceBundleSchema.$id,
    validateSignedEvidenceBundleEnvelopeSchema: signedEvidenceEnvelopeSchema.$id
  });
  return `${validators}\nexport const projectSchemaId=${JSON.stringify(projectSchema.$id)};\nexport const tenantSnapshotSchemaId=${JSON.stringify(tenantSnapshotSchema.$id)};\nexport const evidenceBundleSchemaId=${JSON.stringify(evidenceBundleSchema.$id)};\nexport const signedEvidenceBundleEnvelopeSchemaId=${JSON.stringify(signedEvidenceEnvelopeSchema.$id)};\n`;
}

const atomicWrite = (fileName, content) => {
  mkdirSync(dirname(fileName), { recursive: true });
  const temporaryPath = `${fileName}.tmp-${process.pid}`;
  try {
    writeFileSync(temporaryPath, content);
    renameSync(temporaryPath, fileName);
  } finally {
    rmSync(temporaryPath, { force: true });
  }
};

const expectedArtifacts = (siteHtml, offlineHtml, thirdPartyNotices, projectLicense, projectNotice, inputs) => {
  const siteHtmlBytes = Buffer.from(siteHtml, "utf8");
  const offlineHtmlBytes = Buffer.from(offlineHtml, "utf8");
  const noticesBytes = Buffer.from(thirdPartyNotices, "utf8");
  const artifacts = [
    { path: "index.html", content: siteHtmlBytes },
    { path: "THIRD_PARTY_NOTICES.txt", content: noticesBytes },
    { path: "dist/site/index.html", content: siteHtmlBytes },
    { path: "dist/site/THIRD_PARTY_NOTICES.txt", content: noticesBytes },
    { path: `dist/${OFFLINE_FILE_NAME}`, content: offlineHtmlBytes },
    { path: "dist/THIRD_PARTY_NOTICES.txt", content: noticesBytes }
  ];
  if (projectLicense) {
    const content = Buffer.from(projectLicense, "utf8");
    artifacts.push({ path: "dist/site/LICENSE", content }, { path: "dist/LICENSE", content });
  }
  if (projectNotice) {
    const content = Buffer.from(projectNotice, "utf8");
    artifacts.push({ path: "dist/site/NOTICE", content }, { path: "dist/NOTICE", content });
  }
  const manifest = {
    schemaVersion: "1.0.0",
    source: "src/presentation/index.template.html",
    reproducible: true,
    inputs,
    artifacts: artifacts.map(artifact => ({
      path: artifact.path,
      bytes: artifact.content.byteLength,
      sha256: sha256(artifact.content)
    }))
  };
  const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;
  const checksumText = `${artifacts
    .filter(artifact => artifact.path.startsWith("dist/"))
    .map(artifact => `${sha256(artifact.content)}  ${artifact.path}`)
    .join("\n")}\n`;
  return [
    ...artifacts,
    { path: "dist/build-manifest.json", content: Buffer.from(manifestText, "utf8") },
    { path: "dist/SHA256SUMS", content: Buffer.from(checksumText, "utf8") }
  ];
};

async function createBrowserRuntimeBundle() {
  const compiledSchemaValidatorSource = createCompiledSchemaValidatorSource();
  const result = await esbuildBuild({
    entryPoints: [runtimeEntryPath],
    bundle: true,
    write: false,
    format: "iife",
    platform: "browser",
    target: ["es2022"],
    minify: true,
    legalComments: "none",
    sourcemap: false,
    charset: "utf8",
    treeShaking: true,
    logLevel: "silent",
    plugins: [{
      name: "compiled-import-schema-validators",
      setup(build) {
        build.onResolve({ filter: /^virtual:defender-rbac-import-schema-validators$/ }, () => ({
          path: COMPILED_SCHEMA_VALIDATORS,
          namespace: COMPILED_SCHEMA_NAMESPACE
        }));
        build.onLoad({ filter: /.*/, namespace: COMPILED_SCHEMA_NAMESPACE }, () => ({
          contents: compiledSchemaValidatorSource,
          loader: "js",
          resolveDir: projectRoot
        }));
      }
    }]
  });
  if (result.outputFiles?.length !== 1) throw new Error("Browser runtime bundling did not produce exactly one file");
  return normalizeText(result.outputFiles[0].text).trim();
}

async function minifyPresentationStylesheet(template) {
  const headEnd = template.indexOf("</head>");
  const opening = "  <style>";
  const closing = "  </style>";
  const openingIndex = template.indexOf(opening);
  const closingIndex = template.indexOf(closing, openingIndex + opening.length);
  if (headEnd < 0 || openingIndex < 0 || closingIndex < 0 || closingIndex > headEnd) {
    throw new Error("Presentation template must contain exactly one top-level stylesheet in <head>");
  }
  if (template.indexOf(opening, closingIndex + closing.length) >= 0
      && template.indexOf(opening, closingIndex + closing.length) < headEnd) {
    throw new Error("Presentation template must contain exactly one top-level stylesheet in <head>");
  }
  const source = template.slice(openingIndex + opening.length, closingIndex);
  const result = await esbuildTransform(source, {
    loader: "css",
    minifyWhitespace: true,
    legalComments: "none",
    charset: "utf8",
    logLevel: "silent"
  });
  const stylesheet = normalizeText(result.code).trim();
  if (!stylesheet) throw new Error("Presentation stylesheet minification produced an empty result");
  return `${template.slice(0, openingIndex)}${opening}${stylesheet}${closing}${template.slice(closingIndex + closing.length)}`;
}

const APPLICATION_RUNTIME_OPENING = '<script id="appRuntime">';
const APPLICATION_RUNTIME_CLOSING = "</script>";

// The self-contained application runtime is authored as one classic script.
// It ships minified with the same esbuild settings as the shared runtime
// bundle so the portable single file keeps room for product work; the static
// layout contract rebuilds the readable source form from the template and
// proves that the shipped script equals this deterministic transform.
export async function minifyApplicationRuntime(source) {
  const result = await esbuildTransform(source, {
    loader: "js",
    target: "es2022",
    minify: true,
    legalComments: "none",
    charset: "utf8",
    logLevel: "silent"
  });
  const script = normalizeText(result.code).trim();
  if (!script) throw new Error("Application runtime minification produced an empty result");
  if (script.includes("</script")) throw new Error("Application runtime minification must not emit a script terminator");
  return script;
}

export function locateApplicationRuntime(document, label = "presentation template") {
  const start = document.indexOf(APPLICATION_RUNTIME_OPENING);
  const end = start < 0 ? -1 : document.indexOf(APPLICATION_RUNTIME_CLOSING, start + APPLICATION_RUNTIME_OPENING.length);
  if (start < 0 || end < 0) throw new Error(`${label} must contain exactly one application runtime script`);
  if (document.indexOf(APPLICATION_RUNTIME_OPENING, end) >= 0) throw new Error(`${label} must contain exactly one application runtime script`);
  return { start: start + APPLICATION_RUNTIME_OPENING.length, end, source: document.slice(start + APPLICATION_RUNTIME_OPENING.length, end) };
}

async function minifyPresentationScript(template) {
  const runtime = locateApplicationRuntime(template);
  const script = await minifyApplicationRuntime(runtime.source);
  return `${template.slice(0, runtime.start)}${script}${template.slice(runtime.end)}`;
}

function readWebpDimensions(content, relativePath) {
  if(content.length<30||content.subarray(0,4).toString("ascii")!=="RIFF"||content.subarray(8,12).toString("ascii")!=="WEBP"||content.readUInt32LE(4)+8!==content.length){
    throw new Error(`Manual screenshot must contain valid WebP data: ${relativePath}`);
  }
  for(let offset=12;offset+8<=content.length;){
    const type=content.subarray(offset,offset+4).toString("ascii"),size=content.readUInt32LE(offset+4),dataOffset=offset+8;
    if(dataOffset+size>content.length)break;
    if(type==="VP8X"&&size>=10)return {width:1+content.readUIntLE(dataOffset+4,3),height:1+content.readUIntLE(dataOffset+7,3)};
    if(type==="VP8 "&&size>=10&&content.subarray(dataOffset+3,dataOffset+6).equals(Buffer.from([0x9d,0x01,0x2a])))return {width:content.readUInt16LE(dataOffset+6)&0x3fff,height:content.readUInt16LE(dataOffset+8)&0x3fff};
    if(type==="VP8L"&&size>=5&&content[dataOffset]===0x2f){const bits=content.readUInt32LE(dataOffset+1);return {width:(bits&0x3fff)+1,height:((bits>>>14)&0x3fff)+1};}
    offset=dataOffset+size+(size%2);
  }
  throw new Error(`Manual screenshot has an unsupported WebP structure: ${relativePath}`);
}

function manualScreenshotDataUrl(fileName) {
  const path = join(manualScreenshotDirectory, fileName);
  const relativePath = `src/presentation/manual-screenshots/${fileName}`;
  if (!existsSync(path)) throw new Error(`Required manual screenshot is missing: ${relativePath}`);
  if (!fileName.toLowerCase().endsWith(".webp")) {
    throw new Error(`Manual screenshot must be a WebP file: ${relativePath}`);
  }

  const content = readFileSync(path);
  const {width,height}=readWebpDimensions(content,relativePath);
  if (content.length < MANUAL_SCREENSHOT_MIN_BYTES) {
    throw new Error(`Manual screenshot is too small to be a real product view: ${relativePath} (${content.length} bytes; minimum ${MANUAL_SCREENSHOT_MIN_BYTES})`);
  }
  if (width < MANUAL_SCREENSHOT_MIN_WIDTH || height < MANUAL_SCREENSHOT_MIN_HEIGHT) {
    throw new Error(`Manual screenshot ${relativePath} must be at least ${MANUAL_SCREENSHOT_MIN_WIDTH}x${MANUAL_SCREENSHOT_MIN_HEIGHT}, received ${width}x${height}`);
  }
  if (width * 9 !== height * 16) {
    throw new Error(`Manual screenshot ${relativePath} must use a 16:9 aspect ratio, received ${width}x${height}`);
  }
  return `data:image/webp;base64,${content.toString("base64")}`;
}

export async function build({ outputRoot = projectRoot, check = false } = {}) {
  const template = await minifyPresentationScript(await minifyPresentationStylesheet(normalizeText(readFileSync(sourcePath, "utf8"))));
  const markerCount = template.split(RUNTIME_BUNDLE_MARKER).length - 1;
  if (markerCount !== 1) throw new Error(`Presentation template must contain exactly one ${RUNTIME_BUNDLE_MARKER} marker`);
  const legalMarkerCount = template.split(LEGAL_NOTICES_MARKER).length - 1;
  if (legalMarkerCount !== 1) throw new Error(`Presentation template must contain exactly one ${LEGAL_NOTICES_MARKER} marker`);
  const licensePath = join(projectRoot, "LICENSE"),noticePath=join(projectRoot,"NOTICE");
  const projectLicense = existsSync(licensePath) ? normalizeText(readFileSync(licensePath, "utf8")) : null;
  const projectNotice = existsSync(noticePath) ? normalizeText(readFileSync(noticePath, "utf8")) : null;
  const thirdPartyNotices = createThirdPartyNotices({ projectRoot });
  const legalNotices = normalizeText([
    "PROJECT LICENSE",
    projectLicense?.trimEnd() || "No project license has been selected. This working tree is not release-ready.",
    ...(projectNotice ? ["", "PROJECT NOTICE", projectNotice.trimEnd()] : []),
    "",
    thirdPartyNotices.trimEnd()
  ].join("\n"));
  const runtimeBundle = await createBrowserRuntimeBundle();
  let html = template
    .replace(RUNTIME_BUNDLE_MARKER, () => runtimeBundle)
    .replace(LEGAL_NOTICES_MARKER, () => escapeHtmlText(legalNotices));
  const manualScreenshotBytes=Object.values(MANUAL_SCREENSHOT_MARKERS).reduce((sum,fileName)=>{
    const screenshotPath=join(manualScreenshotDirectory,fileName);
    if(!existsSync(screenshotPath))throw new Error(`Required manual screenshot is missing: src/presentation/manual-screenshots/${fileName}`);
    return sum+statSync(screenshotPath).size;
  },0);
  if(manualScreenshotBytes>MANUAL_SCREENSHOT_TOTAL_MAX_BYTES)throw new Error(`Manual screenshots exceed the ${MANUAL_SCREENSHOT_TOTAL_MAX_BYTES} byte aggregate budget: ${manualScreenshotBytes} bytes`);
  for (const [marker, fileName] of Object.entries(MANUAL_SCREENSHOT_MARKERS)) {
    const markerCount = html.split(marker).length - 1;
    if (markerCount !== 1) throw new Error(`Presentation template must contain exactly one ${marker} marker`);
    html = html.replace(marker, () => manualScreenshotDataUrl(fileName));
  }
  const connectSourceCount = html.split(OFFLINE_CONNECT_SOURCE).length - 1;
  if (connectSourceCount !== 1) throw new Error(`Presentation output must contain exactly one ${OFFLINE_CONNECT_SOURCE} directive`);
  const offlineHtml = html;
  const siteHtml = html.replace(OFFLINE_CONNECT_SOURCE, HOSTED_CONNECT_SOURCE);
  const artifacts = expectedArtifacts(siteHtml, offlineHtml, thirdPartyNotices, projectLicense, projectNotice, createBuildInputManifest());
  const changed = [];
  for (const artifact of artifacts) {
    const target = join(outputRoot, artifact.path);
    let current = null;
    try { current = readFileSync(target); } catch {}
    if (current?.equals(artifact.content)) continue;
    changed.push(artifact.path);
    if (!check) atomicWrite(target, artifact.content);
  }
  if (check && changed.length) {
    const error = new Error(`Generated artifacts are stale: ${changed.join(", ")}`);
    error.code = "build.stale";
    throw error;
  }
  return { outputRoot, changed, artifacts: artifacts.map(artifact => artifact.path) };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArguments(process.argv.slice(2));
    const result = await build(options);
    if (!options.quiet) {
      console.log(options.check
        ? `build artifacts current: ${result.artifacts.length}`
        : `build complete: ${result.artifacts.length} artifacts · ${result.changed.length} written`);
    }
  } catch (error) {
    console.error(`BUILD FAILED · ${error.code || error.name}: ${error.message}`);
    process.exitCode = 1;
  }
}
