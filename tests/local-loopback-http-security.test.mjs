import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  authorizeLoopbackRequest,
  createPublicFileResolver
} from "../scripts/local-loopback-http-security.mjs";

const PORT = 8765;
const request = ({ host = `127.0.0.1:${PORT}`, origin, url = "/" } = {}) => ({
  headers: {
    ...(host === null ? {} : { host }),
    ...(origin === undefined ? {} : { origin })
  },
  url
});

assert.deepEqual(authorizeLoopbackRequest(request(), { port: PORT }), {
  allowed: true,
  status: 200,
  reason: "allowed"
});
assert.equal(authorizeLoopbackRequest(request({ host: `localhost:${PORT}` }), { port: PORT }).allowed, true);
assert.equal(authorizeLoopbackRequest(request({ origin: `http://127.0.0.1:${PORT}` }), { port: PORT }).allowed, true);

for (const adversarialRequest of [
  request({ host: null }),
  request({ host: `attacker.example:${PORT}` }),
  request({ host: `localhost.:${PORT}` }),
  request({ host: `127.0.0.1:${PORT + 1}` }),
  request({ host: `127.0.0.1:${PORT}, attacker.example:${PORT}` }),
  request({ origin: "null" }),
  request({ origin: `https://127.0.0.1:${PORT}` }),
  request({ origin: `http://attacker.example:${PORT}` }),
  request({ host: `localhost:${PORT}`, origin: `http://127.0.0.1:${PORT}` }),
  request({ url: `http://attacker.example:${PORT}/dist/site/` }),
  request({ url: `//attacker.example:${PORT}/dist/site/` })
]) {
  assert.equal(
    authorizeLoopbackRequest(adversarialRequest, { port: PORT }).allowed,
    false,
    `request must be rejected: ${JSON.stringify(adversarialRequest)}`
  );
}

const rootDir = await mkdtemp(join(tmpdir(), "defender-rbac-public-root-"));
const outsideDir = await mkdtemp(join(tmpdir(), "defender-rbac-private-root-"));
try {
  await mkdir(join(rootDir, "dist", "site"), { recursive: true });
  await mkdir(join(rootDir, "src", "presentation"), { recursive: true });
  await writeFile(join(rootDir, "index.html"), "root app", "utf8");
  await writeFile(join(rootDir, "dist", "site", "index.html"), "site app", "utf8");
  await writeFile(join(rootDir, "src", "presentation", "index.template.html"), "template", "utf8");
  await writeFile(join(rootDir, "package.json"), "private metadata", "utf8");
  await writeFile(join(outsideDir, "secret.txt"), "secret", "utf8");
  let escapeSymlinkCreated = false;
  try {
    await symlink(join(outsideDir, "secret.txt"), join(rootDir, "dist", "site", "escape.txt"));
    escapeSymlinkCreated = true;
  } catch (error) {
    if (process.platform !== "win32" || !["EPERM", "EACCES"].includes(error?.code)) throw error;
  }

  const resolvePublicFile = createPublicFileResolver({
    root: rootDir,
    files: {
      "/": "index.html",
      "/src/presentation/index.template.html": "src/presentation/index.template.html"
    },
    directories: { "/dist/site": "dist/site" }
  });

  assert.equal(resolvePublicFile("/"), await realpath(join(rootDir, "index.html")));
  assert.equal(resolvePublicFile("/dist/site/"), await realpath(join(rootDir, "dist", "site", "index.html")));
  assert.equal(resolvePublicFile("/dist/site/index.html?cache-bust=1"), await realpath(join(rootDir, "dist", "site", "index.html")));
  assert.equal(resolvePublicFile("/src/presentation/index.template.html"), await realpath(join(rootDir, "src", "presentation", "index.template.html")));
  assert.equal(resolvePublicFile("/package.json"), null, "non-public repository files must never be served");
  assert.equal(resolvePublicFile("/.git/config"), null, "repository metadata must never be served");
  assert.equal(resolvePublicFile("/dist/site/%2e%2e/%2e%2e/package.json"), null, "encoded traversal must be rejected");
  if (escapeSymlinkCreated) {
    assert.equal(resolvePublicFile("/dist/site/escape.txt"), null, "symlinks must not escape the public subtree");
  }
  assert.equal(resolvePublicFile("/%E0%A4%A"), null, "malformed URL encoding must fail closed");
} finally {
  await rm(rootDir, { recursive: true, force: true });
  await rm(outsideDir, { recursive: true, force: true });
}

const projectRoot = fileURLToPath(new URL("..", import.meta.url));

async function freeLoopbackPort() {
  const reservation = createNetServer();
  await new Promise((resolve, reject) => {
    reservation.once("error", reject);
    reservation.listen(0, "127.0.0.1", resolve);
  });
  const address = reservation.address();
  const port = typeof address === "object" && address ? address.port : null;
  await new Promise(resolve => reservation.close(resolve));
  if (!Number.isInteger(port)) throw new Error("failed to reserve a loopback test port");
  return port;
}

async function startServer(script, arguments_, readyText) {
  const child = spawn(process.execPath, [script, ...arguments_], {
    cwd: projectRoot,
    stdio: ["ignore", "pipe", "pipe"]
  });
  let output = "";
  try {
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error(`server start timed out: ${output}`)), 10_000);
      const inspect = chunk => {
        output += chunk.toString();
        if (output.includes(readyText)) {
          clearTimeout(timeout);
          resolve();
        }
      };
      child.stdout.on("data", inspect);
      child.stderr.on("data", inspect);
      child.once("exit", code => {
        clearTimeout(timeout);
        reject(new Error(`server exited with ${code}: ${output}`));
      });
    });
  } catch (error) {
    if (child.exitCode === null) child.kill("SIGTERM");
    throw error;
  }
  return {
    child,
    async stop() {
      if (child.exitCode !== null) return;
      const exited = new Promise((resolve, reject) => {
        const timeout = setTimeout(() => reject(new Error("server did not stop")), 5_000);
        child.once("exit", () => {
          clearTimeout(timeout);
          resolve();
        });
      });
      child.kill("SIGTERM");
      await exited;
    }
  };
}

function get({ port, path = "/", host = `127.0.0.1:${port}`, origin } = {}) {
  return new Promise((resolve, reject) => {
    const request = httpRequest({
      hostname: "127.0.0.1",
      port,
      path,
      method: "GET",
      headers: {
        Host: host,
        ...(origin === undefined ? {} : { Origin: origin })
      }
    }, response => {
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk));
      response.on("end", () => resolve({
        status: response.statusCode,
        headers: response.headers,
        body: Buffer.concat(chunks).toString("utf8")
      }));
    });
    request.once("error", reject);
    request.end();
  });
}

const staticPort = await freeLoopbackPort();
const staticServer = await startServer(
  "scripts/serve-static.mjs",
  ["--port", String(staticPort), "--root", "."],
  "Static server ready"
);
try {
  assert.equal((await get({ port: staticPort, path: "/dist/site/" })).status, 200);
  assert.equal((await get({ port: staticPort, path: "/package.json" })).status, 404);
  const rejectedStaticRequest = await get({ port: staticPort, host: `attacker.example:${staticPort}` });
  assert.equal(rejectedStaticRequest.status, 421);
  assert.equal(rejectedStaticRequest.headers["cache-control"], "no-store");
  assert.match(rejectedStaticRequest.headers["content-security-policy"], /default-src 'none'/u);
  assert.equal((await get({
    port: staticPort,
    origin: `http://attacker.example:${staticPort}`
  })).status, 403);
} finally {
  await staticServer.stop();
}

const livePort = await freeLoopbackPort();
const liveServer = await startServer(
  "scripts/serve-live-readonly.mjs",
  ["--port", String(livePort), "--root", ".", "--snapshot-dir", "demo-data"],
  "Live read-only preview ready"
);
try {
  const tenantList = await get({ port: livePort, path: "/api/v1/tenants" });
  assert.equal(tenantList.status, 200);
  const tenantListDocument = JSON.parse(tenantList.body);
  assert.equal(tenantListDocument.apiVersion, "1.0.0");
  assert.ok(Array.isArray(tenantListDocument.tenants) && tenantListDocument.tenants.length > 0);
  assert.equal((await get({ port: livePort, path: "/package.json" })).status, 404);
  const hostileTenantRequest = await get({
    port: livePort,
    path: "/api/v1/tenants",
    host: `attacker.example:${livePort}`
  });
  assert.equal(hostileTenantRequest.status, 421, "a hostile Host must not reach the unauthenticated local BFF");
  assert.doesNotMatch(hostileTenantRequest.body, /Nordlicht|tenantId/u, "a rejected request must not disclose tenant data");
} finally {
  await liveServer.stop();
}

function runToExit(script, arguments_, { timeoutMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, ...arguments_], {
      cwd: projectRoot,
      stdio: ["ignore", "pipe", "pipe"]
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", chunk => { stdout += chunk.toString(); });
    child.stderr.on("data", chunk => { stderr += chunk.toString(); });
    const timeout = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`${script} did not exit: ${stdout}${stderr}`));
    }, timeoutMs);
    child.once("exit", code => {
      clearTimeout(timeout);
      resolve({ code, stdout, stderr });
    });
  });
}

function assertNoStackTrace(output, context) {
  assert.doesNotMatch(output, /node:events|Unhandled 'error' event|^\s+at .+:\d+:\d+\)?$/mu, `${context} must not print a stack trace: ${output}`);
}

// Startup failures end with one English line and a non-zero exit code instead
// of a raw stack trace.
{
  const occupied = createNetServer();
  await new Promise((resolve, reject) => {
    occupied.once("error", reject);
    occupied.listen(0, "127.0.0.1", resolve);
  });
  const occupiedPort = occupied.address().port;
  try {
    for (const script of ["scripts/serve-live-readonly.mjs", "scripts/serve-static.mjs"]) {
      const result = await runToExit(script, ["--port", String(occupiedPort), "--root", "."]);
      assert.equal(result.code, 1, `${script} must exit with 1 on an occupied port`);
      assert.match(result.stderr, new RegExp(`Port ${occupiedPort} is already in use`, "u"));
      assert.match(result.stderr, /choose a free port with --port/u);
      assertNoStackTrace(result.stderr, `${script} on an occupied port`);
    }
  } finally {
    await new Promise(resolve => occupied.close(resolve));
  }

  const missingRoot = join(tmpdir(), `defender-rbac-missing-root-${process.pid}`);
  const invalidInvocations = [
    [["--max-age-ms", "abc"], /Invalid value for --max-age-ms: “abc”/u],
    [["--max-age-ms", "59999"], /integer of at least 60000/u],
    [["--port", "0"], /Invalid value for --port: “0”/u],
    [["--port", "0x10"], /Invalid value for --port/u],
    [["--port"], /The parameter --port is missing a value/u],
    [["--root", missingRoot], /The root directory “.+” \(--root\) does not exist/u],
    [["--snapshot-directory", "var"], /Unknown parameter “--snapshot-directory”/u],
    [["--port", "8765", "--port", "8766"], /specified more than once/u],
    [["--snapshot-dir", "a", "--store-dir", "b"], /mutually exclusive/u]
  ];
  for (const [arguments_, expected] of invalidInvocations) {
    const result = await runToExit("scripts/serve-live-readonly.mjs", arguments_);
    assert.equal(result.code, 2, `invalid parameters ${arguments_.join(" ")} must exit with 2`);
    assert.match(result.stderr, expected);
    assert.equal(result.stderr.trim().split("\n").length, 1, `invalid parameters must produce one line: ${result.stderr}`);
    assertNoStackTrace(result.stderr, `serve-live-readonly ${arguments_.join(" ")}`);
  }
  for (const [arguments_, expected] of [
    [["--port", "abc"], /Invalid value for --port: “abc”/u],
    [["--root", missingRoot], /does not exist/u],
    [["--snapshot-dir", "demo-data"], /Unknown parameter “--snapshot-dir”/u]
  ]) {
    const result = await runToExit("scripts/serve-static.mjs", arguments_);
    assert.equal(result.code, 2);
    assert.match(result.stderr, expected);
    assertNoStackTrace(result.stderr, `serve-static ${arguments_.join(" ")}`);
  }
}

// An unreadable public file must produce an error response for that request
// only; the server stays reachable (previously an unhandled stream error
// terminated the whole process).
{
  const unreadableRoot = await mkdtemp(join(tmpdir(), "defender-rbac-unreadable-root-"));
  const emptySnapshots = await mkdtemp(join(tmpdir(), "defender-rbac-empty-snapshots-"));
  try {
    await mkdir(join(unreadableRoot, "dist", "site"), { recursive: true });
    await writeFile(join(unreadableRoot, "index.html"), "root app", "utf8");
    await writeFile(join(unreadableRoot, "dist", "site", "index.html"), "site app", "utf8");
    await writeFile(join(unreadableRoot, "dist", "site", "readable.html"), "readable", "utf8");
    const canRevokeRead = process.platform !== "win32" && process.getuid?.() !== 0;
    if (canRevokeRead) await chmod(join(unreadableRoot, "dist", "site", "index.html"), 0o000);
    for (const [script, extraArguments, readyText] of [
      ["scripts/serve-live-readonly.mjs", ["--snapshot-dir", emptySnapshots], "Live read-only preview ready"],
      ["scripts/serve-static.mjs", [], "Static server ready"]
    ]) {
      const port = await freeLoopbackPort();
      const server = await startServer(script, ["--port", String(port), "--root", unreadableRoot, ...extraArguments], readyText);
      let serverOutput = "";
      server.child.stdout.on("data", chunk => { serverOutput += chunk.toString(); });
      server.child.stderr.on("data", chunk => { serverOutput += chunk.toString(); });
      try {
        if (canRevokeRead) {
          const unreadable = await get({ port, path: "/dist/site/" });
          assert.equal(unreadable.status, 500, `${script}: an unreadable file must answer 500`);
          assert.equal(unreadable.headers["cache-control"], "no-store");
          assert.match(unreadable.headers["content-security-policy"], /default-src 'none'/u);
          assert.doesNotMatch(unreadable.body, /EACCES|unreadable-root/u, "the error body must not disclose local paths");
          const head = await new Promise((resolve, reject) => {
            const request = httpRequest({ hostname: "127.0.0.1", port, path: "/dist/site/", method: "HEAD", headers: { Host: `127.0.0.1:${port}` } }, response => {
              response.resume();
              response.on("end", () => resolve(response.statusCode));
            });
            request.once("error", reject);
            request.end();
          });
          assert.equal(head, 500, `${script}: HEAD must report the same read failure`);
        }
        assert.equal((await get({ port, path: "/" })).status, 200, `${script} must stay reachable after a read failure`);
        const readable = await get({ port, path: "/dist/site/readable.html" });
        assert.equal(readable.status, 200);
        assert.equal(readable.body, "readable");
        const missing = await get({ port, path: "/dist/site/missing.html" });
        assert.equal(missing.status, 404);
        assert.equal(missing.body, "Not found\n");
        assert.equal(server.child.exitCode, null, `${script} must still be running`);
        if (canRevokeRead) assert.match(serverOutput, /could not be read \(EACCES\)/u);
        assertNoStackTrace(serverOutput, script);
      } finally {
        await server.stop();
      }
    }
  } finally {
    await chmod(join(unreadableRoot, "dist", "site", "index.html"), 0o644).catch(() => {});
    await rm(unreadableRoot, { recursive: true, force: true });
    await rm(emptySnapshots, { recursive: true, force: true });
  }
}

// Both entry points stay importable as modules without starting a server.
{
  const staticModule = await import("../scripts/serve-static.mjs");
  assert.equal(typeof staticModule.sendStaticFile, "function");
  const liveModule = await import("../scripts/serve-live-readonly.mjs");
  assert.equal(typeof liveModule.startLivePreview, "function");
  const packageDocument = JSON.parse(await readFile(join(projectRoot, "package.json"), "utf8"));
  assert.match(packageDocument.scripts["dev:live"], /node scripts\/serve-live-readonly\.mjs/u);
}

console.log("local loopback HTTP security tests ok");
