// Local static server for the built application (npm run dev, Playwright).
// The module also provides the shared crash-safe building blocks used by
// scripts/serve-live-readonly.mjs: file delivery without uncaught stream
// errors, explicit handling of malformed client requests, strict option
// parsing with one-line messages and readable startup failures (for
// example an occupied port). The server starts only when run directly.
import { createReadStream, realpathSync } from "node:fs";
import { createServer } from "node:http";
import { extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { authorizeLoopbackRequest, createPublicFileResolver } from "./local-loopback-http-security.mjs";

export const STATIC_CONTENT_TYPES = new Map([
  [".html", "text/html; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".mjs", "text/javascript; charset=utf-8"],
  [".css", "text/css; charset=utf-8"],
  [".svg", "image/svg+xml"],
  [".png", "image/png"]
]);

export const PLAIN_TEXT_RESPONSES = Object.freeze({
  notFound: "Not found\n",
  rejected: "Request rejected\n",
  readFailed: "The file could not be read.\n"
});

const csp = connectSource => `default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src ${connectSource}; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'`;
const baseSecurityHeaders = Object.freeze({
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Origin-Agent-Cluster": "?1",
  "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "X-Permitted-Cross-Domain-Policies": "none"
});

/** Security headers with a Content-Security-Policy whose connect-src is fixed by the caller. */
export function staticSecurityHeaders(connectSource = "'self'") {
  return { ...baseSecurityHeaders, "Content-Security-Policy": csp(connectSource) };
}

const securityHeaders = fileName => staticSecurityHeaders(
  // The distributable single file is a hard offline boundary. Hosted site
  // artifacts may call only their own origin, which is where the fixed BFF
  // `/api/v1` contract is deployed.
  fileName?.endsWith(`${sep}dist${sep}defender-xdr-rbac-studio.html`) ? "'none'" : "'self'"
);

export function sendPlainText(response, status, text, headers = staticSecurityHeaders(), extraHeaders = {}) {
  response.writeHead(status, {
    ...headers,
    "Cache-Control": "no-store",
    "Content-Type": "text/plain; charset=utf-8",
    ...extraHeaders
  });
  response.end(text);
}

const MISSING_FILE_CODES = new Set(["ENOENT", "ENOTDIR", "EISDIR"]);

/**
 * Streams one already allowlisted file. The status line is written only
 * after the file was opened, so an unreadable file (permissions, a parallel
 * build replacing dist/) becomes a 404/500 response instead of an unhandled
 * stream `error` that terminates the process. A failure after the headers
 * were sent aborts only this response.
 */
export function sendStaticFile(request, response, fileName, headers, { onReadError = null } = {}) {
  const stream = createReadStream(fileName);
  const release = () => stream.destroy();
  response.once("close", release);
  stream.once("error", error => {
    response.off("close", release);
    try {
      onReadError?.(error, fileName);
    } catch {
      // Logging is best effort.
    }
    if (!response.headersSent) {
      const missing = MISSING_FILE_CODES.has(error?.code);
      sendPlainText(
        response,
        missing ? 404 : 500,
        missing ? PLAIN_TEXT_RESPONSES.notFound : PLAIN_TEXT_RESPONSES.readFailed,
        staticSecurityHeaders()
      );
    } else {
      response.destroy();
    }
  });
  stream.once("open", () => {
    response.writeHead(200, {
      "Content-Type": STATIC_CONTENT_TYPES.get(extname(fileName).toLowerCase()) || "application/octet-stream",
      "Cache-Control": "no-store",
      ...headers
    });
    if (request.method === "HEAD") {
      response.end();
      stream.destroy();
      return;
    }
    stream.pipe(response);
  });
}

/**
 * Mirrors Node's default handling of malformed requests explicitly, so a
 * broken client can never surface as an unhandled server error.
 */
export function handleClientError(error, socket) {
  if (error?.code === "ECONNRESET" || !socket.writable || socket._httpMessage?.headersSent) {
    socket.destroy();
    return;
  }
  const statusLine = error?.code === "HPE_HEADER_OVERFLOW"
    ? "431 Request Header Fields Too Large"
    : error?.code === "HPE_CHUNK_EXTENSIONS_OVERFLOW"
      ? "413 Payload Too Large"
      : error?.code === "ERR_HTTP_REQUEST_TIMEOUT"
        ? "408 Request Timeout"
        : "400 Bad Request";
  socket.end(`HTTP/1.1 ${statusLine}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

export class CommandLineUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "CommandLineUsageError";
  }
}

/**
 * Strict `--name value` parser: unknown, repeated or value-less options are
 * rejected with a one-line message instead of being silently ignored.
 */
export function parseCommandLineOptions(argv, allowedOptions) {
  const allowed = new Set(allowedOptions);
  const values = new Map();
  for (let index = 0; index < argv.length; index += 1) {
    const name = argv[index];
    if (!allowed.has(name)) {
      throw new CommandLineUsageError(`Unknown parameter “${name}”. Allowed: ${[...allowed].join(", ")}.`);
    }
    if (values.has(name)) throw new CommandLineUsageError(`The parameter ${name} was specified more than once.`);
    const value = argv[index + 1];
    if (value === undefined || value === "" || value.startsWith("--")) {
      throw new CommandLineUsageError(`The parameter ${name} is missing a value.`);
    }
    values.set(name, value);
    index += 1;
  }
  return values;
}

export function parsePortOption(value, source = "--port") {
  const text = String(value ?? "").trim();
  const port = /^\d{1,5}$/u.test(text) ? Number(text) : Number.NaN;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new CommandLineUsageError(`Invalid value for ${source}: “${text}”. An integer from 1 to 65535 is expected.`);
  }
  return port;
}

export function createRootFileResolver(root, routes) {
  try {
    return createPublicFileResolver({ root, ...routes });
  } catch (error) {
    throw new CommandLineUsageError(
      `The root directory “${root}” (--root) does not exist or is not readable (${error?.code || "unknown error"}).`
    );
  }
}

export function describeListenError(error, port) {
  if (error?.code === "EADDRINUSE") {
    const doctorHint = port === 8765 ? " “npm run doctor” shows whether the default port is in use." : "";
    return `Port ${port} is already in use. Stop the process using it or choose a free port with --port.${doctorHint}`;
  }
  if (error?.code === "EACCES") {
    return `Port ${port} cannot be opened by this user account. Choose a port from 1024 upward with --port.`;
  }
  if (error?.code === "EADDRNOTAVAIL") return "The loopback address 127.0.0.1 is not available on this system.";
  return `The server could not be started (${error?.code || error?.message || "unknown error"}).`;
}

/**
 * Stops accepting connections on SIGINT/SIGTERM, closes idle keep-alive
 * sockets immediately and forcibly ends lingering ones after a short grace
 * period. A second signal exits at once.
 */
export function installShutdownHandlers(server, { graceMs = 1_000 } = {}) {
  let stopping = false;
  const stop = () => {
    if (stopping) process.exit(0);
    stopping = true;
    server.close(() => process.exit(0));
    server.closeIdleConnections?.();
    setTimeout(() => server.closeAllConnections?.(), graceMs).unref();
  };
  for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, stop);
}

export function isDirectEntryPoint(moduleUrl, entryPath = process.argv[1]) {
  if (!entryPath) return false;
  try {
    return realpathSync(entryPath) === realpathSync(fileURLToPath(moduleUrl));
  } catch {
    return false;
  }
}

export function reportStartupFailure(prefix, error) {
  const usage = error instanceof CommandLineUsageError;
  console.error(`${prefix}: ${usage ? error.message : describeUnexpectedError(error)}`);
  process.exitCode = usage ? 2 : 1;
}

function describeUnexpectedError(error) {
  return `unexpected error during startup (${error?.code || error?.name || "unknown"}: ${String(error?.message || error).slice(0, 300)})`;
}

function main(argv) {
  const options = parseCommandLineOptions(argv, ["--port", "--root"]);
  const port = parsePortOption(
    options.get("--port") ?? (process.env.PORT || 4173),
    options.has("--port") || !process.env.PORT ? "--port" : "the PORT environment variable"
  );
  const root = resolve(options.get("--root") ?? ".");
  const publicFile = createRootFileResolver(root, {
    files: {
      "/": "index.html",
      "/index.html": "index.html",
      "/dist/defender-xdr-rbac-studio.html": "dist/defender-xdr-rbac-studio.html",
      "/src/presentation/index.template.html": "src/presentation/index.template.html"
    },
    directories: {
      "/dist/site": "dist/site"
    }
  });

  const server = createServer((request, response) => {
    const requestAuthorization = authorizeLoopbackRequest(request, { port });
    if (!requestAuthorization.allowed) {
      sendPlainText(response, requestAuthorization.status, PLAIN_TEXT_RESPONSES.rejected, securityHeaders(null), { Connection: "close" });
      return;
    }
    if (!new Set(["GET", "HEAD"]).has(request.method || "")) {
      response.writeHead(405, { ...securityHeaders(null), Allow: "GET, HEAD" });
      response.end();
      return;
    }
    const fileName = publicFile(request.url);
    if (!fileName) {
      sendPlainText(response, 404, PLAIN_TEXT_RESPONSES.notFound, securityHeaders(null));
      return;
    }
    sendStaticFile(request, response, fileName, securityHeaders(fileName), {
      onReadError: error => console.warn(`Static server: file “${fileName}” could not be read (${error?.code || "unknown error"}).`)
    });
  });
  server.on("clientError", handleClientError);
  server.on("error", error => {
    if (server.listening) {
      console.warn(`Static server: connection error (${error?.code || "unknown"}).`);
      return;
    }
    console.error(`Static server: ${describeListenError(error, port)}`);
    process.exitCode = 1;
  });
  server.listen(port, "127.0.0.1", () => console.log(`Static server ready: http://127.0.0.1:${port}/`));
  installShutdownHandlers(server);
}

if (isDirectEntryPoint(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    reportStartupFailure("Static server", error);
  }
}
