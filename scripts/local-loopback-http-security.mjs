import { realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";

const LOOPBACK_HOST_NAMES = new Set(["127.0.0.1", "localhost"]);
const HTTP_ORIGIN = "http:";

function parseAuthority(value) {
  if (typeof value !== "string" || !value || /[\s,\\/@]/u.test(value)) return null;
  try {
    const parsed = new URL(`${HTTP_ORIGIN}//${value}`);
    if (
      parsed.protocol !== HTTP_ORIGIN
      || parsed.username
      || parsed.password
      || parsed.pathname !== "/"
      || parsed.search
      || parsed.hash
    ) return null;
    return parsed;
  } catch {
    return null;
  }
}

function matchesConfiguredLoopback(parsed, port) {
  return LOOPBACK_HOST_NAMES.has(parsed.hostname.toLowerCase())
    && (parsed.port || "80") === String(port);
}

/**
 * Enforces the authority boundary that binding to 127.0.0.1 alone does not
 * provide. In particular, a DNS-rebound browser request still reaches the
 * loopback socket but carries the attacker's Host/Origin and is rejected here.
 */
export function authorizeLoopbackRequest(request, { port } = {}) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new TypeError("port must be an integer from 1 to 65535.");
  }
  const authority = parseAuthority(request?.headers?.host);
  if (!authority || !matchesConfiguredLoopback(authority, port)) {
    return Object.freeze({ allowed: false, status: 421, reason: "invalid-host" });
  }

  const originValue = request?.headers?.origin;
  if (originValue !== undefined) {
    let origin;
    try {
      origin = new URL(originValue);
    } catch {
      return Object.freeze({ allowed: false, status: 403, reason: "invalid-origin" });
    }
    if (
      origin.protocol !== HTTP_ORIGIN
      || origin.username
      || origin.password
      || origin.pathname !== "/"
      || origin.search
      || origin.hash
      || origin.hostname.toLowerCase() !== authority.hostname.toLowerCase()
      || (origin.port || "80") !== (authority.port || "80")
    ) {
      return Object.freeze({ allowed: false, status: 403, reason: "invalid-origin" });
    }
  }

  const requestTarget = String(request?.url || "/");
  if (/^(?:https?:)?\/\//iu.test(requestTarget)) {
    let target;
    try {
      target = new URL(requestTarget, authority.origin);
    } catch {
      return Object.freeze({ allowed: false, status: 400, reason: "invalid-request-target" });
    }
    if (
      target.protocol !== HTTP_ORIGIN
      || target.hostname.toLowerCase() !== authority.hostname.toLowerCase()
      || (target.port || "80") !== (authority.port || "80")
    ) {
      return Object.freeze({ allowed: false, status: 421, reason: "foreign-request-target" });
    }
  }

  return Object.freeze({ allowed: true, status: 200, reason: "allowed" });
}

const inside = (base, candidate) => {
  const relation = relative(base, candidate);
  return relation === "" || (!relation.startsWith(`..${sep}`) && relation !== ".." && !isAbsolute(relation));
};

function decodedPathname(requestUrl) {
  try {
    const pathname = decodeURIComponent(new URL(requestUrl || "/", "http://127.0.0.1").pathname);
    if (!pathname.startsWith("/") || pathname.includes("\0") || pathname.includes("\\")) return null;
    return pathname;
  } catch {
    return null;
  }
}

/**
 * Creates an allowlist-only resolver. Exact routes map to one file; directory
 * routes expose only their mapped subtree. realpath checks also prevent a
 * symlink below an allowed subtree from escaping the configured root.
 */
export function createPublicFileResolver({ root, files = {}, directories = {} } = {}) {
  const rootPath = realpathSync(resolve(root));
  const exactRoutes = new Map(Object.entries(files).map(([route, file]) => [route, resolve(rootPath, file)]));
  const directoryRoutes = Object.entries(directories)
    .map(([route, directory]) => ({ route: route.replace(/\/$/u, ""), directory: resolve(rootPath, directory) }))
    .sort((left, right) => right.route.length - left.route.length);

  return requestUrl => {
    const pathname = decodedPathname(requestUrl);
    if (!pathname) return null;
    let candidate = exactRoutes.get(pathname) || null;
    let publicBase = rootPath;

    if (!candidate) {
      const mapping = directoryRoutes.find(entry => pathname === entry.route || pathname.startsWith(`${entry.route}/`));
      if (!mapping) return null;
      publicBase = mapping.directory;
      const suffix = pathname.slice(mapping.route.length).replace(/^\/+/, "");
      candidate = resolve(publicBase, suffix || "index.html");
      if (!inside(publicBase, candidate)) return null;
    }

    try {
      const resolvedCandidate = statSync(candidate).isDirectory() ? resolve(candidate, "index.html") : candidate;
      const realCandidate = realpathSync(resolvedCandidate);
      if (!inside(rootPath, realCandidate) || !inside(realpathSync(publicBase), realCandidate)) return null;
      return statSync(realCandidate).isFile() ? realCandidate : null;
    } catch {
      return null;
    }
  };
}

export const LOCAL_LOOPBACK_HTTP_SECURITY_API_VERSION = "1.0.0";
