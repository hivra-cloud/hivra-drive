/**
 * D1-5: Fail-Closed Self-Hosted Sync Server (`hivra-drive serve`).
 *
 * Security invariants:
 * - Binds 127.0.0.1 by default.
 * - Refuses to start on any non-loopback --host without a >= 32-char auth token
 *   (read from env var or file descriptor, verified via SHA-256 + timingSafeEqual).
 * - Per-IP sliding-window rate limits + failed-auth rate cap.
 * - Bounded request bodies (512 KiB JSON, configurable max blob size).
 * - Zero wildcard CORS.
 * - Server-side SHA-256 verification on every uploaded blob.
 * - Server-side D1-1 secret path guard, D1-2 path validation, D1-3 secret scan,
 *   D1-6 protected_instruction_path enforcement on Drive Sync Tokens, and CAS auto-merge.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import { runAutoMerge } from "./auto-merge.mjs";
import { E2EE_AUTH_TAG_BYTES, E2EE_IV_BYTES, E2EE_MAGIC, E2EE_SALT_BYTES, E2EE_VERSION } from "./e2ee.mjs";
import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import { assertNoCaseCollision, normalizeDriveRelPath, writeStateFileAtomic } from "./path-safety.mjs";
import { createS3ObjectStore } from "./remotes/s3-driver.mjs";
import { isProtectedInstructionPath, isSecretRelPath } from "./secret-guard.mjs";
import { assertNoSecretsInBuffer } from "./secret-scanner.mjs";
import {
  assertSafeTokenId,
  isForbiddenProtoKey,
  makeId,
  ownGet,
  ownHas,
  sanitizeDriveSlug,
  sha256Hex,
  toNullProtoMap,
  withFileLock,
} from "./store.mjs";

const MIN_E2EE_ENVELOPE_BYTES = 4 + 1 + E2EE_SALT_BYTES + E2EE_IV_BYTES + E2EE_AUTH_TAG_BYTES;

function formatHostForUrl(host) {
  const h = String(host || "127.0.0.1").trim();
  return h.includes(":") && !h.startsWith("[") ? `[${h}]` : h;
}

function isValidE2eeEnvelopeHeader(buf) {
  return (
    Buffer.isBuffer(buf) &&
    buf.length >= MIN_E2EE_ENVELOPE_BYTES &&
    buf.subarray(0, 4).equals(E2EE_MAGIC) &&
    buf.readUInt8(4) === E2EE_VERSION
  );
}

function isJsonContentType(headerVal) {
  const raw = String(headerVal || "").trim().toLowerCase();
  return raw === "application/json" || raw.startsWith("application/json;");
}

function extractHostHeaderHostname(hostHeader) {
  const raw = String(hostHeader || "").trim().toLowerCase();
  if (!raw || /\s/.test(raw) || raw.includes("@") || raw.includes("/") || raw.includes("\\")) {
    return "";
  }
  if (raw.startsWith("[")) {
    const close = raw.indexOf("]");
    if (close === -1) return "";
    const rest = raw.slice(close + 1);
    if (rest && !/^:\d{1,5}$/.test(rest)) return "";
    return raw.slice(1, close);
  }
  const colonIdx = raw.indexOf(":");
  if (colonIdx === -1) return raw;
  const portPart = raw.slice(colonIdx + 1);
  if (!/^\d{1,5}$/.test(portPart)) return "";
  return raw.slice(0, colonIdx);
}

function loadOrCreateLoopbackToken(absDataDir) {
  return withFileLock(path.join(absDataDir, "loopback-token.lock"), () => {
    const tokenFile = path.join(absDataDir, "loopback-token");
    let fd;
    try {
      const pre = fs.lstatSync(tokenFile);
      if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1) {
        throw new DriveError({
          code: "unsafe_file_type",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Refusing to read loopback token from symlink, hardlink, or non-regular file "${tokenFile}".`,
        });
      }
      fd = fs.openSync(tokenFile, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1 || st.size > 4096) {
        throw new DriveError({
          code: "unsafe_file_type",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Refusing to read invalid loopback token file "${tokenFile}".`,
        });
      }
      try {
        fs.fchmodSync(fd, 0o600);
      } catch {}
      const existing = fs.readFileSync(fd, "utf8").trim();
      if (/^\S{32,512}$/.test(existing)) {
        return { token: existing, tokenFile, generated: false };
      }
    } catch (err) {
      if (err instanceof DriveError) throw err;
      if (err?.code !== "ENOENT") throw err;
    } finally {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {}
      }
    }
    const token = `hvd_lb_${crypto.randomBytes(32).toString("hex")}`;
    writeStateFileAtomic(tokenFile, `${token}\n`, { mode: 0o600 });
    return { token, tokenFile, generated: true };
  });
}

function isPathInsideFolder(relPath, folder) {
  if (!folder) return true;
  return relPath === folder || relPath.startsWith(`${folder}/`);
}

export const DEFAULT_SERVE_HOST = "127.0.0.1";
export const DEFAULT_SERVE_PORT = 7420;
export const MIN_AUTH_TOKEN_LENGTH = 32;
export const MAX_JSON_BODY_BYTES = 512 * 1024; // 512 KiB
export const DEFAULT_MAX_BLOB_BYTES = 50 * 1024 * 1024; // 50 MiB

export function isLoopbackBindHost(host) {
  const norm = String(host || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  return norm === "127.0.0.1" || norm === "::1" || norm === "localhost";
}

function timingSafeTokenMatch(candidate, expectedSha256Hex) {
  if (typeof candidate !== "string" || !candidate) return false;
  const candHash = crypto.createHash("sha256").update(candidate, "utf8").digest();
  const expHash = Buffer.from(expectedSha256Hex, "hex");
  if (candHash.length !== expHash.length) return false;
  return crypto.timingSafeEqual(candHash, expHash);
}

export function resolveServeAuthToken({ authToken = null, authTokenEnv = null, authTokenFd = null, env = process.env } = {}) {
  if (typeof authToken === "string" && authToken.trim()) {
    return authToken.trim();
  }
  if (authTokenFd !== null && authTokenFd !== undefined) {
    const fdNum = Number(authTokenFd);
    if (!Number.isInteger(fdNum) || fdNum < 0) {
      throw new DriveError({
        code: "invalid_auth_token_fd",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "Invalid --auth-token-fd value.",
      });
    }
    return fs.readFileSync(fdNum, "utf8").trim();
  }
  if (typeof authTokenEnv === "string" && authTokenEnv.trim()) {
    const val = env?.[authTokenEnv.trim()];
    return typeof val === "string" ? val.trim() : "";
  }
  const defaultEnv = env?.HIVRA_DRIVE_AUTH_TOKEN;
  return typeof defaultEnv === "string" ? defaultEnv.trim() : "";
}

function createSlidingWindowLimiter({ maxRequests, windowMs }) {
  const buckets = new Map();
  function check(key, nowMs = Date.now()) {
    const cutoff = nowMs - windowMs;
    const prev = buckets.get(key) || [];
    const active = prev.filter((ts) => ts >= cutoff);
    if (active.length >= maxRequests) {
      const oldest = active[0];
      const retryAfterSeconds = Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000));
      buckets.set(key, active);
      return { allowed: false, remaining: 0, retryAfterSeconds };
    }
    active.push(nowMs);
    buckets.set(key, active);
    if (buckets.size > 10_000) {
      const firstKey = buckets.keys().next().value;
      if (firstKey !== undefined) buckets.delete(firstKey);
    }
    return { allowed: true, remaining: maxRequests - active.length, retryAfterSeconds: 0 };
  }
  check.isLimited = (key, nowMs = Date.now()) => {
    const cutoff = nowMs - windowMs;
    const prev = buckets.get(key) || [];
    const active = prev.filter((ts) => ts >= cutoff);
    if (active.length >= maxRequests) {
      const oldest = active[0];
      return { limited: true, retryAfterSeconds: Math.max(1, Math.ceil((oldest + windowMs - nowMs) / 1000)) };
    }
    return { limited: false, retryAfterSeconds: 0 };
  };
  return check;
}

async function readBoundedBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject(
          new DriveError({
            code: "payload_too_large",
            status: 413,
            message: `Request body exceeds limit of ${maxBytes} bytes.`,
            details: { maxBytes },
          }),
        );
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks, total));
      }
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = `${JSON.stringify(payload)}\n`;
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

export function createDriveSyncServer({
  host = DEFAULT_SERVE_HOST,
  port = DEFAULT_SERVE_PORT,
  dataDir = path.join(os.homedir(), ".hivra-drive-server"),
  storage = null,
  storageEndpoint = null,
  storageRegion = null,
  storagePathStyle = null,
  storageTimeoutMs = null,
  allowInsecureHttp = false,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  authToken = null,
  authTokenEnv = null,
  authTokenFd = null,
  allowUnauthenticatedLoopback = false,
  maxBlobBytes = DEFAULT_MAX_BLOB_BYTES,
  rateLimitPerMinute = 120,
  env = process.env,
} = {}) {
  const resolvedHost = String(host || DEFAULT_SERVE_HOST).trim();
  const explicitToken = resolveServeAuthToken({ authToken, authTokenEnv, authTokenFd, env });
  const storageBackend =
    storage && String(storage).trim() && String(storage).trim() !== "local"
      ? createS3ObjectStore({
          uri: String(storage).trim(),
          endpoint: storageEndpoint,
          region: storageRegion,
          pathStyle: storagePathStyle,
          allowInsecureHttp,
          timeoutMs: storageTimeoutMs,
          fetchImpl,
          lookupImpl,
          env,
        })
      : null;

  // Refuse non-loopback bind without a >= 32-char auth token (always fail-closed).
  if (!isLoopbackBindHost(resolvedHost)) {
    if (!explicitToken || explicitToken.length < MIN_AUTH_TOKEN_LENGTH) {
      throw new DriveError({
        code: "insecure_serve_configuration",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refusing to bind non-loopback host "${resolvedHost}" without an auth token of at least ${MIN_AUTH_TOKEN_LENGTH} characters (set HIVRA_DRIVE_AUTH_TOKEN, --auth-token-env, or --auth-token-fd).`,
      });
    }
  }
  if (explicitToken && explicitToken.length < MIN_AUTH_TOKEN_LENGTH) {
    throw new DriveError({
      code: "weak_auth_token",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Auth token must be at least ${MIN_AUTH_TOKEN_LENGTH} characters long.`,
    });
  }

  const absDataDir = path.resolve(dataDir);
  if (fs.existsSync(absDataDir)) {
    const dataDirSt = fs.lstatSync(absDataDir);
    if (dataDirSt.isSymbolicLink() || !dataDirSt.isDirectory()) {
      throw new DriveError({
        code: "unsafe_file_type",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refusing to use symlink or non-directory dataDir "${absDataDir}".`,
      });
    }
  }
  fs.mkdirSync(absDataDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(absDataDir, 0o700);
  } catch {}

  let resolvedToken = explicitToken;
  let loopbackTokenFile = null;
  let loopbackTokenGenerated = false;
  if (!resolvedToken && isLoopbackBindHost(resolvedHost) && !allowUnauthenticatedLoopback) {
    const lb = loadOrCreateLoopbackToken(absDataDir);
    resolvedToken = lb.token;
    loopbackTokenFile = lb.tokenFile;
    loopbackTokenGenerated = lb.generated;
  }

  const adminTokenHash = resolvedToken ? sha256Hex(resolvedToken) : null;

  const ipLimiter = createSlidingWindowLimiter({ maxRequests: rateLimitPerMinute, windowMs: 60_000 });
  const authFailLimiter = createSlidingWindowLimiter({ maxRequests: 30, windowMs: 5 * 60_000 });

  function driveDirPathNoCreate(slug) {
    const safeSlug = sanitizeDriveSlug(slug);
    return path.join(absDataDir, "drives", safeSlug);
  }

  function driveDir(slug) {
    const dir = driveDirPathNoCreate(slug);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    return dir;
  }

  function parseServerDriveFile(file) {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    if (!parsed.driveId) parsed.driveId = makeId("drv");
    parsed.files = toNullProtoMap(parsed.files);
    parsed.revisions = toNullProtoMap(parsed.revisions);
    parsed.blobMeta = toNullProtoMap(parsed.blobMeta);
    parsed.tokens = toNullProtoMap(parsed.tokens);
    if (!Array.isArray(parsed.changes)) parsed.changes = [];
    return parsed;
  }

  function loadServerDriveReadOnly(slug) {
    const file = path.join(driveDirPathNoCreate(slug), "state.json");
    if (!fs.existsSync(file)) return null;
    try {
      return parseServerDriveFile(file);
    } catch {
      return null;
    }
  }

  function loadServerDrive(slug) {
    const dir = driveDir(slug);
    const file = path.join(dir, "state.json");
    if (!fs.existsSync(file)) {
      return {
        driveId: makeId("drv"),
        slug: sanitizeDriveSlug(slug),
        encryption: null,
        seq: 0,
        files: Object.create(null),
        revisions: Object.create(null),
        changes: [],
        blobMeta: Object.create(null),
        tokens: Object.create(null),
      };
    }
    return parseServerDriveFile(file);
  }

  function ensureServerDrive(slug) {
    const dir = driveDir(slug);
    const file = path.join(dir, "state.json");
    if (fs.existsSync(file)) {
      return loadServerDrive(slug);
    }
    return withFileLock(path.join(dir, "drive.lock"), () => {
      if (fs.existsSync(file)) {
        return loadServerDrive(slug);
      }
      const initial = loadServerDrive(slug);
      saveServerDrive(slug, initial);
      return initial;
    });
  }

  function saveServerDrive(slug, state) {
    const dir = driveDir(slug);
    writeStateFileAtomic(path.join(dir, "state.json"), `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  }

  function serverBlobPath(slug, sha, { createDir = true } = {}) {
    const dir = createDir
      ? path.join(driveDir(slug), "blobs")
      : path.join(driveDirPathNoCreate(slug), "blobs");
    if (createDir) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    return path.join(dir, sha.toLowerCase());
  }

  const slugStorageQueue = new Map();
  const slugStorageEtags = new Map();

  function withSlugStorageOp(slug, fn) {
    if (!storageBackend) return fn();
    const safeSlug = sanitizeDriveSlug(slug);
    const prev = slugStorageQueue.get(safeSlug) || Promise.resolve();
    const next = prev.then(fn, fn);
    const tracked = next
      .then(
        () => {},
        () => {},
      )
      .finally(() => {
        if (slugStorageQueue.get(safeSlug) === tracked) {
          slugStorageQueue.delete(safeSlug);
        }
      });
    slugStorageQueue.set(safeSlug, tracked);
    return next;
  }

  async function hydrateDriveStateFromStorage(slug, { force = false } = {}) {
    if (!storageBackend) return false;
    const safeSlug = sanitizeDriveSlug(slug);
    const localFile = path.join(driveDirPathNoCreate(safeSlug), "state.json");
    if (!force && fs.existsSync(localFile) && slugStorageEtags.has(safeSlug)) return true;
    const obj = await storageBackend.getObject(`${safeSlug}/state.json`);
    if (!obj) {
      slugStorageEtags.delete(safeSlug);
      return false;
    }
    const parsed = JSON.parse(obj.body.toString("utf8"));
    slugStorageEtags.set(safeSlug, obj.etag || sha256Hex(obj.body));
    withFileLock(path.join(driveDir(safeSlug), "drive.lock"), () => {
      writeStateFileAtomic(localFile, `${JSON.stringify(parsed, null, 2)}\n`, { mode: 0o600 });
    });
    return true;
  }

  async function persistDriveStateToStorage(slug, nextState, { createOnly = false } = {}) {
    if (!storageBackend) return { persisted: false, preconditionFailed: false };
    const safeSlug = sanitizeDriveSlug(slug);
    const buf = Buffer.from(`${JSON.stringify(nextState, null, 2)}\n`, "utf8");
    const prevEtag = slugStorageEtags.get(safeSlug) || null;
    // Strict CAS: never issue an unconditional PUT! Use If-Match when prevEtag is known,
    // or If-None-Match: "*" when creating a brand-new drive state.json.
    const putOpts =
      createOnly || !prevEtag
        ? { contentType: "application/json", ifNoneMatch: "*" }
        : { contentType: "application/json", ifMatch: prevEtag };
    const putRes = await storageBackend.putObject(`${safeSlug}/state.json`, buf, putOpts);
    if (putRes?.preconditionFailed) {
      slugStorageEtags.delete(safeSlug);
      await hydrateDriveStateFromStorage(safeSlug, { force: true }).catch(() => {});
      if (createOnly) {
        return { persisted: false, preconditionFailed: true };
      }
      throw new DriveError({
        code: "revision_conflict",
        status: 409,
        exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
        message: `S3 backing store state.json CAS conflict for "${safeSlug}".`,
        retryable: true,
      });
    }
    slugStorageEtags.set(safeSlug, putRes?.etag || sha256Hex(buf));
    withFileLock(path.join(driveDir(safeSlug), "drive.lock"), () => {
      saveServerDrive(safeSlug, nextState);
    });
    return { persisted: true, preconditionFailed: false };
  }

  async function persistBlobToStorage(slug, sha, buf) {
    if (!storageBackend) return;
    const safeSlug = sanitizeDriveSlug(slug);
    await storageBackend.putObject(`${safeSlug}/blobs/${sha.toLowerCase()}`, buf, {
      contentType: "application/octet-stream",
      ifNoneMatch: "*",
    });
  }

  async function hydrateBlobFromStorage(slug, sha) {
    if (!storageBackend) return false;
    const safeSlug = sanitizeDriveSlug(slug);
    const normSha = sha.toLowerCase();
    const localPath = serverBlobPath(safeSlug, normSha, { createDir: false });
    if (fs.existsSync(localPath)) return true;
    const obj = await storageBackend.getObject(`${safeSlug}/blobs/${normSha}`);
    if (!obj) return false;
    if (sha256Hex(obj.body) !== normSha) {
      throw new DriveError({
        code: "blob_sha256_mismatch",
        status: 500,
        message: "S3 backing store blob integrity mismatch.",
      });
    }
    const dest = serverBlobPath(safeSlug, normSha, { createDir: true });
    if (!fs.existsSync(dest)) {
      writeStateFileAtomic(dest, obj.body, { mode: 0o600 });
    }
    return true;
  }

  function authenticateRequest(req, slug) {
    const rawAuthHeader = typeof req.headers.authorization === "string" ? req.headers.authorization.trim() : "";
    const bearerMatch = rawAuthHeader.match(/^Bearer\s+(\S+)$/i);
    const supplied = bearerMatch ? bearerMatch[1] : "";

    // P2 security: never fall through to loopback unauthenticated admin if a non-Bearer Authorization header was sent.
    if (rawAuthHeader.length > 0 && !bearerMatch) {
      return null;
    }

    if (!adminTokenHash && !supplied) {
      // Loopback-only mode without configured admin token: refuse unauthenticated admin fallback
      // whenever the target drive has any scoped sync tokens registered (D1-5 / D1-6).
      // Use read-only lookup so unauthenticated probes NEVER mkdirSync directories on disk.
      if (slug) {
        const st = loadServerDriveReadOnly(slug);
        if (st && Object.keys(st.tokens).length > 0) {
          return null;
        }
      }
      return { kind: "admin", access: "read_write", allowInstructionWrites: true, folder: null };
    }
    if (adminTokenHash && supplied && timingSafeTokenMatch(supplied, adminTokenHash)) {
      return { kind: "admin", access: "read_write", allowInstructionWrites: true, folder: null };
    }

    // Check drive-scoped sync tokens (hvd_sync_...) using read-only lookup (no mkdirSync on failed auth).
    if (slug && supplied.startsWith("hvd_sync_")) {
      const st = loadServerDriveReadOnly(slug);
      if (st) {
        for (const tok of Object.values(st.tokens)) {
          if (!tok || tok.revoked) continue;
          if (tok.expiresAt && Date.parse(tok.expiresAt) <= Date.now()) continue;
          if (timingSafeTokenMatch(supplied, tok.tokenHash)) {
            return {
              kind: "sandbox_token",
              tokenId: tok.tokenId,
              access: tok.access,
              allowInstructionWrites: Boolean(tok.allowInstructionWrites) && tok.access === "read_write",
              folder: tok.folder || null,
            };
          }
        }
      }
    }

    return null;
  }

  const loopbackMode = isLoopbackBindHost(resolvedHost);

  const server = http.createServer(async (req, res) => {
    const clientIp = req.socket?.remoteAddress || "unknown";
    const rateCheck = ipLimiter(clientIp);
    if (!rateCheck.allowed) {
      sendJson(
        res,
        429,
        { ok: false, code: "rate_limited", error: "Too many requests." },
        {
          "Retry-After": String(rateCheck.retryAfterSeconds),
          "X-RateLimit-Remaining": "0",
        },
      );
      return;
    }

    // D1-5: Block browser cross-origin CSRF (Origin / Sec-Fetch-Site) and loopback DNS rebinding (Host).
    const originHeader = String(req.headers.origin || "").trim();
    const secFetchSite = String(req.headers["sec-fetch-site"] || "").trim().toLowerCase();
    if (originHeader || secFetchSite === "cross-site" || secFetchSite === "same-site") {
      sendJson(res, 403, {
        ok: false,
        code: "cross_origin_forbidden",
        error: "Cross-origin browser requests are forbidden.",
      });
      return;
    }
    if (loopbackMode) {
      const rawHostHeader = typeof req.headers.host === "string" ? req.headers.host.trim() : "";
      const hostName = extractHostHeaderHostname(rawHostHeader);
      if (!rawHostHeader || !isLoopbackBindHost(hostName)) {
        sendJson(res, 403, {
          ok: false,
          code: "invalid_host",
          error: "Host header is required and must be a loopback address.",
        });
        return;
      }
    }

    let url;
    try {
      url = new URL(req.url || "/", `http://${formatHostForUrl(resolvedHost)}`);
    } catch {
      sendJson(res, 400, { ok: false, code: "invalid_request_url", error: "Malformed request URL." });
      return;
    }
    const pathname = url.pathname;
    const method = (req.method || "GET").toUpperCase();

    if (method === "GET" && pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "hivra-drive-serve",
        authRequired: Boolean(adminTokenHash),
        storageMode: storageBackend ? storageBackend.config.provider : "local-disk",
      });
      return;
    }

    const driveMatch = pathname.match(/^\/v1\/drives\/([a-zA-Z0-9_-]+)(?:\/(.*))?$/);
    if (!driveMatch) {
      sendJson(res, 404, { ok: false, code: "not_found", error: "Route not found." });
      return;
    }

    let slug;
    try {
      slug = sanitizeDriveSlug(driveMatch[1]);
    } catch (err) {
      sendJson(res, 400, { ok: false, code: "invalid_drive_slug", error: err.message });
      return;
    }
    const rest = driveMatch[2] || "";

    // Enforce failed-auth lockout BEFORE executing token verification (Finding #9).
    const preAuthLock = authFailLimiter.isLimited(clientIp);
    if (preAuthLock.limited) {
      sendJson(
        res,
        429,
        { ok: false, code: "rate_limited", error: "Too many failed authentication attempts." },
        { "Retry-After": String(preAuthLock.retryAfterSeconds) },
      );
      return;
    }

    // P0 + P2-3: Hydrate existing drive state from S3 BEFORE authenticating ONLY when needed for
    // scoped sync token verification (`hvd_sync_...`) or loopback no-admin-token guard checks.
    // Unauthenticated or invalid non-hvd_sync_ requests when adminTokenHash is set return 401
    // immediately without issuing any S3 GET (prevents unauthenticated S3 GET amplification).
    const preAuthHeader = typeof req.headers.authorization === "string" ? req.headers.authorization.trim() : "";
    const preAuthBearer = preAuthHeader.match(/^Bearer\s+(\S+)$/i);
    const preAuthSupplied = preAuthBearer ? preAuthBearer[1] : "";
    const needsPreAuthHydration =
      Boolean(preAuthSupplied && preAuthSupplied.startsWith("hvd_sync_")) || (!adminTokenHash && !preAuthHeader);
    if (storageBackend && needsPreAuthHydration) {
      try {
        await withSlugStorageOp(slug, () => hydrateDriveStateFromStorage(slug));
      } catch (err) {
        if (err instanceof DriveError || err?.isDriveError) {
          sendJson(res, err.status || 503, err.toJSON());
          return;
        }
        sendJson(res, 503, { ok: false, code: "remote_unreachable", error: "Failed to hydrate drive state from storage." });
        return;
      }
    }

    const auth = authenticateRequest(req, slug);
    if (!auth) {
      const failCheck = authFailLimiter(clientIp);
      if (!failCheck.allowed) {
        sendJson(
          res,
          429,
          { ok: false, code: "rate_limited", error: "Too many failed authentication attempts." },
          { "Retry-After": String(failCheck.retryAfterSeconds) },
        );
        return;
      }
      sendJson(res, 401, { ok: false, code: "unauthorized", error: "Authentication required." });
      return;
    }

    try {
      // GET /v1/drives/:slug/changes?cursor=0 (strictly read-only; never creates drives on disk/S3)
      if (method === "GET" && rest === "changes") {
        const cursor = Math.max(0, Number(url.searchParams.get("cursor") || 0) || 0);
        const limit = Math.max(1, Math.min(1000, Number(url.searchParams.get("limit") || 500) || 500));
        const st = await withSlugStorageOp(slug, async () => {
          if (!storageBackend) {
            return loadServerDriveReadOnly(slug);
          }
          const hydrated = await hydrateDriveStateFromStorage(slug);
          if (!hydrated) return null;
          return loadServerDriveReadOnly(slug);
        });
        if (!st) {
          sendJson(res, 404, {
            ok: false,
            code: "drive_not_found",
            error: `Drive "${slug}" does not exist on this server yet.`,
          });
          return;
        }
        const filtered = (st.changes || [])
          .filter((c) => c.seq > cursor)
          .filter((c) => isPathInsideFolder(c.path, auth.folder))
          .slice(0, limit);
        sendJson(res, 200, {
          ok: true,
          driveId: st.driveId,
          slug,
          encryption: st.encryption || "standard",
          changes: filtered,
          nextCursor: filtered.length > 0 ? filtered[filtered.length - 1].seq : st.seq,
        });
        return;
      }

      // POST /v1/drives/:slug/init (explicit authenticated admin drive initialization for E2EE driveId pinning)
      if (method === "POST" && rest === "init") {
        if (auth.kind !== "admin" || auth.folder) {
          sendJson(res, 403, {
            ok: false,
            code: "insufficient_scope",
            error: "Only admin auth can initialize a new drive.",
          });
          return;
        }
        if (!isJsonContentType(req.headers["content-type"])) {
          sendJson(res, 415, {
            ok: false,
            code: "unsupported_media_type",
            error: "Content-Type must be application/json.",
          });
          return;
        }
        const rawInit = await readBoundedBody(req, MAX_JSON_BODY_BYTES);
        if (rawInit.length > 0) {
          let parsedInit;
          try {
            parsedInit = JSON.parse(rawInit.toString("utf8"));
          } catch {
            sendJson(res, 400, { ok: false, code: "invalid_json", error: "Invalid JSON request body." });
            return;
          }
          if (!parsedInit || typeof parsedInit !== "object" || Array.isArray(parsedInit)) {
            sendJson(res, 400, { ok: false, code: "invalid_json", error: "Request body must be a JSON object." });
            return;
          }
        }
        const st = await withSlugStorageOp(slug, async () => {
          if (!storageBackend) {
            return ensureServerDrive(slug);
          }
          const hydrated = await hydrateDriveStateFromStorage(slug);
          if (hydrated) {
            return loadServerDrive(slug);
          }
          const initial = loadServerDrive(slug);
          const created = await persistDriveStateToStorage(slug, initial, { createOnly: true });
          if (created.preconditionFailed) {
            const rehydrated = await hydrateDriveStateFromStorage(slug, { force: true });
            if (!rehydrated) {
              throw new DriveError({
                code: "remote_unreachable",
                status: 503,
                message: `Failed to re-hydrate drive "${slug}" after concurrent initialization.`,
                retryable: true,
              });
            }
            return loadServerDrive(slug);
          }
          return initial;
        });
        sendJson(res, 200, {
          ok: true,
          driveId: st.driveId,
          slug,
          encryption: st.encryption || "standard",
        });
        return;
      }

      // PUT /v1/drives/:slug/blobs/:sha256
      const blobMatch = rest.match(/^blobs\/([0-9a-fA-F]{64})$/);
      if (blobMatch && method === "PUT") {
        if (auth.access !== "read_write") {
          sendJson(res, 403, { ok: false, code: "read_only_drive", error: "Token has read-only access." });
          return;
        }
        const expectedSha = blobMatch[1].toLowerCase();
        const declaredPath = String(req.headers["x-hivra-blob-path"] || "").trim();
        let normDeclared = "";
        if (auth.folder && !declaredPath) {
          sendJson(res, 403, {
            ok: false,
            code: "folder_scope_violation",
            error: "Folder-scoped tokens must declare X-Hivra-Blob-Path inside their permitted folder.",
          });
          return;
        }
        if (declaredPath) {
          normDeclared = normalizeDriveRelPath(declaredPath);
          if (isSecretRelPath(normDeclared)) {
            sendJson(res, 422, { ok: false, code: "secret_file_excluded", error: "Secret files are forbidden." });
            return;
          }
          if (!isPathInsideFolder(normDeclared, auth.folder)) {
            sendJson(res, 403, {
              ok: false,
              code: "folder_scope_violation",
              error: "Upload path is outside token folder scope.",
            });
            return;
          }
          if (auth.kind === "sandbox_token" && !auth.allowInstructionWrites && isProtectedInstructionPath(normDeclared)) {
            sendJson(res, 403, {
              ok: false,
              code: "protected_instruction_path",
              error: `Write to protected instruction path "${normDeclared}" is forbidden for this token.`,
            });
            return;
          }
        }

        const bodyBuf = await readBoundedBody(req, maxBlobBytes);
        // D1-5: Server-side SHA-256 verification on every uploaded blob!
        const actualSha = sha256Hex(bodyBuf);
        if (actualSha !== expectedSha) {
          sendJson(res, 400, {
            ok: false,
            code: "blob_sha256_mismatch",
            error: "Uploaded blob SHA-256 does not match path digest.",
          });
          return;
        }

        // D1-3: Only skip secret scan if drive is E2EE (or initializing as E2EE) AND blob has valid >=49B E2EE header!
        const encHeader = String(req.headers["x-hivra-encryption"] || "").trim().toLowerCase();
        await withSlugStorageOp(slug, async () => {
          if (storageBackend) {
            await hydrateDriveStateFromStorage(slug);
          }
          const stSnapshot = loadServerDriveReadOnly(slug);
          const driveAllowsE2ee =
            stSnapshot?.encryption === "e2ee" ||
            ((!stSnapshot || (stSnapshot.encryption === null && stSnapshot.seq === 0)) && encHeader === "e2ee");
          const validE2eeBlob = driveAllowsE2ee && isValidE2eeEnvelopeHeader(bodyBuf);
          if (!validE2eeBlob) {
            assertNoSecretsInBuffer(bodyBuf, normDeclared || "blob");
          }

          if (storageBackend) {
            await persistBlobToStorage(slug, expectedSha, bodyBuf);
          }
          const dest = serverBlobPath(slug, expectedSha);
          if (!fs.existsSync(dest)) {
            writeStateFileAtomic(dest, bodyBuf, { mode: 0o600 });
          }
          if (storageBackend) {
            const nextState = loadServerDrive(slug);
            const prev = ownGet(nextState.blobMeta, expectedSha) || { folders: [] };
            const folders = new Set(Array.isArray(prev.folders) ? prev.folders : []);
            if (auth.folder) folders.add(auth.folder);
            nextState.blobMeta[expectedSha] = {
              scanned: prev.scanned || !validE2eeBlob,
              isE2eeEnvelope: Boolean(validE2eeBlob),
              folders: [...folders],
              uploadedAt: new Date().toISOString(),
            };
            await persistDriveStateToStorage(slug, nextState);
          } else {
            withFileLock(path.join(driveDir(slug), "drive.lock"), () => {
              const st = loadServerDrive(slug);
              const prev = ownGet(st.blobMeta, expectedSha) || { folders: [] };
              const folders = new Set(Array.isArray(prev.folders) ? prev.folders : []);
              if (auth.folder) folders.add(auth.folder);
              st.blobMeta[expectedSha] = {
                scanned: prev.scanned || !validE2eeBlob,
                isE2eeEnvelope: Boolean(validE2eeBlob),
                folders: [...folders],
                uploadedAt: new Date().toISOString(),
              };
              saveServerDrive(slug, st);
            });
          }
        });
        sendJson(res, 200, { ok: true, sha256: expectedSha, sizeBytes: bodyBuf.length });
        return;
      }

      // GET /v1/drives/:slug/blobs/:sha256
      if (blobMatch && method === "GET") {
        const expectedSha = blobMatch[1].toLowerCase();
        if (storageBackend) {
          await withSlugStorageOp(slug, () => hydrateDriveStateFromStorage(slug));
        }
        if (auth.folder) {
          const st = loadServerDriveReadOnly(slug);
          const meta = st ? ownGet(st.blobMeta, expectedSha) : null;
          const allowedInFolder = Boolean(
            st &&
              (Object.values(st.revisions).some(
                (r) => r && r.blobSha256 === expectedSha && isPathInsideFolder(r.path, auth.folder),
              ) ||
                (Array.isArray(meta?.folders) && meta.folders.includes(auth.folder))),
          );
          if (!allowedInFolder) {
            sendJson(res, 403, {
              ok: false,
              code: "folder_scope_violation",
              error: "Blob is outside token folder scope.",
            });
            return;
          }
        }
        let filePath = serverBlobPath(slug, expectedSha, { createDir: false });
        if (!fs.existsSync(filePath) && storageBackend) {
          const hydrated = await hydrateBlobFromStorage(slug, expectedSha);
          if (hydrated) {
            filePath = serverBlobPath(slug, expectedSha, { createDir: false });
          }
        }
        if (!fs.existsSync(filePath)) {
          sendJson(res, 404, { ok: false, code: "blob_not_found", error: "Blob not found." });
          return;
        }
        const buf = fs.readFileSync(filePath);
        if (sha256Hex(buf) !== expectedSha) {
          sendJson(res, 500, { ok: false, code: "blob_sha256_mismatch", error: "Stored blob integrity mismatch." });
          return;
        }
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": buf.length,
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        });
        res.end(buf);
        return;
      }

      // POST /v1/drives/:slug/commit (CAS commit + 5-class auto-merge + tombstone deletes)
      if (method === "POST" && rest === "commit") {
        if (auth.access !== "read_write") {
          sendJson(res, 403, { ok: false, code: "read_only_drive", error: "Token has read-only access." });
          return;
        }
        if (!isJsonContentType(req.headers["content-type"])) {
          sendJson(res, 415, {
            ok: false,
            code: "unsupported_media_type",
            error: "Content-Type must be application/json.",
          });
          return;
        }
        const raw = await readBoundedBody(req, MAX_JSON_BODY_BYTES);
        let body;
        try {
          body = JSON.parse(raw.toString("utf8"));
        } catch {
          sendJson(res, 400, { ok: false, code: "invalid_json", error: "Invalid JSON request body." });
          return;
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          sendJson(res, 400, { ok: false, code: "invalid_json", error: "Request body must be a JSON object." });
          return;
        }

        // Validate optional body.actor and body.blobId / body.revId (P2 + P1-S4).
        let validatedActor = { kind: "agent", agent: "remote-client", deviceId: null, sandboxId: null };
        if (body.actor !== undefined && body.actor !== null) {
          if (typeof body.actor !== "object" || Array.isArray(body.actor)) {
            sendJson(res, 400, { ok: false, code: "invalid_actor", error: "actor must be a JSON object." });
            return;
          }
          const aKind = body.actor.kind === undefined ? "agent" : body.actor.kind;
          if (aKind !== "human" && aKind !== "agent" && aKind !== "sandbox") {
            sendJson(res, 400, { ok: false, code: "invalid_actor", error: "actor.kind must be human, agent, or sandbox." });
            return;
          }
          const aAgent = body.actor.agent === undefined ? "remote-client" : body.actor.agent;
          if (typeof aAgent !== "string" || aAgent.trim().length === 0 || aAgent.length > 64) {
            sendJson(res, 400, { ok: false, code: "invalid_actor", error: "actor.agent must be a non-empty string (<= 64 chars)." });
            return;
          }
          const aDevice = body.actor.deviceId === undefined || body.actor.deviceId === null ? null : body.actor.deviceId;
          if (aDevice !== null && (typeof aDevice !== "string" || aDevice.length > 128)) {
            sendJson(res, 400, { ok: false, code: "invalid_actor", error: "actor.deviceId must be a string (<= 128 chars)." });
            return;
          }
          const aSandbox = body.actor.sandboxId === undefined || body.actor.sandboxId === null ? null : body.actor.sandboxId;
          if (aSandbox !== null && (typeof aSandbox !== "string" || aSandbox.length > 128)) {
            sendJson(res, 400, { ok: false, code: "invalid_actor", error: "actor.sandboxId must be a string (<= 128 chars)." });
            return;
          }
          validatedActor = {
            kind: aKind,
            agent: aAgent.trim(),
            ...(aDevice !== null ? { deviceId: aDevice } : {}),
            ...(aSandbox !== null ? { sandboxId: aSandbox } : {}),
          };
        }

        let clientRevId = null;
        if (body.revId !== undefined && body.revId !== null) {
          if (
            typeof body.revId !== "string" ||
            !/^[a-zA-Z0-9_-]{8,128}$/.test(body.revId) ||
            isForbiddenProtoKey(body.revId)
          ) {
            sendJson(res, 400, { ok: false, code: "invalid_rev_id", error: "revId must match ^[a-zA-Z0-9_-]{8,128}$." });
            return;
          }
          clientRevId = body.revId;
        }

        let validatedBlobId = null;
        if (body.blobId !== undefined && body.blobId !== null) {
          if (typeof body.blobId !== "string" || body.blobId.length === 0 || body.blobId.length > 128 || !/^[a-zA-Z0-9_.:-]+$/.test(body.blobId)) {
            sendJson(res, 400, { ok: false, code: "invalid_blob_id", error: "blobId must be a valid identifier string (<= 128 chars)." });
            return;
          }
          validatedBlobId = body.blobId;
        }

        const relPath = normalizeDriveRelPath(body?.path);
        if (isSecretRelPath(relPath)) {
          sendJson(res, 422, { ok: false, code: "secret_file_excluded", error: "Secret files cannot be committed." });
          return;
        }
        if (!isPathInsideFolder(relPath, auth.folder)) {
          sendJson(res, 403, { ok: false, code: "folder_scope_violation", error: "Path outside token folder scope." });
          return;
        }
        // D1-6: Server-side protected_instruction_path enforcement on Drive Sync Tokens!
        if (auth.kind === "sandbox_token" && !auth.allowInstructionWrites && isProtectedInstructionPath(relPath)) {
          sendJson(res, 403, {
            ok: false,
            code: "protected_instruction_path",
            error: `Write to protected instruction path "${relPath}" is blocked for this sync token.`,
            details: { path: relPath, rule: "protected_instruction_path" },
          });
          return;
        }

        const isDelete = Boolean(body?.deleted);
        let candidateSha = "";
        if (!isDelete) {
          candidateSha = String(body?.candidateBlobSha256 || "").toLowerCase();
          if (!/^[0-9a-f]{64}$/.test(candidateSha)) {
            sendJson(res, 400, { ok: false, code: "invalid_blob_hash", error: "Invalid candidateBlobSha256." });
            return;
          }
        }

        const result = await withSlugStorageOp(slug, async () => {
          if (storageBackend) {
            await hydrateDriveStateFromStorage(slug);
          }
          let candBlobPath = "";
          if (!isDelete) {
            candBlobPath = serverBlobPath(slug, candidateSha, { createDir: false });
            if (!fs.existsSync(candBlobPath) && storageBackend) {
              await hydrateBlobFromStorage(slug, candidateSha);
            }
            if (!fs.existsSync(candBlobPath)) {
              throw new DriveError({
                code: "blob_not_uploaded",
                status: 400,
                exitCode: DRIVE_EXIT_CODES.VALIDATION,
                message: "Upload blob before committing.",
              });
            }
            if (storageBackend) {
              const preSnap = loadServerDriveReadOnly(slug);
              const preExisting = preSnap ? ownGet(preSnap.files, relPath) : null;
              if (preExisting?.sha256) await hydrateBlobFromStorage(slug, preExisting.sha256);
              const preBase = body?.baseRev && preSnap ? ownGet(preSnap.revisions, body.baseRev) : null;
              if (preBase?.blobSha256) await hydrateBlobFromStorage(slug, preBase.blobSha256);
            }
          }
          const commitOutcome = withFileLock(path.join(driveDir(slug), "drive.lock"), () => {
            const st = loadServerDrive(slug);

            // Lock drive encryption mode on first commit; reject mismatched encryption claims.
            const requestedEnc = body?.encryption === "e2ee" ? "e2ee" : "standard";
            if (!st.encryption) {
              st.encryption = requestedEnc;
            } else if (st.encryption !== requestedEnc) {
              throw new DriveError({
                code: "encryption_mode_mismatch",
                status: 400,
                message: `Drive "${slug}" is locked to "${st.encryption}" encryption mode.`,
              });
            }

            const existing = ownGet(st.files, relPath) || null;
            const existingLive = existing && !existing.deleted ? existing : null;
            const baseRev = body?.baseRev || null;
            const isE2ee = st.encryption === "e2ee";

            if (clientRevId && ownHas(st.revisions, clientRevId)) {
              throw new DriveError({
                code: "duplicate_revision_id",
                status: 409,
                exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
                message: `Revision ID "${clientRevId}" has already been committed.`,
              });
            }

            if (isDelete) {
              if (existingLive && existingLive.rev !== baseRev) {
                throw new DriveError({
                  code: "revision_conflict",
                  status: 409,
                  exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
                  message: `Delete conflict on "${relPath}": remote head is ${existingLive.rev} (expected ${baseRev || "none"}).`,
                  details: { currentRev: existingLive.rev, headRev: existingLive.rev },
                });
              }
              const rev = clientRevId || makeId("rev");
              st.seq += 1;
              const nowIso = new Date().toISOString();
              const revRec = {
                driveId: st.driveId,
                rev,
                seq: st.seq,
                path: relPath,
                baseRev,
                blobSha256: null,
                blobId: null,
                deleted: true,
                actor: validatedActor,
                mergeStrategy: "fast-forward",
                hasConflict: false,
                createdAt: nowIso,
              };
              st.revisions[rev] = revRec;
              st.files[relPath] = { path: relPath, rev, sha256: null, deleted: true, updatedAt: nowIso };
              st.changes.push(revRec);
              if (!storageBackend) {
                saveServerDrive(slug, st);
              }
              return { revRec, nextState: st, mergedBlob: null };
            }

            if (isE2ee && !clientRevId) {
              throw new DriveError({
                code: "invalid_rev_id",
                status: 400,
                exitCode: DRIVE_EXIT_CODES.VALIDATION,
                message: "E2EE commits require a client-generated unique revId bound into AAD.",
              });
            }

            // Enforce folder ownership of candidate blob for folder-scoped tokens.
            if (auth.folder) {
              const meta = ownGet(st.blobMeta, candidateSha);
              const ownedInFolder =
                (Array.isArray(meta?.folders) && meta.folders.includes(auth.folder)) ||
                Object.values(st.revisions).some(
                  (r) => r && r.blobSha256 === candidateSha && isPathInsideFolder(r.path, auth.folder),
                );
              if (!ownedInFolder) {
                throw new DriveError({
                  code: "folder_scope_violation",
                  status: 403,
                  message: "Candidate blob was not uploaded within token folder scope.",
                });
              }
            }

            // D1-3 defense-in-depth: guarantee plaintext drives NEVER commit an unscanned blob!
            const candBuf = fs.readFileSync(candBlobPath);
            if (!isE2ee) {
              const meta = ownGet(st.blobMeta, candidateSha);
              if (!meta?.scanned) {
                assertNoSecretsInBuffer(candBuf, relPath);
                st.blobMeta[candidateSha] = { ...(meta || {}), scanned: true };
              }
            } else if (!isValidE2eeEnvelopeHeader(candBuf)) {
              throw new DriveError({
                code: "invalid_e2ee_envelope",
                status: 400,
                message: "E2EE drive requires valid HVDE v1 encrypted blob envelope.",
              });
            }

            // D1-2: Enforce case-insensitive path collision rejection against live server paths.
            const livePaths = Object.entries(st.files)
              .filter(([, meta]) => meta && !meta.deleted)
              .map(([p]) => p);
            assertNoCaseCollision(relPath, livePaths);

            // E2EE CAS: server cannot decrypt ciphertext, so stale/null baseRev against a live head
            // MUST fail closed with 409 revision_conflict so the client pulls, merges locally, and retries.
            if (isE2ee && existingLive && existingLive.rev !== baseRev) {
              throw new DriveError({
                code: "revision_conflict",
                status: 409,
                exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
                message: `E2EE commit conflict on "${relPath}": remote head is ${existingLive.rev} (expected ${baseRev || "none"}).`,
                details: { currentRev: existingLive.rev, headRev: existingLive.rev },
              });
            }

            let finalSha = candidateSha;
            let mergeStrategy = "fast-forward";
            let hasConflict = false;
            let mergedBlob = null;

            // Plaintext CAS: merge whenever existingLive.rev !== baseRev, INCLUDING concurrent creation (baseRev === null).
            if (!isE2ee && existingLive && existingLive.rev !== baseRev) {
              const baseRec = baseRev ? ownGet(st.revisions, baseRev) : null;
              const baseBuf =
                baseRec && baseRec.path === relPath && baseRec.blobSha256 && fs.existsSync(serverBlobPath(slug, baseRec.blobSha256))
                  ? fs.readFileSync(serverBlobPath(slug, baseRec.blobSha256))
                  : Buffer.alloc(0);
              const oursBuf = candBuf;
              const theirsBuf =
                existingLive.sha256 && fs.existsSync(serverBlobPath(slug, existingLive.sha256))
                  ? fs.readFileSync(serverBlobPath(slug, existingLive.sha256))
                  : Buffer.alloc(0);

              const merge = runAutoMerge({ relPath, baseBuffer: baseBuf, oursBuffer: oursBuf, theirsBuffer: theirsBuf });
              finalSha = sha256Hex(merge.mergedBuffer);
              mergedBlob = { sha256: finalSha, buffer: merge.mergedBuffer };
              const mergedPath = serverBlobPath(slug, finalSha);
              if (!fs.existsSync(mergedPath)) {
                writeStateFileAtomic(mergedPath, merge.mergedBuffer, { mode: 0o600 });
              }
              const prevMergedMeta = ownGet(st.blobMeta, finalSha) || { folders: [] };
              const mergedFolders = new Set(Array.isArray(prevMergedMeta.folders) ? prevMergedMeta.folders : []);
              if (auth.folder) mergedFolders.add(auth.folder);
              st.blobMeta[finalSha] = { ...prevMergedMeta, scanned: true, folders: [...mergedFolders] };
              mergeStrategy = merge.mergeStrategy;
              hasConflict = merge.hasConflict;
            }

            const rev = clientRevId || makeId("rev");
            st.seq += 1;
            const nowIso = new Date().toISOString();
            const revRec = {
              driveId: st.driveId,
              rev,
              seq: st.seq,
              path: relPath,
              baseRev,
              blobSha256: finalSha,
              blobId: validatedBlobId || finalSha,
              deleted: false,
              actor: validatedActor,
              mergeStrategy,
              hasConflict,
              createdAt: nowIso,
            };
            st.revisions[rev] = revRec;
            st.files[relPath] = { path: relPath, rev, sha256: finalSha, deleted: false, updatedAt: nowIso };
            st.changes.push(revRec);
            if (!storageBackend) {
              saveServerDrive(slug, st);
            }
            return { revRec, nextState: st, mergedBlob };
          });

          if (storageBackend) {
            if (commitOutcome.mergedBlob) {
              await persistBlobToStorage(slug, commitOutcome.mergedBlob.sha256, commitOutcome.mergedBlob.buffer);
            }
            // S3-first CAS durability: persist state.json to S3 BEFORE committing local state.json!
            await persistDriveStateToStorage(slug, commitOutcome.nextState);
          }
          return commitOutcome.revRec;
        });

        sendJson(res, 200, { ok: true, ...result });
        return;
      }

      // Sync-sessions (scoped Drive Sync Tokens; avoids `token` URL segment per D2-4)
      if (rest === "sync-sessions" && method === "POST") {
        if (!adminTokenHash) {
          sendJson(res, 403, {
            ok: false,
            code: "admin_token_required",
            error: "Minting sync sessions requires an admin auth token configured on the server.",
          });
          return;
        }
        if (auth.kind !== "admin") {
          sendJson(res, 403, { ok: false, code: "insufficient_scope", error: "Only admin auth can mint sync sessions." });
          return;
        }
        if (!isJsonContentType(req.headers["content-type"])) {
          sendJson(res, 415, {
            ok: false,
            code: "unsupported_media_type",
            error: "Content-Type must be application/json.",
          });
          return;
        }
        const raw = await readBoundedBody(req, MAX_JSON_BODY_BYTES);
        let body = {};
        if (raw.length > 0) {
          try {
            body = JSON.parse(raw.toString("utf8"));
          } catch {
            sendJson(res, 400, { ok: false, code: "invalid_json", error: "Invalid JSON request body." });
            return;
          }
          if (!body || typeof body !== "object" || Array.isArray(body)) {
            sendJson(res, 400, { ok: false, code: "invalid_json", error: "Request body must be a JSON object." });
            return;
          }
        }
        const access = body?.access === "read" || body?.access === "ro" ? "read" : "read_write";
        let ttl = 3600;
        if (body?.ttlSeconds !== undefined && body?.ttlSeconds !== null) {
          const parsedTtl = Number(body.ttlSeconds);
          if (!Number.isFinite(parsedTtl) || parsedTtl <= 0) {
            sendJson(res, 400, { ok: false, code: "invalid_ttl", error: "ttlSeconds must be a positive finite number." });
            return;
          }
          ttl = Math.max(300, Math.min(43200, parsedTtl));
        }
        const folder = body?.folder ? normalizeDriveRelPath(body.folder, { allowEmpty: true }) : null;
        const allowInstructionWrites = Boolean(body?.allowInstructionWrites) && access === "read_write";
        const id = makeId("tok");
        const rawSecret = `hvd_sync_${crypto.randomBytes(32).toString("hex")}`;
        const tokenHash = sha256Hex(rawSecret);
        const nowMs = Date.now();
        const record = {
          tokenId: id,
          name: body?.name ? String(body.name).slice(0, 64) : `session-${id.slice(4, 10)}`,
          folder,
          access,
          allowInstructionWrites,
          tokenHash,
          revoked: false,
          createdAt: new Date(nowMs).toISOString(),
          expiresAt: new Date(nowMs + ttl * 1000).toISOString(),
        };
        await withSlugStorageOp(slug, async () => {
          if (storageBackend) {
            await hydrateDriveStateFromStorage(slug);
            const nextState = loadServerDrive(slug);
            nextState.tokens[id] = record;
            await persistDriveStateToStorage(slug, nextState);
          } else {
            withFileLock(path.join(driveDir(slug), "drive.lock"), () => {
              const st = loadServerDrive(slug);
              st.tokens[id] = record;
              saveServerDrive(slug, st);
            });
          }
        });
        sendJson(res, 201, {
          ok: true,
          tokenId: id,
          access,
          folder,
          allowInstructionWrites,
          expiresAt: record.expiresAt,
          token: rawSecret,
        });
        return;
      }

      const revokeMatch = rest.match(/^sync-sessions\/([a-zA-Z0-9_-]+)$/);
      if (revokeMatch && method === "DELETE") {
        if (!adminTokenHash) {
          sendJson(res, 403, {
            ok: false,
            code: "admin_token_required",
            error: "Revoking sync sessions requires an admin auth token configured on the server.",
          });
          return;
        }
        if (auth.kind !== "admin") {
          sendJson(res, 403, { ok: false, code: "insufficient_scope", error: "Only admin auth can revoke sync sessions." });
          return;
        }
        const id = assertSafeTokenId(revokeMatch[1]);
        const found = await withSlugStorageOp(slug, async () => {
          if (storageBackend) {
            await hydrateDriveStateFromStorage(slug);
            const nextState = loadServerDrive(slug);
            if (!ownHas(nextState.tokens, id)) return false;
            nextState.tokens[id].revoked = true;
            nextState.tokens[id].revokedAt = new Date().toISOString();
            await persistDriveStateToStorage(slug, nextState);
            return true;
          }
          return withFileLock(path.join(driveDir(slug), "drive.lock"), () => {
            const st = loadServerDrive(slug);
            if (!ownHas(st.tokens, id)) return false;
            st.tokens[id].revoked = true;
            st.tokens[id].revokedAt = new Date().toISOString();
            saveServerDrive(slug, st);
            return true;
          });
        });
        if (!found) {
          sendJson(res, 404, { ok: false, code: "token_not_found", error: `Sync session "${id}" not found.` });
          return;
        }
        sendJson(res, 200, { ok: true, tokenId: id, revoked: true });
        return;
      }

      sendJson(res, 404, { ok: false, code: "not_found", error: "Endpoint not found." });
    } catch (err) {
      if (err instanceof DriveError || err?.isDriveError) {
        const payload = err.toJSON();
        if (err.details?.currentRev) payload.currentRev = err.details.currentRev;
        if (err.details?.headRev) payload.headRev = err.details.headRev;
        sendJson(res, err.status || 400, payload);
        return;
      }
      sendJson(res, 500, { ok: false, code: "internal_error", error: "Internal server error." });
    }
  });

  return {
    server,
    host: resolvedHost,
    port,
    dataDir: absDataDir,
    storageMode: storageBackend ? storageBackend.config.provider : "local-disk",
    authRequired: Boolean(adminTokenHash),
    loopbackTokenFile,
    loopbackTokenGenerated,
    ...(loopbackTokenFile ? { authToken: resolvedToken } : {}),
    listen() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, resolvedHost, () => {
          server.off("error", reject);
          const addr = server.address();
          resolve({
            host: resolvedHost,
            port: typeof addr === "object" && addr ? addr.port : port,
            url: `http://${formatHostForUrl(resolvedHost)}:${typeof addr === "object" && addr ? addr.port : port}`,
          });
        });
      });
    },
    close() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
