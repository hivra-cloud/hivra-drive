/**
 * #4a Native Zero-Dependency WebDAV Remote Driver (`webdavs://`, `webdav://`).
 *
 * Works with Nextcloud, ownCloud, Hetzner Storage Box, Synology, Box WebDAV,
 * and Fastmail using standard HTTP `GET`, `MKCOL`, and conditional `PUT`
 * (`If-None-Match: *` for immutable blobs/events, `If-Match: <ETag>` for CAS head.json).
 */

import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { createCasObjectRemoteDriver } from "./object-cas-core.mjs";
import {
  assertSafeRemoteEndpoint,
  assertSafeRemoteEndpointResolved,
  createBoundedTimeoutSignal,
  isAbortOrTimeoutError,
  MAX_REMOTE_BLOB_BYTES,
  pinnedNodeFetch,
  readBoundedResponseBuffer,
  resolveFetchTimeoutMs,
  stripLeadingTrailingSlashes,
  stripTrailingSlashes,
} from "./remote-driver.mjs";

const SAFE_WEBDAV_KEY_RE = /^[A-Za-z0-9._/-]+$/;

function validateWebDavKey(relKey) {
  const cleaned = stripLeadingTrailingSlashes(relKey);
  if (!cleaned || !SAFE_WEBDAV_KEY_RE.test(cleaned) || cleaned.includes("..")) {
    throw new DriveError({
      code: "invalid_remote_key",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid WebDAV object key "${relKey}".`,
    });
  }
  return cleaned;
}

export function createWebDavObjectStore({
  url,
  remoteAuth = {},
  allowInsecureHttp = false,
  timeoutMs = null,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  env = process.env,
} = {}) {
  const allowInsecure = Boolean(allowInsecureHttp || remoteAuth?.allowInsecureHttp);
  const safeBase = assertSafeRemoteEndpoint(url, {
    allowInsecureHttp: allowInsecure,
    label: "WebDAV remote",
  });
  const baseUrl = stripTrailingSlashes(safeBase.href);
  const effectiveTimeoutMs = resolveFetchTimeoutMs(timeoutMs, env);
  const shouldVerifyDns = fetchImpl === globalThis.fetch || typeof lookupImpl === "function";

  // Env-first precedence matching detectRemoteAuthSource() (+ HIVRA_DRIVE_WEBDAV_USERNAME alias).
  const bearer = env?.HIVRA_DRIVE_WEBDAV_TOKEN || remoteAuth?.bearerToken || null;
  const user =
    env?.HIVRA_DRIVE_WEBDAV_USERNAME ||
    env?.HIVRA_DRIVE_WEBDAV_USER ||
    remoteAuth?.username ||
    null;
  const pass = env?.HIVRA_DRIVE_WEBDAV_PASSWORD || remoteAuth?.password || null;

  const authHeaders = {};
  if (bearer) {
    authHeaders.Authorization = `Bearer ${String(bearer).trim()}`;
  } else if (user || pass) {
    const encoded = Buffer.from(`${String(user || "")}:${String(pass || "")}`, "utf8").toString("base64");
    authHeaders.Authorization = `Basic ${encoded}`;
  }

  let collectionsReady = false;

  async function davFetch(method, targetUrl, { headers = {}, body = undefined, signal = null } = {}) {
    let resolvedDns = null;
    if (shouldVerifyDns) {
      resolvedDns = await assertSafeRemoteEndpointResolved(targetUrl, {
        allowInsecureHttp: allowInsecure,
        label: "WebDAV remote",
        ...(lookupImpl ? { lookupImpl } : {}),
      });
    }
    const reqInit = {
      method,
      redirect: "error",
      signal: createBoundedTimeoutSignal(effectiveTimeoutMs, signal),
      headers: { ...authHeaders, ...headers },
      ...(body !== undefined ? { body } : {}),
    };
    let resp;
    try {
      resp =
        fetchImpl === globalThis.fetch && resolvedDns
          ? await pinnedNodeFetch(targetUrl, reqInit, { addresses: resolvedDns.addresses })
          : await fetchImpl(targetUrl, reqInit);
    } catch (err) {
      if (isAbortOrTimeoutError(err)) {
        throw new DriveError({
          code: "remote_timeout",
          status: 504,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `Timed out waiting for WebDAV remote "${safeBase.origin}" after ${effectiveTimeoutMs}ms.`,
          retryable: true,
        });
      }
      throw new DriveError({
        code: "remote_unreachable",
        status: 503,
        exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
        message: `Could not reach WebDAV remote "${safeBase.origin}": ${err instanceof Error ? err.message : String(err)}`,
        retryable: true,
      });
    }
    return resp;
  }

  async function ensureCollections() {
    if (collectionsReady) return;
    for (const sub of ["", "blobs", "events"]) {
      const colUrl = sub ? `${baseUrl}/${sub}` : baseUrl;
      const resp = await davFetch("MKCOL", colUrl);
      if (resp.status === 401 || resp.status === 403) {
        throw new DriveError({
          code: "unauthorized",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `WebDAV authentication rejected (HTTP ${resp.status}). Check credentials in remote-auth.json or HIVRA_DRIVE_WEBDAV_* env vars.`,
        });
      }
      // 200/201/204 created, 301/405 collection already exists. Reject 409 (missing parent) and other errors!
      if (![200, 201, 204, 301, 405].includes(resp.status)) {
        throw new DriveError({
          code: "remote_upload_failed",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `WebDAV MKCOL "${sub || "/"}" failed with HTTP ${resp.status}. Ensure the parent directory exists on the WebDAV server.`,
        });
      }
    }
    collectionsReady = true;
  }

  return {
    async getObject(relKey) {
      const clean = validateWebDavKey(relKey);
      const resp = await davFetch("GET", `${baseUrl}/${clean}`);
      if (resp.status === 404) return null;
      if (resp.status === 401 || resp.status === 403) {
        throw new DriveError({
          code: "unauthorized",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `WebDAV GET "${clean}" rejected (HTTP ${resp.status}).`,
        });
      }
      if (!resp.ok) {
        throw new DriveError({
          code: "remote_sync_error",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `WebDAV GET "${clean}" failed with HTTP ${resp.status}.`,
        });
      }
      const body = await readBoundedResponseBuffer(resp, MAX_REMOTE_BLOB_BYTES, `WebDAV object "${clean}"`);
      const etag = resp.headers?.get?.("etag") || null;
      return { body, etag };
    },

    async putObject(relKey, buffer, { contentType = "application/octet-stream", ifMatch = null, ifNoneMatch = null } = {}) {
      await ensureCollections();
      const clean = validateWebDavKey(relKey);
      const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
      const headers = { "Content-Type": contentType };
      if (ifMatch) headers["If-Match"] = ifMatch;
      if (ifNoneMatch) headers["If-None-Match"] = ifNoneMatch;

      const resp = await davFetch("PUT", `${baseUrl}/${clean}`, { headers, body: buf });
      // Strictly HTTP 412 indicates ETag/If-None-Match precondition failure; HTTP 409 is a missing parent collection error!
      if (resp.status === 412) {
        return { etag: null, preconditionFailed: true };
      }
      if (resp.status === 401 || resp.status === 403) {
        throw new DriveError({
          code: "unauthorized",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `WebDAV PUT "${clean}" rejected (HTTP ${resp.status}).`,
        });
      }
      if (!resp.ok) {
        throw new DriveError({
          code: "remote_upload_failed",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `WebDAV PUT "${clean}" failed with HTTP ${resp.status}.`,
        });
      }
      const etag = resp.headers?.get?.("etag") || null;
      return { etag, preconditionFailed: false };
    },
  };
}

export function createWebDavRemoteDriver({
  parsedRemote,
  slug,
  remoteAuth = {},
  timeoutMs = null,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  env = process.env,
} = {}) {
  const store = createWebDavObjectStore({
    url: parsedRemote.url,
    remoteAuth,
    allowInsecureHttp: Boolean(parsedRemote.allowInsecureHttp || remoteAuth?.allowInsecureHttp),
    timeoutMs,
    fetchImpl,
    lookupImpl,
    env,
  });
  return createCasObjectRemoteDriver(store, {
    kind: "webdav",
    provider: "webdav",
    slug,
    isThirdPartyCloud: true,
  });
}
