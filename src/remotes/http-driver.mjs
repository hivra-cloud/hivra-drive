/**
 * HTTP-based RemoteStorageDrivers:
 * 1. `#1` Default / Recommended: Hivra Cloud (`hivra-cloud`)
 * 2. `#3a` Self-Hosted Sync Server (`http(s)://` -> `hivra-drive serve`)
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { sha256Hex } from "../store.mjs";
import {
  assertSafeRemoteEndpoint,
  assertSafeRemoteEndpointResolved,
  createBoundedTimeoutSignal,
  isAbortOrTimeoutError,
  MAX_REMOTE_BLOB_BYTES,
  MAX_REMOTE_JSON_BYTES,
  pinnedNodeFetch,
  readBoundedResponseBuffer,
  resolveFetchTimeoutMs,
  stripTrailingSlashes,
  timingSafeSha256Equal,
} from "./remote-driver.mjs";

export function createHttpRemoteDriver({
  url,
  slug,
  authToken = null,
  allowInsecureHttp = false,
  timeoutMs = null,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  env = process.env,
} = {}) {
  const safeUrl = assertSafeRemoteEndpoint(url, {
    allowInsecureHttp,
    label: "HTTP drive remote",
  });
  const baseUrl = stripTrailingSlashes(safeUrl.href);
  const effectiveTimeoutMs = resolveFetchTimeoutMs(timeoutMs, env);
  const shouldVerifyDns = fetchImpl === globalThis.fetch || typeof lookupImpl === "function";
  const token = authToken || env?.HIVRA_DRIVE_AUTH_TOKEN || env?.HIVRA_DRIVE_SYNC_TOKEN || null;
  const headersBase = token ? { Authorization: `Bearer ${token}` } : {};

  async function remoteFetch(urlPath, init = {}) {
    const targetUrl = `${baseUrl}${urlPath}`;
    let resolvedDns = null;
    if (shouldVerifyDns) {
      resolvedDns = await assertSafeRemoteEndpointResolved(targetUrl, {
        allowInsecureHttp,
        label: "HTTP drive remote",
        ...(lookupImpl ? { lookupImpl } : {}),
      });
    }
    const reqInit = {
      ...init,
      redirect: "error",
      signal: createBoundedTimeoutSignal(effectiveTimeoutMs, init.signal || null),
      headers: { ...headersBase, ...(init.headers || {}) },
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
          message: `Timed out waiting for drive remote "${baseUrl}" after ${effectiveTimeoutMs}ms.`,
          retryable: true,
        });
      }
      throw new DriveError({
        code: "remote_unreachable",
        status: 503,
        exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
        message: `Could not reach drive remote "${baseUrl}": ${err instanceof Error ? err.message : String(err)}`,
        retryable: true,
      });
    }
    return resp;
  }

  return {
    getCapabilities() {
      return {
        kind: "http",
        provider: "hivra-drive-serve",
        supportsAtomicCas: true,
        supportsServerMerge: true,
        requiresE2eeRecommendation: false,
        concurrencyMode: "cas",
      };
    },

    async ensureDriveId({ encryption = "standard", pinnedDriveId = null } = {}) {
      if (pinnedDriveId) return pinnedDriveId;
      const resp = await remoteFetch(`/v1/drives/${encodeURIComponent(slug)}/init`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ encryption }),
      });
      if (resp.status === 404 || resp.status === 405) {
        return null;
      }
      if (resp.status === 401 || resp.status === 403) {
        const body = await resp.json().catch(() => ({}));
        throw new DriveError({
          code: body?.code || (resp.status === 401 ? "unauthorized" : "forbidden"),
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: body?.error || `Remote rejected drive initialization (${resp.status}).`,
        });
      }
      if (!resp.ok) {
        return null;
      }
      const body = await resp.json().catch(() => ({}));
      return typeof body?.driveId === "string" && body.driveId ? body.driveId : null;
    },

    async pullChanges({ cursor = 0, limit = 500, pinnedDriveId = null } = {}) {
      const pullResp = await remoteFetch(
        `/v1/drives/${encodeURIComponent(slug)}/changes?cursor=${cursor}&limit=${limit}`,
      );
      if (pullResp.status === 401 || pullResp.status === 403) {
        const body = await pullResp.json().catch(() => ({}));
        throw new DriveError({
          code: body?.code || (pullResp.status === 401 ? "unauthorized" : "forbidden"),
          status: pullResp.status,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: body?.error || `Remote rejected request (${pullResp.status}).`,
        });
      }
      if (pullResp.status === 404) {
        return {
          driveId: pinnedDriveId || null,
          encryption: "standard",
          changes: [],
          nextCursor: cursor,
          hasMore: false,
        };
      }
      if (!pullResp.ok) {
        throw new DriveError({
          code: "remote_sync_error",
          status: pullResp.status,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `Remote pull failed with HTTP ${pullResp.status}.`,
        });
      }
      const pageBuf = await readBoundedResponseBuffer(pullResp, MAX_REMOTE_JSON_BYTES, "Remote changes JSON");
      const page = JSON.parse(pageBuf.toString("utf8"));
      const pageChanges = Array.isArray(page.changes) ? page.changes : [];
      const nextCursor = typeof page.nextCursor === "number" ? page.nextCursor : cursor;
      return {
        driveId: page.driveId || pinnedDriveId || null,
        encryption: page.encryption || "standard",
        changes: pageChanges,
        nextCursor: Math.max(cursor, nextCursor),
        hasMore: Boolean(page.hasMore) || (pageChanges.length >= limit && nextCursor > cursor),
      };
    },

    async fetchBlob({ sha256, relPath = "blob" } = {}) {
      const expectedNorm = String(sha256 || "").toLowerCase();
      const blobResp = await remoteFetch(
        `/v1/drives/${encodeURIComponent(slug)}/blobs/${encodeURIComponent(expectedNorm)}`,
      );
      if (!blobResp.ok) {
        throw new DriveError({
          code: "remote_blob_fetch_failed",
          status: blobResp.status,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `Failed to download blob ${expectedNorm.slice(0, 12)} (HTTP ${blobResp.status}).`,
        });
      }
      const rawBuf = await readBoundedResponseBuffer(blobResp, MAX_REMOTE_BLOB_BYTES, `Remote blob "${relPath}"`);
      const actualSha = sha256Hex(rawBuf);
      if (!timingSafeSha256Equal(actualSha, expectedNorm)) {
        throw new DriveError({
          code: "blob_sha256_mismatch",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Downloaded blob digest mismatch for "${relPath}" (expected ${expectedNorm.slice(0, 12)}, got ${actualSha.slice(0, 12)}).`,
        });
      }
      return rawBuf;
    },

    async putBlob({ sha256, buffer, relPath, encryption = "standard" } = {}) {
      const expectedNorm = String(sha256 || "").toLowerCase();
      const putBlobResp = await remoteFetch(
        `/v1/drives/${encodeURIComponent(slug)}/blobs/${encodeURIComponent(expectedNorm)}`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/octet-stream",
            "X-Hivra-Blob-Path": relPath,
            ...(encryption === "e2ee" ? { "X-Hivra-Encryption": "e2ee" } : {}),
          },
          body: buffer,
        },
      );
      if (!putBlobResp.ok) {
        const errBody = await putBlobResp.json().catch(() => ({}));
        throw new DriveError({
          code: errBody?.code || "remote_upload_failed",
          status: putBlobResp.status,
          message: errBody?.error || `Remote blob upload failed (HTTP ${putBlobResp.status}).`,
          details: errBody?.details || null,
        });
      }
      return { sha256: expectedNorm, sizeBytes: buffer.length };
    },

    async commitRevision({
      path: relPath,
      revId,
      baseRev = null,
      candidateBlobSha256 = null,
      blobId = null,
      deleted = false,
      encryption = "standard",
      actor = { kind: "agent", agent: "local" },
    } = {}) {
      const payload = deleted
        ? {
            path: relPath,
            revId,
            baseRev,
            deleted: true,
            encryption,
            actor,
          }
        : {
            path: relPath,
            revId,
            baseRev,
            candidateBlobSha256,
            blobId,
            encryption,
            actor,
          };

      const commitResp = await remoteFetch(`/v1/drives/${encodeURIComponent(slug)}/commit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (commitResp.status === 409) {
        const errBody = await commitResp.json().catch(() => ({}));
        throw new DriveError({
          code: errBody?.code || "remote_commit_conflict",
          status: 409,
          exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
          message: errBody?.error || `Remote commit conflict on "${relPath}".`,
          details: errBody?.details || (errBody?.headRev ? { headRev: errBody.headRev, currentRev: errBody.currentRev } : null),
        });
      }

      if (!commitResp.ok) {
        const errBody = await commitResp.json().catch(() => ({}));
        throw new DriveError({
          code: errBody?.code || "remote_commit_failed",
          status: commitResp.status,
          message: errBody?.error || `Remote commit failed (HTTP ${commitResp.status}).`,
          details: errBody?.details || null,
        });
      }

      return commitResp.json().catch(() => ({}));
    },
  };
}

function readSavedHivraCliSession({ homeDir = os.homedir(), env = process.env } = {}) {
  const cliDir =
    typeof env?.HIVRA_CLI_DIR === "string" && env.HIVRA_CLI_DIR.trim()
      ? path.resolve(env.HIVRA_CLI_DIR.trim())
      : path.join(homeDir, ".hivra");
  const cfgFile = path.join(cliDir, "cli.json");
  try {
    const st = fs.lstatSync(cfgFile);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    const parsed = JSON.parse(fs.readFileSync(cfgFile, "utf8"));
    if (parsed && typeof parsed === "object" && typeof parsed.token === "string" && parsed.token.trim()) {
      return {
        token: parsed.token.trim(),
        url: typeof parsed.url === "string" && parsed.url.trim() ? stripTrailingSlashes(parsed.url.trim()) : "https://hivra.cloud",
      };
    }
  } catch {}
  return null;
}

/**
 * #1 Default / Recommended: Hivra Cloud (`hivra-cloud`) driver.
 * Uses the authenticated Hivra Cloud session (`hivra login`, `HIVRA_DRIVE_CLOUD_TOKEN`,
 * or external `remote-auth.json`) and routes to the Hivra Cloud sync API.
 */
export function createHivraCloudRemoteDriver({
  slug,
  authToken = null,
  remoteAuth = {},
  timeoutMs = null,
  homeDir = os.homedir(),
  env = process.env,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
} = {}) {
  const cliSession = readSavedHivraCliSession({ homeDir, env });
  const rawHubUrl =
    env?.HIVRA_DRIVE_CLOUD_URL ||
    remoteAuth?.cloudHubUrl ||
    cliSession?.url ||
    "https://hivra.cloud";
  const safeHub = assertSafeRemoteEndpoint(rawHubUrl, {
    allowInsecureHttp: Boolean(remoteAuth?.allowInsecureHttp),
    label: "Hivra Cloud endpoint",
  });

  // P1-6: Never attach ~/.hivra/cli.json session token to a mismatched cloudHubUrl origin!
  let cliOriginMatches = false;
  if (cliSession?.url) {
    try {
      cliOriginMatches = new URL(cliSession.url).origin === safeHub.origin;
    } catch {
      cliOriginMatches = false;
    }
  }

  const token =
    authToken ||
    env?.HIVRA_DRIVE_CLOUD_TOKEN ||
    env?.HIVRA_TOKEN ||
    remoteAuth?.cloudToken ||
    (cliOriginMatches ? cliSession?.token : null) ||
    null;

  if (!token) {
    throw new DriveError({
      code: "drive_cloud_plan_required",
      status: 402,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message:
        "Hivra Cloud sync requires an authenticated Hivra Cloud session. Set HIVRA_DRIVE_CLOUD_TOKEN and run `hivra-drive sync`, or use local drives, self-hosted `hivra-drive serve`, or any BYO remote (`s3://`, `r2://`, `sftp://`, `file://`, `webdavs://`, `rclone://`) free forever with no account required.",
      details: { upgradeUrl: "/dashboard/billing", authEnvVar: "HIVRA_DRIVE_CLOUD_TOKEN" },
    });
  }

  const baseUrl = `${stripTrailingSlashes(safeHub.href)}/api/drive-sync`;

  const inner = createHttpRemoteDriver({
    url: baseUrl,
    slug,
    authToken: token,
    allowInsecureHttp: Boolean(remoteAuth?.allowInsecureHttp),
    timeoutMs,
    fetchImpl,
    lookupImpl,
    env,
  });

  return {
    ...inner,
    getCapabilities() {
      return {
        kind: "hivra-cloud",
        provider: "hivra-cloud",
        supportsAtomicCas: true,
        supportsServerMerge: true,
        requiresE2eeRecommendation: false,
        concurrencyMode: "cas",
      };
    },
  };
}
