/**
 * #2 Native Zero-Dependency S3-Compatible Object Store Driver (AWS SigV4).
 *
 * Supports: s3://, r2://, gcs://, b2://, minio://, tigris://, spaces://
 * Uses native S3 Conditional Writes:
 *   - If-None-Match: *   on immutable blobs (<prefix>/blobs/<sha256>) & events (<prefix>/events/<seq>-<rev>.json)
 *   - If-Match: <ETag>   atomic CAS on <prefix>/head.json (zero sidecar DB!)
 *
 * Also exported as `createS3ObjectStore` for `hivra-drive serve --storage s3://...`.
 */

import crypto from "node:crypto";

import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { sha256Hex } from "../store.mjs";
import { createCasObjectRemoteDriver } from "./object-cas-core.mjs";
import {
  assertSafeRemoteEndpoint,
  assertSafeRemoteEndpointResolved,
  collapseSlashes,
  createBoundedTimeoutSignal,
  isAbortOrTimeoutError,
  MAX_REMOTE_BLOB_BYTES,
  MAX_REMOTE_JSON_BYTES,
  parseRemoteUri,
  pinnedNodeFetch,
  readBoundedResponseBuffer,
  resolveFetchTimeoutMs,
  stripLeadingSlashes,
  stripLeadingTrailingSlashes,
  stripTrailingSlashes,
  validateS3Region,
} from "./remote-driver.mjs";

function encodeRfc3986(str) {
  return encodeURIComponent(String(str)).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

function encodeCanonicalPath(pathname) {
  const raw = String(pathname || "/");
  return raw
    .split("/")
    .map((seg) => {
      // Decode URL-encoded segments before applying RFC 3986 encoding so spaces/UTF-8
      // in prefixes are NEVER double-encoded (%20 -> %2520) during AWS SigV4 signing.
      let decoded = seg;
      try {
        decoded = decodeURIComponent(seg);
      } catch {}
      return encodeRfc3986(decoded);
    })
    .join("/");
}

function hmacSha256(key, data) {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function formatAmzDate(date = new Date()) {
  const iso = date.toISOString(); // YYYY-MM-DDTHH:MM:SS.sssZ
  const dateStamp = iso.slice(0, 10).replaceAll("-", "");
  const timeStamp = iso.slice(11, 19).replaceAll(":", "");
  return {
    dateStamp,
    amzDate: `${dateStamp}T${timeStamp}Z`,
  };
}

/**
 * Pure Node zero-dependency AWS Signature Version 4 request signer.
 */
export function signS3Request({
  method,
  url,
  headers = {},
  body = Buffer.alloc(0),
  accessKeyId,
  secretAccessKey,
  sessionToken = null,
  region = "us-east-1",
  service = "s3",
  now = new Date(),
}) {
  const parsedUrl = url instanceof URL ? url : new URL(String(url));
  const safeRegion = validateS3Region(region || "us-east-1");
  const upperMethod = String(method || "GET").toUpperCase();
  const payloadBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body || ""), "utf8");
  const payloadHash = sha256Hex(payloadBuf);
  const { dateStamp, amzDate } = formatAmzDate(now);

  const normalizedHeaders = new Map();
  normalizedHeaders.set("host", parsedUrl.host.toLowerCase());
  normalizedHeaders.set("x-amz-content-sha256", payloadHash);
  normalizedHeaders.set("x-amz-date", amzDate);
  if (sessionToken) {
    normalizedHeaders.set("x-amz-security-token", String(sessionToken).trim());
  }
  for (const [k, v] of Object.entries(headers || {})) {
    if (v === undefined || v === null || v === "") continue;
    const lk = k.toLowerCase().trim();
    if (lk === "authorization") continue;
    normalizedHeaders.set(lk, String(v).trim().replace(/\s+/g, " "));
  }

  const sortedHeaderKeys = [...normalizedHeaders.keys()].sort();
  const canonicalHeaders = sortedHeaderKeys.map((k) => `${k}:${normalizedHeaders.get(k)}\n`).join("");
  const signedHeaders = sortedHeaderKeys.join(";");

  const queryPairs = [];
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    queryPairs.push([encodeRfc3986(k), encodeRfc3986(v)]);
  }
  queryPairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  const canonicalQueryString = queryPairs.map(([k, v]) => `${k}=${v}`).join("&");

  const canonicalUri = encodeCanonicalPath(parsedUrl.pathname || "/");
  const canonicalRequest = [
    upperMethod,
    canonicalUri,
    canonicalQueryString,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${safeRegion}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(Buffer.from(canonicalRequest, "utf8")),
  ].join("\n");

  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, safeRegion);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const outHeaders = {};
  for (const [k, v] of normalizedHeaders.entries()) {
    if (k === "host") continue; // Fetch sets Host from URL automatically.
    outHeaders[k] = v;
  }
  outHeaders.authorization = authorization;
  return {
    headers: outHeaders,
    canonicalRequest,
    stringToSign,
    signature,
    amzDate,
    payloadHash,
  };
}

function unescapeXmlEntities(str) {
  return String(str || "")
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'");
}

function parseListObjectsV2Xml(xmlText) {
  const text = String(xmlText || "");
  const keys = [];
  const keyRe = /<Key>([^<]{1,2048})<\/Key>/g;
  let m;
  while ((m = keyRe.exec(text)) !== null) {
    keys.push(unescapeXmlEntities(m[1]));
    if (keys.length >= 10_000) break;
  }
  const nextMatch = text.match(/<NextContinuationToken>([^<]{1,2048})<\/NextContinuationToken>/);
  return {
    keys,
    nextToken: nextMatch ? unescapeXmlEntities(nextMatch[1]) : null,
  };
}

export function resolveS3ProviderConfig({
  provider = "s3",
  bucket,
  prefix = "",
  remoteAuth = {},
  endpoint = null,
  region = null,
  pathStyle = null,
  allowInsecureHttp = false,
  env = process.env,
} = {}) {
  const prov = String(provider || "s3").toLowerCase();
  // Env-first precedence matching detectRemoteAuthSource(): HIVRA_DRIVE_S3_* -> AWS_* -> remote-auth.json.
  const accessKeyId =
    env?.HIVRA_DRIVE_S3_ACCESS_KEY_ID ||
    env?.AWS_ACCESS_KEY_ID ||
    remoteAuth?.accessKeyId ||
    "";
  const secretAccessKey =
    env?.HIVRA_DRIVE_S3_SECRET_ACCESS_KEY ||
    env?.AWS_SECRET_ACCESS_KEY ||
    remoteAuth?.secretAccessKey ||
    "";
  const sessionToken =
    env?.HIVRA_DRIVE_S3_SESSION_TOKEN ||
    env?.AWS_SESSION_TOKEN ||
    remoteAuth?.sessionToken ||
    null;

  if (!accessKeyId || !secretAccessKey) {
    throw new DriveError({
      code: "remote_auth_missing",
      status: 401,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message:
        `Missing S3 credentials for "${prov}://${bucket}". Set HIVRA_DRIVE_S3_ACCESS_KEY_ID / HIVRA_DRIVE_S3_SECRET_ACCESS_KEY (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY), or store them via --credentials-stdin / --auth-fd into ~/.config/hivra/drives/<driveId>/remote-auth.json (0600).`,
    });
  }

  let resolvedRegion =
    region ||
    env?.HIVRA_DRIVE_S3_REGION ||
    env?.AWS_REGION ||
    env?.AWS_DEFAULT_REGION ||
    remoteAuth?.region ||
    "";

  let resolvedEndpoint =
    endpoint ||
    env?.HIVRA_DRIVE_S3_ENDPOINT ||
    env?.AWS_ENDPOINT_URL_S3 ||
    env?.AWS_ENDPOINT_URL ||
    remoteAuth?.endpoint ||
    "";

  let usePathStyle =
    typeof pathStyle === "boolean"
      ? pathStyle
      : typeof remoteAuth?.pathStyle === "boolean"
        ? remoteAuth.pathStyle
        : null;

  if (prov === "r2") {
    resolvedRegion = validateS3Region(resolvedRegion || "auto");
    if (!resolvedEndpoint) {
      const acct = env?.R2_ACCOUNT_ID || env?.CLOUDFLARE_ACCOUNT_ID || remoteAuth?.r2AccountId || "";
      if (env?.R2_ENDPOINT) {
        resolvedEndpoint = env.R2_ENDPOINT;
      } else if (acct && /^[a-zA-Z0-9_-]{8,64}$/.test(acct)) {
        resolvedEndpoint = `https://${acct}.r2.cloudflarestorage.com`;
      }
    }
    if (!resolvedEndpoint) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "Cloudflare R2 remote requires --endpoint https://<account-id>.r2.cloudflarestorage.com or R2_ACCOUNT_ID / R2_ENDPOINT.",
      });
    }
    if (usePathStyle === null) usePathStyle = true;
  } else if (prov === "gcs") {
    resolvedRegion = validateS3Region(resolvedRegion || "auto");
    resolvedEndpoint = resolvedEndpoint || "https://storage.googleapis.com";
    if (usePathStyle === null) usePathStyle = true;
  } else if (prov === "b2") {
    resolvedRegion = validateS3Region(resolvedRegion || "us-west-004");
    resolvedEndpoint = resolvedEndpoint || `https://s3.${resolvedRegion}.backblazeb2.com`;
    if (usePathStyle === null) usePathStyle = true;
  } else if (prov === "tigris") {
    resolvedRegion = validateS3Region(resolvedRegion || "auto");
    resolvedEndpoint = resolvedEndpoint || "https://fly.storage.tigris.dev";
    if (usePathStyle === null) usePathStyle = true;
  } else if (prov === "spaces") {
    resolvedRegion = validateS3Region(resolvedRegion || "nyc3");
    resolvedEndpoint = resolvedEndpoint || `https://${resolvedRegion}.digitaloceanspaces.com`;
    if (usePathStyle === null) usePathStyle = true;
  } else if (prov === "minio") {
    resolvedRegion = validateS3Region(resolvedRegion || "us-east-1");
    if (!resolvedEndpoint) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "MinIO remote requires --endpoint (or HIVRA_DRIVE_S3_ENDPOINT).",
      });
    }
    if (usePathStyle === null) usePathStyle = true;
  } else {
    resolvedRegion = validateS3Region(resolvedRegion || "us-east-1");
    if (!resolvedEndpoint) {
      resolvedEndpoint = `https://s3.${resolvedRegion}.amazonaws.com`;
    }
    if (usePathStyle === null) {
      usePathStyle = Boolean(
        endpoint ||
          remoteAuth?.endpoint ||
          env?.HIVRA_DRIVE_S3_ENDPOINT ||
          env?.AWS_ENDPOINT_URL_S3 ||
          env?.AWS_ENDPOINT_URL,
      );
    }
  }

  const allowInsecure = Boolean(allowInsecureHttp || remoteAuth?.allowInsecureHttp);
  const safeEndpoint = assertSafeRemoteEndpoint(resolvedEndpoint, {
    allowInsecureHttp: allowInsecure,
    label: `S3 endpoint for ${prov}://${bucket}`,
  });
  if (safeEndpoint.search || safeEndpoint.hash) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `S3 endpoint for ${prov}://${bucket} must not contain query parameters or fragments.`,
    });
  }

  return {
    provider: prov,
    bucket,
    prefix: stripLeadingTrailingSlashes(prefix),
    endpointUrl: safeEndpoint,
    allowInsecureHttp: allowInsecure,
    region: resolvedRegion,
    pathStyle: Boolean(usePathStyle),
    accessKeyId: String(accessKeyId).trim(),
    secretAccessKey: String(secretAccessKey).trim(),
    sessionToken: sessionToken ? String(sessionToken).trim() : null,
  };
}

/**
 * Low-level S3 object store (reused by both `createS3RemoteDriver` and
 * `hivra-drive serve --storage s3://...`).
 */
export function createS3ObjectStore({
  uri = null,
  provider = "s3",
  bucket = null,
  prefix = "",
  remoteAuth = {},
  endpoint = null,
  region = null,
  pathStyle = null,
  allowInsecureHttp = false,
  timeoutMs = null,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  env = process.env,
} = {}) {
  const effectiveTimeoutMs = resolveFetchTimeoutMs(timeoutMs, env);
  const shouldVerifyDns = fetchImpl === globalThis.fetch || typeof lookupImpl === "function";
  let resolvedBucket = bucket;
  let resolvedPrefix = prefix;
  let resolvedProvider = provider;

  if (uri) {
    const parsed = parseRemoteUri(uri, { allowInsecureHttp });
    if (parsed.kind !== "s3") {
      throw new DriveError({
        code: "invalid_storage_uri",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Expected an S3-compatible URI (s3://, r2://, gcs://, b2://, minio://, tigris://, spaces://), got "${uri}".`,
      });
    }
    resolvedProvider = parsed.provider;
    resolvedBucket = parsed.bucket;
    resolvedPrefix = parsed.prefix;
  }

  const cfg = resolveS3ProviderConfig({
    provider: resolvedProvider,
    bucket: resolvedBucket,
    prefix: resolvedPrefix,
    remoteAuth,
    endpoint,
    region,
    pathStyle,
    allowInsecureHttp,
    env,
  });

  function fullKey(relKey) {
    const clean = stripLeadingSlashes(relKey);
    return cfg.prefix ? `${cfg.prefix}/${clean}` : clean;
  }

  function buildObjectUrl(relKey, queryParams = null) {
    const key = fullKey(relKey);
    const base = new URL(cfg.endpointUrl.href);
    const basePath = stripTrailingSlashes(base.pathname);
    if (cfg.pathStyle) {
      base.pathname = collapseSlashes(`${basePath}/${cfg.bucket}/${key}`);
    } else {
      base.hostname = `${cfg.bucket}.${base.hostname}`;
      base.pathname = collapseSlashes(`${basePath}/${key}`);
      // Re-validate virtual-hosted URL after prepending bucket so bucket="metadata" +
      // endpoint="https://google.internal" can NEVER bypass SSRF protection!
      assertSafeRemoteEndpoint(base, {
        allowInsecureHttp: cfg.allowInsecureHttp,
        label: `S3 virtual-hosted endpoint for ${cfg.provider}://${cfg.bucket}`,
      });
    }
    if (queryParams) {
      for (const [k, v] of Object.entries(queryParams)) {
        if (v !== undefined && v !== null && v !== "") {
          base.searchParams.set(k, String(v));
        }
      }
    }
    return base;
  }

  function buildBucketUrl(queryParams = null) {
    const base = new URL(cfg.endpointUrl.href);
    const basePath = stripTrailingSlashes(base.pathname);
    if (cfg.pathStyle) {
      base.pathname = collapseSlashes(`${basePath}/${cfg.bucket}`);
    } else {
      base.hostname = `${cfg.bucket}.${base.hostname}`;
      base.pathname = basePath || "/";
      assertSafeRemoteEndpoint(base, {
        allowInsecureHttp: cfg.allowInsecureHttp,
        label: `S3 virtual-hosted endpoint for ${cfg.provider}://${cfg.bucket}`,
      });
    }
    if (queryParams) {
      for (const [k, v] of Object.entries(queryParams)) {
        if (v !== undefined && v !== null && v !== "") {
          base.searchParams.set(k, String(v));
        }
      }
    }
    return base;
  }

  async function s3Fetch(method, url, { headers = {}, body = Buffer.alloc(0), signal = null } = {}) {
    let resolvedDns = null;
    if (shouldVerifyDns) {
      resolvedDns = await assertSafeRemoteEndpointResolved(url, {
        allowInsecureHttp: cfg.allowInsecureHttp,
        label: `S3 endpoint for ${cfg.provider}://${cfg.bucket}`,
        ...(lookupImpl ? { lookupImpl } : {}),
      });
    }
    const signed = signS3Request({
      method,
      url,
      headers,
      body,
      accessKeyId: cfg.accessKeyId,
      secretAccessKey: cfg.secretAccessKey,
      sessionToken: cfg.sessionToken,
      region: cfg.region,
      service: "s3",
    });

    const reqInit = {
      method,
      redirect: "error",
      signal: createBoundedTimeoutSignal(effectiveTimeoutMs, signal),
      headers: signed.headers,
      ...(method === "GET" || method === "HEAD" ? {} : { body }),
    };

    let resp;
    try {
      resp =
        fetchImpl === globalThis.fetch && resolvedDns
          ? await pinnedNodeFetch(url.href, reqInit, { addresses: resolvedDns.addresses })
          : await fetchImpl(url.href, reqInit);
    } catch (err) {
      if (isAbortOrTimeoutError(err)) {
        throw new DriveError({
          code: "remote_timeout",
          status: 504,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `Timed out waiting for S3 endpoint "${cfg.endpointUrl.origin}" after ${effectiveTimeoutMs}ms.`,
          retryable: true,
        });
      }
      throw new DriveError({
        code: "remote_unreachable",
        status: 503,
        exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
        message: `Could not reach S3 endpoint "${cfg.endpointUrl.origin}": ${err instanceof Error ? err.message : String(err)}`,
        retryable: true,
      });
    }
    return resp;
  }

  return {
    config: {
      provider: cfg.provider,
      bucket: cfg.bucket,
      prefix: cfg.prefix,
      endpoint: cfg.endpointUrl.origin,
      region: cfg.region,
      pathStyle: cfg.pathStyle,
    },

    async getObject(relKey) {
      const url = buildObjectUrl(relKey);
      const resp = await s3Fetch("GET", url);
      if (resp.status === 404) return null;
      if (resp.status === 401 || resp.status === 403) {
        throw new DriveError({
          code: "unauthorized",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `S3 rejected GET "${relKey}" (HTTP ${resp.status}). Check bucket credentials and permissions.`,
        });
      }
      if (!resp.ok) {
        throw new DriveError({
          code: "remote_sync_error",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `S3 GET "${relKey}" failed with HTTP ${resp.status}.`,
        });
      }
      const body = await readBoundedResponseBuffer(resp, MAX_REMOTE_BLOB_BYTES, `S3 object "${relKey}"`);
      const etag = resp.headers?.get?.("etag") || null;
      return { body, etag };
    },

    async putObject(relKey, buffer, { contentType = "application/octet-stream", ifMatch = null, ifNoneMatch = null } = {}) {
      const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
      const url = buildObjectUrl(relKey);
      const headers = { "content-type": contentType };
      if (ifMatch) headers["if-match"] = ifMatch;
      if (ifNoneMatch) headers["if-none-match"] = ifNoneMatch;

      const resp = await s3Fetch("PUT", url, { headers, body: buf });
      if (resp.status === 412 || resp.status === 409) {
        return { etag: null, preconditionFailed: true };
      }
      if (resp.status === 401 || resp.status === 403) {
        throw new DriveError({
          code: "unauthorized",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `S3 rejected PUT "${relKey}" (HTTP ${resp.status}). Check bucket credentials and write permissions.`,
        });
      }
      if (!resp.ok) {
        throw new DriveError({
          code: "remote_upload_failed",
          status: resp.status,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `S3 PUT "${relKey}" failed with HTTP ${resp.status}.`,
        });
      }
      const etag = resp.headers?.get?.("etag") || null;
      return { etag, preconditionFailed: false };
    },

    async listObjects(relPrefix = "") {
      const searchPrefix = fullKey(relPrefix);
      const out = [];
      let continuationToken = null;
      const stripBase = cfg.prefix ? `${cfg.prefix}/` : "";

      for (let page = 0; page < 50; page += 1) {
        const url = buildBucketUrl({
          "list-type": "2",
          prefix: searchPrefix,
          "max-keys": "1000",
          ...(continuationToken ? { "continuation-token": continuationToken } : {}),
        });
        const resp = await s3Fetch("GET", url);
        if (resp.status === 404) break;
        if (resp.status === 401 || resp.status === 403) {
          throw new DriveError({
            code: "unauthorized",
            status: resp.status,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `S3 ListObjectsV2 rejected (HTTP ${resp.status}).`,
          });
        }
        if (!resp.ok) {
          throw new DriveError({
            code: "remote_sync_error",
            status: resp.status,
            exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
            message: `S3 ListObjectsV2 failed with HTTP ${resp.status}.`,
          });
        }
        const xmlBuf = await readBoundedResponseBuffer(resp, MAX_REMOTE_JSON_BYTES, "S3 ListObjectsV2 XML");
        const xml = xmlBuf.toString("utf8");
        const parsed = parseListObjectsV2Xml(xml);
        for (const k of parsed.keys) {
          out.push(stripBase && k.startsWith(stripBase) ? k.slice(stripBase.length) : k);
        }
        if (!parsed.nextToken) break;
        continuationToken = parsed.nextToken;
      }
      return out;
    },
  };
}

export function createS3RemoteDriver({
  parsedRemote,
  slug,
  remoteAuth = {},
  timeoutMs = null,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  env = process.env,
} = {}) {
  const store = createS3ObjectStore({
    provider: parsedRemote.provider,
    bucket: parsedRemote.bucket,
    prefix: parsedRemote.prefix || slug,
    remoteAuth,
    allowInsecureHttp: Boolean(remoteAuth?.allowInsecureHttp),
    timeoutMs,
    fetchImpl,
    lookupImpl,
    env,
  });
  return createCasObjectRemoteDriver(store, {
    kind: "s3",
    provider: parsedRemote.provider,
    slug,
    isThirdPartyCloud: true,
  });
}
