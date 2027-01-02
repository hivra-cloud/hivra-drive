/**
 * Pluggable RemoteStorageDriver Core:
 * - Hivra-first provider catalog (#1 Hivra Cloud Recommended -> #2 S3-compatible ->
 *   #3 Own Box/VPS/NAS -> #4 Cloud Drives via WebDAV/rclone -> #5 Local Only)
 * - Strict URI parser & normalizer for all supported schemes
 * - Fail-closed HTTPS-only & SSRF/metadata endpoint guard
 * - External 0o600 credential store (~/.config/hivra/drives/<driveId>/remote-auth.json)
 * - Zero secrets in .hivra-drive/manifest.json or CLI argv
 */

import crypto from "node:crypto";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { DriveError, DRIVE_EXIT_CODES, scrubDriveErrorText } from "../errors.mjs";
import { writeStateFileAtomic } from "../path-safety.mjs";
import { driveStateDir, toNullProtoMap } from "../store.mjs";

export const MAX_REMOTE_JSON_BYTES = 4 * 1024 * 1024; // 4 MiB cap on remote JSON manifests/events
export const MAX_REMOTE_BLOB_BYTES = 50 * 1024 * 1024; // 50 MiB cap on remote blobs
export const DEFAULT_REMOTE_FETCH_TIMEOUT_MS = 30_000; // 30s bounded HTTP/S3/WebDAV fetch timeout

// Linear O(n) string trimming helpers (CodeQL-safe; avoids polynomial trailing-quantifier regexes).
export function stripTrailingSlashes(raw) {
  const s = String(raw || "");
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end -= 1;
  return end === s.length ? s : s.slice(0, end);
}

export function stripLeadingSlashes(raw) {
  const s = String(raw || "");
  let start = 0;
  while (start < s.length && s.charCodeAt(start) === 47) start += 1;
  return start === 0 ? s : s.slice(start);
}

export function stripLeadingTrailingSlashes(raw) {
  const s = String(raw || "");
  let start = 0;
  let end = s.length;
  while (start < end && s.charCodeAt(start) === 47) start += 1;
  while (end > start && s.charCodeAt(end - 1) === 47) end -= 1;
  return start === 0 && end === s.length ? s : s.slice(start, end);
}

export function stripTrailingDots(raw) {
  const s = String(raw || "");
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 46) end -= 1;
  return end === s.length ? s : s.slice(0, end);
}

export function collapseSlashes(raw) {
  const s = String(raw || "");
  let out = "";
  let prevSlash = false;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === "/") {
      if (!prevSlash) out += "/";
      prevSlash = true;
    } else {
      out += ch;
      prevSlash = false;
    }
  }
  return out;
}

export function resolveFetchTimeoutMs(timeoutMs = null, env = process.env) {
  const raw = timeoutMs ?? env?.HIVRA_DRIVE_REMOTE_TIMEOUT_MS ?? DEFAULT_REMOTE_FETCH_TIMEOUT_MS;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_REMOTE_FETCH_TIMEOUT_MS;
  return Math.max(50, Math.min(300_000, Math.floor(n)));
}

export function createBoundedTimeoutSignal(timeoutMs, callerSignal = null) {
  const timeoutSignal = AbortSignal.timeout(resolveFetchTimeoutMs(timeoutMs));
  if (callerSignal && typeof AbortSignal.any === "function") {
    return AbortSignal.any([callerSignal, timeoutSignal]);
  }
  return timeoutSignal;
}

export function isAbortOrTimeoutError(err) {
  if (!err || typeof err !== "object") return false;
  return (
    err.name === "TimeoutError" ||
    err.name === "AbortError" ||
    err.code === "ABORT_ERR" ||
    err.code === "ETIMEDOUT" ||
    /timed?\s*out|aborted/i.test(String(err.message || ""))
  );
}

const S3_REGION_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;

export function validateS3Region(region) {
  const norm = String(region || "").trim().toLowerCase();
  if (!norm || !S3_REGION_RE.test(norm)) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid S3 region "${scrubDriveErrorText(String(region || ""))}". Region must match ^[a-z0-9][a-z0-9-]{0,62}$ (e.g. us-east-1, auto, eu-central-1).`,
    });
  }
  return norm;
}

export function timingSafeSha256Equal(actualHex, expectedHex) {
  const a = String(actualHex || "").toLowerCase();
  const b = String(expectedHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

export async function readBoundedResponseBuffer(resp, maxBytes = MAX_REMOTE_BLOB_BYTES, label = "Remote response") {
  const contentLenHeader = resp?.headers?.get?.("content-length");
  if (contentLenHeader !== null && contentLenHeader !== undefined && contentLenHeader !== "") {
    const declared = Number(contentLenHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new DriveError({
        code: "payload_too_large",
        status: 413,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `${label} exceeds maximum size of ${maxBytes} bytes.`,
        details: { maxBytes },
      });
    }
  }
  if (resp?.body && typeof resp.body.getReader === "function") {
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        total += buf.length;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new DriveError({
            code: "payload_too_large",
            status: 413,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: `${label} exceeds maximum size of ${maxBytes} bytes.`,
            details: { maxBytes },
          });
        }
        chunks.push(buf);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {}
    }
    return Buffer.concat(chunks, total);
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.length > maxBytes) {
    throw new DriveError({
      code: "payload_too_large",
      status: 413,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `${label} exceeds maximum size of ${maxBytes} bytes.`,
      details: { maxBytes },
    });
  }
  return buf;
}

export const S3_COMPATIBLE_SCHEMES = Object.freeze([
  "s3",
  "r2",
  "gcs",
  "b2",
  "minio",
  "tigris",
  "spaces",
]);

const S3_SCHEME_SET = new Set(S3_COMPATIBLE_SCHEMES);
const S3_BUCKET_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const RCLONE_REMOTE_NAME_RE = /^[A-Za-z0-9._-]+$/;
const SFTP_USER_RE = /^[A-Za-z0-9._-]+$/;
const SFTP_HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

export const REMOTE_AUTH_FILENAME = "remote-auth.json";

export const FORBIDDEN_SECRET_CLI_FLAGS = Object.freeze([
  "secret-key",
  "secret-access-key",
  "access-key",
  "access-key-id",
  "session-token",
  "password",
  "pass",
  "passwd",
  "token",
  "auth-token",
  "bearer-token",
  "api-key",
]);

export const REMOTE_PROVIDER_CATALOG = Object.freeze([
  {
    priority: 1,
    id: "hivra-cloud",
    label: "Hivra Cloud (Recommended)",
    recommended: true,
    summary: "1-command zero-config setup, team sync, web explorer, and isolated cloud sandboxes",
    schemes: ["hivra-cloud"],
    concurrencyMode: "cas",
    isThirdPartyCloud: false,
    e2eeRecommended: false,
    examples: [
      "hivra-drive remote set hivra-cloud",
    ],
  },
  {
    priority: 2,
    id: "s3",
    label: "S3-Compatible Bucket",
    recommended: false,
    summary: "AWS S3, Cloudflare R2, GCS, Backblaze B2, MinIO, Tigris, DigitalOcean Spaces (native conditional writes, zero sidecar DB)",
    schemes: ["s3://", "r2://", "gcs://", "b2://", "minio://", "tigris://", "spaces://"],
    concurrencyMode: "cas",
    isThirdPartyCloud: true,
    e2eeRecommended: true,
    examples: [
      "hivra-drive remote set s3://<bucket>/<prefix> --e2ee",
      "hivra-drive remote set r2://<bucket>/<prefix> --endpoint https://<account>.r2.cloudflarestorage.com --e2ee",
    ],
  },
  {
    priority: 3,
    id: "own-box",
    label: "Your Own Box / Server / NAS",
    recommended: false,
    summary: "Self-hosted hivra-drive serve (HTTP-only behind TLS reverse proxy), SSH/SFTP box, or mounted NAS/SMB/NFS folder",
    schemes: ["https://", "http://", "sftp://", "file://"],
    concurrencyMode: "cas",
    isThirdPartyCloud: false,
    e2eeRecommended: false,
    examples: [
      "hivra-drive remote set https://drive.example.com",
      "hivra-drive remote set sftp://box.example.com/srv/hivra-drive",
      "hivra-drive remote set file:///Volumes/NAS/hivra-drive",
    ],
  },
  {
    priority: 4,
    id: "cloud-drive",
    label: "Cloud Drive (70+ Providers)",
    recommended: false,
    summary: "Box, Google Drive, Dropbox, OneDrive, Nextcloud, Synology via native WebDAV or rclone bridge",
    schemes: ["webdavs://", "webdav://", "rclone://"],
    concurrencyMode: "cas-or-dag-union",
    isThirdPartyCloud: true,
    e2eeRecommended: true,
    examples: [
      "hivra-drive remote set webdavs://<host>/remote.php/dav/files/<user>/hivra-drive --e2ee",
      "hivra-drive remote set rclone://<remote>:hivra-drive --e2ee",
    ],
  },
  {
    priority: 5,
    id: "local",
    label: "Local Only",
    recommended: false,
    summary: "$0 forever, no remote (local POSIX folder, auto-merge, history, and 30-day soft trash)",
    schemes: ["local"],
    concurrencyMode: "local",
    isThirdPartyCloud: false,
    e2eeRecommended: false,
    examples: [
      "hivra-drive remote set local",
    ],
  },
]);

export function isLoopbackHostname(hostname) {
  const norm = String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (norm === "localhost" || norm === "127.0.0.1" || norm === "::1") return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(norm)) {
    return norm.split(".").every((part) => Number(part) >= 0 && Number(part) <= 255);
  }
  return false;
}

function parseIpv4Parts(ip) {
  const m = String(ip || "").match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts;
}

function isBlockedIpv4Parts(v4) {
  if (!v4) return false;
  // 0.0.0.0/8 (unspecified/current network)
  if (v4[0] === 0) return true;
  // 169.254.0.0/16 (AWS/GCP/Azure link-local metadata 169.254.169.254)
  if (v4[0] === 169 && v4[1] === 254) return true;
  // 100.100.100.200 (Alibaba Cloud metadata)
  if (v4[0] === 100 && v4[1] === 100 && v4[2] === 100 && v4[3] === 200) return true;
  return false;
}

function expandIpv6ToHextets(rawHost) {
  let h = String(rawHost || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  const pctIdx = h.indexOf("%");
  if (pctIdx !== -1) h = h.slice(0, pctIdx);
  if (!h || !net.isIPv6(h)) return null;

  const lastColon = h.lastIndexOf(":");
  if (lastColon !== -1 && h.slice(lastColon + 1).includes(".")) {
    const v4 = parseIpv4Parts(h.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    h = `${h.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblIdx = h.indexOf("::");
  let groups;
  if (dblIdx !== -1) {
    if (h.indexOf("::", dblIdx + 2) !== -1) return null;
    const left = dblIdx === 0 ? [] : h.slice(0, dblIdx).split(":");
    const right = dblIdx + 2 === h.length ? [] : h.slice(dblIdx + 2).split(":");
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    groups = h.split(":");
    if (groups.length !== 8) return null;
  }

  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out.length === 8 ? out : null;
}

function extractEmbeddedIpv4FromHextets(h) {
  if (!h || h.length !== 8) return null;
  const fromTwo = (hi, lo) => [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];

  // IPv4-mapped ::ffff:0:0/96
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    return fromTwo(h[6], h[7]);
  }
  // SIIT ::ffff:0:0:0/96 (0:0:0:0:ffff:0::/96) and RFC 2765 variant (0:0:0:ffff:0:0::/96)
  if (
    (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) ||
    (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0xffff && h[4] === 0 && h[5] === 0)
  ) {
    return fromTwo(h[6], h[7]);
  }
  // IPv4-compatible ::/96 (excluding :: and ::1 loopback)
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && (h[6] !== 0 || h[7] > 1)) {
    return fromTwo(h[6], h[7]);
  }
  // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
  if (
    (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) ||
    (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001)
  ) {
    return fromTwo(h[6], h[7]);
  }
  // 6to4 2002::/16 (embedded IPv4 in hextets[1..2])
  if (h[0] === 0x2002) {
    return fromTwo(h[1], h[2]);
  }
  // Teredo 2001:0000::/32 (inverted client IPv4 in hextets[6..7])
  if (h[0] === 0x2001 && h[1] === 0x0000) {
    return fromTwo((~h[6]) & 0xffff, (~h[7]) & 0xffff);
  }
  return null;
}

function canonicalizeHostForSsrf(hostname) {
  const trimmed = stripTrailingDots(
    String(hostname || "")
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, ""),
  );
  if (!trimmed) return "";
  const probe = trimmed.includes(":") ? `[${trimmed}]` : trimmed;
  try {
    return stripTrailingDots(
      new URL(`http://${probe}`).hostname.toLowerCase().replace(/^\[|\]$/g, ""),
    );
  } catch {
    return trimmed;
  }
}

export function isBlockedSsrfHost(hostname) {
  const raw = canonicalizeHostForSsrf(hostname);
  if (!raw) return true;

  // Explicit cloud instance metadata hostnames.
  if (
    raw === "metadata.google.internal" ||
    raw === "metadata.goog" ||
    raw === "metadata" ||
    raw === "instance-data" ||
    raw === "instance-data.ec2.internal" ||
    raw.endsWith(".metadata.google.internal")
  ) {
    return true;
  }

  // Unspecified addresses.
  if (raw === "0.0.0.0" || raw === "::" || raw === "0:0:0:0:0:0:0:0") return true;

  const v4 = parseIpv4Parts(raw);
  if (v4) {
    return isBlockedIpv4Parts(v4);
  }

  if (net.isIPv6(raw)) {
    const hextets = expandIpv6ToHextets(raw);
    if (!hextets) return true;
    if (hextets.every((n) => n === 0)) return true;
    // fe80::/10 link-local IPv6 (fe80..febf)
    if ((hextets[0] & 0xffc0) === 0xfe80) return true;
    // fd00:ec2::/32 (AWS IMDSv2 IPv6 endpoint)
    if (hextets[0] === 0xfd00 && hextets[1] === 0x0ec2) return true;
    // 64:ff9b:1::/48 (RFC 8215 local-use NAT64; block entire prefix to cover all RFC 6052 bit positions)
    if (hextets[0] === 0x0064 && hextets[1] === 0xff9b && hextets[2] === 0x0001) return true;
    const embeddedV4 = extractEmbeddedIpv4FromHextets(hextets);
    if (embeddedV4 && isBlockedIpv4Parts(embeddedV4)) return true;
  }

  return false;
}

export function isLoopbackIpAddress(addr) {
  const raw = canonicalizeHostForSsrf(addr);
  if (!raw) return false;
  if (isLoopbackHostname(raw)) return true;
  const v4 = parseIpv4Parts(raw);
  if (v4) {
    return v4[0] === 127;
  }
  if (net.isIPv6(raw)) {
    const hextets = expandIpv6ToHextets(raw);
    if (!hextets) return false;
    if (
      hextets[0] === 0 &&
      hextets[1] === 0 &&
      hextets[2] === 0 &&
      hextets[3] === 0 &&
      hextets[4] === 0 &&
      hextets[5] === 0 &&
      hextets[6] === 0 &&
      hextets[7] === 1
    ) {
      return true;
    }
    const embeddedV4 = extractEmbeddedIpv4FromHextets(hextets);
    if (embeddedV4 && embeddedV4[0] === 127) return true;
  }
  return false;
}

/**
 * Fail-closed SSRF and transport guard for HTTP(S)/WebDAV/S3 endpoints.
 * - Rejects embedded credentials in URLs.
 * - Rejects cloud metadata / link-local / unspecified SSRF hosts ALWAYS.
 * - Requires HTTPS for all non-loopback hosts unless explicit allowInsecureHttp === true.
 */
export function assertSafeRemoteEndpoint(rawUrl, { allowInsecureHttp = false, label = "Remote endpoint" } = {}) {
  let parsed;
  try {
    parsed = rawUrl instanceof URL ? new URL(rawUrl.href) : new URL(String(rawUrl || "").trim());
  } catch {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `${label} is not a valid URL.`,
    });
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `${label} must use https:// (or http:// on loopback / with --allow-insecure-http).`,
    });
  }

  if (parsed.username || parsed.password) {
    throw new DriveError({
      code: "credentials_in_uri_forbidden",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `${label} must not embed credentials in the URL. Store credentials in environment variables or ~/.config/hivra/drives/<driveId>/remote-auth.json (0600).`,
    });
  }

  const host = parsed.hostname;
  if (isBlockedSsrfHost(host)) {
    throw new DriveError({
      code: "ssrf_endpoint_blocked",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `${label} host "${host}" is blocked by SSRF/metadata protection.`,
    });
  }

  if (parsed.protocol === "http:" && !isLoopbackHostname(host) && !allowInsecureHttp) {
    throw new DriveError({
      code: "insecure_remote_transport",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `${label} "${parsed.origin}" must use https:// for non-loopback hosts (pass --allow-insecure-http explicitly only for trusted LAN/Tailscale endpoints).`,
    });
  }

  return parsed;
}

/**
 * Resolve DNS for a remote HTTP(S)/S3/WebDAV URL and verify every resolved IP
 * against `isBlockedSsrfHost()` before issuing an outbound request.
 * Also blocks DNS rebinding of non-loopback hostnames to loopback addresses.
 */
export async function assertSafeRemoteEndpointResolved(
  rawUrl,
  {
    allowInsecureHttp = false,
    label = "Remote endpoint",
    lookupImpl = dns.promises.lookup,
  } = {},
) {
  const parsed = assertSafeRemoteEndpoint(rawUrl, { allowInsecureHttp, label });
  const host = canonicalizeHostForSsrf(parsed.hostname);
  const literalFamily = net.isIP(host);
  if (literalFamily !== 0) {
    return { parsed, addresses: [{ address: host, family: literalFamily }] };
  }
  if (isLoopbackHostname(host)) {
    return { parsed, addresses: [{ address: "127.0.0.1", family: 4 }] };
  }

  let resolved;
  try {
    resolved = await lookupImpl(host, { all: true, verbatim: true });
  } catch (err) {
    throw new DriveError({
      code: "remote_unreachable",
      status: 503,
      exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
      message: `DNS resolution failed for ${label} host "${host}": ${err instanceof Error ? err.message : String(err)}`,
      retryable: true,
    });
  }

  const list = Array.isArray(resolved) ? resolved : resolved && resolved.address ? [resolved] : [];
  if (list.length === 0) {
    throw new DriveError({
      code: "remote_unreachable",
      status: 503,
      exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
      message: `DNS resolution returned no addresses for ${label} host "${host}".`,
      retryable: true,
    });
  }

  for (const rec of list) {
    const addr = String(rec?.address || "").trim();
    if (!addr || isBlockedSsrfHost(addr) || isLoopbackIpAddress(addr)) {
      throw new DriveError({
        code: "ssrf_endpoint_blocked",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `${label} host "${host}" resolved to blocked address "${addr || "empty"}".`,
      });
    }
  }

  return { parsed, addresses: list };
}

/**
 * Zero-dependency HTTP(S) fetch pinned directly to a pre-validated DNS resolution result.
 * Eliminates DNS-rebinding TOCTOU by injecting a fixed `lookup` callback on the underlying
 * `node:http` / `node:https` request while preserving `Host`, TLS SNI `servername`,
 * fail-closed redirect rejection, and bounded timeout abort handling.
 */
export function pinnedNodeFetch(rawUrl, init = {}, { addresses = null } = {}) {
  const parsed = rawUrl instanceof URL ? rawUrl : new URL(String(rawUrl));
  const isHttps = parsed.protocol === "https:";
  const mod = isHttps ? https : http;
  const pinned = Array.isArray(addresses) && addresses.length > 0 ? addresses[0] : null;
  const method = String(init.method || "GET").toUpperCase();
  const signal = init.signal || null;

  const headers = {};
  if (init.headers) {
    if (typeof init.headers.forEach === "function") {
      init.headers.forEach((v, k) => {
        headers[k] = v;
      });
    } else {
      for (const [k, v] of Object.entries(init.headers)) {
        if (v !== undefined && v !== null) headers[k] = String(v);
      }
    }
  }

  let bodyBuf = null;
  if (init.body !== undefined && init.body !== null) {
    if (Buffer.isBuffer(init.body)) {
      bodyBuf = init.body;
    } else if (init.body instanceof Uint8Array) {
      bodyBuf = Buffer.from(init.body.buffer, init.body.byteOffset, init.body.byteLength);
    } else {
      bodyBuf = Buffer.from(String(init.body), "utf8");
    }
    const hasContentLen = Object.keys(headers).some((k) => k.toLowerCase() === "content-length");
    if (!hasContentLen) {
      headers["Content-Length"] = String(bodyBuf.length);
    }
  }

  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const abortErr = new Error("The operation was aborted.");
      abortErr.name = "AbortError";
      reject(abortErr);
      return;
    }

    const reqOpts = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || (isHttps ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method,
      headers,
      ...(isHttps ? { servername: parsed.hostname } : {}),
      ...(pinned
        ? {
            lookup: (_hostname, lookupOpts, cb) => {
              const callback = typeof lookupOpts === "function" ? lookupOpts : cb;
              const fam = pinned.family || (net.isIPv6(pinned.address) ? 6 : 4);
              if (lookupOpts && typeof lookupOpts === "object" && lookupOpts.all) {
                callback(null, [{ address: pinned.address, family: fam }]);
              } else {
                callback(null, pinned.address, fam);
              }
            },
          }
        : {}),
    };

    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      if (signal) signal.removeEventListener("abort", onAbort);
      if (err) reject(err);
      else resolve(val);
    };

    const req = mod.request(reqOpts, (res) => {
      const status = res.statusCode || 500;
      if (init.redirect === "error" && status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        finish(new TypeError("Redirect blocked (redirect: error)."));
        return;
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const respHeaders = new Headers();
        for (const [k, v] of Object.entries(res.headers || {})) {
          if (v === undefined) continue;
          if (Array.isArray(v)) {
            for (const item of v) respHeaders.append(k, item);
          } else {
            respHeaders.set(k, String(v));
          }
        }
        const rawBody = Buffer.concat(chunks);
        const bodyForResponse = status === 204 || status === 304 || method === "HEAD" ? null : rawBody;
        finish(null, new Response(bodyForResponse, { status, headers: respHeaders }));
      });
      res.on("error", (err) => finish(err));
    });

    const onAbort = () => {
      const abortErr = new Error("The operation was aborted.");
      abortErr.name = "AbortError";
      req.destroy(abortErr);
      finish(abortErr);
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    req.on("error", (err) => finish(err));
    if (bodyBuf && bodyBuf.length > 0) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function normalizeRemotePrefix(rawPrefix) {
  const cleaned = stripLeadingTrailingSlashes(String(rawPrefix || "").replaceAll("\\", "/"));
  if (!cleaned) return "";
  if (CONTROL_CHAR_RE.test(cleaned)) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Remote prefix contains control characters.",
    });
  }
  const segs = cleaned.split("/").filter(Boolean);
  for (const seg of segs) {
    if (seg === "." || seg === "..") {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "Remote prefix must not contain '.' or '..' path traversal segments.",
      });
    }
  }
  return segs.join("/");
}

function validateS3BucketName(bucket) {
  const b = String(bucket || "").trim();
  if (!S3_BUCKET_RE.test(b) || b.includes("..")) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid bucket name "${b}". Bucket names must be 3-63 lowercase letters, digits, dots, or hyphens.`,
    });
  }
  return b;
}

export function validateRcloneRemoteName(name) {
  const cleaned = String(name || "").trim();
  if (!cleaned || cleaned.startsWith("-") || !RCLONE_REMOTE_NAME_RE.test(cleaned)) {
    throw new DriveError({
      code: "invalid_rclone_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid rclone remote name "${cleaned}". Must match ^[A-Za-z0-9._-]+$ and not start with '-'.`,
    });
  }
  return cleaned;
}

/**
 * Parses and validates any Hivra Drive remote URI into a canonical descriptor.
 */
export function parseRemoteUri(rawUri, { allowInsecureHttp = false } = {}) {
  const cleaned = String(rawUri || "").trim();
  if (!cleaned || CONTROL_CHAR_RE.test(cleaned)) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Remote URI cannot be empty or contain control characters.",
    });
  }

  if (cleaned === "local") {
    return {
      raw: "local",
      canonical: "local",
      kind: "local",
      provider: "local",
      priority: 5,
      isThirdPartyCloud: false,
      e2eeRecommended: false,
      concurrencyMode: "local",
    };
  }

  if (cleaned === "hivra-cloud") {
    return {
      raw: "hivra-cloud",
      canonical: "hivra-cloud",
      kind: "hivra-cloud",
      provider: "hivra-cloud",
      priority: 1,
      isThirdPartyCloud: false,
      e2eeRecommended: false,
      concurrencyMode: "cas",
    };
  }

  const schemeMatch = cleaned.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (!schemeMatch) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Unsupported remote "${scrubDriveErrorText(cleaned)}". Use hivra-cloud, local, s3://, r2://, gcs://, b2://, minio://, tigris://, spaces://, https://, sftp://, file://, webdavs://, webdav://, or rclone://.`,
    });
  }

  const scheme = schemeMatch[1].toLowerCase();

  // #2: S3-compatible schemes (s3, r2, gcs, b2, minio, tigris, spaces)
  if (S3_SCHEME_SET.has(scheme)) {
    const rest = cleaned.slice(schemeMatch[0].length);
    if (rest.includes("@")) {
      throw new DriveError({
        code: "credentials_in_uri_forbidden",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: "S3 remote URI must not embed credentials. Set AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY or store credentials in remote-auth.json (0600).",
      });
    }
    if (rest.includes("?") || rest.includes("#")) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "S3 remote URI must be <scheme>://<bucket>[/<prefix>] without query or fragment parameters.",
      });
    }
    const slashIdx = rest.indexOf("/");
    const bucket = validateS3BucketName(slashIdx === -1 ? rest : rest.slice(0, slashIdx));
    const prefix = slashIdx === -1 ? "" : normalizeRemotePrefix(rest.slice(slashIdx + 1));
    const canonical = prefix ? `${scheme}://${bucket}/${prefix}` : `${scheme}://${bucket}`;
    return {
      raw: cleaned,
      canonical,
      kind: "s3",
      provider: scheme,
      priority: 2,
      bucket,
      prefix,
      isThirdPartyCloud: true,
      e2eeRecommended: true,
      concurrencyMode: "cas",
    };
  }

  // #3a: HTTP(S) hivra-drive serve
  if (scheme === "http" || scheme === "https") {
    const parsed = assertSafeRemoteEndpoint(cleaned, {
      allowInsecureHttp,
      label: "HTTP drive remote",
    });
    if (parsed.search || parsed.hash) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "HTTP drive remote URI must not contain query parameters or fragments.",
      });
    }
    const canonical = stripTrailingSlashes(parsed.href);
    return {
      raw: cleaned,
      canonical,
      kind: "http",
      provider: "hivra-drive-serve",
      priority: 3,
      url: canonical,
      allowInsecureHttp: Boolean(allowInsecureHttp),
      isThirdPartyCloud: false,
      e2eeRecommended: false,
      concurrencyMode: "cas",
    };
  }

  // #3b: file:// mounted NAS / SMB / NFS / local volume
  if (scheme === "file") {
    let parsed;
    try {
      parsed = new URL(cleaned);
    } catch {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid file:// remote URI "${scrubDriveErrorText(cleaned)}".`,
      });
    }
    if (parsed.hostname && parsed.hostname.toLowerCase() !== "localhost") {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `file:// remote URI must reference a local mounted path (got host "${parsed.hostname}").`,
      });
    }
    let decodedPath;
    try {
      decodedPath = decodeURIComponent(parsed.pathname || "");
    } catch {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "file:// remote URI contains malformed percent-encoding.",
      });
    }
    if (!decodedPath || !decodedPath.startsWith("/") || CONTROL_CHAR_RE.test(decodedPath)) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "file:// remote URI must specify an absolute path (e.g. file:///Volumes/NAS/hivra-drive).",
      });
    }
    const resolvedRoot = path.resolve(decodedPath);
    return {
      raw: cleaned,
      canonical: `file://${resolvedRoot}`,
      kind: "file",
      provider: "file-nas",
      priority: 3,
      rootPath: resolvedRoot,
      isThirdPartyCloud: false,
      e2eeRecommended: false,
      concurrencyMode: "cas",
    };
  }

  // #3c: sftp:// SSH/SFTP box (zero server install)
  if (scheme === "sftp") {
    const rest = cleaned.slice(schemeMatch[0].length);
    if (rest.includes("?") || rest.includes("#")) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "sftp:// remote URI must be sftp://[user@]host[:port]/path without query or fragment parameters.",
      });
    }
    const firstSlash = rest.indexOf("/");
    if (firstSlash === -1) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "sftp:// remote URI must include a remote path (e.g. sftp://user@my-box/srv/hivra-drive).",
      });
    }
    const authority = rest.slice(0, firstSlash);
    const rawRemotePath = rest.slice(firstSlash);

    let user = null;
    let hostPort = authority;
    const atIdx = authority.lastIndexOf("@");
    if (atIdx !== -1) {
      const userPart = authority.slice(0, atIdx);
      if (userPart.includes(":")) {
        throw new DriveError({
          code: "credentials_in_uri_forbidden",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: "sftp:// remote URI must not embed a password. Use SSH keys via ssh-agent or identityFile in remote-auth.json (0600).",
        });
      }
      if (!SFTP_USER_RE.test(userPart) || userPart.startsWith("-")) {
        throw new DriveError({
          code: "invalid_remote",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Invalid SFTP username "${userPart}".`,
        });
      }
      user = userPart;
      hostPort = authority.slice(atIdx + 1);
    }

    let host = hostPort;
    let port = 22;
    if (hostPort.startsWith("[")) {
      const closeBracket = hostPort.indexOf("]");
      if (closeBracket === -1) {
        throw new DriveError({
          code: "invalid_remote",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "Invalid IPv6 host in sftp:// URI.",
        });
      }
      host = hostPort.slice(1, closeBracket);
      if (!net.isIPv6(host)) {
        throw new DriveError({
          code: "invalid_remote",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Invalid IPv6 host "${host}" in sftp:// URI.`,
        });
      }
      const afterBracket = hostPort.slice(closeBracket + 1);
      if (afterBracket) {
        if (!afterBracket.startsWith(":")) {
          throw new DriveError({
            code: "invalid_remote",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: "Invalid port syntax in sftp:// URI.",
          });
        }
        port = Number(afterBracket.slice(1));
      }
    } else {
      const colonIdx = hostPort.lastIndexOf(":");
      if (colonIdx !== -1) {
        host = hostPort.slice(0, colonIdx);
        port = Number(hostPort.slice(colonIdx + 1));
      }
      if (!SFTP_HOST_RE.test(host) || host.startsWith("-")) {
        throw new DriveError({
          code: "invalid_remote",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Invalid SFTP host "${host}".`,
        });
      }
    }

    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid SFTP port "${port}". Must be between 1 and 65535.`,
      });
    }
    if (isBlockedSsrfHost(host)) {
      throw new DriveError({
        code: "ssrf_endpoint_blocked",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `SFTP host "${host}" is blocked by SSRF/metadata protection.`,
      });
    }

    const normPath = `/${normalizeRemotePrefix(rawRemotePath)}`;
    if (normPath === "/" || /[\s"'`$;&|<>\\*?[\]]/.test(normPath)) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid SFTP remote path "${rawRemotePath}". Use a clean POSIX directory path without whitespace, wildcards, or shell metacharacters.`,
      });
    }
    const hostDisplay = host.includes(":") ? `[${host}]` : host;
    const portPart = port === 22 ? "" : `:${port}`;
    const userPart = user ? `${user}@` : "";
    return {
      raw: cleaned,
      canonical: `sftp://${userPart}${hostDisplay}${portPart}${normPath}`,
      kind: "sftp",
      provider: "sftp",
      priority: 3,
      user,
      host,
      port,
      remotePath: normPath,
      isThirdPartyCloud: false,
      e2eeRecommended: false,
      concurrencyMode: "cas",
    };
  }

  // #4a: webdav:// and webdavs://
  if (scheme === "webdav" || scheme === "webdavs") {
    const rest = cleaned.slice(schemeMatch[0].length);
    const httpScheme = scheme === "webdavs" ? "https" : allowInsecureHttp ? "http" : "https";
    let candidateHttpUrl = `${httpScheme}://${rest}`;
    // If webdav:// targets loopback, allow http:// automatically; if non-loopback and !allowInsecureHttp,
    // fail closed explicitly rather than silently switching protocols when the user typed webdav://!
    if (scheme === "webdav") {
      let probe;
      try {
        probe = new URL(`http://${rest}`);
      } catch {
        throw new DriveError({
          code: "invalid_remote",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Invalid WebDAV URI "${scrubDriveErrorText(cleaned)}".`,
        });
      }
      if (probe.username || probe.password) {
        throw new DriveError({
          code: "credentials_in_uri_forbidden",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: "WebDAV URI must not embed credentials. Set HIVRA_DRIVE_WEBDAV_USER / HIVRA_DRIVE_WEBDAV_PASSWORD or store credentials in remote-auth.json (0600).",
        });
      }
      candidateHttpUrl = isLoopbackHostname(probe.hostname) || allowInsecureHttp
        ? `http://${rest}`
        : `http://${rest}`;
    }
    const parsed = assertSafeRemoteEndpoint(candidateHttpUrl, {
      allowInsecureHttp: scheme === "webdavs" ? false : allowInsecureHttp,
      label: "WebDAV remote",
    });
    if (parsed.search || parsed.hash) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "WebDAV remote URI must not contain query parameters or fragments.",
      });
    }
    const baseHttpUrl = stripTrailingSlashes(parsed.href);
    const canonical = `${scheme}://${baseHttpUrl.replace(/^https?:\/\//i, "")}`;
    return {
      raw: cleaned,
      canonical,
      kind: "webdav",
      provider: "webdav",
      priority: 4,
      url: baseHttpUrl,
      allowInsecureHttp: Boolean(allowInsecureHttp),
      isThirdPartyCloud: true,
      e2eeRecommended: true,
      concurrencyMode: "cas",
    };
  }

  // #4b: rclone://<remote>:<path> (or rclone://<remote>/<path>)
  if (scheme === "rclone") {
    const rest = cleaned.slice(schemeMatch[0].length);
    if (!rest || rest.includes("?") || rest.includes("#")) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "rclone URI must be rclone://<remote>:<path> (e.g. rclone://gdrive:hivra-drive).",
      });
    }
    let remoteName = "";
    let rawPath = "";
    const colonIdx = rest.indexOf(":");
    if (colonIdx !== -1) {
      remoteName = rest.slice(0, colonIdx);
      rawPath = rest.slice(colonIdx + 1);
    } else {
      const slashIdx = rest.indexOf("/");
      if (slashIdx === -1) {
        remoteName = rest;
        rawPath = "";
      } else {
        remoteName = rest.slice(0, slashIdx);
        rawPath = rest.slice(slashIdx + 1);
      }
    }
    const validName = validateRcloneRemoteName(remoteName);
    if (rawPath.includes(":")) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "rclone remote path must not contain ':'.",
      });
    }
    const normPath = normalizeRemotePrefix(rawPath);
    if (normPath.startsWith("-")) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "rclone remote path must not start with '-'.",
      });
    }
    return {
      raw: cleaned,
      canonical: `rclone://${validName}:${normPath}`,
      kind: "rclone",
      provider: "rclone",
      priority: 4,
      remoteName: validName,
      remotePath: normPath,
      isThirdPartyCloud: true,
      e2eeRecommended: true,
      concurrencyMode: "dag-union",
    };
  }

  throw new DriveError({
    code: "invalid_remote",
    status: 400,
    exitCode: DRIVE_EXIT_CODES.VALIDATION,
    message: `Unsupported remote scheme "${scheme}://".`,
  });
}

// ---------------------------------------------------------------------------
// External 0o600 Remote Credential Store (~/.config/hivra/drives/<driveId>/remote-auth.json)
// ---------------------------------------------------------------------------

export function driveRemoteAuthFilePath(configRoot, driveId) {
  return path.join(driveStateDir(configRoot, driveId), REMOTE_AUTH_FILENAME);
}

function assertNotSymlinkIfExists(filePath) {
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.nlink !== 1) {
      throw new DriveError({
        code: "unsafe_file_type",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refused accessing remote-auth.json at symlink, hardlink, or non-regular path.`,
      });
    }
    return st;
  } catch (err) {
    if (err instanceof DriveError) throw err;
    if (err?.code === "ENOENT") return null;
    throw err;
  }
}

export function loadRemoteAuth(configRoot, driveId) {
  const file = driveRemoteAuthFilePath(configRoot, driveId);
  const st = assertNotSymlinkIfExists(file);
  if (!st) return Object.create(null);
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() || fst.nlink !== 1 || fst.size > 64 * 1024) {
      throw new DriveError({
        code: "unsafe_file_type",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: "remote-auth.json failed regular-file, hardlink, or size check.",
      });
    }
    if (process.platform !== "win32" && (fst.mode & 0o077) !== 0) {
      throw new DriveError({
        code: "remote_auth_insecure_perms",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message:
          "Refused loading remote-auth.json because group/world permissions are set. Run `chmod 600` on the file or remove it with `hivra drive remote clear-auth`.",
      });
    }
    const parsed = JSON.parse(fs.readFileSync(fd, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? toNullProtoMap(parsed)
      : Object.create(null);
  } catch (err) {
    if (err instanceof DriveError) throw err;
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Failed to parse external remote-auth.json. Repair or re-save credentials.",
    });
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }
}

export const ALLOWED_REMOTE_AUTH_KEYS = Object.freeze(
  new Set([
    "accessKeyId",
    "secretAccessKey",
    "sessionToken",
    "endpoint",
    "region",
    "pathStyle",
    "r2AccountId",
    "bearerToken",
    "username",
    "password",
    "authToken",
    "cloudToken",
    "cloudHubUrl",
    "cloudDriveId",
    "identityFile",
    "knownHostsFile",
    "strictHostKeyChecking",
    "allowInsecureHttp",
  ]),
);

export function sanitizeUserCredentialsInput(rawCreds) {
  if (rawCreds === null || rawCreds === undefined) return null;
  if (typeof rawCreds !== "object" || Array.isArray(rawCreds)) {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Credentials payload must be a JSON object.",
    });
  }
  const clean = Object.create(null);
  for (const [k, v] of Object.entries(rawCreds)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (k === "allowInsecureHttp") {
      throw new DriveError({
        code: "invalid_remote_auth",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message:
          "allowInsecureHttp cannot be set via credentials JSON; pass --allow-insecure-http explicitly on the CLI.",
      });
    }
    if (!ALLOWED_REMOTE_AUTH_KEYS.has(k)) {
      throw new DriveError({
        code: "invalid_remote_auth",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Unsupported remote-auth key "${k}". Binary and config paths must be configured via environment variables, never remote-auth.json.`,
      });
    }
    clean[k] = v;
  }
  return clean;
}

export function saveRemoteAuth(configRoot, driveId, patch = {}, { replace = false } = {}) {
  const file = driveRemoteAuthFilePath(configRoot, driveId);
  assertNotSymlinkIfExists(file);
  const existing = replace ? Object.create(null) : loadRemoteAuth(configRoot, driveId);
  const next = Object.create(null);
  for (const [k, v] of Object.entries(existing)) {
    if (ALLOWED_REMOTE_AUTH_KEYS.has(k)) next[k] = v;
  }
  for (const [k, v] of Object.entries(patch || {})) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (!ALLOWED_REMOTE_AUTH_KEYS.has(k)) {
      throw new DriveError({
        code: "invalid_remote_auth",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Unsupported remote-auth key "${k}". Binary and config paths must be configured via environment variables, never remote-auth.json.`,
      });
    }
    if (v === undefined) continue;
    if (v === null || v === "") {
      delete next[k];
    } else if (k === "region") {
      next[k] = validateS3Region(v);
    } else {
      next[k] = v;
    }
  }
  next.updatedAt = new Date().toISOString();
  writeStateFileAtomic(file, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 });
  return file;
}

export function deleteRemoteAuth(configRoot, driveId) {
  const file = driveRemoteAuthFilePath(configRoot, driveId);
  const st = assertNotSymlinkIfExists(file);
  if (!st) return false;
  fs.unlinkSync(file);
  return true;
}

// Fail-closed display allowlist: every key NOT listed here is redacted as "[configured]".
const NON_SECRET_DISPLAY_AUTH_KEYS = new Set([
  "endpoint",
  "region",
  "pathStyle",
  "allowInsecureHttp",
  "cloudHubUrl",
  "cloudDriveId",
  "strictHostKeyChecking",
  "updatedAt",
]);

export function redactRemoteAuthForDisplay(authObj) {
  const out = {};
  for (const [k, v] of Object.entries(authObj || {})) {
    if (v === undefined || v === null || v === "") continue;
    if (NON_SECRET_DISPLAY_AUTH_KEYS.has(k)) {
      out[k] = v;
    } else {
      out[k] = "[configured]";
    }
  }
  return out;
}

const SAFE_AUTH_FLAG_NAMES = new Set([
  "auth-token-env",
  "auth-token-fd",
  "auth-fd",
  "clear-auth",
  "credentials-stdin",
]);
const SECRET_FLAG_NAME_RE =
  /(?:^|-)(?:secret|password|passwd|passphrase|access-key|secret-key|auth-token|bearer-token|api-key|session-token|token)(?:$|-)/i;

export function assertNoSecretCliFlags(flags) {
  if (!flags || typeof flags !== "object") return;
  const badSet = new Set(FORBIDDEN_SECRET_CLI_FLAGS.map((f) => f.toLowerCase()));
  for (const rawKey of Object.keys(flags)) {
    const normalized = String(rawKey)
      .replace(/([a-z0-9])([A-Z])/g, "$1-$2")
      .replaceAll("_", "-")
      .toLowerCase();
    if (SAFE_AUTH_FLAG_NAMES.has(normalized)) continue;
    if (badSet.has(normalized) || SECRET_FLAG_NAME_RE.test(normalized)) {
      throw new DriveError({
        code: "secret_cli_flag_forbidden",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Passing "--${rawKey}" in CLI arguments is forbidden (exposed via process list). Pass credentials via environment variables, "--auth-fd <fd>", or "--credentials-stdin" (stored in 0600 ~/.config/hivra/drives/<driveId>/remote-auth.json).`,
      });
    }
  }
}

export function buildE2eeThirdPartyNotice(parsedRemote, currentEncryption) {
  if (!parsedRemote?.isThirdPartyCloud || currentEncryption === "e2ee") {
    return null;
  }
  return {
    recommended: true,
    provider: parsedRemote.provider,
    message:
      `Recommendation: "${parsedRemote.provider}" is a third-party cloud backend. Enable client-side E2EE (--e2ee) so files are AES-256-GCM encrypted before leaving your device.`,
  };
}

const PROVIDER_PRESET_MAP = Object.freeze({
  "hivra-cloud": "hivra-cloud",
  local: "local",
  s3: "aws-s3",
  r2: "cloudflare-r2",
  gcs: "google-cloud-storage",
  b2: "backblaze-b2",
  minio: "minio",
  tigris: "tigris",
  spaces: "digitalocean-spaces",
  "hivra-drive-serve": "hivra-drive-serve",
  sftp: "sftp",
  "file-nas": "file-nas",
  webdav: "webdav",
  rclone: "rclone",
});

function resolveRemoteCategory(kind) {
  switch (kind) {
    case "hivra-cloud":
      return "hivra_cloud";
    case "s3":
      return "s3_compatible";
    case "http":
    case "sftp":
    case "file":
      return "own_box_nas";
    case "webdav":
    case "rclone":
      return "cloud_drive";
    default:
      return "local_only";
  }
}

function resolveCanonicalConcurrencyMode(kind) {
  switch (kind) {
    case "hivra-cloud":
    case "http":
      return "managed_cas";
    case "s3":
    case "webdav":
      return "cas_etag";
    case "sftp":
    case "file":
      return "lockfile_rename";
    case "rclone":
      return "dag_union_merge";
    default:
      return "local_only";
  }
}

function readSavedHivraLoginOrigin({ homeDir = os.homedir(), env = process.env } = {}) {
  const cliDir =
    typeof env?.HIVRA_CLI_DIR === "string" && env.HIVRA_CLI_DIR.trim()
      ? path.resolve(env.HIVRA_CLI_DIR.trim())
      : path.join(homeDir, ".hivra");
  const cfgFile = path.join(cliDir, "cli.json");
  try {
    const st = fs.lstatSync(cfgFile);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    const parsed = JSON.parse(fs.readFileSync(cfgFile, "utf8"));
    if (parsed && typeof parsed.token === "string" && parsed.token.trim()) {
      const url = typeof parsed.url === "string" && parsed.url.trim() ? parsed.url.trim() : "https://hivra.cloud";
      return new URL(url).origin;
    }
  } catch {}
  return null;
}

export function detectRemoteAuthSource(parsed, { remoteAuth = {}, env = process.env, homeDir = os.homedir() } = {}) {
  const kind = parsed?.kind || "local";
  if (kind === "local" || kind === "file") {
    return { authConfigured: false, authSource: "none" };
  }
  if (kind === "hivra-cloud") {
    if (env?.HIVRA_DRIVE_CLOUD_TOKEN || env?.HIVRA_TOKEN) return { authConfigured: true, authSource: "env" };
    if (remoteAuth?.cloudToken) return { authConfigured: true, authSource: "remote_auth_file" };
    const cliOrigin = readSavedHivraLoginOrigin({ homeDir, env });
    if (cliOrigin) {
      const rawHub = env?.HIVRA_DRIVE_CLOUD_URL || remoteAuth?.cloudHubUrl || null;
      if (!rawHub) return { authConfigured: true, authSource: "hivra_login" };
      try {
        if (new URL(rawHub).origin === cliOrigin) {
          return { authConfigured: true, authSource: "hivra_login" };
        }
      } catch {}
    }
    return { authConfigured: false, authSource: "none" };
  }
  if (kind === "s3") {
    const envOk = Boolean(
      (env?.HIVRA_DRIVE_S3_ACCESS_KEY_ID || env?.AWS_ACCESS_KEY_ID) &&
        (env?.HIVRA_DRIVE_S3_SECRET_ACCESS_KEY || env?.AWS_SECRET_ACCESS_KEY),
    );
    if (envOk) return { authConfigured: true, authSource: "env" };
    if (remoteAuth?.accessKeyId && remoteAuth?.secretAccessKey) {
      return { authConfigured: true, authSource: "remote_auth_file" };
    }
    return { authConfigured: false, authSource: "none" };
  }
  if (kind === "webdav") {
    if (
      env?.HIVRA_DRIVE_WEBDAV_TOKEN ||
      ((env?.HIVRA_DRIVE_WEBDAV_USERNAME || env?.HIVRA_DRIVE_WEBDAV_USER) && env?.HIVRA_DRIVE_WEBDAV_PASSWORD)
    ) {
      return { authConfigured: true, authSource: "env" };
    }
    if (remoteAuth?.bearerToken || (remoteAuth?.username && remoteAuth?.password)) {
      return { authConfigured: true, authSource: "remote_auth_file" };
    }
    return { authConfigured: false, authSource: "none" };
  }
  if (kind === "http") {
    if (env?.HIVRA_DRIVE_AUTH_TOKEN || env?.HIVRA_DRIVE_SYNC_TOKEN) {
      return { authConfigured: true, authSource: "env" };
    }
    if (remoteAuth?.authToken) return { authConfigured: true, authSource: "remote_auth_file" };
    return { authConfigured: false, authSource: "none" };
  }
  if (kind === "sftp") {
    if (
      env?.HIVRA_DRIVE_SFTP_IDENTITY_FILE ||
      env?.HIVRA_DRIVE_SFTP_KEY_FILE ||
      remoteAuth?.identityFile ||
      env?.SSH_AUTH_SOCK
    ) {
      return { authConfigured: true, authSource: "ssh_agent_or_key" };
    }
    return { authConfigured: false, authSource: "ssh_agent_or_key" };
  }
  if (kind === "rclone") {
    return { authConfigured: true, authSource: "rclone_config" };
  }
  return { authConfigured: false, authSource: "none" };
}

/**
 * Shared secret-free remote summary contract across connect, remote set,
 * remote show, status, doctor, and MCP hivra_drive_status.
 */
export function buildSanitizedRemoteInfo({
  remote = "local",
  slug = "",
  encryption = "standard",
  remoteAuth = {},
  authFile = null,
  suppressE2eeWarning = false,
  env = process.env,
  homeDir = os.homedir(),
} = {}) {
  const allowInsecureHttp = Boolean(remoteAuth?.allowInsecureHttp);
  let parsed;
  try {
    parsed = parseRemoteUri(remote || "local", { allowInsecureHttp });
  } catch {
    parsed = {
      canonical: scrubDriveErrorText(remote || "local"),
      kind: "local",
      provider: "local",
      isThirdPartyCloud: false,
      e2eeRecommended: false,
    };
  }
  const driver = parsed.kind;
  const providerPreset = PROVIDER_PRESET_MAP[parsed.provider] || parsed.provider;
  const remoteCategory = resolveRemoteCategory(driver);
  const concurrencyMode = resolveCanonicalConcurrencyMode(driver);
  const enc = encryption === "e2ee" ? "e2ee" : "standard";
  const e2eeRecommended = Boolean(parsed.isThirdPartyCloud && enc !== "e2ee");
  const notice = !suppressE2eeWarning && e2eeRecommended ? buildE2eeThirdPartyNotice(parsed, enc) : null;
  const e2eeWarning = notice ? notice.message : null;
  const warnings = e2eeWarning
    ? [
        {
          code: "e2ee_recommended",
          message: e2eeWarning,
          nextCommand: slug
            ? `hivra drive remote set ${parsed.canonical} --drive ${slug} --e2ee`
            : `hivra drive remote set ${parsed.canonical} --e2ee`,
        },
      ]
    : [];
  const { authConfigured, authSource } = detectRemoteAuthSource(parsed, { remoteAuth, env, homeDir });

  return {
    remote: parsed.canonical,
    driver,
    remoteDriver: driver,
    provider: parsed.provider,
    providerPreset,
    remoteCategory,
    concurrencyMode,
    encryption: enc,
    e2eeRecommended,
    e2eeWarning,
    warnings,
    authConfigured,
    hasCredentials: authConfigured,
    authSource,
    authFile: authFile || null,
    allowInsecureHttp,
  };
}
