/**
 * #4b Opt-In `rclone://` Bridge Driver (Box, Google Drive, Dropbox, OneDrive,
 * SharePoint, Azure Blob, Proton Drive, and 70+ providers).
 *
 * Security & Concurrency Invariants:
 * - Strictly invokes `rclone` via `execFile` (NEVER shell interpolation).
 * - Always terminates flags with `--` before `<remote>:<path>` operands.
 * - Strictly validates remote name against `^[A-Za-z0-9._-]+$` (never starts with `-`).
 * - Never passes credentials in argv (uses rclone config or external 0o600 remote-auth.json).
 * - Uses immutable content-addressed `blobs/<sha256>` + immutable per-writer revision objects
 *   `events/<15-digit-ts>-<writerId>-<revId>.json` + deterministic DAG union merge on pull
 *   so ZERO bytes are ever lost even on consumer clouds lacking conditional PUT / locks!
 */

import { execFile as nodeExecFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { E2EE_AUTH_TAG_BYTES, E2EE_IV_BYTES, E2EE_MAGIC, E2EE_SALT_BYTES, E2EE_VERSION } from "../e2ee.mjs";
import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { normalizeDriveRelPath } from "../path-safety.mjs";
import { isSecretRelPath } from "../secret-guard.mjs";
import { assertNoSecretsInBuffer } from "../secret-scanner.mjs";
import { isForbiddenProtoKey, makeId, sha256Hex } from "../store.mjs";
import {
  MAX_REMOTE_BLOB_BYTES,
  MAX_REMOTE_JSON_BYTES,
  stripLeadingTrailingSlashes,
  timingSafeSha256Equal,
  validateRcloneRemoteName,
} from "./remote-driver.mjs";

const EVENT_FILENAME_RE = /^(\d{15})-([A-Za-z0-9_-]{2,64})-([A-Za-z0-9_-]{8,128})\.json$/;
const SAFE_SUBPATH_RE = /^[A-Za-z0-9._/-]+$/;
const MIN_E2EE_ENVELOPE_BYTES = 4 + 1 + E2EE_SALT_BYTES + E2EE_IV_BYTES + E2EE_AUTH_TAG_BYTES;

function isValidE2eeEnvelopeHeader(buf) {
  return (
    Buffer.isBuffer(buf) &&
    buf.length >= MIN_E2EE_ENVELOPE_BYTES &&
    buf.subarray(0, 4).equals(E2EE_MAGIC) &&
    buf.readUInt8(4) === E2EE_VERSION
  );
}

function sanitizeWriterId(raw) {
  const cleaned = String(raw || "")
    .replace(/[^A-Za-z0-9_-]+/g, "")
    .slice(0, 32);
  return cleaned || `w_${crypto.randomBytes(4).toString("hex")}`;
}

function execFileAsync(execImpl, bin, args, { timeout = 60_000, env = process.env } = {}) {
  return new Promise((resolve, reject) => {
    execImpl(
      bin,
      args,
      {
        encoding: "utf8",
        timeout,
        maxBuffer: 32 * 1024 * 1024,
        env,
      },
      (err, stdout, stderr) => {
        if (err) {
          err.stdout = stdout;
          err.stderr = stderr;
          reject(err);
          return;
        }
        resolve({ stdout: String(stdout || ""), stderr: String(stderr || "") });
      },
    );
  });
}

export function buildRcloneRemoteTarget(remoteName, basePath, subPath = "") {
  const validName = validateRcloneRemoteName(remoteName);
  const parts = [];
  if (basePath) {
    const cleanBase = stripLeadingTrailingSlashes(basePath);
    if (!SAFE_SUBPATH_RE.test(cleanBase) || cleanBase.includes("..") || cleanBase.startsWith("-")) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid rclone base path "${basePath}".`,
      });
    }
    parts.push(cleanBase);
  }
  if (subPath) {
    const cleanSub = stripLeadingTrailingSlashes(subPath);
    if (!SAFE_SUBPATH_RE.test(cleanSub) || cleanSub.includes("..") || cleanSub.startsWith("-")) {
      throw new DriveError({
        code: "invalid_remote_key",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid rclone object subpath "${subPath}".`,
      });
    }
    parts.push(cleanSub);
  }
  return `${validName}:${parts.join("/")}`;
}

export function createRcloneRemoteDriver({
  parsedRemote,
  slug,
  writerId = null,
  execFileImpl = nodeExecFile,
  env = process.env,
} = {}) {
  const validRemoteName = validateRcloneRemoteName(parsedRemote.remoteName);
  const basePath = parsedRemote.remotePath || "";
  // Security P1-3: NEVER read rcloneBin or configPath from remote-auth.json (trusted env only).
  const rcloneBin = String(env?.HIVRA_DRIVE_RCLONE_BIN || "rclone").trim();
  if (!rcloneBin || rcloneBin.startsWith("-") || /[\x00-\x1f\x7f]/.test(rcloneBin)) {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Invalid rclone binary path.",
    });
  }
  const configPath = env?.HIVRA_DRIVE_RCLONE_CONFIG || env?.RCLONE_CONFIG || null;
  if (configPath && (String(configPath).startsWith("-") || /[\x00-\x1f\x7f]/.test(String(configPath)))) {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Invalid rclone config path.",
    });
  }

  const safeWriterId = sanitizeWriterId(writerId || `dev_${crypto.createHash("sha256").update(`${os.hostname()}:${slug}`).digest("hex").slice(0, 10)}`);

  function baseFlags() {
    const flags = ["--non-interactive"];
    if (configPath) {
      flags.push("--config", path.resolve(String(configPath)));
    }
    return flags;
  }

  async function runRclone(subcommand, extraFlags, operands) {
    // Strictly terminate flags with `--` before operands so no remote/path can ever be parsed as a flag!
    const args = [subcommand, ...baseFlags(), ...extraFlags, "--", ...operands];
    try {
      return await execFileAsync(execFileImpl, rcloneBin, args, { env });
    } catch (err) {
      if (err?.code === "ENOENT") {
        throw new DriveError({
          code: "rclone_not_installed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message:
            "rclone binary not found in PATH. Install rclone (https://rclone.org/install/) and run `rclone config`, or switch to Hivra Cloud (`hivra drive remote set hivra-cloud`) or native S3/WebDAV.",
          details: {
            installUrl: "https://rclone.org/install/",
            alternative: "hivra drive remote set hivra-cloud",
          },
          retryable: false,
        });
      }
      throw err;
    }
  }

  async function readRemoteFile(subPath, maxBytes = MAX_REMOTE_BLOB_BYTES) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-rclone-get-"));
    const localFile = path.join(tmpDir, "obj.bin");
    const target = buildRcloneRemoteTarget(validRemoteName, basePath, subPath);
    try {
      try {
        await runRclone("copyto", [], [target, localFile]);
      } catch (err) {
        if (err instanceof DriveError) throw err;
        const msg = `${err?.stderr || ""} ${err?.message || ""}`;
        if (/not found|directory not found|object not found|didn't find/i.test(msg)) {
          return null;
        }
        if (/unauthorized|access denied|forbidden|invalid_grant|token expired/i.test(msg)) {
          throw new DriveError({
            code: "unauthorized",
            status: 401,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `rclone remote "${validRemoteName}" rejected access. Re-authenticate with \`rclone config reconnect ${validRemoteName}:\`.`,
          });
        }
        throw new DriveError({
          code: "remote_unreachable",
          status: 503,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `rclone download of "${subPath}" failed: ${msg.trim()}`,
          retryable: true,
        });
      }
      if (!fs.existsSync(localFile)) return null;
      const st = fs.statSync(localFile);
      if (st.size > maxBytes) {
        throw new DriveError({
          code: "payload_too_large",
          status: 413,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `rclone object "${subPath}" exceeds maximum size of ${maxBytes} bytes.`,
        });
      }
      return fs.readFileSync(localFile);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  async function writeRemoteFile(subPath, buffer) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-rclone-put-"));
    const localFile = path.join(tmpDir, "obj.bin");
    const target = buildRcloneRemoteTarget(validRemoteName, basePath, subPath);
    try {
      fs.writeFileSync(localFile, buffer, { mode: 0o600 });
      try {
        await runRclone("copyto", [], [localFile, target]);
      } catch (err) {
        if (err instanceof DriveError) throw err;
        const msg = `${err?.stderr || ""} ${err?.message || ""}`;
        if (/unauthorized|access denied|forbidden|invalid_grant|token expired/i.test(msg)) {
          throw new DriveError({
            code: "unauthorized",
            status: 401,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `rclone remote "${validRemoteName}" rejected write. Re-authenticate with \`rclone config reconnect ${validRemoteName}:\`.`,
          });
        }
        throw new DriveError({
          code: "remote_upload_failed",
          status: 503,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `rclone upload of "${subPath}" failed: ${msg.trim()}`,
          retryable: true,
        });
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  async function listEventFilenames() {
    const target = buildRcloneRemoteTarget(validRemoteName, basePath, "events");
    try {
      const { stdout } = await runRclone("lsjson", ["--files-only"], [target]);
      const parsed = JSON.parse(stdout || "[]");
      if (!Array.isArray(parsed)) return [];
      const names = [];
      for (const item of parsed) {
        const name = typeof item?.Name === "string" ? item.Name.trim() : "";
        if (EVENT_FILENAME_RE.test(name)) {
          names.push(name);
        }
      }
      // Deterministic lexicographic ordering by (15-digit timestampMs, writerId, revId).
      names.sort();
      return names;
    } catch (err) {
      if (err instanceof DriveError) throw err;
      const msg = `${err?.stderr || ""} ${err?.message || ""}`;
      if (/not found|directory not found|didn't find/i.test(msg)) {
        return [];
      }
      throw new DriveError({
        code: "remote_sync_error",
        status: 503,
        exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
        message: `rclone lsjson failed: ${msg.trim()}`,
        retryable: true,
      });
    }
  }

  async function readDriveMeta() {
    const raw = await readRemoteFile("drive.json", MAX_REMOTE_JSON_BYTES);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw.toString("utf8"));
      if (parsed && typeof parsed === "object" && typeof parsed.driveId === "string" && parsed.driveId.trim()) {
        return parsed;
      }
    } catch {}
    throw new DriveError({
      code: "invalid_remote_manifest",
      status: 500,
      exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
      message: "Remote rclone drive.json metadata is malformed.",
    });
  }

  async function ensureDriveMeta({ encryption = "standard", pinnedDriveId = null } = {}) {
    const existing = await readDriveMeta();
    if (existing) {
      if (pinnedDriveId && existing.driveId !== pinnedDriveId) {
        throw new DriveError({
          code: "e2ee_decrypt_failed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote driveId changed unexpectedly (pinned "${pinnedDriveId}", received "${existing.driveId}").`,
        });
      }
      return existing;
    }
    // Deterministic driveId derived from remote coordinate so simultaneous cold-start peers
    // on a lockless remote converge on the exact same driveId for E2EE AAD pinning.
    const deterministicDriveId = `drv_rc_${sha256Hex(`${validRemoteName}:${basePath}:${slug}`).slice(0, 24)}`;
    const created = {
      schemaVersion: 1,
      driveId: pinnedDriveId || deterministicDriveId,
      slug,
      encryption: encryption === "e2ee" ? "e2ee" : "standard",
      concurrencyMode: "dag-union",
      createdAt: new Date().toISOString(),
    };
    await writeRemoteFile("drive.json", Buffer.from(`${JSON.stringify(created, null, 2)}\n`, "utf8"));
    return created;
  }

  return {
    getCapabilities() {
      return {
        kind: "rclone",
        provider: "rclone",
        supportsAtomicCas: false,
        supportsServerMerge: false,
        requiresE2eeRecommendation: true,
        concurrencyMode: "dag-union",
      };
    },

    async ensureDriveId({ encryption = "standard", pinnedDriveId = null } = {}) {
      const meta = await ensureDriveMeta({ encryption, pinnedDriveId });
      return meta.driveId;
    },

    async pullChanges({ cursor = 0, limit = 500, pinnedDriveId = null, knownRevIds = null } = {}) {
      const meta = await readDriveMeta();
      if (!meta) {
        return {
          driveId: pinnedDriveId || null,
          encryption: "standard",
          changes: [],
          nextCursor: cursor,
          hasMore: false,
        };
      }
      if (pinnedDriveId && meta.driveId !== pinnedDriveId) {
        throw new DriveError({
          code: "e2ee_decrypt_failed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote driveId changed unexpectedly (pinned "${pinnedDriveId}", received "${meta.driveId}").`,
        });
      }

      const knownSet = knownRevIds instanceof Set ? knownRevIds : new Set(Array.isArray(knownRevIds) ? knownRevIds : []);
      const filenames = await listEventFilenames();
      const unseenNames = [];
      for (const fname of filenames) {
        const match = fname.match(EVENT_FILENAME_RE);
        if (!match) continue;
        const revId = match[3];
        if (knownSet.has(revId)) continue;
        unseenNames.push({ fname, revId, ts: Number(match[1]), writerId: match[2] });
      }

      const pageSlice = unseenNames.slice(0, limit);
      const rawEvents = [];
      const processedRevIds = [];

      for (const item of pageSlice) {
        processedRevIds.push(item.revId);
        const raw = await readRemoteFile(`events/${item.fname}`, MAX_REMOTE_JSON_BYTES);
        if (!raw) continue;
        let ev;
        try {
          ev = JSON.parse(raw.toString("utf8"));
        } catch {
          throw new DriveError({
            code: "invalid_remote_change",
            status: 500,
            exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
            message: `Corrupted rclone event object "${item.fname}".`,
          });
        }
        if (!ev || typeof ev !== "object" || ev.rev !== item.revId) {
          throw new DriveError({
            code: "invalid_remote_change",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Mismatched revId inside rclone event object "${item.fname}".`,
          });
        }
        if (ev.driveId && ev.driveId !== meta.driveId) {
          throw new DriveError({
            code: "e2ee_decrypt_failed",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Remote event driveId mismatch in "${item.fname}".`,
          });
        }
        const normPath = normalizeDriveRelPath(ev.path);
        if (isSecretRelPath(normPath)) continue;
        const parents = Array.isArray(ev.parentRevs) ? ev.parentRevs.filter((p) => typeof p === "string" && p) : [];
        if (ev.baseRev && !parents.includes(ev.baseRev)) parents.unshift(ev.baseRev);
        rawEvents.push({
          sortKey: item.fname,
          event: {
            driveId: meta.driveId,
            rev: ev.rev,
            path: normPath,
            baseRev: ev.baseRev || null,
            parentRevs: parents,
            blobSha256: ev.deleted ? null : String(ev.blobSha256 || "").toLowerCase(),
            blobId: ev.deleted ? null : ev.blobId || ev.blobSha256,
            deleted: Boolean(ev.deleted),
            actor: ev.actor || { kind: "agent", agent: "rclone" },
            writerId: ev.writerId || item.writerId,
            timestampMs: ev.timestampMs || item.ts,
            createdAt: ev.createdAt || new Date(item.ts).toISOString(),
            isDagUnionEvent: true,
          },
        });
      }

      // P1-6: Topologically sort unseen DAG events by parentRevs/baseRev (Kahn's algorithm with
      // deterministic filename sortKey tie-breaking) so an ancestor is ALWAYS applied before its
      // descendant even when writer clocks are skewed!
      const byRev = new Map(rawEvents.map((e) => [e.event.rev, e]));
      const inDegree = new Map();
      const children = new Map();
      for (const item of rawEvents) {
        inDegree.set(item.event.rev, 0);
        children.set(item.event.rev, []);
      }
      for (const item of rawEvents) {
        const rev = item.event.rev;
        const uniqueParents = new Set(item.event.parentRevs || []);
        for (const p of uniqueParents) {
          if (p !== rev && byRev.has(p)) {
            children.get(p).push(rev);
            inDegree.set(rev, (inDegree.get(rev) || 0) + 1);
          }
        }
      }
      const ready = rawEvents.filter((e) => (inDegree.get(e.event.rev) || 0) === 0);
      ready.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0));
      const topoOrdered = [];
      while (ready.length > 0) {
        const cur = ready.shift();
        topoOrdered.push(cur);
        for (const childRev of children.get(cur.event.rev) || []) {
          const nextDeg = (inDegree.get(childRev) || 1) - 1;
          inDegree.set(childRev, nextDeg);
          if (nextDeg === 0) {
            ready.push(byRev.get(childRev));
            ready.sort((a, b) => (a.sortKey < b.sortKey ? -1 : a.sortKey > b.sortKey ? 1 : 0));
          }
        }
      }
      // Fallback for any malformed cyclic refs: append remaining deterministically.
      if (topoOrdered.length < rawEvents.length) {
        const placed = new Set(topoOrdered.map((x) => x.event.rev));
        for (const item of rawEvents) {
          if (!placed.has(item.event.rev)) topoOrdered.push(item);
        }
      }

      const changes = [];
      let nextSeq = Number(cursor || 0);
      for (const item of topoOrdered) {
        nextSeq += 1;
        changes.push({ ...item.event, seq: nextSeq });
      }

      return {
        driveId: meta.driveId,
        encryption: meta.encryption || "standard",
        changes,
        processedRevIds,
        nextCursor: nextSeq,
        hasMore: unseenNames.length > pageSlice.length,
      };
    },

    async fetchBlob({ sha256, relPath = "blob" } = {}) {
      const expected = String(sha256 || "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(expected)) {
        throw new DriveError({
          code: "invalid_blob_hash",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "Invalid blob SHA-256 digest.",
        });
      }
      const raw = await readRemoteFile(`blobs/${expected}`);
      if (!raw) {
        throw new DriveError({
          code: "remote_blob_fetch_failed",
          status: 404,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `rclone blob ${expected.slice(0, 12)} not found.`,
        });
      }
      if (raw.length > MAX_REMOTE_BLOB_BYTES) {
        throw new DriveError({
          code: "payload_too_large",
          status: 413,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `rclone blob "${relPath}" exceeds ${MAX_REMOTE_BLOB_BYTES} byte limit.`,
        });
      }
      const actual = sha256Hex(raw);
      if (!timingSafeSha256Equal(actual, expected)) {
        throw new DriveError({
          code: "blob_sha256_mismatch",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Downloaded rclone blob digest mismatch for "${relPath}" (expected ${expected.slice(0, 12)}, got ${actual.slice(0, 12)}).`,
        });
      }
      return raw;
    },

    async putBlob({ sha256, buffer, relPath = "blob", encryption = "standard" } = {}) {
      const expected = String(sha256 || "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(expected)) {
        throw new DriveError({
          code: "invalid_blob_hash",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "Invalid blob SHA-256 digest.",
        });
      }
      const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
      if (relPath && relPath !== "blob") {
        const normRel = normalizeDriveRelPath(relPath);
        if (isSecretRelPath(normRel)) {
          throw new DriveError({
            code: "secret_file_excluded",
            status: 422,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Secret path "${normRel}" cannot be uploaded to rclone remote.`,
          });
        }
      }
      if (!timingSafeSha256Equal(sha256Hex(buf), expected)) {
        throw new DriveError({
          code: "blob_sha256_mismatch",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "Upload blob SHA-256 mismatch.",
        });
      }
      if (encryption === "e2ee") {
        if (!isValidE2eeEnvelopeHeader(buf)) {
          throw new DriveError({
            code: "invalid_e2ee_envelope",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: "E2EE upload requires a valid HVDE v1 encrypted blob envelope.",
          });
        }
      } else {
        assertNoSecretsInBuffer(buf, relPath);
      }

      await writeRemoteFile(`blobs/${expected}`, buf);
      return { sha256: expected, sizeBytes: buf.length };
    },

    async commitRevision({
      path: rawPath,
      revId,
      baseRev = null,
      parentRevs = [],
      candidateBlobSha256 = null,
      blobId = null,
      deleted = false,
      encryption = "standard",
      actor = { kind: "agent", agent: "local" },
      pinnedDriveId = null,
    } = {}) {
      const relPath = normalizeDriveRelPath(rawPath);
      if (isSecretRelPath(relPath)) {
        throw new DriveError({
          code: "secret_file_excluded",
          status: 422,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Secret file "${relPath}" cannot be committed to rclone remote.`,
        });
      }
      if (
        typeof revId !== "string" ||
        !/^[a-zA-Z0-9_-]{8,128}$/.test(revId) ||
        isForbiddenProtoKey(revId)
      ) {
        throw new DriveError({
          code: "invalid_rev_id",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "revId must match ^[a-zA-Z0-9_-]{8,128}$.",
        });
      }
      const normSha = deleted ? null : String(candidateBlobSha256 || "").toLowerCase();
      if (!deleted && !/^[0-9a-f]{64}$/.test(normSha)) {
        throw new DriveError({
          code: "invalid_blob_hash",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "Invalid candidateBlobSha256.",
        });
      }

      const reqEnc = encryption === "e2ee" ? "e2ee" : "standard";
      const meta = await ensureDriveMeta({ encryption: reqEnc, pinnedDriveId });
      if (meta.encryption && meta.encryption !== reqEnc) {
        throw new DriveError({
          code: "encryption_mode_mismatch",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Remote rclone drive "${slug}" is locked to "${meta.encryption}" encryption mode.`,
        });
      }

      const ts = Date.now();
      const nowIso = new Date(ts).toISOString();
      const dedupParents = [];
      for (const p of [baseRev, ...(Array.isArray(parentRevs) ? parentRevs : [])]) {
        if (typeof p === "string" && p && !dedupParents.includes(p)) {
          dedupParents.push(p);
        }
      }

      const eventRecord = {
        schemaVersion: 1,
        driveId: meta.driveId,
        rev: revId,
        baseRev: baseRev || null,
        parentRevs: dedupParents,
        writerId: safeWriterId,
        timestampMs: ts,
        path: relPath,
        blobSha256: normSha,
        blobId: deleted ? null : blobId || normSha,
        deleted: Boolean(deleted),
        encryption: reqEnc,
        actor: actor || { kind: "agent", agent: "local" },
        mergeStrategy: "fast-forward",
        hasConflict: false,
        createdAt: nowIso,
      };

      // Immutable per-writer event object: ZERO concurrent overwrite possible even without locks!
      const eventFileName = `${String(ts).padStart(15, "0")}-${safeWriterId}-${revId}.json`;
      await writeRemoteFile(
        `events/${eventFileName}`,
        Buffer.from(`${JSON.stringify(eventRecord, null, 2)}\n`, "utf8"),
      );

      return {
        ...eventRecord,
        isDagUnionEvent: true,
      };
    },
  };
}
