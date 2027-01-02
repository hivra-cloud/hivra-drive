/**
 * External Drive State, Immutable Content-Addressed Blob Store, Revision DAG,
 * Cross-Process Atomic Lock, 30-Day Soft Trash & Sliding-Window Delete Breaker.
 *
 * All sensitive/internal sync state lives strictly OUTSIDE the mounted folder
 * at `~/.config/hivra/drives/<driveId>/` (0o700 dir, 0o600 files).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import { materializeFileAtomic, writeStateFileAtomic } from "./path-safety.mjs";

export const SOFT_TRASH_RETENTION_DAYS = 30;
export const SOFT_TRASH_RETENTION_MS = SOFT_TRASH_RETENTION_DAYS * 24 * 60 * 60 * 1000;
export const MASS_DELETE_BATCH_THRESHOLD = 20;
export const MASS_DELETE_PERCENT_THRESHOLD = 0.25;
export const MASS_DELETE_MIN_FILES_FOR_PERCENT = 10;
export const MASS_DELETE_WINDOW_MS = 60_000;
export const MASS_DELETE_WINDOW_CAP = 20;

const LOCK_STALE_MS = 30_000;
const LOCK_CORRUPT_GRACE_MS = 1_000;
const RECLAIM_LOCK_STALE_MS = 5_000;
const LOCK_WAIT_TIMEOUT_MS = 15_000;

export const FORBIDDEN_PROTO_KEYS = Object.freeze(new Set(["__proto__", "constructor", "prototype"]));

export function isForbiddenProtoKey(key) {
  return FORBIDDEN_PROTO_KEYS.has(String(key));
}

export function assertSafeTokenId(tokenId) {
  if (typeof tokenId !== "string" || !tokenId.trim() || isForbiddenProtoKey(tokenId.trim())) {
    throw new DriveError({
      code: "invalid_token_id",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid tokenId "${tokenId}".`,
    });
  }
  return tokenId.trim();
}

export function toNullProtoMap(input) {
  const out = Object.create(null);
  if (input && typeof input === "object" && !Array.isArray(input)) {
    for (const key of Object.keys(input)) {
      if (key === "__proto__") continue;
      out[key] = input[key];
    }
  }
  return out;
}

export function ownHas(map, key) {
  return Boolean(map && typeof map === "object" && Object.prototype.hasOwnProperty.call(map, key));
}

export function ownGet(map, key) {
  return ownHas(map, key) ? map[key] : undefined;
}

export function resolveDrivesConfigRoot({ configRoot, homeDir = os.homedir(), env = process.env } = {}) {
  const explicit =
    (typeof configRoot === "string" && configRoot.trim()) ||
    (typeof env?.HIVRA_DRIVE_CONFIG_DIR === "string" && env.HIVRA_DRIVE_CONFIG_DIR.trim()) ||
    "";
  const base = explicit ? path.resolve(explicit) : path.join(homeDir, ".config", "hivra", "drives");
  fs.mkdirSync(base, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(base, 0o700);
  } catch {}
  return base;
}

export function resolveDefaultMountRoot({ homeDir = os.homedir(), env = process.env } = {}) {
  const explicit =
    typeof env?.HIVRA_DRIVE_ROOT === "string" && env.HIVRA_DRIVE_ROOT.trim()
      ? env.HIVRA_DRIVE_ROOT.trim()
      : "";
  return explicit ? path.resolve(explicit) : path.join(homeDir, "HivraDrive");
}

export function sanitizeDriveSlug(raw) {
  const cleaned = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!cleaned || cleaned.length > 64) {
    throw new DriveError({
      code: "invalid_drive_slug",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid drive slug "${raw}". Use 1-64 lowercase letters, digits, '-' or '_'.`,
    });
  }
  return cleaned;
}

export function makeId(prefix) {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(6).toString("hex")}`;
}

export function sha256Hex(bufferOrText) {
  const buf = Buffer.isBuffer(bufferOrText) ? bufferOrText : Buffer.from(String(bufferOrText ?? ""), "utf8");
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function registryPath(configRoot) {
  return path.join(configRoot, "registry.json");
}

export function driveStateDir(configRoot, driveId) {
  const dir = path.join(configRoot, driveId);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {}
  return dir;
}

export function driveStateFilePath(configRoot, driveId) {
  return path.join(driveStateDir(configRoot, driveId), "state.json");
}

export function driveWalFilePath(configRoot, driveId) {
  return path.join(driveStateDir(configRoot, driveId), "wal.jsonl");
}

export function driveBlobsDir(configRoot, driveId) {
  const dir = path.join(driveStateDir(configRoot, driveId), "blobs");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {}
  return dir;
}

export function driveKeyFilePath(configRoot, driveId) {
  return path.join(driveStateDir(configRoot, driveId), "keys", "drive.key");
}

function sleepSyncMs(ms) {
  const sab = new SharedArrayBuffer(4);
  const view = new Int32Array(sab);
  Atomics.wait(view, 0, 0, Math.max(1, ms));
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function tryReclaimStaleLock(lockFilePath, observedStat, openFlags) {
  const reclaimPath = `${lockFilePath}.reclaim`;
  let reclaimFd;
  let reclaimStat;
  try {
    reclaimFd = fs.openSync(reclaimPath, openFlags, 0o600);
    fs.writeSync(reclaimFd, JSON.stringify({ pid: process.pid, at: Date.now() }));
    reclaimStat = fs.fstatSync(reclaimFd);
    fs.closeSync(reclaimFd);
    reclaimFd = undefined;
  } catch (err) {
    if (reclaimFd !== undefined) {
      try {
        fs.closeSync(reclaimFd);
      } catch {}
    }
    if (err?.code === "EEXIST") {
      // Clean up abandoned reclaim lock if older than RECLAIM_LOCK_STALE_MS.
      try {
        const rst = fs.lstatSync(reclaimPath);
        if (Date.now() - rst.mtimeMs > RECLAIM_LOCK_STALE_MS) {
          fs.unlinkSync(reclaimPath);
        }
      } catch {}
    }
    return false;
  }

  try {
    const cur = fs.lstatSync(lockFilePath);
    if (cur.dev === observedStat.dev && cur.ino === observedStat.ino) {
      fs.unlinkSync(lockFilePath);
      return true;
    }
    return false;
  } catch {
    return false;
  } finally {
    try {
      const curRec = fs.lstatSync(reclaimPath);
      if (reclaimStat && curRec.dev === reclaimStat.dev && curRec.ino === reclaimStat.ino) {
        fs.unlinkSync(reclaimPath);
      }
    } catch {}
  }
}

/**
 * Cross-process atomic file lock (`O_CREAT | O_EXCL | O_NOFOLLOW`) with
 * ownership-verified unlock (`(dev, ino)` + `lockId`), serialized stale reclamation,
 * and 0-byte/truncated lock recovery.
 */
export function withFileLock(lockFilePath, fn) {
  const dir = path.dirname(lockFilePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const deadline = Date.now() + LOCK_WAIT_TIMEOUT_MS;
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);
  const lockId = crypto.randomBytes(16).toString("hex");

  let acquired = false;
  let acquiredStat = null;
  while (!acquired) {
    let fd;
    try {
      fd = fs.openSync(lockFilePath, openFlags, 0o600);
      fs.writeSync(fd, JSON.stringify({ pid: process.pid, at: Date.now(), lockId }));
      acquiredStat = fs.fstatSync(fd);
      fs.closeSync(fd);
      fd = undefined;
      acquired = true;
    } catch (err) {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {}
      }
      if (err?.code !== "EEXIST") throw err;
      // Inspect lock lstat BEFORE parsing JSON so 0-byte/truncated lock files recover cleanly.
      try {
        const st = fs.lstatSync(lockFilePath);
        let isStale = false;
        let parsed = null;
        try {
          const raw = fs.readFileSync(lockFilePath, "utf8");
          if (raw.trim().length > 0) {
            parsed = JSON.parse(raw);
          }
        } catch {
          parsed = null;
        }
        if (parsed && typeof parsed === "object") {
          const age = Date.now() - Math.max(Number(parsed.at || 0), st.mtimeMs);
          if (age > LOCK_STALE_MS || (parsed.pid && !isProcessAlive(parsed.pid))) {
            isStale = true;
          }
        } else if (Date.now() - st.mtimeMs > LOCK_CORRUPT_GRACE_MS) {
          isStale = true;
        }
        if (isStale) {
          tryReclaimStaleLock(lockFilePath, st, openFlags);
          continue;
        }
      } catch {
        // Lock might have just been released; retry.
      }
      if (Date.now() > deadline) {
        throw new DriveError({
          code: "drive_lock_timeout",
          status: 503,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: "Timed out waiting for drive state lock.",
          retryable: true,
        });
      }
      sleepSyncMs(5 + Math.floor(Math.random() * 15));
    }
  }

  try {
    return fn();
  } finally {
    try {
      const cur = fs.lstatSync(lockFilePath);
      if (acquiredStat && cur.dev === acquiredStat.dev && cur.ino === acquiredStat.ino) {
        let idMatches = true;
        try {
          const curInfo = JSON.parse(fs.readFileSync(lockFilePath, "utf8"));
          if (curInfo && typeof curInfo.lockId === "string" && curInfo.lockId !== lockId) {
            idMatches = false;
          }
        } catch {}
        if (idMatches) {
          fs.unlinkSync(lockFilePath);
        }
      }
    } catch {}
  }
}

export function withDriveLock(configRoot, driveId, fn) {
  return withFileLock(path.join(driveStateDir(configRoot, driveId), "drive.lock"), fn);
}

export function loadRegistry(configRoot) {
  const file = registryPath(configRoot);
  if (!fs.existsSync(file)) return { version: 1, drives: Object.create(null) };
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    if (parsed && typeof parsed === "object" && parsed.drives && typeof parsed.drives === "object") {
      return {
        version: parsed.version || 1,
        drives: toNullProtoMap(parsed.drives),
      };
    }
  } catch {}
  return { version: 1, drives: Object.create(null) };
}

export function saveRegistry(configRoot, registry) {
  writeStateFileAtomic(registryPath(configRoot), `${JSON.stringify(registry, null, 2)}\n`, { mode: 0o600 });
}

export function registerDriveInRegistry(configRoot, entry) {
  return withFileLock(path.join(configRoot, "registry.lock"), () => {
    const reg = loadRegistry(configRoot);
    reg.drives[entry.driveId] = {
      driveId: entry.driveId,
      slug: entry.slug,
      mountPath: entry.mountPath,
      remote: entry.remote || "local",
      encryption: entry.encryption || "standard",
      mounted: entry.mounted !== false,
      createdAt: entry.createdAt || new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    saveRegistry(configRoot, reg);
    return reg.drives[entry.driveId];
  });
}

export function resolveDriveRecord(configRoot, driveRef = null, { cwd = process.cwd() } = {}) {
  const reg = loadRegistry(configRoot);
  const all = Object.values(reg.drives);
  if (driveRef) {
    const needle = String(driveRef).trim();
    const byId = ownGet(reg.drives, needle);
    if (byId) return byId;
    const bySlug = all.find((d) => d.slug === needle || d.slug === needle.toLowerCase());
    if (bySlug) return bySlug;
    const abs = path.resolve(needle);
    const byPath = all.find((d) => d.mountPath && path.resolve(d.mountPath) === abs);
    if (byPath) return byPath;
    throw new DriveError({
      code: "drive_not_found",
      status: 404,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Drive "${driveRef}" not found. Run \`hivra-drive init <name>\` or \`hivra-drive status\`.`,
    });
  }

  // Infer from current working directory if inside a mounted drive.
  const absCwd = path.resolve(cwd);
  const matchingCwd = all.find(
    (d) =>
      d.mountPath &&
      (absCwd === path.resolve(d.mountPath) || absCwd.startsWith(`${path.resolve(d.mountPath)}${path.sep}`)),
  );
  if (matchingCwd) return matchingCwd;
  if (all.length === 1) return all[0];
  if (all.length === 0) {
    throw new DriveError({
      code: "no_drives_configured",
      status: 404,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "No drives configured yet. Run `hivra-drive init my-workspace` to create one.",
    });
  }
  throw new DriveError({
    code: "drive_ambiguous",
    status: 400,
    exitCode: DRIVE_EXIT_CODES.VALIDATION,
    message: `Multiple drives exist (${all.map((d) => d.slug).join(", ")}). Pass --drive <slug>.`,
  });
}

export function createInitialDriveState({
  driveId,
  slug,
  mountPath,
  remote = "local",
  encryption = "standard",
  conflictMode = "auto-merge-and-log",
}) {
  const now = new Date().toISOString();
  return {
    schemaVersion: 1,
    driveId,
    slug,
    mountPath,
    remote,
    encryption,
    conflictMode,
    headRev: null,
    seq: 0,
    remoteCursor: 0,
    remoteDriveId: null,
    seenRemoteRevs: Object.create(null),
    remoteRevBlobs: Object.create(null),
    files: Object.create(null),
    revisions: Object.create(null),
    fileHistory: Object.create(null),
    trash: Object.create(null),
    conflicts: [],
    heldDeletes: [],
    deleteEvents: [],
    excludedSecrets: [],
    rejectedEntries: [],
    echoCache: Object.create(null),
    tokens: Object.create(null),
    createdAt: now,
    updatedAt: now,
  };
}

export function hydrateDriveState(raw) {
  const st = raw && typeof raw === "object" ? raw : {};
  st.files = toNullProtoMap(st.files);
  st.revisions = toNullProtoMap(st.revisions);
  st.fileHistory = toNullProtoMap(st.fileHistory);
  st.trash = toNullProtoMap(st.trash);
  st.echoCache = toNullProtoMap(st.echoCache);
  st.tokens = toNullProtoMap(st.tokens);
  st.seenRemoteRevs = toNullProtoMap(st.seenRemoteRevs);
  st.remoteRevBlobs = toNullProtoMap(st.remoteRevBlobs);
  if (!Array.isArray(st.conflicts)) st.conflicts = [];
  if (!Array.isArray(st.heldDeletes)) st.heldDeletes = [];
  if (!Array.isArray(st.deleteEvents)) st.deleteEvents = [];
  if (!Array.isArray(st.excludedSecrets)) st.excludedSecrets = [];
  if (!Array.isArray(st.rejectedEntries)) st.rejectedEntries = [];
  return st;
}

export function loadDriveState(configRoot, driveId) {
  const file = driveStateFilePath(configRoot, driveId);
  if (!fs.existsSync(file)) {
    throw new DriveError({
      code: "drive_state_missing",
      status: 404,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Drive state missing for "${driveId}".`,
    });
  }
  return hydrateDriveState(JSON.parse(fs.readFileSync(file, "utf8")));
}

export function saveDriveState(configRoot, state) {
  state.updatedAt = new Date().toISOString();
  writeStateFileAtomic(driveStateFilePath(configRoot, state.driveId), `${JSON.stringify(state, null, 2)}\n`, {
    mode: 0o600,
  });
}

export function appendWalEvent(configRoot, driveId, event) {
  const file = driveWalFilePath(configRoot, driveId);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const line = `${JSON.stringify({ at: new Date().toISOString(), ...event })}\n`;
  fs.appendFileSync(file, line, { mode: 0o600 });
}

export function writeBlob(configRoot, driveId, buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(String(buffer ?? ""), "utf8");
  const hash = sha256Hex(buf);
  const blobPath = path.join(driveBlobsDir(configRoot, driveId), hash);
  if (!fs.existsSync(blobPath)) {
    writeStateFileAtomic(blobPath, buf, { mode: 0o600 });
  }
  return { sha256: hash, sizeBytes: buf.length };
}

export function readBlob(configRoot, driveId, sha256) {
  if (!/^[0-9a-f]{64}$/i.test(String(sha256 || ""))) {
    throw new DriveError({
      code: "invalid_blob_hash",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Invalid blob SHA-256 digest.",
    });
  }
  const normalizedHash = sha256.toLowerCase();
  const blobPath = path.join(driveBlobsDir(configRoot, driveId), normalizedHash);
  if (!fs.existsSync(blobPath)) {
    throw new DriveError({
      code: "blob_not_found",
      status: 404,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Blob ${normalizedHash.slice(0, 12)} not found in local store.`,
    });
  }
  const buf = fs.readFileSync(blobPath);
  const actual = sha256Hex(buf);
  if (actual !== normalizedHash) {
    throw new DriveError({
      code: "blob_sha256_mismatch",
      status: 500,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Local blob integrity check failed for ${normalizedHash.slice(0, 12)}.`,
    });
  }
  return buf;
}

export function syncConflictsJsonl(realRoot, conflicts) {
  const lines = (conflicts || []).map((c) => JSON.stringify(c));
  const content = lines.length > 0 ? `${lines.join("\n")}\n` : "";
  materializeFileAtomic(realRoot, ".hivra-drive/conflicts.jsonl", Buffer.from(content, "utf8"), {
    mode: 0o644,
  });
}

export function syncDriveManifest(realRoot, state) {
  const manifest = {
    schemaVersion: 1,
    driveId: state.driveId,
    slug: state.slug,
    encryption: state.encryption,
    conflictMode: state.conflictMode,
    mergePolicy: {
      csv: "csv-row-union",
      jsonl: "jsonl-append",
      markdown: "markdown-section-3way",
      structured: "json-key-3way",
      text: "text-diff3",
      binary: "binary-lww-logged",
    },
    note: "Non-secret drive metadata only. Blobs, history, WAL, and keys live outside this folder under ~/.config/hivra/drives/.",
  };
  materializeFileAtomic(
    realRoot,
    ".hivra-drive/manifest.json",
    Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, "utf8"),
    { mode: 0o644 },
  );
}

/**
 * D1-6: Evaluates whether a delete batch triggers the mass-delete circuit breaker.
 * Checks both single-batch thresholds (>20 files OR >25% when live files >= 10)
 * AND sliding-window cumulative deletes (>20 deletes within 60s).
 */
export function evaluateMassDeleteBreaker(state, deleteCount, nowMs = Date.now()) {
  const liveCount = Object.values(state.files || {}).filter((f) => f && !f.deleted).length;
  const recentCutoff = nowMs - MASS_DELETE_WINDOW_MS;
  const recentEvents = (state.deleteEvents || []).filter((ts) => ts >= recentCutoff);
  state.deleteEvents = recentEvents;

  const triggersSingleBatchCount = deleteCount > MASS_DELETE_BATCH_THRESHOLD;
  const triggersSingleBatchPct =
    liveCount >= MASS_DELETE_MIN_FILES_FOR_PERCENT &&
    deleteCount / liveCount > MASS_DELETE_PERCENT_THRESHOLD;
  const triggersSlidingWindow = recentEvents.length + deleteCount > MASS_DELETE_WINDOW_CAP;

  if (triggersSingleBatchCount || triggersSingleBatchPct || triggersSlidingWindow) {
    const reasons = [];
    if (triggersSingleBatchCount) reasons.push(`batch exceeds ${MASS_DELETE_BATCH_THRESHOLD} files`);
    if (triggersSingleBatchPct) reasons.push(`batch exceeds 25% of ${liveCount} live files`);
    if (triggersSlidingWindow) {
      reasons.push(`sliding 60s window (${recentEvents.length} + ${deleteCount}) exceeds ${MASS_DELETE_WINDOW_CAP} deletes`);
    }
    return { triggered: true, reasons, liveCount, recentWindowCount: recentEvents.length };
  }
  return { triggered: false, reasons: [], liveCount, recentWindowCount: recentEvents.length };
}

export function pruneExpiredTrash(state, nowMs = Date.now()) {
  const trash = state.trash || {};
  for (const [relPath, entry] of Object.entries(trash)) {
    if (entry?.expiresAt && Date.parse(entry.expiresAt) <= nowMs) {
      delete trash[relPath];
    }
  }
}
