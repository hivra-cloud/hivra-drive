/**
 * Multi-agent advisory TTL leases (`claim` / `release` / `leases`).
 *
 * Stored atomically in `<mountPath>/.hivra-drive/leases.jsonl` under the
 * per-drive lock using canonical path containment (`readFileSafeContained` /
 * `materializeFileAtomic`) so multiple CLI or MCP agents can coordinate edits
 * and handoffs safely without stepping on each other.
 */

import os from "node:os";

import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import {
  foldCasePath,
  materializeFileAtomic,
  normalizeDriveRelPath,
  readFileSafeContained,
  resolveCanonicalDriveRoot,
} from "./path-safety.mjs";
import { isProtectedInstructionPath, isSecretRelPath } from "./secret-guard.mjs";
import {
  loadDriveState,
  makeId,
  resolveDriveRecord,
  resolveDrivesConfigRoot,
  withDriveLock,
} from "./store.mjs";

export const DEFAULT_LEASE_TTL_SECONDS = 300;
export const MIN_LEASE_TTL_SECONDS = 10;
export const MAX_LEASE_TTL_SECONDS = 86_400;
export const MAX_ACTIVE_LEASES = 500;
const MAX_LEASES_FILE_BYTES = 4 * 1024 * 1024;
const MAX_NOTE_LENGTH = 280;
const MAX_ACTOR_LENGTH = 64;
const LEASES_REL_PATH = ".hivra-drive/leases.jsonl";

function normalizeLeaseActor(rawActor, env = process.env) {
  const candidate =
    (typeof rawActor === "string" && rawActor.trim()) ||
    (typeof env?.HIVRA_AGENT_NAME === "string" && env.HIVRA_AGENT_NAME.trim()) ||
    "local";
  return candidate.replace(/[\r\n\t]+/g, " ").trim().slice(0, MAX_ACTOR_LENGTH) || "local";
}

function normalizeLeaseNote(note) {
  if (note === null || note === undefined) return null;
  const cleaned = String(note).replace(/[\r\n]+/g, " ").trim();
  return cleaned ? cleaned.slice(0, MAX_NOTE_LENGTH) : null;
}

function parseLeaseTtl(ttlSeconds) {
  if (ttlSeconds === null || ttlSeconds === undefined || ttlSeconds === "") {
    return DEFAULT_LEASE_TTL_SECONDS;
  }
  const num = Number(ttlSeconds);
  if (!Number.isFinite(num) || num < MIN_LEASE_TTL_SECONDS || num > MAX_LEASE_TTL_SECONDS) {
    throw new DriveError({
      code: "invalid_lease_ttl",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Lease --ttl must be between ${MIN_LEASE_TTL_SECONDS} and ${MAX_LEASE_TTL_SECONDS} seconds.`,
    });
  }
  return Math.floor(num);
}

function pathsOverlap(a, b) {
  const fa = foldCasePath(a);
  const fb = foldCasePath(b);
  if (fa === fb) return true;
  return fa.startsWith(`${fb}/`) || fb.startsWith(`${fa}/`);
}

function isInternalDriveMetaPath(relPath) {
  const folded = foldCasePath(relPath);
  return folded === ".hivra-drive" || folded.startsWith(".hivra-drive/");
}

function readLeasesJsonl(realRoot) {
  let raw;
  try {
    const read = readFileSafeContained(realRoot, LEASES_REL_PATH, { maxBytes: MAX_LEASES_FILE_BYTES });
    raw = read.buffer.toString("utf8");
  } catch (err) {
    if (err instanceof DriveError && err.code === "not_found") {
      return [];
    }
    throw err;
  }
  const out = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const rec = JSON.parse(trimmed);
      if (
        rec &&
        typeof rec === "object" &&
        typeof rec.leaseId === "string" &&
        typeof rec.path === "string" &&
        !isSecretRelPath(rec.path) &&
        !isInternalDriveMetaPath(rec.path)
      ) {
        out.push(rec);
      }
    } catch {
      // Skip malformed historical lines rather than bricking coordination.
    }
  }
  return out;
}

function writeLeasesJsonl(realRoot, leases) {
  const sorted = [...leases].sort((a, b) =>
    a.path === b.path ? String(a.leaseId).localeCompare(String(b.leaseId)) : a.path.localeCompare(b.path),
  );
  const body = sorted.length > 0 ? `${sorted.map((rec) => JSON.stringify(rec)).join("\n")}\n` : "";
  materializeFileAtomic(realRoot, LEASES_REL_PATH, Buffer.from(body, "utf8"), { mode: 0o644 });
}

function isLeaseActive(lease, nowMs) {
  if (!lease || lease.releasedAt) return false;
  const exp = Date.parse(lease.expiresAt);
  return Number.isFinite(exp) && exp > nowMs;
}

export function claimDrivePath({
  drive = null,
  path: relPath,
  actor = null,
  ttlSeconds = DEFAULT_LEASE_TTL_SECONDS,
  note = null,
  force = false,
  isSandboxToken = false,
  allowInstructionWrites = false,
  nowMs = Date.now(),
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  if (isSecretRelPath(canonical)) {
    throw new DriveError({
      code: "secret_file_excluded",
      status: 422,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Refused claiming secret path "${canonical}".`,
    });
  }
  if (isInternalDriveMetaPath(canonical)) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Refused claiming internal metadata path "${canonical}".`,
    });
  }
  if (isSandboxToken && !allowInstructionWrites && isProtectedInstructionPath(canonical)) {
    throw new DriveError({
      code: "protected_instruction_path",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Claiming protected agent-instruction path "${canonical}" is blocked for sandbox tokens unless --allow-instruction-writes is enabled.`,
    });
  }
  if (isSandboxToken && force) {
    throw new DriveError({
      code: "insufficient_scope",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: "Sandbox tokens cannot force-override another actor's active lease.",
    });
  }

  const ttl = parseLeaseTtl(ttlSeconds);
  const actorName = normalizeLeaseActor(actor, env);
  const safeNote = normalizeLeaseNote(note);
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    const existing = readLeasesJsonl(realRoot);
    const active = existing.filter((l) => isLeaseActive(l, nowMs));
    const foldedCanonical = foldCasePath(canonical);

    const conflicting = active.find(
      (l) => pathsOverlap(l.path, canonical) && l.actor !== actorName,
    );
    if (conflicting && !force) {
      throw new DriveError({
        code: "path_already_claimed",
        status: 409,
        exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
        message: `Path "${canonical}" is currently claimed by "${conflicting.actor}" on "${conflicting.path}" until ${conflicting.expiresAt} (lease ${conflicting.leaseId}). Pass --force to override.`,
        details: {
          leaseId: conflicting.leaseId,
          path: conflicting.path,
          holder: conflicting.actor,
          expiresAt: conflicting.expiresAt,
          note: conflicting.note || null,
        },
      });
    }

    const priorSelf =
      active.find((l) => foldCasePath(l.path) === foldedCanonical && l.actor === actorName) || null;
    const retained = active.filter((l) => {
      if (force && pathsOverlap(l.path, canonical) && l.actor !== actorName) return false;
      if (foldCasePath(l.path) === foldedCanonical && l.actor === actorName) return false;
      return true;
    });

    if (!priorSelf && retained.length >= MAX_ACTIVE_LEASES) {
      throw new DriveError({
        code: "lease_limit_exceeded",
        status: 429,
        exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
        message: `Active lease cap (${MAX_ACTIVE_LEASES}) reached. Release unused leases before claiming more paths.`,
      });
    }

    const leaseId = priorSelf ? priorSelf.leaseId : makeId("lse");
    const claimedAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + ttl * 1000).toISOString();
    const entry = {
      leaseId,
      path: canonical,
      actor: actorName,
      note: safeNote !== null ? safeNote : priorSelf?.note || null,
      claimedAt: priorSelf?.claimedAt || claimedAt,
      updatedAt: claimedAt,
      expiresAt,
      ttlSeconds: ttl,
    };
    retained.push(entry);
    writeLeasesJsonl(realRoot, retained);

    return {
      slug: state.slug,
      driveId: state.driveId,
      ...entry,
      renewed: Boolean(priorSelf),
      overriddenLeaseId: conflicting && force ? conflicting.leaseId : null,
    };
  });
}

export function releaseDrivePath({
  drive = null,
  path: relPath = null,
  leaseId = null,
  actor = null,
  force = false,
  isSandboxToken = false,
  allowInstructionWrites = false,
  nowMs = Date.now(),
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  if (isSandboxToken && force) {
    throw new DriveError({
      code: "insufficient_scope",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: "Sandbox tokens cannot force-release another actor's active lease.",
    });
  }

  const explicitLeaseId = typeof leaseId === "string" && leaseId.trim() ? leaseId.trim() : null;
  const rawTarget = !explicitLeaseId && relPath && String(relPath).trim() ? String(relPath).trim() : null;
  if (!explicitLeaseId && !rawTarget) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Provide a path or lease ID to release.",
    });
  }

  const looksLikeLeaseId = Boolean(rawTarget && /^lse_[a-zA-Z0-9_-]+$/.test(rawTarget));
  let canonical = null;
  if (rawTarget) {
    try {
      canonical = normalizeDriveRelPath(rawTarget);
    } catch (err) {
      if (!looksLikeLeaseId) throw err;
    }
  }

  const actorSource =
    (typeof actor === "string" && actor.trim()) ||
    (typeof env?.HIVRA_AGENT_NAME === "string" && env.HIVRA_AGENT_NAME.trim()) ||
    null;
  const actorName = actorSource ? normalizeLeaseActor(actorSource, env) : null;
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    const active = readLeasesJsonl(realRoot).filter((l) => isLeaseActive(l, nowMs));

    let matched = [];
    if (explicitLeaseId) {
      matched = active.filter((l) => l.leaseId === explicitLeaseId);
    } else if (looksLikeLeaseId) {
      matched = active.filter((l) => l.leaseId === rawTarget);
      if (matched.length === 0 && canonical) {
        const folded = foldCasePath(canonical);
        matched = active.filter((l) => foldCasePath(l.path) === folded);
      }
    } else if (canonical) {
      const folded = foldCasePath(canonical);
      matched = active.filter((l) => foldCasePath(l.path) === folded);
    }

    if (matched.length === 0) {
      return {
        slug: state.slug,
        driveId: state.driveId,
        releasedCount: 0,
        released: [],
      };
    }

    if (isSandboxToken && !allowInstructionWrites) {
      const protectedHit = matched.find((l) => isProtectedInstructionPath(l.path));
      if (protectedHit) {
        throw new DriveError({
          code: "protected_instruction_path",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Releasing lease on protected agent-instruction path "${protectedHit.path}" is blocked for sandbox tokens.`,
        });
      }
    }

    if (actorName && !force) {
      const foreign = matched.find((l) => l.actor !== actorName);
      if (foreign) {
        throw new DriveError({
          code: "lease_owned_by_other_actor",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Lease "${foreign.leaseId}" on "${foreign.path}" is held by "${foreign.actor}". Pass --force to release it.`,
          details: { leaseId: foreign.leaseId, path: foreign.path, holder: foreign.actor },
        });
      }
    }

    const matchedIds = new Set(matched.map((l) => l.leaseId));
    const remaining = active.filter((l) => !matchedIds.has(l.leaseId));
    writeLeasesJsonl(realRoot, remaining);

    return {
      slug: state.slug,
      driveId: state.driveId,
      releasedCount: matched.length,
      released: matched.map((l) => ({
        leaseId: l.leaseId,
        path: l.path,
        actor: l.actor,
      })),
    };
  });
}

export function listDriveLeases({
  drive = null,
  path: pathPrefix = null,
  includeExpired = false,
  nowMs = Date.now(),
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const normFilter =
    pathPrefix && String(pathPrefix).trim()
      ? normalizeDriveRelPath(pathPrefix, { allowEmpty: true })
      : null;
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  // Strictly read-only: never mutates .hivra-drive/leases.jsonl during list/read.
  const state = loadDriveState(cfgRoot, rec.driveId);
  const realRoot = resolveCanonicalDriveRoot(state.mountPath);
  const all = readLeasesJsonl(realRoot);
  const active = all.filter((l) => isLeaseActive(l, nowMs));
  const source = includeExpired ? all : active;
  const filtered = normFilter
    ? source.filter((l) => pathsOverlap(l.path, normFilter))
    : source;
  const leases = filtered.map((l) => {
    const exp = Date.parse(l.expiresAt);
    const remainingSeconds = Number.isFinite(exp) ? Math.max(0, Math.floor((exp - nowMs) / 1000)) : 0;
    return {
      ...l,
      active: isLeaseActive(l, nowMs),
      remainingSeconds,
    };
  });
  return {
    slug: state.slug,
    driveId: state.driveId,
    activeCount: leases.filter((l) => l.active).length,
    leases,
  };
}
