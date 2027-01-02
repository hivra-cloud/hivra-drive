/**
 * Hivra Drive Core Engine (Zero-Kext Native POSIX Synced Folder).
 *
 * Implements:
 * - Canonical cross-agent workspace layout (AGENTS.md, CLAUDE.md, instructions/,
 *   skills/, memory/, docs/, projects/, .hivraignore, .hivra-drive/manifest.json)
 * - External sync state under ~/.config/hivra/drives/<driveId>/ (0o700/0o600)
 * - Immutable content-addressed DAG + CAS + 5-class auto-merge
 * - 30-day soft trash + immutable forward restore
 * - D1-1..D1-6 security invariants + D2-5 client-side E2EE helper
 * - fs.watch + periodic reconciliation with 150ms debounce & echo suppression
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  applyCsvUpsert,
  buildUnifiedDiff,
  isBinaryBuffer,
  runAutoMerge,
} from "./auto-merge.mjs";
import { decryptBlob, encryptBlob, generateDriveKey } from "./e2ee.mjs";
import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import {
  assertNoCaseCollision,
  foldCasePath,
  materializeFileAtomic,
  normalizeDriveRelPath,
  readFileSafeContained,
  resolveCanonicalDriveRoot,
  unlinkFileSafeContained,
  writeStateFileAtomic,
} from "./path-safety.mjs";
import {
  assertSafeRemoteEndpoint,
  buildE2eeThirdPartyNotice,
  buildSanitizedRemoteInfo,
  createRemoteDriver,
  deleteRemoteAuth,
  driveRemoteAuthFilePath,
  loadRemoteAuth,
  parseRemoteUri,
  redactRemoteAuthForDisplay,
  REMOTE_PROVIDER_CATALOG,
  sanitizeUserCredentialsInput,
  saveRemoteAuth,
  timingSafeSha256Equal,
  validateS3Region,
} from "./remotes/index.mjs";
import { searchDriveDirectory } from "./search.mjs";
import {
  createIgnoreMatcher,
  DEFAULT_HIVRAIGNORE_LINES,
  isProtectedInstructionPath,
  isSecretRelPath,
} from "./secret-guard.mjs";
import { assertNoSecretsInBuffer } from "./secret-scanner.mjs";
import {
  appendWalEvent,
  assertSafeTokenId,
  createInitialDriveState,
  driveKeyFilePath,
  evaluateMassDeleteBreaker,
  loadDriveState,
  loadRegistry,
  makeId,
  ownGet,
  ownHas,
  pruneExpiredTrash,
  readBlob,
  registerDriveInRegistry,
  resolveDefaultMountRoot,
  resolveDriveRecord,
  resolveDrivesConfigRoot,
  sanitizeDriveSlug,
  saveDriveState,
  saveRegistry,
  sha256Hex,
  SOFT_TRASH_RETENTION_MS,
  syncConflictsJsonl,
  syncDriveManifest,
  withDriveLock,
  withFileLock,
  writeBlob,
} from "./store.mjs";

export const DEFAULT_READ_MAX_BYTES = 128 * 1024; // 128 KiB
export const DEFAULT_HYDRATE_THRESHOLD_BYTES = 50 * 1024 * 1024; // 50 MB
export const DEFAULT_DEBOUNCE_MS = 150;

const CANONICAL_DIRS = ["instructions", "skills", "memory", "docs", "projects"];

function buildScaffoldAgentsMd(slug) {
  return [
    `# ${slug} - Shared Agent Drive`,
    "",
    "This folder is a Hivra Drive workspace shared across humans and AI coding agents (Claude Code, Codex, Cursor, Antigravity, and isolated cloud sandboxes).",
    "",
    "## Workspace Layout",
    "- `instructions/`: Role, coding-style, and project rule files.",
    "- `skills/`: Portable `SKILL.md` folders usable by any agent.",
    "- `memory/`: Shared Markdown memory pages compatible with Hivra Memory.",
    "- `docs/`: Specs, architecture notes, handoff briefs, and CSV/JSONL trackers.",
    "- `projects/`: Active project workspaces for cross-agent handoffs.",
    "",
    "## Safety Rules",
    "- Secret files (`.env`, private keys, `.ssh/`, `.aws/`, `.git/config`, credentials) stay local-only and are never uploaded.",
    "- Never rely on manual conflicted copies. Concurrent edits merge automatically by file type; check `hivra-drive status --json` or `hivra-drive conflicts --json` if an overlapping edit is logged.",
    "",
  ].join("\n");
}

function buildScaffoldClaudeMd(slug) {
  return [
    `# ${slug} - Claude Code Bridge`,
    "",
    "Read `AGENTS.md` and `instructions/` first for shared cross-agent rules, `memory/` for prior decisions, and `docs/` for active project specs and trackers.",
    "",
    "Useful commands:",
    "- `hivra-drive status --json`",
    "- `hivra-drive conflicts --json`",
    "- `hivra-drive sync --json`",
    "",
  ].join("\n");
}

function guessMimeType(relPath, isBin = false) {
  if (isBin) return "application/octet-stream";
  const ext = path.posix.extname(String(relPath || "")).toLowerCase();
  const map = {
    ".md": "text/markdown",
    ".mdx": "text/markdown",
    ".txt": "text/plain",
    ".json": "application/json",
    ".jsonl": "application/x-ndjson",
    ".ndjson": "application/x-ndjson",
    ".csv": "text/csv",
    ".tsv": "text/tab-separated-values",
    ".yaml": "application/yaml",
    ".yml": "application/yaml",
    ".toml": "application/toml",
    ".js": "text/javascript",
    ".mjs": "text/javascript",
    ".cjs": "text/javascript",
    ".ts": "text/typescript",
    ".tsx": "text/typescript",
    ".py": "text/x-python",
    ".rs": "text/x-rust",
    ".go": "text/x-go",
    ".sh": "text/x-shellscript",
    ".html": "text/html",
    ".css": "text/css",
    ".sql": "application/sql",
  };
  return map[ext] || "text/plain";
}

function loadIgnoreMatcherForDrive(realRoot) {
  let content = DEFAULT_HIVRAIGNORE_LINES.join("\n");
  try {
    const read = readFileSafeContained(realRoot, ".hivraignore", { maxBytes: 256 * 1024 });
    content = read.buffer.toString("utf8");
  } catch {
    // Use default ignore rules if .hivraignore is absent or unreadable.
  }
  return createIgnoreMatcher(content);
}

function loadOrCreateDriveKey(configRoot, driveId) {
  const keyFile = driveKeyFilePath(configRoot, driveId);
  if (fs.existsSync(keyFile)) {
    return Buffer.from(fs.readFileSync(keyFile, "utf8").trim(), "hex");
  }
  const key = generateDriveKey();
  writeStateFileAtomic(keyFile, `${key.toString("hex")}\n`, { mode: 0o600 });
  return key;
}

function normalizeActor(actor = {}) {
  return {
    kind: actor?.kind === "human" || actor?.kind === "sandbox" ? actor.kind : "agent",
    agent: typeof actor?.agent === "string" && actor.agent.trim() ? actor.agent.trim().slice(0, 64) : "local",
    deviceId: typeof actor?.deviceId === "string" && actor.deviceId.trim() ? actor.deviceId.trim() : os.hostname(),
    sandboxId: typeof actor?.sandboxId === "string" && actor.sandboxId.trim() ? actor.sandboxId.trim() : null,
  };
}

function buildEchoCacheEntry(stat, sha256) {
  return {
    ino: stat.ino,
    ctimeMs: stat.ctimeMs,
    mtimeMs: stat.mtimeMs,
    size: stat.size,
    sha256,
  };
}

function getUniqueHeldDeletePaths(state) {
  return [...new Set((state.heldDeletes || []).flatMap((b) => b.paths || []))];
}

function appendHeldDeleteBatchDeduplicated(state, paths, reasons, nowMs) {
  const alreadyHeld = new Set(getUniqueHeldDeletePaths(state));
  const freshPaths = [...new Set(paths)].filter((p) => !alreadyHeld.has(p)).sort();
  if (freshPaths.length === 0) {
    const existingBatch = (state.heldDeletes || [])[state.heldDeletes.length - 1] || null;
    return {
      batch: existingBatch,
      addedCount: 0,
      totalHeldCount: alreadyHeld.size,
    };
  }
  const heldBatch = {
    id: makeId("hdel"),
    paths: freshPaths,
    count: freshPaths.length,
    reasons,
    createdAt: new Date(nowMs).toISOString(),
  };
  state.heldDeletes.push(heldBatch);
  return {
    batch: heldBatch,
    addedCount: freshPaths.length,
    totalHeldCount: alreadyHeld.size + freshPaths.length,
  };
}

function commitRevisionLocked({
  configRoot,
  state,
  realRoot,
  relPath,
  buffer,
  baseRev = null,
  baseBuffer = null,
  mergeAgainstEmptyBase = false,
  excludeCollisionPath = null,
  actor = {},
  candidateSide = "ours",
  deleted = false,
  remoteDeleteSynced = false,
  explicitMergeStrategy = null,
  extraParentRevs = [],
  materialize = true,
  isSandboxToken = false,
  allowInstructionWrites = false,
}) {
  const canonical = normalizeDriveRelPath(relPath);

  // D1-1: Never commit secret files.
  if (isSecretRelPath(canonical)) {
    throw new DriveError({
      code: "secret_file_excluded",
      status: 422,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Refused syncing secret file "${canonical}". Secret files remain local-only.`,
      details: { path: canonical, reason: "secret_guard" },
    });
  }

  // D1-6: Enforce protected_instruction_path on sandbox tokens.
  if (isSandboxToken && !allowInstructionWrites && isProtectedInstructionPath(canonical)) {
    throw new DriveError({
      code: "protected_instruction_path",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Write to protected agent-instruction path "${canonical}" is blocked for sandbox tokens unless --allow-instruction-writes is enabled.`,
      details: { path: canonical, rule: "protected_instruction_path" },
    });
  }

  // D1-2: Enforce case-insensitive path collision rejection across live files.
  if (!deleted) {
    const livePaths = Object.entries(state.files || {})
      .filter(([, meta]) => meta && !meta.deleted)
      .map(([p]) => p);
    assertNoCaseCollision(canonical, livePaths, { excludePath: excludeCollisionPath });
  }

  const existingEntry = ownGet(state.files, canonical) || null;
  const currentHeadRev = existingEntry && !existingEntry.deleted ? existingEntry.rev : null;
  const normActor = normalizeActor(actor);

  if (deleted) {
    const nowIso = new Date().toISOString();
    const rev = makeId("rev");
    const revRecord = {
      rev,
      driveId: state.driveId,
      path: canonical,
      baseRev: currentHeadRev,
      parentRevs: currentHeadRev ? [currentHeadRev] : [],
      blobSha256: null,
      sizeBytes: 0,
      deleted: true,
      actor: normActor,
      mergeStrategy: "fast-forward",
      createdAt: nowIso,
    };
    state.seq += 1;
    state.headRev = rev;
    state.revisions[rev] = revRecord;
    if (!ownHas(state.fileHistory, canonical)) state.fileHistory[canonical] = [];
    state.fileHistory[canonical].push(rev);

    if (existingEntry && !existingEntry.deleted) {
      state.trash[canonical] = {
        path: canonical,
        lastRev: existingEntry.rev,
        blobSha256: existingEntry.sha256,
        sizeBytes: existingEntry.sizeBytes,
        deletedAt: nowIso,
        expiresAt: new Date(Date.now() + SOFT_TRASH_RETENTION_MS).toISOString(),
        actor: normActor,
      };
    }
    state.files[canonical] = {
      path: canonical,
      rev,
      sha256: null,
      sizeBytes: 0,
      deleted: true,
      deletedAt: nowIso,
      remoteRev: existingEntry?.remoteRev || null,
      lastSyncedSha256: null,
      remoteDeleteSynced: Boolean(remoteDeleteSynced || !existingEntry?.remoteRev),
      actor: normActor,
      updatedAt: nowIso,
    };
    if (materialize && realRoot) {
      unlinkFileSafeContained(realRoot, canonical);
    }
    delete state.echoCache[canonical];
    appendWalEvent(configRoot, state.driveId, { op: "delete", path: canonical, rev, seq: state.seq });
    return { rev, sha256: null, mergeStrategy: "fast-forward", merged: false, conflictId: null };
  }

  const candidateBuf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(String(buffer ?? ""), "utf8");
  let finalBuf = candidateBuf;
  let mergeStrategy = explicitMergeStrategy || "fast-forward";
  let merged = false;
  let conflictId = null;
  const parentRevs = [];

  const hasExplicitBaseBuffer = Buffer.isBuffer(baseBuffer);
  if (currentHeadRev && ((baseRev && baseRev !== currentHeadRev) || hasExplicitBaseBuffer || mergeAgainstEmptyBase)) {
    const baseRevRec = baseRev ? ownGet(state.revisions, baseRev) : null;
    const headRevRec = ownGet(state.revisions, currentHeadRev);
    const baseBuf = hasExplicitBaseBuffer
      ? baseBuffer
      : baseRev && baseRevRec && baseRevRec.blobSha256
        ? readBlob(configRoot, state.driveId, baseRevRec.blobSha256)
        : Buffer.alloc(0);
    const theirsBuf =
      headRevRec && headRevRec.blobSha256 ? readBlob(configRoot, state.driveId, headRevRec.blobSha256) : Buffer.alloc(0);

    const mergeRes = runAutoMerge({
      relPath: canonical,
      baseBuffer: baseBuf,
      oursBuffer: candidateBuf,
      theirsBuffer: theirsBuf,
    });

    finalBuf = mergeRes.mergedBuffer;
    mergeStrategy = mergeRes.mergeStrategy;
    merged = true;
    parentRevs.push(currentHeadRev);
    if (baseRev) parentRevs.push(baseRev);

    if (mergeRes.hasConflict) {
      // Preserve losing revision immutably in DAG and log in .hivra-drive/conflicts.jsonl
      // with ZERO conflict markers in the live canonical file!
      const competingBlob = writeBlob(configRoot, state.driveId, theirsBuf);
      const loserRev = currentHeadRev;
      const isRemoteCandidate = candidateSide === "theirs";
      conflictId = makeId("cnf");
      const conflictRecord = isRemoteCandidate
        ? {
            id: conflictId,
            path: canonical,
            status: "unresolved",
            baseRev: baseRev || null,
            winnerSide: "theirs",
            oursRev: loserRev,
            oursSha256: competingBlob.sha256,
            oursActor: headRevRec?.actor || null,
            theirsRev: null,
            theirsSha256: null,
            theirsActor: normActor,
            mergeStrategy,
            createdAt: new Date().toISOString(),
          }
        : {
            id: conflictId,
            path: canonical,
            status: "unresolved",
            baseRev: baseRev || null,
            winnerSide: "ours",
            oursActor: normActor,
            theirsRev: loserRev,
            theirsSha256: competingBlob.sha256,
            theirsActor: headRevRec?.actor || null,
            mergeStrategy,
            createdAt: new Date().toISOString(),
          };
      state.conflicts.push(conflictRecord);
      if (realRoot) {
        syncConflictsJsonl(realRoot, state.conflicts);
      }
    }
  } else if (currentHeadRev) {
    parentRevs.push(currentHeadRev);
  }
  for (const extra of extraParentRevs) {
    if (extra && !parentRevs.includes(extra)) parentRevs.push(extra);
  }

  const { sha256, sizeBytes } = writeBlob(configRoot, state.driveId, finalBuf);

  // If content is identical to current live head and no conflict/explicit restore, no-op fast return.
  if (
    existingEntry &&
    !existingEntry.deleted &&
    existingEntry.sha256 === sha256 &&
    !conflictId &&
    extraParentRevs.length === 0
  ) {
    if (materialize && realRoot) {
      // Ensure disk reflects canonical bytes (e.g., after merge).
      const mat = materializeFileAtomic(realRoot, canonical, finalBuf, { mode: 0o644 });
      state.echoCache[canonical] = buildEchoCacheEntry(mat.stat, sha256);
    }
    return {
      rev: existingEntry.rev,
      sha256,
      sizeBytes,
      mergeStrategy,
      merged,
      conflictId: null,
      unchanged: true,
    };
  }

  const nowIso = new Date().toISOString();
  const rev = makeId("rev");
  const revRecord = {
    rev,
    driveId: state.driveId,
    path: canonical,
    baseRev: baseRev || currentHeadRev || null,
    parentRevs,
    blobSha256: sha256,
    sizeBytes,
    deleted: false,
    actor: normActor,
    mergeStrategy,
    conflictId,
    createdAt: nowIso,
  };

  state.seq += 1;
  state.headRev = rev;
  state.revisions[rev] = revRecord;
  if (!ownHas(state.fileHistory, canonical)) state.fileHistory[canonical] = [];
  state.fileHistory[canonical].push(rev);

  if (conflictId) {
    const cnf = state.conflicts.find((c) => c.id === conflictId);
    if (cnf) {
      cnf.winnerRev = rev;
      cnf.winnerSha256 = sha256;
      if (cnf.winnerSide === "theirs") {
        cnf.theirsRev = rev;
        cnf.theirsSha256 = sha256;
      } else {
        cnf.oursRev = rev;
        cnf.oursSha256 = sha256;
      }
      if (realRoot) syncConflictsJsonl(realRoot, state.conflicts);
    }
  }

  let mtimeMs = Date.now();
  if (materialize && realRoot) {
    const mat = materializeFileAtomic(realRoot, canonical, finalBuf, { mode: 0o644 });
    mtimeMs = mat.stat.mtimeMs;
    state.echoCache[canonical] = buildEchoCacheEntry(mat.stat, sha256);
  }

  state.files[canonical] = {
    path: canonical,
    rev,
    sha256,
    sizeBytes,
    deleted: false,
    hydrated: true,
    mtimeMs,
    remoteRev: existingEntry?.remoteRev || null,
    lastSyncedSha256: existingEntry?.lastSyncedSha256 || null,
    remoteDeleteSynced: false,
    actor: normActor,
    mergeStrategy,
    updatedAt: nowIso,
  };
  delete state.trash[canonical];

  appendWalEvent(configRoot, state.driveId, {
    op: "write",
    path: canonical,
    rev,
    sha256,
    mergeStrategy,
    conflictId,
    seq: state.seq,
  });

  return {
    rev,
    sha256,
    sizeBytes,
    mergeStrategy,
    merged,
    conflictId,
  };
}

/**
 * Initialize a brand-new local Hivra Drive with canonical cross-agent layout.
 */
export function initDrive({
  name = "my-workspace",
  mountPath = null,
  remote = "local",
  encryption = "standard",
  noE2ee = false,
  allowInsecureHttp = false,
  endpoint = null,
  region = null,
  pathStyle = null,
  credentials = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
} = {}) {
  const slug = sanitizeDriveSlug(name);
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const targetMount = mountPath
    ? path.resolve(mountPath)
    : path.join(resolveDefaultMountRoot({ homeDir, env }), slug);
  fs.mkdirSync(targetMount, { recursive: true, mode: 0o755 });
  const realRoot = resolveCanonicalDriveRoot(targetMount);

  const parsedRemote = parseRemoteUri(remote || "local", { allowInsecureHttp });
  const safeCredentials = sanitizeUserCredentialsInput(credentials);
  if (endpoint) {
    const safeEp = assertSafeRemoteEndpoint(endpoint, { allowInsecureHttp, label: "Remote endpoint" });
    if (parsedRemote.kind === "s3" && (safeEp.search || safeEp.hash)) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "S3 endpoint must not contain query parameters or fragments.",
      });
    }
  }
  if (safeCredentials?.endpoint) {
    const safeCredEp = assertSafeRemoteEndpoint(safeCredentials.endpoint, {
      allowInsecureHttp,
      label: "Remote endpoint",
    });
    if (parsedRemote.kind === "s3" && (safeCredEp.search || safeCredEp.hash)) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "S3 endpoint must not contain query parameters or fragments.",
      });
    }
  }
  if (safeCredentials?.cloudHubUrl) {
    const safeHub = assertSafeRemoteEndpoint(safeCredentials.cloudHubUrl, {
      allowInsecureHttp,
      label: "Hivra Cloud endpoint",
    });
    if (safeHub.search || safeHub.hash) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "Hivra Cloud endpoint must not contain query parameters or fragments.",
      });
    }
  }
  const validatedRegion = region ? validateS3Region(region) : null;
  if (safeCredentials?.region) {
    validateS3Region(safeCredentials.region);
  }
  const canonicalRemote = parsedRemote.canonical;
  const encMode = encryption === "e2ee" ? "e2ee" : "standard";
  const driveId = makeId("drv");
  const nowIso = new Date().toISOString();

  // Atomically check slug uniqueness and reserve the entry inside registry.lock.
  withFileLock(path.join(cfgRoot, "registry.lock"), () => {
    const reg = loadRegistry(cfgRoot);
    const existing = Object.values(reg.drives).find((d) => d && d.slug === slug);
    if (existing) {
      throw new DriveError({
        code: "drive_already_exists",
        status: 409,
        exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
        message: `Drive "${slug}" already exists at ${existing.mountPath}.`,
        details: { slug, driveId: existing.driveId, mountPath: existing.mountPath },
      });
    }
    reg.drives[driveId] = {
      driveId,
      slug,
      mountPath: realRoot,
      remote: canonicalRemote,
      encryption: encMode,
      mounted: true,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    saveRegistry(cfgRoot, reg);
  });

  try {
    const state = createInitialDriveState({
      driveId,
      slug,
      mountPath: realRoot,
      remote: canonicalRemote,
      encryption: encMode,
    });

    if (encMode === "e2ee") {
      loadOrCreateDriveKey(cfgRoot, driveId);
    }

    const authPatch = {
      ...(safeCredentials || {}),
      ...(endpoint ? { endpoint } : {}),
      ...(validatedRegion ? { region: validatedRegion } : {}),
      ...(typeof pathStyle === "boolean" ? { pathStyle } : {}),
      ...(allowInsecureHttp ? { allowInsecureHttp: true } : {}),
    };
    if (Object.keys(authPatch).length > 0) {
      saveRemoteAuth(cfgRoot, driveId, authPatch, { replace: true });
    }

    // Scaffold canonical directories.
    for (const dir of CANONICAL_DIRS) {
      const dirPath = path.join(realRoot, dir);
      if (!fs.existsSync(dirPath)) {
        fs.mkdirSync(dirPath, { recursive: true, mode: 0o755 });
      }
    }

    // Write manifest + conflicts ledger + canonical starter files (preserving existing files if dir non-empty).
    syncDriveManifest(realRoot, state);
    syncConflictsJsonl(realRoot, []);

    const starterFiles = [
      { relPath: "AGENTS.md", content: buildScaffoldAgentsMd(slug) },
      { relPath: "CLAUDE.md", content: buildScaffoldClaudeMd(slug) },
      { relPath: ".hivraignore", content: `${DEFAULT_HIVRAIGNORE_LINES.join("\n")}\n` },
    ];

    for (const starter of starterFiles) {
      const abs = path.join(realRoot, starter.relPath);
      let contentBuf;
      if (fs.existsSync(abs)) {
        contentBuf = readFileSafeContained(realRoot, starter.relPath).buffer;
      } else {
        contentBuf = Buffer.from(starter.content, "utf8");
      }
      commitRevisionLocked({
        configRoot: cfgRoot,
        state,
        realRoot,
        relPath: starter.relPath,
        buffer: contentBuf,
        actor: { kind: "human", agent: "init" },
        materialize: !fs.existsSync(abs),
      });
    }

    saveDriveState(cfgRoot, state);
    const e2eeRecommendation = noE2ee ? null : buildE2eeThirdPartyNotice(parsedRemote, state.encryption);
    const savedAuth = loadRemoteAuth(cfgRoot, driveId);
    const remoteInfo = buildSanitizedRemoteInfo({
      remote: state.remote,
      slug,
      encryption: state.encryption,
      remoteAuth: savedAuth,
      authFile: driveRemoteAuthFilePath(cfgRoot, driveId),
      suppressE2eeWarning: Boolean(noE2ee),
      env,
      homeDir,
    });

    return {
      driveId,
      slug,
      mountPath: realRoot,
      remote: state.remote,
      remoteKind: parsedRemote.kind,
      remoteProvider: parsedRemote.provider,
      remoteInfo,
      encryption: state.encryption,
      headRev: state.headRev,
      layout: ["AGENTS.md", "CLAUDE.md", ...CANONICAL_DIRS.map((d) => `${d}/`), ".hivraignore", ".hivra-drive/manifest.json"],
      ...(e2eeRecommendation ? { e2eeRecommendation } : {}),
    };
  } catch (err) {
    // Roll back reserved registry entry if scaffolding fails.
    withFileLock(path.join(cfgRoot, "registry.lock"), () => {
      const reg = loadRegistry(cfgRoot);
      if (ownHas(reg.drives, driveId)) {
        delete reg.drives[driveId];
        saveRegistry(cfgRoot, reg);
      }
    });
    throw err;
  }
}

export function mountDrive({ drive, mountPath, configRoot, homeDir = os.homedir(), env = process.env } = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive);
  const nextMount = mountPath ? path.resolve(mountPath) : rec.mountPath;
  fs.mkdirSync(nextMount, { recursive: true, mode: 0o755 });
  const realRoot = resolveCanonicalDriveRoot(nextMount);

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    state.mountPath = realRoot;
    syncDriveManifest(realRoot, state);
    syncConflictsJsonl(realRoot, state.conflicts);
    // Materialize all live tracked files to the mount path.
    for (const [relPath, meta] of Object.entries(state.files)) {
      if (!meta || meta.deleted || !meta.sha256) continue;
      const buf = readBlob(cfgRoot, state.driveId, meta.sha256);
      const mat = materializeFileAtomic(realRoot, relPath, buf, { mode: 0o644 });
      state.echoCache[relPath] = buildEchoCacheEntry(mat.stat, meta.sha256);
    }
    saveDriveState(cfgRoot, state);
    registerDriveInRegistry(cfgRoot, {
      ...rec,
      mountPath: realRoot,
      mounted: true,
    });
    return {
      driveId: state.driveId,
      slug: state.slug,
      mountPath: realRoot,
      mounted: true,
      headRev: state.headRev,
    };
  });
}

export function unmountDrive({ drive, configRoot, homeDir = os.homedir(), env = process.env } = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive);
  withFileLock(path.join(cfgRoot, "registry.lock"), () => {
    const reg = loadRegistry(cfgRoot);
    if (reg.drives[rec.driveId]) {
      reg.drives[rec.driveId].mounted = false;
      reg.drives[rec.driveId].updatedAt = new Date().toISOString();
      saveRegistry(cfgRoot, reg);
    }
  });
  return { driveId: rec.driveId, slug: rec.slug, mountPath: rec.mountPath, mounted: false };
}

export function setDriveRemote({
  drive,
  remoteUrl,
  allowInsecureHttp = false,
  endpoint = null,
  region = null,
  pathStyle = null,
  e2ee = false,
  noE2ee = false,
  encryption = null,
  clearAuth = false,
  credentials = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  if (e2ee && noE2ee) {
    throw new DriveError({
      code: "conflicting_flags",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Cannot specify both --e2ee and --no-e2ee.",
    });
  }
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const cleaned = String(remoteUrl || "").trim();
  if (!cleaned) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message:
        "Remote URI cannot be empty. Pass `hivra-cloud` (Recommended), `local`, `s3://`, `r2://`, `gcs://`, `b2://`, `minio://`, `tigris://`, `spaces://`, `https://`, `sftp://`, `file://`, `webdavs://`, or `rclone://`.",
    });
  }

  const parsed = parseRemoteUri(cleaned, { allowInsecureHttp });
  const safeCredentials = sanitizeUserCredentialsInput(credentials);
  if (endpoint) {
    const safeEp = assertSafeRemoteEndpoint(endpoint, { allowInsecureHttp, label: "Remote endpoint" });
    if (parsed.kind === "s3" && (safeEp.search || safeEp.hash)) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "S3 endpoint must not contain query parameters or fragments.",
      });
    }
  }
  if (safeCredentials?.endpoint) {
    const safeCredEp = assertSafeRemoteEndpoint(safeCredentials.endpoint, {
      allowInsecureHttp,
      label: "Remote endpoint",
    });
    if (parsed.kind === "s3" && (safeCredEp.search || safeCredEp.hash)) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "S3 endpoint must not contain query parameters or fragments.",
      });
    }
  }
  if (safeCredentials?.cloudHubUrl) {
    const safeHub = assertSafeRemoteEndpoint(safeCredentials.cloudHubUrl, {
      allowInsecureHttp,
      label: "Hivra Cloud endpoint",
    });
    if (safeHub.search || safeHub.hash) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "Hivra Cloud endpoint must not contain query parameters or fragments.",
      });
    }
  }
  const validatedRegion = region ? validateS3Region(region) : null;
  if (safeCredentials?.region) {
    validateS3Region(safeCredentials.region);
  }

  // Prevent file:// remote from overlapping the drive's own mount directory.
  if (parsed.kind === "file" && rec.mountPath) {
    const normRemote = path.resolve(parsed.rootPath);
    const normMount = path.resolve(rec.mountPath);
    const relA = path.relative(normRemote, normMount);
    const relB = path.relative(normMount, normRemote);
    if (
      normRemote === normMount ||
      (relA !== "" && !relA.startsWith("..") && !path.isAbsolute(relA)) ||
      (relB !== "" && !relB.startsWith("..") && !path.isAbsolute(relB))
    ) {
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `file:// remote "${normRemote}" must not overlap with the drive mount path "${normMount}".`,
      });
    }
  }

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const remoteChanged = state.remote !== parsed.canonical;
    state.remote = parsed.canonical;

    if (remoteChanged) {
      state.remoteCursor = 0;
      state.remoteDriveId = null;
      state.seenRemoteRevs = Object.create(null);
      state.remoteRevBlobs = Object.create(null);
      for (const f of Object.values(state.files || {})) {
        if (!f) continue;
        f.remoteRev = null;
        f.lastSyncedSha256 = null;
        f.pendingParentRevs = null;
        if (f.deleted) f.remoteDeleteSynced = true;
      }
    }

    const wantE2ee = Boolean(e2ee || encryption === "e2ee");
    if (wantE2ee && state.encryption !== "e2ee") {
      state.encryption = "e2ee";
      loadOrCreateDriveKey(cfgRoot, rec.driveId);
      if (state.mountPath && fs.existsSync(state.mountPath)) {
        const realRoot = resolveCanonicalDriveRoot(state.mountPath);
        syncDriveManifest(realRoot, state);
      }
    }

    // P1-5: Always wipe prior credentials & allowInsecureHttp when switching remotes
    // so tokens and transport downgrades NEVER leak across origins!
    if (clearAuth || remoteChanged) {
      deleteRemoteAuth(cfgRoot, rec.driveId);
    }

    const authPatch = {
      ...(safeCredentials || {}),
      ...(endpoint ? { endpoint } : {}),
      ...(validatedRegion ? { region: validatedRegion } : {}),
      ...(typeof pathStyle === "boolean" ? { pathStyle } : {}),
      ...(allowInsecureHttp ? { allowInsecureHttp: true } : {}),
    };
    let remoteAuthPath = null;
    if (Object.keys(authPatch).length > 0) {
      remoteAuthPath = saveRemoteAuth(cfgRoot, rec.driveId, authPatch, { replace: Boolean(clearAuth || remoteChanged) });
    }

    saveDriveState(cfgRoot, state);
    registerDriveInRegistry(cfgRoot, {
      ...rec,
      remote: parsed.canonical,
      encryption: state.encryption,
    });

    const savedAuth = loadRemoteAuth(cfgRoot, rec.driveId);
    const authFile = driveRemoteAuthFilePath(cfgRoot, rec.driveId);
    const e2eeRecommendation = noE2ee ? null : buildE2eeThirdPartyNotice(parsed, state.encryption);
    const remoteInfo = buildSanitizedRemoteInfo({
      remote: parsed.canonical,
      slug: state.slug,
      encryption: state.encryption,
      remoteAuth: savedAuth,
      authFile,
      suppressE2eeWarning: Boolean(noE2ee),
      env,
      homeDir,
    });
    return {
      driveId: state.driveId,
      slug: state.slug,
      ...remoteInfo,
      kind: parsed.kind,
      priority: parsed.priority,
      isThirdPartyCloud: parsed.isThirdPartyCloud,
      remoteAuthConfigured: Object.keys(savedAuth).filter((k) => k !== "updatedAt").length > 0,
      ...(remoteAuthPath ? { remoteAuthPath } : {}),
      ...(e2eeRecommendation ? { e2eeRecommendation } : {}),
      remoteInfo,
    };
  });
}

export function getDriveRemoteInfo({
  drive = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const state = loadDriveState(cfgRoot, rec.driveId);
  const auth = loadRemoteAuth(cfgRoot, rec.driveId);
  const authFile = driveRemoteAuthFilePath(cfgRoot, rec.driveId);
  let parsed = null;
  try {
    parsed = parseRemoteUri(state.remote || "local", {
      allowInsecureHttp: Boolean(auth?.allowInsecureHttp),
    });
  } catch {
    parsed = {
      canonical: state.remote || "local",
      kind: "local",
      provider: "local",
      concurrencyMode: "local",
      isThirdPartyCloud: false,
    };
  }
  const e2eeRecommendation = buildE2eeThirdPartyNotice(parsed, state.encryption);
  const remoteInfo = buildSanitizedRemoteInfo({
    remote: state.remote || "local",
    slug: state.slug,
    encryption: state.encryption,
    remoteAuth: auth,
    authFile,
    env,
    homeDir,
  });
  return {
    driveId: state.driveId,
    slug: state.slug,
    ...remoteInfo,
    kind: parsed.kind,
    remoteDriveId: state.remoteDriveId || null,
    remoteCursor: state.remoteCursor || 0,
    remoteAuth: redactRemoteAuthForDisplay(auth),
    remoteAuthPath: authFile,
    ...(e2eeRecommendation ? { e2eeRecommendation } : {}),
    remoteInfo,
    providers: REMOTE_PROVIDER_CATALOG,
  };
}

export function clearDriveRemoteAuth({
  drive = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  return withDriveLock(cfgRoot, rec.driveId, () => {
    const removed = deleteRemoteAuth(cfgRoot, rec.driveId);
    return { driveId: rec.driveId, slug: rec.slug, removed };
  });
}

function scanDiskFiles(realRoot, ignoreMatcher) {
  const liveFiles = new Map(); // relPath -> { stat }
  const excludedSecrets = [];
  const rejectedEntries = [];

  function walk(dir, depth) {
    if (depth > 32) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(realRoot, full).replaceAll("\\", "/");
      if (!rel || rel === ".hivra-drive" || rel.startsWith(".hivra-drive/")) continue;
      if (ent.name.startsWith(".hivra-tmp-")) continue;

      if (ent.isSymbolicLink()) {
        rejectedEntries.push({ path: rel, reason: "symlink_rejected" });
        continue;
      }

      if (isSecretRelPath(rel)) {
        excludedSecrets.push(rel);
        continue;
      }

      const ig = ignoreMatcher(rel, { isDirectory: ent.isDirectory() });
      if (ig.ignored) {
        if (ig.reason === "secret_guard") excludedSecrets.push(rel);
        continue;
      }

      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (ent.isFile()) {
        let st;
        try {
          st = fs.lstatSync(full);
        } catch {
          continue;
        }
        if (st.isSymbolicLink() || !st.isFile()) {
          rejectedEntries.push({ path: rel, reason: "unsafe_file_type" });
          continue;
        }
        if (st.nlink !== 1) {
          rejectedEntries.push({ path: rel, reason: "hardlink_rejected" });
          continue;
        }
        liveFiles.set(rel, { stat: st });
      } else {
        rejectedEntries.push({ path: rel, reason: "unsafe_file_type" });
      }
    }
  }

  walk(realRoot, 0);
  return { liveFiles, excludedSecrets: [...new Set(excludedSecrets)].sort(), rejectedEntries };
}

/**
 * Reconciles the native POSIX mounted directory into the immutable DAG.
 * Handles new files, edits, secret exclusions (D1-1), symlink/hardlink rejection (D1-2),
 * and sliding-window mass-delete circuit breaker (D1-6).
 */
export function reconcileDriveDiskLocked({ configRoot, state, actor = { kind: "human", agent: "fs-watch" } }) {
  const realRoot = resolveCanonicalDriveRoot(state.mountPath);
  pruneExpiredTrash(state);
  const ignoreMatcher = loadIgnoreMatcherForDrive(realRoot);
  const { liveFiles, excludedSecrets, rejectedEntries } = scanDiskFiles(realRoot, ignoreMatcher);

  state.excludedSecrets = excludedSecrets;

  const committed = [];
  const candidateDeletes = [];
  const nowCheckMs = Date.now();

  for (const [relPath, { stat }] of liveFiles.entries()) {
    const echo = ownGet(state.echoCache, relPath);
    if (
      echo &&
      echo.ino === stat.ino &&
      echo.ctimeMs === stat.ctimeMs &&
      echo.mtimeMs === stat.mtimeMs &&
      echo.size === stat.size &&
      nowCheckMs - stat.mtimeMs >= 25
    ) {
      continue;
    }
    let read;
    try {
      read = readFileSafeContained(realRoot, relPath);
    } catch (err) {
      if (err instanceof DriveError) {
        rejectedEntries.push({ path: relPath, reason: err.code });
      }
      continue;
    }
    const hash = sha256Hex(read.buffer);
    const existing = ownGet(state.files, relPath);
    if (existing && !existing.deleted && existing.sha256 === hash) {
      state.echoCache[relPath] = buildEchoCacheEntry(read.stat || stat, hash);
      continue;
    }
    try {
      const res = commitRevisionLocked({
        configRoot,
        state,
        realRoot,
        relPath,
        buffer: read.buffer,
        baseRev: existing && !existing.deleted ? existing.rev : null,
        actor,
        materialize: false,
      });
      state.echoCache[relPath] = buildEchoCacheEntry(read.stat || stat, res.sha256);
      committed.push({ path: relPath, rev: res.rev, mergeStrategy: res.mergeStrategy });
    } catch (err) {
      if (err instanceof DriveError) {
        rejectedEntries.push({ path: relPath, reason: err.code, message: err.message });
        continue;
      }
      throw err;
    }
  }

  state.rejectedEntries = rejectedEntries;

  // Detect deletions of previously tracked live files.
  const heldPathsSet = new Set(getUniqueHeldDeletePaths(state));
  for (const [relPath, meta] of Object.entries(state.files)) {
    if (!meta || meta.deleted) continue;
    if (liveFiles.has(relPath)) continue;
    if (heldPathsSet.has(relPath)) continue;
    candidateDeletes.push(relPath);
  }

  let heldBatch = null;
  if (candidateDeletes.length > 0) {
    const nowMs = Date.now();
    const check = evaluateMassDeleteBreaker(state, candidateDeletes.length, nowMs);
    if (check.triggered) {
      const added = appendHeldDeleteBatchDeduplicated(state, candidateDeletes, check.reasons, nowMs);
      heldBatch = added.batch;
      if (added.addedCount > 0 && heldBatch) {
        appendWalEvent(configRoot, state.driveId, {
          op: "hold_deletes",
          heldBatchId: heldBatch.id,
          count: heldBatch.count,
          reasons: heldBatch.reasons,
        });
      }
    } else {
      for (const relPath of candidateDeletes) {
        commitRevisionLocked({
          configRoot,
          state,
          realRoot,
          relPath,
          buffer: null,
          deleted: true,
          actor,
          materialize: false,
        });
        state.deleteEvents.push(nowMs);
        committed.push({ path: relPath, deleted: true });
      }
    }
  }

  return { committed, excludedSecrets, rejectedEntries, heldBatch };
}

export function listDrive({
  drive = null,
  subpath = "",
  depth = 10,
  includeStubs = true,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const reg = loadRegistry(cfgRoot);
  const drivesSummary = Object.values(reg.drives).map((d) => ({
    driveId: d.driveId,
    slug: d.slug,
    mountPath: d.mountPath,
    remote: d.remote,
    encryption: d.encryption,
    mounted: d.mounted !== false,
  }));

  if (!drive && drivesSummary.length === 0) {
    return { drives: [], entries: [] };
  }
  if (!drive && drivesSummary.length > 1) {
    // When called without a specific drive and multiple exist, list drives cleanly.
    return { drives: drivesSummary, entries: [] };
  }

  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const prefix = subpath ? normalizeDriveRelPath(subpath, { allowEmpty: true }) : "";
  const maxDepth = Math.max(1, Math.min(32, Number(depth) || 10));

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    if (rec.mounted !== false && fs.existsSync(state.mountPath)) {
      reconcileDriveDiskLocked({ configRoot: cfgRoot, state });
      saveDriveState(cfgRoot, state);
    }

    const entries = [];
    for (const [relPath, meta] of Object.entries(state.files)) {
      if (!meta || meta.deleted) continue;
      if (!includeStubs && meta.hydrated === false) continue;
      if (prefix && relPath !== prefix && !relPath.startsWith(`${prefix}/`)) continue;
      const relativeToPrefix = prefix ? (relPath === prefix ? "" : relPath.slice(prefix.length + 1)) : relPath;
      const segDepth = relativeToPrefix ? relativeToPrefix.split("/").length : 0;
      if (segDepth > maxDepth) continue;
      entries.push({
        path: relPath,
        type: "file",
        rev: meta.rev,
        sizeBytes: meta.sizeBytes,
        sha256: meta.sha256,
        hydrated: meta.hydrated !== false,
        protectedInstructionPath: isProtectedInstructionPath(relPath),
        updatedAt: meta.updatedAt,
      });
    }
    entries.sort((a, b) => a.path.localeCompare(b.path));
    return { drives: drivesSummary, drive: rec.slug, entries };
  });
}

export function readDriveFile({
  drive = null,
  path: relPath,
  startLine = null,
  lineCount = null,
  maxBytes = DEFAULT_READ_MAX_BYTES,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  if (isSecretRelPath(canonical)) {
    throw new DriveError({
      code: "secret_file_excluded",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Access to secret file "${canonical}" is blocked by Hivra Drive secret guard.`,
    });
  }
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const cappedBytes = Math.max(1, Math.min(4 * 1024 * 1024, Number(maxBytes) || DEFAULT_READ_MAX_BYTES));

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    reconcileDriveDiskLocked({ configRoot: cfgRoot, state });
    saveDriveState(cfgRoot, state);

    const meta = ownGet(state.files, canonical);
    if (!meta || meta.deleted) {
      throw new DriveError({
        code: "not_found",
        status: 404,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `File not found in drive "${state.slug}": "${canonical}".`,
      });
    }

    let buf;
    try {
      buf = readFileSafeContained(realRoot, canonical, { maxBytes: 64 * 1024 * 1024 }).buffer;
    } catch {
      buf = readBlob(cfgRoot, state.driveId, meta.sha256);
    }

    const binary = isBinaryBuffer(buf, canonical);
    const mime = guessMimeType(canonical, binary);
    if (binary) {
      const sliced = buf.subarray(0, cappedBytes);
      return {
        path: canonical,
        rev: meta.rev,
        sha256: meta.sha256,
        totalLines: 0,
        content: sliced.toString("base64"),
        encoding: "base64",
        truncated: buf.length > cappedBytes,
        mime,
      };
    }

    const fullText = buf.toString("utf8");
    const lines = fullText.split(/\r?\n/);
    const totalLines = lines.length;
    let selectedText = fullText;
    let truncated = false;

    if (startLine !== null && startLine !== undefined) {
      const sIdx = Math.max(0, Math.floor(Number(startLine)) - 1);
      const count = lineCount !== null && lineCount !== undefined ? Math.max(1, Math.floor(Number(lineCount))) : totalLines;
      const slice = lines.slice(sIdx, sIdx + count);
      selectedText = slice.join("\n");
      if (sIdx + count < totalLines) truncated = true;
    } else if (lineCount !== null && lineCount !== undefined) {
      const count = Math.max(1, Math.floor(Number(lineCount)));
      selectedText = lines.slice(0, count).join("\n");
      if (count < totalLines) truncated = true;
    }

    const selectedBuf = Buffer.from(selectedText, "utf8");
    if (selectedBuf.length > cappedBytes) {
      selectedText = selectedBuf.subarray(0, cappedBytes).toString("utf8");
      truncated = true;
    }

    return {
      path: canonical,
      rev: meta.rev,
      sha256: meta.sha256,
      totalLines,
      content: selectedText,
      truncated,
      mime,
    };
  });
}

export function writeDriveFile({
  drive = null,
  path: relPath,
  content = null,
  patchMode = "replace",
  rowKey = "id",
  rows = null,
  baseRev = null,
  actorAgent = "local",
  actorKind = "agent",
  isSandboxToken = false,
  allowInstructionWrites = false,
  scanSecrets = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    reconcileDriveDiskLocked({ configRoot: cfgRoot, state });

    const existing = ownGet(state.files, canonical);
    const currentText =
      existing && !existing.deleted && existing.sha256
        ? readBlob(cfgRoot, state.driveId, existing.sha256).toString("utf8")
        : "";

    let nextBuf;
    let effectiveBaseRev = baseRev;
    let explicitStrategy = null;
    const mode = String(patchMode || "replace").trim().toLowerCase();

    if (mode === "append_row") {
      const linesToAdd = [];
      if (Array.isArray(rows)) {
        for (const r of rows) {
          linesToAdd.push(typeof r === "string" ? r.trim() : JSON.stringify(r));
        }
      } else if (typeof content === "string" && content.trim()) {
        for (const l of content.split(/\r?\n/)) {
          if (l.trim()) linesToAdd.push(l.trim());
        }
      } else {
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "patchMode=append_row requires `content` or `rows`.",
        });
      }
      const trimmedCurrent = currentText.replace(/\r?\n$/, "");
      const combined = trimmedCurrent
        ? `${trimmedCurrent}\n${linesToAdd.join("\n")}\n`
        : `${linesToAdd.join("\n")}\n`;
      nextBuf = Buffer.from(combined, "utf8");
      effectiveBaseRev = existing && !existing.deleted ? existing.rev : null;
      explicitStrategy = canonical.toLowerCase().endsWith(".csv") || canonical.toLowerCase().endsWith(".tsv")
        ? "csv-row-union"
        : "jsonl-append";
    } else if (mode === "csv_upsert") {
      if (!Array.isArray(rows) || rows.length === 0) {
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "patchMode=csv_upsert requires a non-empty `rows` array.",
        });
      }
      const delimiter = canonical.toLowerCase().endsWith(".tsv") ? "\t" : ",";
      const updatedCsv = applyCsvUpsert(currentText, { delimiter, rowKey, rows });
      nextBuf = Buffer.from(updatedCsv, "utf8");
      effectiveBaseRev = existing && !existing.deleted ? existing.rev : null;
      explicitStrategy = "csv-row-union";
    } else if (mode === "replace") {
      if (content === null || content === undefined) {
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "write requires `content` when patchMode=replace.",
        });
      }
      nextBuf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), "utf8");
    } else {
      throw new DriveError({
        code: "validation_error",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid patchMode "${patchMode}". Expected replace, append_row, or csv_upsert.`,
      });
    }

    if (scanSecrets) {
      assertNoSecretsInBuffer(nextBuf, canonical);
    }

    const res = commitRevisionLocked({
      configRoot: cfgRoot,
      state,
      realRoot,
      relPath: canonical,
      buffer: nextBuf,
      baseRev: effectiveBaseRev,
      actor: { kind: actorKind, agent: actorAgent },
      explicitMergeStrategy: explicitStrategy,
      isSandboxToken,
      allowInstructionWrites,
      materialize: true,
    });

    saveDriveState(cfgRoot, state);
    return {
      path: canonical,
      rev: res.rev,
      sha256: res.sha256,
      sizeBytes: res.sizeBytes,
      mergeStrategy: res.mergeStrategy,
      merged: res.merged,
      ...(res.conflictId ? { conflictId: res.conflictId } : {}),
    };
  });
}

export function moveDriveFile({
  drive = null,
  fromPath,
  toPath,
  baseRev = null,
  actorAgent = "local",
  isSandboxToken = false,
  allowInstructionWrites = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const src = normalizeDriveRelPath(fromPath);
  const dst = normalizeDriveRelPath(toPath);
  if (src === dst) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Source and destination paths must differ.",
    });
  }
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    reconcileDriveDiskLocked({ configRoot: cfgRoot, state });

    if (isSandboxToken && !allowInstructionWrites && (isProtectedInstructionPath(src) || isProtectedInstructionPath(dst))) {
      throw new DriveError({
        code: "protected_instruction_path",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Move involving protected agent-instruction path is blocked for sandbox tokens.`,
        details: { fromPath: src, toPath: dst, rule: "protected_instruction_path" },
      });
    }

    const srcMeta = ownGet(state.files, src);
    if (!srcMeta || srcMeta.deleted || !srcMeta.sha256) {
      throw new DriveError({
        code: "not_found",
        status: 404,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Source file not found: "${src}".`,
      });
    }
    if (baseRev && srcMeta.rev !== baseRev) {
      throw new DriveError({
        code: "revision_conflict",
        status: 409,
        exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
        message: `Source "${src}" has moved to ${srcMeta.rev} (expected ${baseRev}).`,
        details: { headRev: srcMeta.rev },
      });
    }

    const isCaseOnlyRename = foldCasePath(src) === foldCasePath(dst);

    // If overwriting an existing live destination file, account for the destroyed file
    // in the sliding-window mass-delete circuit breaker (D1-6).
    const dstExisting = ownGet(state.files, dst);
    if (!isCaseOnlyRename && dstExisting && !dstExisting.deleted) {
      const nowMs = Date.now();
      const breaker = evaluateMassDeleteBreaker(state, 1, nowMs);
      if (breaker.triggered) {
        throw new DriveError({
          code: "bulk_delete_held",
          status: 409,
          exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
          message: `Move overwrite of "${dst}" held by mass-delete circuit breaker (${breaker.reasons.join("; ")}).`,
          details: { path: dst, reasons: breaker.reasons },
        });
      }
      state.deleteEvents.push(nowMs);
    }

    const buf = readBlob(cfgRoot, state.driveId, srcMeta.sha256);
    const priorSrcHistory = [...(ownGet(state.fileHistory, src) || [])];

    // On case-only renames (e.g. docs/readme.md -> docs/README.md), unlink src BEFORE
    // materializing dst so case-insensitive filesystems (macOS APFS) don't delete dst afterwards.
    if (isCaseOnlyRename) {
      unlinkFileSafeContained(realRoot, src);
    }

    const writeRes = commitRevisionLocked({
      configRoot: cfgRoot,
      state,
      realRoot,
      relPath: dst,
      buffer: buf,
      excludeCollisionPath: src,
      extraParentRevs: [srcMeta.rev],
      actor: { kind: "agent", agent: actorAgent },
      isSandboxToken,
      allowInstructionWrites,
      materialize: true,
    });

    // Preserve full DAG history chain on the destination path.
    const dstHistory = ownGet(state.fileHistory, dst) || [];
    const mergedHistory = [...priorSrcHistory];
    for (const r of dstHistory) {
      if (!mergedHistory.includes(r)) mergedHistory.push(r);
    }
    state.fileHistory[dst] = mergedHistory;

    commitRevisionLocked({
      configRoot: cfgRoot,
      state,
      realRoot,
      relPath: src,
      buffer: null,
      deleted: true,
      actor: { kind: "agent", agent: actorAgent },
      isSandboxToken,
      allowInstructionWrites,
      materialize: !isCaseOnlyRename,
    });

    saveDriveState(cfgRoot, state);
    return {
      fromPath: src,
      toPath: dst,
      rev: writeRes.rev,
      sha256: writeRes.sha256,
      preservedHistoryCount: mergedHistory.length,
    };
  });
}

export function deleteDriveFiles({
  drive = null,
  paths = [],
  confirmBulkDelete = false,
  actorAgent = "local",
  isSandboxToken = false,
  allowInstructionWrites = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  if (!Array.isArray(paths) || paths.length === 0) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "delete requires a non-empty `paths` array.",
    });
  }
  const normalizedPaths = [...new Set(paths.map((p) => normalizeDriveRelPath(p)))];
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    reconcileDriveDiskLocked({ configRoot: cfgRoot, state });

    for (const rel of normalizedPaths) {
      if (isSandboxToken && !allowInstructionWrites && isProtectedInstructionPath(rel)) {
        throw new DriveError({
          code: "protected_instruction_path",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Delete of protected agent-instruction path "${rel}" is blocked for sandbox tokens.`,
          details: { path: rel, rule: "protected_instruction_path" },
        });
      }
    }

    const existingTargets = normalizedPaths.filter((p) => {
      const m = ownGet(state.files, p);
      return m && !m.deleted;
    });
    if (existingTargets.length === 0) {
      saveDriveState(cfgRoot, state);
      return { deleted: [], heldBatchId: null, heldCount: 0 };
    }

    const nowMs = Date.now();
    const allowBypass = Boolean(confirmBulkDelete) && !isSandboxToken;
    if (!allowBypass) {
      const check = evaluateMassDeleteBreaker(state, existingTargets.length, nowMs);
      if (check.triggered) {
        const added = appendHeldDeleteBatchDeduplicated(state, existingTargets, check.reasons, nowMs);
        const heldBatch = added.batch;
        if (added.addedCount > 0 && heldBatch) {
          appendWalEvent(cfgRoot, state.driveId, {
            op: "hold_deletes",
            heldBatchId: heldBatch.id,
            count: heldBatch.count,
            reasons: heldBatch.reasons,
          });
        }
        saveDriveState(cfgRoot, state);
        return {
          deleted: [],
          held: true,
          heldBatchId: heldBatch ? heldBatch.id : null,
          heldCount: added.totalHeldCount,
          reasons: check.reasons,
        };
      }
    }

    const deleted = [];
    for (const rel of existingTargets) {
      const res = commitRevisionLocked({
        configRoot: cfgRoot,
        state,
        realRoot,
        relPath: rel,
        buffer: null,
        deleted: true,
        actor: { kind: "agent", agent: actorAgent },
        isSandboxToken,
        allowInstructionWrites,
        materialize: true,
      });
      state.deleteEvents.push(nowMs);
      deleted.push({ path: rel, rev: res.rev });
    }

    saveDriveState(cfgRoot, state);
    return { deleted, held: false, heldBatchId: null, heldCount: 0 };
  });
}

export function confirmHeldDeletes({
  drive = null,
  expectedCount = null,
  actorAgent = "human",
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    const allHeldPaths = [...new Set((state.heldDeletes || []).flatMap((b) => b.paths || []))];
    if (allHeldPaths.length === 0) {
      return { confirmed: 0, paths: [] };
    }
    if (expectedCount !== null && expectedCount !== undefined && Number(expectedCount) !== allHeldPaths.length) {
      throw new DriveError({
        code: "delete_count_mismatch",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Expected --count ${allHeldPaths.length} to confirm held deletes (got ${expectedCount}).`,
        details: { heldCount: allHeldPaths.length },
      });
    }

    const nowMs = Date.now();
    for (const rel of allHeldPaths) {
      const existingMeta = ownGet(state.files, rel);
      if (existingMeta && !existingMeta.deleted) {
        commitRevisionLocked({
          configRoot: cfgRoot,
          state,
          realRoot,
          relPath: rel,
          buffer: null,
          deleted: true,
          actor: { kind: "human", agent: actorAgent },
          materialize: true,
        });
      }
      state.deleteEvents.push(nowMs);
    }
    state.heldDeletes = [];
    saveDriveState(cfgRoot, state);
    return { confirmed: allHeldPaths.length, paths: allHeldPaths };
  });
}

export function undoHeldDeletes({
  drive = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    const allHeldPaths = getUniqueHeldDeletePaths(state);
    const restored = [];

    for (const rel of allHeldPaths) {
      const meta = ownGet(state.files, rel);
      if (meta && !meta.deleted && meta.sha256) {
        const buf = readBlob(cfgRoot, state.driveId, meta.sha256);
        const mat = materializeFileAtomic(realRoot, rel, buf, { mode: 0o644 });
        state.echoCache[rel] = buildEchoCacheEntry(mat.stat, meta.sha256);
        restored.push(rel);
      }
    }
    state.heldDeletes = [];
    saveDriveState(cfgRoot, state);
    return { restoredCount: restored.length, paths: restored };
  });
}

export function getDriveHistory({
  drive = null,
  path: relPath,
  limit = 20,
  diffFromRev = null,
  diffToRev = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const maxItems = Math.max(1, Math.min(200, Number(limit) || 20));

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const fullHistory = ownGet(state.fileHistory, canonical) || [];
    const historySet = new Set(fullHistory);
    const revIds = [...fullHistory].reverse().slice(0, maxItems);
    const revisions = revIds
      .map((id) => ownGet(state.revisions, id))
      .filter(Boolean)
      .map((r) => ({
        rev: r.rev,
        shortRev: r.rev.slice(0, 11),
        parentRevs: r.parentRevs || [],
        actor: r.actor,
        mergeStrategy: r.mergeStrategy,
        sizeBytes: r.sizeBytes,
        deleted: Boolean(r.deleted),
        conflictId: r.conflictId || null,
        createdAt: r.createdAt,
      }));

    let unifiedDiff = null;
    if (diffFromRev) {
      const fromRec = historySet.has(diffFromRev) ? ownGet(state.revisions, diffFromRev) : null;
      const toRevId = diffToRev || (revIds[0] || null);
      const toRec = toRevId && historySet.has(toRevId) ? ownGet(state.revisions, toRevId) : null;
      if (!fromRec || !toRec) {
        throw new DriveError({
          code: "revision_not_found",
          status: 404,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Revision not found in history of "${canonical}".`,
        });
      }
      const textA = fromRec.blobSha256 ? readBlob(cfgRoot, state.driveId, fromRec.blobSha256).toString("utf8") : "";
      const textB = toRec.blobSha256 ? readBlob(cfgRoot, state.driveId, toRec.blobSha256).toString("utf8") : "";
      unifiedDiff = buildUnifiedDiff(textA, textB, {
        labelA: `${canonical}@${fromRec.rev}`,
        labelB: `${canonical}@${toRec.rev}`,
      });
    }

    return {
      path: canonical,
      revisions,
      ...(unifiedDiff !== null ? { unifiedDiff } : {}),
    };
  });
}

export function restoreDriveFile({
  drive = null,
  path: relPath,
  rev = null,
  fromTrash = false,
  actorAgent = "human",
  isSandboxToken = false,
  allowInstructionWrites = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);
    pruneExpiredTrash(state);

    let targetRevId = rev;
    let targetBlobSha = null;
    const trashEntry = ownGet(state.trash, canonical);

    if (fromTrash || (!targetRevId && trashEntry)) {
      if (!trashEntry) {
        throw new DriveError({
          code: "trash_not_found",
          status: 404,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `No 30-day soft-trash entry found for "${canonical}".`,
        });
      }
      targetRevId = targetRevId || trashEntry.lastRev;
      targetBlobSha = trashEntry.blobSha256;
    }

    if (!targetRevId) {
      throw new DriveError({
        code: "validation_error",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "restore requires a target revision ID or --from-trash.",
      });
    }

    const historySet = new Set(ownGet(state.fileHistory, canonical) || []);
    const revRec = ownGet(state.revisions, targetRevId);
    const revBelongsToFile = Boolean(
      historySet.has(targetRevId) ||
      (revRec && revRec.path === canonical) ||
      (trashEntry && trashEntry.lastRev === targetRevId),
    );
    if (!revBelongsToFile || (!revRec && !targetBlobSha)) {
      throw new DriveError({
        code: "revision_not_found",
        status: 404,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Revision "${targetRevId}" not found for "${canonical}".`,
      });
    }
    const sha = targetBlobSha || revRec.blobSha256;
    if (!sha) {
      throw new DriveError({
        code: "revision_is_tombstone",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Revision "${targetRevId}" is a deletion tombstone and cannot be restored as file content.`,
      });
    }

    const buf = readBlob(cfgRoot, state.driveId, sha);
    const commitRes = commitRevisionLocked({
      configRoot: cfgRoot,
      state,
      realRoot,
      relPath: canonical,
      buffer: buf,
      extraParentRevs: [targetRevId],
      actor: { kind: "human", agent: actorAgent },
      explicitMergeStrategy: "fast-forward",
      isSandboxToken,
      allowInstructionWrites,
      materialize: true,
    });

    saveDriveState(cfgRoot, state);
    return {
      path: canonical,
      restoredFromRev: targetRevId,
      newRev: commitRes.rev,
      sha256: commitRes.sha256,
    };
  });
}

export function manageDriveConflicts({
  drive = null,
  action = "list",
  conflictId = null,
  keep = null,
  customContent = null,
  allowFilePath = false,
  actorAgent = "human",
  isSandboxToken = false,
  allowInstructionWrites = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const normAction = String(action || "list").trim().toLowerCase();

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const realRoot = resolveCanonicalDriveRoot(state.mountPath);

    if (normAction === "list") {
      return {
        drive: state.slug,
        unresolvedCount: state.conflicts.filter((c) => c.status === "unresolved").length,
        conflicts: state.conflicts,
      };
    }

    if (normAction === "resolve") {
      if (!conflictId) {
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "Resolving a conflict requires `conflictId`.",
        });
      }
      const cnf = state.conflicts.find((c) => c.id === conflictId);
      if (!cnf) {
        throw new DriveError({
          code: "conflict_not_found",
          status: 404,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Conflict "${conflictId}" not found.`,
        });
      }
      if (cnf.status === "resolved") {
        throw new DriveError({
          code: "conflict_already_resolved",
          status: 409,
          exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
          message: `Conflict "${conflictId}" has already been resolved.`,
        });
      }

      const mode = String(keep || "ours").trim().toLowerCase();
      let chosenBuf;
      if (mode === "ours") {
        const oursSha = cnf.winnerSide === "theirs" ? cnf.oursSha256 : cnf.winnerSha256;
        chosenBuf = readBlob(cfgRoot, state.driveId, oursSha);
      } else if (mode === "theirs") {
        const theirsSha = cnf.winnerSide === "theirs" ? cnf.winnerSha256 : cnf.theirsSha256;
        chosenBuf = readBlob(cfgRoot, state.driveId, theirsSha);
      } else if (mode === "custom") {
        if (customContent === null || customContent === undefined) {
          throw new DriveError({
            code: "validation_error",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: 'Resolving with keep="custom" requires `customContent`.',
          });
        }
        chosenBuf = Buffer.isBuffer(customContent) ? customContent : Buffer.from(String(customContent), "utf8");
      } else if (allowFilePath && !isSandboxToken) {
        // Only permitted from human CLI; reject secret paths, symlinks, non-regular files, and oversized files.
        const rawKeep = String(keep || "");
        if (!rawKeep || isSecretRelPath(rawKeep) || isSecretRelPath(path.basename(rawKeep))) {
          throw new DriveError({
            code: "secret_file_excluded",
            status: 403,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: "Refused reading secret file for conflict resolution.",
          });
        }
        const resolvedCustomPath = path.resolve(rawKeep);
        let fd;
        try {
          const pre = fs.lstatSync(resolvedCustomPath);
          if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1) {
            throw new DriveError({
              code: "unsafe_file_type",
              status: 403,
              exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
              message: "Conflict resolution file must be a regular non-symlink, non-hardlinked file.",
            });
          }
          fd = fs.openSync(
            resolvedCustomPath,
            fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0),
          );
          const st = fs.fstatSync(fd);
          if (!st.isFile() || st.nlink !== 1 || st.size > 64 * 1024 * 1024) {
            throw new DriveError({
              code: "unsafe_file_type",
              status: 403,
              exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
              message: "Conflict resolution file failed regular-file or size check.",
            });
          }
          chosenBuf = fs.readFileSync(fd);
        } catch (err) {
          if (err instanceof DriveError) throw err;
          throw new DriveError({
            code: "validation_error",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: `Invalid keep path "${rawKeep}". Use ours, theirs, custom, or an existing regular file path.`,
          });
        } finally {
          if (fd !== undefined) {
            try {
              fs.closeSync(fd);
            } catch {}
          }
        }
      } else {
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Invalid keep option "${keep}". Expected ours, theirs, or custom.`,
        });
      }

      const commitRes = commitRevisionLocked({
        configRoot: cfgRoot,
        state,
        realRoot,
        relPath: cnf.path,
        buffer: chosenBuf,
        extraParentRevs: [cnf.winnerSide === "theirs" ? cnf.oursRev : cnf.theirsRev].filter(Boolean),
        actor: { kind: "human", agent: actorAgent },
        isSandboxToken,
        allowInstructionWrites,
        materialize: true,
      });

      cnf.status = "resolved";
      cnf.resolvedBy = mode;
      cnf.resolvedRev = commitRes.rev;
      cnf.resolvedAt = new Date().toISOString();
      syncConflictsJsonl(realRoot, state.conflicts);
      saveDriveState(cfgRoot, state);

      return {
        conflictId: cnf.id,
        path: cnf.path,
        status: "resolved",
        keep: mode,
        newRev: commitRes.rev,
      };
    }

    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid conflicts action "${action}". Expected list or resolve.`,
    });
  });
}

export function searchDrive({
  drive = null,
  query,
  mode = "keyword",
  glob = null,
  maxResults = 50,
  timeoutMs = 5000,
  forceFallback = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const state = loadDriveState(cfgRoot, rec.driveId);

  if (state.encryption === "e2ee" && (!state.mountPath || !fs.existsSync(state.mountPath))) {
    return {
      drive: state.slug,
      matches: [],
      truncated: false,
      e2eeLocalOnly: true,
      message: "This drive uses client-side E2EE. Mount it locally to search plaintext files.",
    };
  }

  const revByPath = new Map();
  for (const [p, meta] of Object.entries(state.files || {})) {
    if (meta && !meta.deleted) revByPath.set(p, meta.rev);
  }

  const res = searchDriveDirectory({
    mountPath: state.mountPath,
    query,
    mode,
    glob,
    maxResults,
    timeoutMs,
    revByPath,
    forceFallback,
  });
  return {
    drive: state.slug,
    matches: res.matches,
    truncated: res.truncated,
    ...(state.encryption === "e2ee" ? { e2eeLocalOnly: true } : {}),
  };
}

function buildStatusSummary(state, rec, { configRoot = null, env = process.env, homeDir = os.homedir() } = {}) {
  const unresolvedConflicts = (state.conflicts || []).filter((c) => c.status === "unresolved").length;
  const heldDeletes = state.heldDeletes || [];
  const heldCount = getUniqueHeldDeletePaths(state).length;
  const needsAttention = unresolvedConflicts > 0 || heldCount > 0;
  const liveFileCount = Object.values(state.files || {}).filter((f) => f && !f.deleted).length;
  let savedAuth = {};
  let authFile = null;
  if (configRoot) {
    try {
      savedAuth = loadRemoteAuth(configRoot, state.driveId);
      authFile = driveRemoteAuthFilePath(configRoot, state.driveId);
    } catch {}
  }
  const remoteInfo = buildSanitizedRemoteInfo({
    remote: state.remote || "local",
    slug: state.slug,
    encryption: state.encryption,
    remoteAuth: savedAuth,
    authFile,
    env,
    homeDir,
  });

  return {
    driveId: state.driveId,
    slug: state.slug,
    mountPath: state.mountPath,
    mounted: rec.mounted !== false,
    remote: state.remote,
    remoteDriver: remoteInfo.remoteDriver,
    remoteCategory: remoteInfo.remoteCategory,
    concurrencyMode: remoteInfo.concurrencyMode,
    remoteInfo,
    encryption: state.encryption,
    state: needsAttention ? "attention_needed" : "synced",
    headRev: state.headRev,
    shortHeadRev: state.headRev ? state.headRev.slice(0, 11) : null,
    seq: state.seq,
    liveFileCount,
    pendingOps: 0,
    unresolvedConflicts,
    heldDeletes,
    heldDeleteCount: heldCount,
    excludedSecretCount: (state.excludedSecrets || []).length,
    excludedSecrets: state.excludedSecrets || [],
    rejectedEntries: state.rejectedEntries || [],
  };
}

export async function getDriveStatus({
  drive = null,
  waitSeconds = 0,
  minRev = null,
  requireSynced = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const reg = loadRegistry(cfgRoot);
  if (!drive && Object.keys(reg.drives).length === 0) {
    return {
      empty: true,
      drives: [],
      message: "No Hivra Drives configured yet. Run `hivra-drive init my-workspace` to start.",
    };
  }

  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const maxWaitMs = Math.max(0, Math.min(120_000, Number(waitSeconds || 0) * 1000));
  const deadline = Date.now() + maxWaitMs;

  while (true) {
    const summary = withDriveLock(cfgRoot, rec.driveId, () => {
      const state = loadDriveState(cfgRoot, rec.driveId);
      if (rec.mounted !== false && fs.existsSync(state.mountPath)) {
        reconcileDriveDiskLocked({ configRoot: cfgRoot, state });
        saveDriveState(cfgRoot, state);
      }
      return {
        summary: buildStatusSummary(state, rec, { configRoot: cfgRoot, env, homeDir }),
        hasMinRev: !minRev || state.headRev === minRev || ownHas(state.revisions, minRev),
      };
    });

    const syncedOk = !requireSynced || (summary.summary.pendingOps === 0 && summary.summary.state === "synced");
    if (summary.hasMinRev && syncedOk) {
      return summary.summary;
    }

    if (Date.now() >= deadline) {
      if (summary.summary.state === "attention_needed") {
        throw new DriveError({
          code: "needs_attention",
          status: 409,
          exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
          message: `Drive "${summary.summary.slug}" requires attention (${summary.summary.unresolvedConflicts} conflicts, ${summary.summary.heldDeleteCount} held deletes).`,
          details: summary.summary,
        });
      }
      throw new DriveError({
        code: "timeout",
        status: 504,
        exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
        message: minRev
          ? `Timed out waiting for drive "${summary.summary.slug}" to reach revision ${minRev}.`
          : `Timed out waiting for drive "${summary.summary.slug}" to sync.`,
        details: summary.summary,
      });
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

/**
 * Bidirectional sync: reconciles local disk + pushes/pulls against any configured
 * RemoteStorageDriver (`hivra-cloud`, `s3://`, `r2://`, `gcs://`, `b2://`, `minio://`,
 * `tigris://`, `spaces://`, `http(s)://`, `sftp://`, `file://`, `webdav(s)://`, `rclone://`),
 * enforcing D1-1..D1-6 security guards, D1-3 pre-push secret scan, E2EE AAD binding,
 * and client-side SHA-256 verification on every download.
 */
export async function syncDrive({
  drive = null,
  authToken = null,
  timeoutMs = null,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  execFileImpl = undefined,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const diskActorName =
    typeof env?.HIVRA_AGENT_NAME === "string" && env.HIVRA_AGENT_NAME.trim()
      ? env.HIVRA_AGENT_NAME.trim().slice(0, 64)
      : "fs-watch";

  // Step 1: Local disk reconciliation.
  const localSnap = withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const reconcile = reconcileDriveDiskLocked({
      configRoot: cfgRoot,
      state,
      actor: { kind: diskActorName === "fs-watch" ? "human" : "agent", agent: diskActorName },
    });
    saveDriveState(cfgRoot, state);
    return {
      state: structuredClone(state),
      reconcile,
    };
  });

  const remote = localSnap.state.remote;
  if (!remote || remote === "local") {
    const status = buildStatusSummary(localSnap.state, rec, { configRoot: cfgRoot, env, homeDir });
    return {
      ...status,
      driver: status.remoteDriver,
      pushedCount: 0,
      pulledCount: 0,
      autoMergedCount: 0,
      mergedRemoteBranches: 0,
      reconciledCount: localSnap.reconcile.committed.length,
    };
  }

  const remoteAuth = loadRemoteAuth(cfgRoot, rec.driveId);
  const driver = createRemoteDriver({
    remoteUri: remote,
    slug: localSnap.state.slug,
    driveId: rec.driveId,
    mountPath: localSnap.state.mountPath,
    authToken,
    remoteAuth,
    allowInsecureHttp: Boolean(remoteAuth?.allowInsecureHttp),
    timeoutMs,
    fetchImpl,
    lookupImpl,
    execFileImpl,
    homeDir,
    env,
  });

  if (!driver) {
    const status = buildStatusSummary(localSnap.state, rec, { configRoot: cfgRoot, env, homeDir });
    return {
      ...status,
      driver: status.remoteDriver,
      pushedCount: 0,
      pulledCount: 0,
      autoMergedCount: 0,
      mergedRemoteBranches: 0,
      reconciledCount: localSnap.reconcile.committed.length,
    };
  }

  const caps = driver.getCapabilities();
  const isDagUnion = caps.concurrencyMode === "dag-union";
  const isE2ee = localSnap.state.encryption === "e2ee";
  const driveKey = isE2ee ? loadOrCreateDriveKey(cfgRoot, rec.driveId) : null;

  let pushedCount = 0;
  let pulledCount = 0;
  let autoMergedCount = 0;
  let mergedRemoteBranches = 0;
  const CHANGE_PAGE_LIMIT = 500;
  const MAX_CAS_RETRIES = 4;

  async function fetchVerifiedRawBlob(expectedSha, relPathForError) {
    const expectedNorm = String(expectedSha || "").toLowerCase();
    const rawBuf = await driver.fetchBlob({ sha256: expectedNorm, relPath: relPathForError });
    const actualSha = sha256Hex(rawBuf);
    if (!timingSafeSha256Equal(actualSha, expectedNorm)) {
      throw new DriveError({
        code: "blob_sha256_mismatch",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Downloaded blob digest mismatch for "${relPathForError}" (expected ${expectedNorm.slice(0, 12)}, got ${actualSha.slice(0, 12)}).`,
      });
    }
    return rawBuf;
  }

  // Paginated pull with pinned remoteDriveId, per-change E2EE AAD verification,
  // concurrent-create empty-base merge, DAG-union sibling merge (rclone), and mass-delete breaker.
  async function pullRemoteChanges() {
    const startSnap = withDriveLock(cfgRoot, rec.driveId, () => {
      const st = loadDriveState(cfgRoot, rec.driveId);
      return {
        cursor: st.remoteCursor || 0,
        remoteDriveId: st.remoteDriveId || null,
        knownRevIds: Object.keys(st.seenRemoteRevs || {}),
      };
    });

    let cursor = startSnap.cursor;
    let pinnedDriveId = startSnap.remoteDriveId;
    const knownRevSet = new Set(startSnap.knownRevIds);
    const allChanges = [];
    const allProcessedRevIds = [];

    const MAX_PULL_PAGES = 200;
    for (let pageNum = 0; pageNum < MAX_PULL_PAGES; pageNum += 1) {
      // P1-1: Capture prevKnownSize BEFORE pullChanges so pages of skipped events advance pagination cleanly!
      const prevKnownSize = knownRevSet.size;
      const page = await driver.pullChanges({
        cursor,
        limit: CHANGE_PAGE_LIMIT,
        pinnedDriveId,
        knownRevIds: knownRevSet,
      });

      if (page?.driveId) {
        if (pinnedDriveId && page.driveId !== pinnedDriveId) {
          throw new DriveError({
            code: "e2ee_decrypt_failed",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Remote driveId changed unexpectedly (pinned "${pinnedDriveId}", received "${page.driveId}").`,
          });
        }
        pinnedDriveId = page.driveId;
      }

      const pageChanges = Array.isArray(page?.changes) ? page.changes : [];
      for (const ch of pageChanges) {
        if (typeof ch?.rev === "string" && ch.rev.trim()) {
          knownRevSet.add(ch.rev.trim());
        }
      }
      if (Array.isArray(page?.processedRevIds)) {
        for (const revId of page.processedRevIds) {
          if (typeof revId === "string" && revId.trim()) {
            const trimmed = revId.trim();
            knownRevSet.add(trimmed);
            allProcessedRevIds.push(trimmed);
          }
        }
      }
      allChanges.push(...pageChanges);
      const nextCursor = typeof page?.nextCursor === "number" ? page.nextCursor : cursor;
      const hasMore = Boolean(page?.hasMore);
      if (
        !hasMore ||
        (!isDagUnion && nextCursor <= cursor) ||
        (isDagUnion && knownRevSet.size === prevKnownSize && pageChanges.length === 0)
      ) {
        cursor = Math.max(cursor, nextCursor);
        break;
      }
      cursor = nextCursor;
    }

    const effectiveDriveId = pinnedDriveId || null;
    const persistedSeenRevs = withDriveLock(cfgRoot, rec.driveId, () => {
      const st = loadDriveState(cfgRoot, rec.driveId);
      return { ...(st.seenRemoteRevs || {}) };
    });
    // Cache raw verified ciphertext/plaintext buffers by blobSha256, NEVER cached decrypted plaintext across changes!
    const rawBlobCache = new Map();
    const decryptedByChangeKey = new Map();
    const seenInBatch = new Map();
    const skipAlreadyAppliedIdx = new Set();

    for (let idx = 0; idx < allChanges.length; idx += 1) {
      const ch = allChanges[idx];
      const normPath = normalizeDriveRelPath(ch.path);
      if (isSecretRelPath(normPath)) continue; // Fail closed on secret paths from remote.

      const chRev = typeof ch.rev === "string" ? ch.rev.trim() : "";
      if (!chRev) {
        throw new DriveError({
          code: "invalid_remote_change",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote change for "${normPath}" is missing a revision ID.`,
        });
      }

      // D2-5 / P1-S4: Reject revision rollback replay (same revId replayed at a different seq or duplicated in batch).
      if (ownHas(persistedSeenRevs, chRev)) {
        if (persistedSeenRevs[chRev] === ch.seq || isDagUnion) {
          skipAlreadyAppliedIdx.add(idx);
          continue;
        }
        throw new DriveError({
          code: "e2ee_replay_detected",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote rollback/replay detected for "${normPath}": revision "${chRev}" was already seen at seq ${persistedSeenRevs[chRev]} (got seq ${ch.seq}).`,
        });
      }
      if (seenInBatch.has(chRev)) {
        throw new DriveError({
          code: "e2ee_replay_detected",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote replay detected for "${normPath}": duplicate revision "${chRev}" in change batch.`,
        });
      }
      seenInBatch.set(chRev, ch.seq);

      if (ch.deleted || !ch.blobSha256) continue;

      const shaKey = String(ch.blobSha256).toLowerCase();
      let rawBuf = rawBlobCache.get(shaKey);
      if (!rawBuf) {
        rawBuf = await fetchVerifiedRawBlob(shaKey, normPath);
        rawBlobCache.set(shaKey, rawBuf);
      }

      const changeKey = `${idx}:${ch.seq}:${chRev}:${normPath}`;
      if (isE2ee) {
        // D2-5 / P1-S4: Strictly bind AAD driveId to pinned remoteDriveId and revId to ch.rev (NEVER untrusted ch.aadDriveId / ch.aadRevId).
        if (!pinnedDriveId) {
          throw new DriveError({
            code: "e2ee_decrypt_failed",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Cannot decrypt E2EE change for "${normPath}" without a pinned remote driveId.`,
          });
        }
        if (ch.driveId && ch.driveId !== pinnedDriveId) {
          throw new DriveError({
            code: "e2ee_decrypt_failed",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Remote change driveId mismatch for "${normPath}".`,
          });
        }
        const plainBuf = decryptBlob({
          driveKey,
          envelope: rawBuf,
          driveId: pinnedDriveId,
          blobId: ch.blobId || ch.blobSha256,
          revId: chRev,
          relPath: normPath,
          expectedCiphertextSha256: ch.blobSha256,
        });
        decryptedByChangeKey.set(changeKey, plainBuf);
      } else {
        decryptedByChangeKey.set(changeKey, rawBuf);
      }
    }

    withDriveLock(cfgRoot, rec.driveId, () => {
      const state = loadDriveState(cfgRoot, rec.driveId);
      const realRoot = resolveCanonicalDriveRoot(state.mountPath);
      if (pinnedDriveId) {
        if (state.remoteDriveId && state.remoteDriveId !== pinnedDriveId) {
          throw new DriveError({
            code: "e2ee_decrypt_failed",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Remote driveId changed unexpectedly (pinned "${state.remoteDriveId}", received "${pinnedDriveId}").`,
          });
        }
        state.remoteDriveId = pinnedDriveId;
      }

      // Record all skipped/processed DAG revIds so subsequent syncs never re-fetch filtered events.
      for (const revId of allProcessedRevIds) {
        if (!ownHas(state.seenRemoteRevs, revId)) {
          state.seenRemoteRevs[revId] = 0;
        }
      }

      // Track paths that genuinely had unsynced local edits BEFORE applying this pulled batch
      // so DAG merge-commit subsumption can distinguish real local edits from transient in-batch merges.
      const hadPrePullUnsyncedLocalEdits = new Set();
      for (const [p, meta] of Object.entries(state.files || {})) {
        if (meta && !meta.deleted && meta.sha256 && meta.sha256 !== meta.lastSyncedSha256) {
          hadPrePullUnsyncedLocalEdits.add(p);
        }
      }

      // D1-6 hardening: evaluate net remote delete batch through the mass-delete circuit breaker.
      const finalRemoteActionByPath = new Map();
      const lastIdxByPath = new Map();
      for (let idx = 0; idx < allChanges.length; idx += 1) {
        const ch = allChanges[idx];
        const normPath = normalizeDriveRelPath(ch.path);
        if (isSecretRelPath(normPath)) continue;
        finalRemoteActionByPath.set(normPath, Boolean(ch.deleted));
        lastIdxByPath.set(normPath, idx);
        if (typeof ch.rev === "string" && ch.rev.trim()) {
          state.seenRemoteRevs[ch.rev.trim()] = ch.seq;
        }
      }
      const netRemoteDeletes = [];
      for (const [p, isDel] of finalRemoteActionByPath.entries()) {
        if (!isDel) continue;
        const latestIdx = lastIdxByPath.get(p);
        if (latestIdx !== undefined && skipAlreadyAppliedIdx.has(latestIdx)) continue;
        const local = ownGet(state.files, p);
        if (local && !local.deleted) netRemoteDeletes.push(p);
      }
      const heldRemoteDeletes = new Set();
      if (netRemoteDeletes.length > 0) {
        const nowMs = Date.now();
        const breaker = evaluateMassDeleteBreaker(state, netRemoteDeletes.length, nowMs);
        if (breaker.triggered) {
          const added = appendHeldDeleteBatchDeduplicated(state, netRemoteDeletes, breaker.reasons, nowMs);
          if (added.addedCount > 0 && added.batch) {
            appendWalEvent(cfgRoot, state.driveId, {
              op: "hold_deletes",
              heldBatchId: added.batch.id,
              count: added.batch.count,
              reasons: added.batch.reasons,
              source: "remote_pull",
            });
          }
          for (const p of netRemoteDeletes) heldRemoteDeletes.add(p);
        }
      }

      const nowMs = Date.now();
      let orderedIndices;
      if (isDagUnion) {
        // In lockless DAG-union mode (rclone), apply EVERY unseen event in deterministic order
        // so parallel sibling writes from multiple writers are union-merged without skipping any sibling!
        orderedIndices = [];
        for (let idx = 0; idx < allChanges.length; idx += 1) {
          const ch = allChanges[idx];
          const normPath = normalizeDriveRelPath(ch.path);
          if (isSecretRelPath(normPath)) continue;
          if (skipAlreadyAppliedIdx.has(idx)) continue;
          orderedIndices.push(idx);
        }
      } else {
        // In atomic CAS mode, process final remote deletes BEFORE live writes so case-only rename
        // roundtrips never collide on pull.
        const finalDeleteIndices = [];
        const finalLiveIndices = [];
        for (let idx = 0; idx < allChanges.length; idx += 1) {
          const ch = allChanges[idx];
          const normPath = normalizeDriveRelPath(ch.path);
          if (isSecretRelPath(normPath)) continue;
          if (lastIdxByPath.get(normPath) !== idx) continue;
          if (skipAlreadyAppliedIdx.has(idx)) continue;
          if (ch.deleted) {
            finalDeleteIndices.push(idx);
          } else {
            finalLiveIndices.push(idx);
          }
        }
        orderedIndices = [...finalDeleteIndices, ...finalLiveIndices];
      }

      for (const idx of orderedIndices) {
        const ch = allChanges[idx];
        const normPath = normalizeDriveRelPath(ch.path);
        const chParents = Array.isArray(ch.parentRevs) ? ch.parentRevs : ch.baseRev ? [ch.baseRev] : [];

        if (ch.deleted) {
          if (heldRemoteDeletes.has(normPath)) continue;
          const localEntry = ownGet(state.files, normPath);
          if (localEntry && !localEntry.deleted) {
            // P1-2: In lockless DAG-union mode, an unseen concurrent live edit wins over a concurrent delete!
            // Only apply the delete if ch descends from localEntry.remoteRev (and all pendingParentRevs)
            // with zero unsynced local edits; otherwise preserve the live file and record ch.rev in pendingParentRevs.
            if (isDagUnion || ch.isDagUnionEvent) {
              const hasUnsyncedLocal = localEntry.sha256 !== localEntry.lastSyncedSha256;
              const deleteSeesCurrent =
                !localEntry.remoteRev ||
                ch.baseRev === localEntry.remoteRev ||
                chParents.includes(localEntry.remoteRev);
              const existingPending = Array.isArray(localEntry.pendingParentRevs)
                ? localEntry.pendingParentRevs.filter(Boolean)
                : [];
              const deleteSeesPending = existingPending.every(
                (p) => p === ch.rev || p === ch.baseRev || chParents.includes(p),
              );
              if (hasUnsyncedLocal || !deleteSeesCurrent || !deleteSeesPending) {
                localEntry.pendingParentRevs = [
                  ...new Set([...existingPending, localEntry.remoteRev, ch.rev].filter(Boolean)),
                ];
                mergedRemoteBranches += 1;
                continue;
              }
            }
            commitRevisionLocked({
              configRoot: cfgRoot,
              state,
              realRoot,
              relPath: normPath,
              buffer: null,
              deleted: true,
              remoteDeleteSynced: true,
              actor: ch.actor || { kind: "agent", agent: "remote" },
              materialize: true,
            });
            if (ownHas(state.files, normPath)) {
              state.files[normPath].remoteRev = ch.rev;
              state.files[normPath].remoteDeleteSynced = true;
              state.files[normPath].lastSyncedSha256 = null;
              state.files[normPath].pendingParentRevs = null;
            }
            state.deleteEvents.push(nowMs);
            pulledCount += 1;
          } else if (localEntry && localEntry.deleted) {
            localEntry.remoteRev = ch.rev;
            localEntry.remoteDeleteSynced = true;
          }
          continue;
        }

        const changeKey = `${idx}:${ch.seq}:${ch.rev}:${normPath}`;
        const plainBuf = decryptedByChangeKey.get(changeKey);
        if (!plainBuf) continue;
        const plainSha = sha256Hex(plainBuf);
        // Persist remote plaintext blob locally so subsequent multi-round merges / CAS retries / DAG siblings
        // can always resolve base blobs accurately.
        writeBlob(cfgRoot, state.driveId, plainBuf);
        state.remoteRevBlobs[ch.rev] = plainSha;

        const localEntry = ownGet(state.files, normPath);
        const existingPending = Array.isArray(localEntry?.pendingParentRevs)
          ? localEntry.pendingParentRevs.filter(Boolean)
          : [];
        const subsumesPendingParents = Boolean(
          (isDagUnion || ch.isDagUnionEvent) &&
            existingPending.length > 0 &&
            existingPending.every((p) => p === ch.rev || p === ch.baseRev || chParents.includes(p)),
        );
        const canFastForwardMergedDag = Boolean(
          subsumesPendingParents && !hadPrePullUnsyncedLocalEdits.has(normPath),
        );

        if (localEntry && !localEntry.deleted && localEntry.sha256 === plainSha) {
          localEntry.remoteRev = ch.rev;
          localEntry.lastSyncedSha256 = plainSha;
          if (!existingPending.length || subsumesPendingParents) {
            localEntry.pendingParentRevs = null;
          }
          continue;
        }

        const hasUnsyncedLocalEdits = Boolean(
          !canFastForwardMergedDag &&
            localEntry &&
            !localEntry.deleted &&
            localEntry.sha256 !== localEntry.lastSyncedSha256,
        );
        const isDagSibling = Boolean(
          !canFastForwardMergedDag &&
            (isDagUnion || ch.isDagUnionEvent) &&
            localEntry &&
            !localEntry.deleted &&
            localEntry.remoteRev &&
            ch.baseRev !== localEntry.remoteRev &&
            !chParents.includes(localEntry.remoteRev),
        );
        const resurrectsConcurrentDelete = Boolean(
          (isDagUnion || ch.isDagUnionEvent) &&
            localEntry &&
            localEntry.deleted &&
            localEntry.remoteRev &&
            ch.baseRev !== localEntry.remoteRev &&
            !chParents.includes(localEntry.remoteRev),
        );

        let pulledBaseRev = null;
        let pulledBaseBuffer = null;
        let mergeAgainstEmptyBase = false;
        let nextPendingParents = null;

        if (canFastForwardMergedDag) {
          // Pulled DAG merge commit already subsumes every pending branch and peer had zero
          // unsynced local edits of its own: fast-forward cleanly without redundant 3-way merge.
          nextPendingParents = null;
        } else if (isDagSibling) {
          const siblingBaseSha = ch.baseRev ? ownGet(state.remoteRevBlobs, ch.baseRev) : null;
          if (siblingBaseSha) {
            try {
              pulledBaseBuffer = readBlob(cfgRoot, state.driveId, siblingBaseSha);
            } catch (err) {
              if (err?.code !== "blob_not_found") throw err;
            }
          }
          if (!pulledBaseBuffer) {
            mergeAgainstEmptyBase = true;
          }
          nextPendingParents = [...new Set([...existingPending, localEntry.remoteRev, ch.rev].filter(Boolean))];
        } else {
          if (resurrectsConcurrentDelete) {
            nextPendingParents = [...new Set([localEntry.remoteRev, ch.rev].filter(Boolean))];
          }
          pulledBaseRev =
            hasUnsyncedLocalEdits && localEntry.lastSyncedSha256
              ? (ownGet(state.fileHistory, normPath) || []).find(
                  (rid) => ownGet(state.revisions, rid)?.blobSha256 === localEntry.lastSyncedSha256,
                ) || null
              : null;
          if (hasUnsyncedLocalEdits && localEntry.lastSyncedSha256) {
            try {
              pulledBaseBuffer = readBlob(cfgRoot, state.driveId, localEntry.lastSyncedSha256);
            } catch (err) {
              if (err?.code !== "blob_not_found") throw err;
            }
          }
          // Concurrent creation: unsynced live local file that has never been synced + pulled remote create => 3-way merge against empty base.
          mergeAgainstEmptyBase = Boolean(hasUnsyncedLocalEdits && !localEntry.lastSyncedSha256);
        }

        const pullCommitRes = commitRevisionLocked({
          configRoot: cfgRoot,
          state,
          realRoot,
          relPath: normPath,
          buffer: plainBuf,
          baseRev: pulledBaseRev,
          baseBuffer: pulledBaseBuffer,
          mergeAgainstEmptyBase,
          actor: ch.actor || { kind: "agent", agent: "remote" },
          candidateSide: "theirs",
          materialize: true,
        });
        if (pullCommitRes?.merged) autoMergedCount += 1;
        if (isDagSibling || resurrectsConcurrentDelete) mergedRemoteBranches += 1;
        if (ownHas(state.files, normPath)) {
          state.files[normPath].remoteRev = ch.rev;
          // Track the exact plaintext SHA that the remote holds; if local merge produced different bytes,
          // state.files[normPath].sha256 !== plainSha triggers an immediate push of the merged result.
          state.files[normPath].lastSyncedSha256 = plainSha;
          state.files[normPath].pendingParentRevs = nextPendingParents;
        }
        pulledCount += 1;
      }

      if (typeof cursor === "number") {
        state.remoteCursor = Math.max(state.remoteCursor || 0, cursor);
      }
      saveDriveState(cfgRoot, state);
    });

    return { pinnedDriveId: effectiveDriveId };
  }

  // Step 2: Pull remote changes first so concurrent edits merge cleanly.
  let { pinnedDriveId: currentRemoteDriveId } = await pullRemoteChanges();

  // Collect paths needing push: unsynced delete tombstones MUST push BEFORE live creates/updates
  // so case-only rename roundtrips (e.g. readme.md -> README.md -> readme.md) never hit 409 case_collision.
  const pathsToPush = withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const deletePaths = [];
    const livePaths = [];
    for (const f of Object.values(state.files)) {
      if (!f || !f.path) continue;
      const hasPendingDagMerge = Array.isArray(f.pendingParentRevs) && f.pendingParentRevs.length > 0;
      if (f.deleted && f.remoteRev && !f.remoteDeleteSynced) {
        deletePaths.push(f.path);
      } else if (!f.deleted && f.sha256 && (f.sha256 !== f.lastSyncedSha256 || hasPendingDagMerge)) {
        livePaths.push(f.path);
      }
    }
    return [...deletePaths, ...livePaths];
  });

  // D1-3 upfront batch gate: scan EVERY candidate live file BEFORE initializing remote state
  // or uploading any blob so a batch containing a secret never partially pushes.
  for (const relPath of pathsToPush) {
    if (isSecretRelPath(relPath)) continue;
    const snap = withDriveLock(cfgRoot, rec.driveId, () => {
      const st = loadDriveState(cfgRoot, rec.driveId);
      const f = ownGet(st.files, relPath);
      return f && !f.deleted && f.sha256 && f.sha256 !== f.lastSyncedSha256 ? f.sha256 : null;
    });
    if (snap) {
      assertNoSecretsInBuffer(readBlob(cfgRoot, rec.driveId, snap), relPath);
    }
  }

  // For brand-new empty object-store / rclone remotes with E2EE enabled, initialize & pin one stable
  // remoteDriveId BEFORE encrypting the first blob so AAD driveId matches what all peers will pin!
  if (pathsToPush.length > 0 && !currentRemoteDriveId && typeof driver.ensureDriveId === "function") {
    const ensuredId = await driver.ensureDriveId({
      encryption: localSnap.state.encryption,
      pinnedDriveId: null,
    });
    if (ensuredId) {
      currentRemoteDriveId = ensuredId;
      withDriveLock(cfgRoot, rec.driveId, () => {
        const st = loadDriveState(cfgRoot, rec.driveId);
        if (!st.remoteDriveId) {
          st.remoteDriveId = ensuredId;
          saveDriveState(cfgRoot, st);
        }
      });
    }
  }

  let needsFollowUpPull = false;

  // Step 3: Push local files and tombstones with D1-1 + D1-3 pre-push secret scan & CAS retry.
  for (const relPath of pathsToPush) {
    if (isSecretRelPath(relPath)) continue;

    for (let attempt = 0; attempt < MAX_CAS_RETRIES; attempt += 1) {
      const entrySnap = withDriveLock(cfgRoot, rec.driveId, () => {
        const st = loadDriveState(cfgRoot, rec.driveId);
        const f = ownGet(st.files, relPath);
        return {
          entry: f ? { ...f } : null,
          pinnedRemoteDriveId: st.remoteDriveId || null,
          remoteDriveId: st.remoteDriveId || currentRemoteDriveId || st.driveId,
        };
      });
      const entry = entrySnap.entry;
      if (!entry) break;
      currentRemoteDriveId = entrySnap.remoteDriveId;

      if (entry.deleted) {
        if (!entry.remoteRev || entry.remoteDeleteSynced) break;
        const deleteRevId = makeId("rev");
        let commitBody;
        try {
          commitBody = await driver.commitRevision({
            path: entry.path,
            revId: deleteRevId,
            baseRev: entry.remoteRev,
            parentRevs: Array.isArray(entry.pendingParentRevs) ? entry.pendingParentRevs : [],
            deleted: true,
            encryption: localSnap.state.encryption,
            actor: entry.actor || { kind: "agent", agent: "local" },
            pinnedDriveId: entrySnap.pinnedRemoteDriveId,
          });
        } catch (err) {
          if (err instanceof DriveError && err.status === 409) {
            if (err.code !== "revision_conflict") throw err;
            ({ pinnedDriveId: currentRemoteDriveId } = await pullRemoteChanges());
            break;
          }
          throw err;
        }
        if (commitBody?.driveId && entrySnap.pinnedRemoteDriveId && commitBody.driveId !== entrySnap.pinnedRemoteDriveId) {
          throw new DriveError({
            code: "e2ee_decrypt_failed",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Remote driveId changed unexpectedly on delete commit (pinned "${entrySnap.pinnedRemoteDriveId}", received "${commitBody.driveId}").`,
          });
        }
        withDriveLock(cfgRoot, rec.driveId, () => {
          const st = loadDriveState(cfgRoot, rec.driveId);
          if (commitBody?.driveId) {
            if (st.remoteDriveId && st.remoteDriveId !== commitBody.driveId) {
              throw new DriveError({
                code: "e2ee_decrypt_failed",
                status: 400,
                exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
                message: `Remote driveId changed unexpectedly on delete commit (pinned "${st.remoteDriveId}", received "${commitBody.driveId}").`,
              });
            }
            st.remoteDriveId = commitBody.driveId;
          }
          const committedRev = commitBody?.rev || deleteRevId;
          if (typeof commitBody?.seq === "number") {
            if (committedRev) st.seenRemoteRevs[committedRev] = commitBody.seq;
            if (commitBody.seq === (st.remoteCursor || 0) + 1) {
              st.remoteCursor = commitBody.seq;
            } else if (commitBody.seq > (st.remoteCursor || 0) + 1) {
              needsFollowUpPull = true;
            }
          } else if (isDagUnion && committedRev) {
            st.seenRemoteRevs[committedRev] = (st.remoteCursor || 0) + 1;
          }
          const cur = ownGet(st.files, entry.path);
          if (cur && cur.deleted) {
            cur.remoteRev = committedRev || cur.remoteRev || null;
            cur.remoteDeleteSynced = true;
            cur.lastSyncedSha256 = null;
            cur.pendingParentRevs = null;
          }
          saveDriveState(cfgRoot, st);
        });
        pushedCount += 1;
        break;
      }

      const hasPendingDagMerge = Array.isArray(entry.pendingParentRevs) && entry.pendingParentRevs.length > 0;
      if (!entry.sha256 || (entry.sha256 === entry.lastSyncedSha256 && !hasPendingDagMerge)) break;

      const plainBuf = readBlob(cfgRoot, rec.driveId, entry.sha256);
      // D1-3: Streaming pre-push secret content scan BEFORE any bytes leave the machine!
      assertNoSecretsInBuffer(plainBuf, entry.path);

      let uploadBuf = plainBuf;
      let uploadSha = entry.sha256;
      let blobId = entry.sha256;
      // D2-5 / P1-S4: Generate a fresh unique client revId per push attempt so AAD revId === committed ch.rev.
      const clientRevId = makeId("rev");
      if (isE2ee) {
        blobId = makeId("blb");
        const enc = encryptBlob({
          driveKey,
          plaintext: plainBuf,
          driveId: currentRemoteDriveId,
          blobId,
          revId: clientRevId,
          relPath: entry.path,
        });
        uploadBuf = enc.envelope;
        uploadSha = enc.ciphertextSha256;
      }

      await driver.putBlob({
        sha256: uploadSha,
        buffer: uploadBuf,
        relPath: entry.path,
        encryption: localSnap.state.encryption,
      });

      let commitBody;
      try {
        commitBody = await driver.commitRevision({
          path: entry.path,
          revId: clientRevId,
          baseRev: entry.remoteRev || null,
          parentRevs: Array.isArray(entry.pendingParentRevs) ? entry.pendingParentRevs : [],
          candidateBlobSha256: uploadSha,
          blobId,
          deleted: false,
          encryption: localSnap.state.encryption,
          actor: entry.actor || { kind: "agent", agent: "local" },
          pinnedDriveId: entrySnap.pinnedRemoteDriveId,
        });
      } catch (err) {
        if (err instanceof DriveError && err.status === 409) {
          if (err.code !== "revision_conflict") throw err;
          // Remote head advanced (CAS conflict on server or S3/WebDAV/file/SFTP):
          // pull latest, decrypt & 3-way auto-merge locally, and retry CAS!
          if (attempt + 1 >= MAX_CAS_RETRIES) {
            throw new DriveError({
              code: err.code || "revision_conflict",
              status: 409,
              exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
              message: err.message || `Remote commit conflict on "${entry.path}" after ${MAX_CAS_RETRIES} retries.`,
              details: err.details || null,
            });
          }
          ({ pinnedDriveId: currentRemoteDriveId } = await pullRemoteChanges());
          continue;
        }
        throw err;
      }

      if (commitBody?.driveId && entrySnap.pinnedRemoteDriveId && commitBody.driveId !== entrySnap.pinnedRemoteDriveId) {
        throw new DriveError({
          code: "e2ee_decrypt_failed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote driveId changed unexpectedly on commit (pinned "${entrySnap.pinnedRemoteDriveId}", received "${commitBody.driveId}").`,
        });
      }
      const serverBlobSha = commitBody?.blobSha256 ? String(commitBody.blobSha256).toLowerCase() : null;
      if (isE2ee && serverBlobSha && serverBlobSha !== uploadSha.toLowerCase()) {
        throw new DriveError({
          code: "e2ee_decrypt_failed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote server returned an unexpected blob digest for E2EE commit on "${entry.path}".`,
        });
      }
      if (isE2ee && commitBody?.rev && commitBody.rev !== clientRevId) {
        throw new DriveError({
          code: "e2ee_decrypt_failed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote server returned mismatched revId for E2EE commit on "${entry.path}" (expected "${clientRevId}", got "${commitBody.rev}").`,
        });
      }
      let mergedPlainBuf = null;
      if (!isE2ee && serverBlobSha && serverBlobSha !== uploadSha.toLowerCase()) {
        // Server performed a CAS auto-merge: fetch + SHA-256-verify the merged bytes so this machine converges immediately!
        mergedPlainBuf = await fetchVerifiedRawBlob(serverBlobSha, entry.path);
      }

      withDriveLock(cfgRoot, rec.driveId, () => {
        const st = loadDriveState(cfgRoot, rec.driveId);
        const realRoot = resolveCanonicalDriveRoot(st.mountPath);
        if (commitBody?.driveId) {
          if (st.remoteDriveId && st.remoteDriveId !== commitBody.driveId) {
            throw new DriveError({
              code: "e2ee_decrypt_failed",
              status: 400,
              exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
              message: `Remote driveId changed unexpectedly on commit (pinned "${st.remoteDriveId}", received "${commitBody.driveId}").`,
            });
          }
          st.remoteDriveId = commitBody.driveId;
        }

        const committedRev = commitBody?.rev || clientRevId;
        if (mergedPlainBuf) {
          const mergedSha = sha256Hex(mergedPlainBuf);
          writeBlob(cfgRoot, st.driveId, mergedPlainBuf);
          if (committedRev) st.remoteRevBlobs[committedRev] = mergedSha;
          commitRevisionLocked({
            configRoot: cfgRoot,
            state: st,
            realRoot,
            relPath: entry.path,
            buffer: mergedPlainBuf,
            baseRev: entry.rev,
            actor: { kind: "agent", agent: "remote-merge" },
            candidateSide: "theirs",
            explicitMergeStrategy: commitBody?.mergeStrategy || null,
            materialize: true,
          });
          const cur = ownGet(st.files, entry.path);
          if (cur) {
            cur.remoteRev = committedRev || cur.remoteRev || null;
            cur.lastSyncedSha256 = mergedSha;
            cur.pendingParentRevs = null;
          }
        } else {
          if (committedRev) st.remoteRevBlobs[committedRev] = entry.sha256;
          const cur = ownGet(st.files, entry.path);
          if (cur) {
            cur.remoteRev = committedRev || cur.remoteRev || null;
            cur.lastSyncedSha256 = entry.sha256;
            cur.pendingParentRevs = null;
          }
        }

        // Advance remoteCursor ONLY when commit seq is strictly contiguous with our cursor;
        // otherwise leave remoteCursor un-jumped and run a follow-up pull pass so interleaved commits are never skipped.
        if (typeof commitBody?.seq === "number") {
          if (committedRev) st.seenRemoteRevs[committedRev] = commitBody.seq;
          if (commitBody.seq === (st.remoteCursor || 0) + 1) {
            st.remoteCursor = commitBody.seq;
          } else if (commitBody.seq > (st.remoteCursor || 0) + 1) {
            needsFollowUpPull = true;
          }
        } else if (isDagUnion && committedRev) {
          st.seenRemoteRevs[committedRev] = (st.remoteCursor || 0) + 1;
        }
        saveDriveState(cfgRoot, st);
      });
      pushedCount += 1;
      break;
    }
  }

  // Step 4: If any remote commits interleaved during push, pull them now so both devices converge completely.
  if (needsFollowUpPull) {
    await pullRemoteChanges();
  }

  const finalState = loadDriveState(cfgRoot, rec.driveId);
  const summary = buildStatusSummary(finalState, rec, { configRoot: cfgRoot, env, homeDir });
  return {
    ...summary,
    driver: summary.remoteDriver,
    remoteKind: caps.kind,
    remoteProvider: caps.provider,
    pushedCount,
    pulledCount,
    autoMergedCount,
    mergedRemoteBranches,
    reconciledCount: localSnap.reconcile.committed.length,
  };
}

/**
 * Local/Self-Hosted Scoped Drive Sync Token Manager (hvd_sync_...).
 * Token secret is returned ONCE on create, stored strictly as SHA-256 hash.
 */
export function manageDriveSandboxToken({
  action = "list",
  drive = null,
  folder = null,
  access = "read_write",
  ttlSeconds = 3600,
  allowInstructionWrites = false,
  tokenId = null,
  name = null,
  isSandboxToken = false,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  if (isSandboxToken) {
    throw new DriveError({
      code: "insufficient_scope",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: "Sandboxed callers cannot create, list, extend, or revoke drive sync tokens.",
    });
  }
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const act = String(action || "list").trim().toLowerCase();

  return withDriveLock(cfgRoot, rec.driveId, () => {
    const state = loadDriveState(cfgRoot, rec.driveId);
    state.tokens = state.tokens || {};

    if (act === "list") {
      const tokens = Object.values(state.tokens).map((t) => ({
        tokenId: t.tokenId,
        name: t.name,
        driveId: t.driveId,
        folder: t.folder,
        access: t.access,
        allowInstructionWrites: Boolean(t.allowInstructionWrites),
        revoked: Boolean(t.revoked),
        createdAt: t.createdAt,
        expiresAt: t.expiresAt,
      }));
      return { drive: state.slug, tokens };
    }

    if (act === "create") {
      const normAccess = access === "read" || access === "ro" ? "read" : access === "read_write" || access === "rw" ? "read_write" : null;
      if (!normAccess) {
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Invalid access "${access}". Expected read or read_write.`,
        });
      }
      const ttl = Number(ttlSeconds);
      if (!Number.isFinite(ttl) || ttl < 300 || ttl > 43200) {
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: "ttlSeconds must be between 300 and 43200.",
        });
      }
      const normFolder = folder ? normalizeDriveRelPath(folder, { allowEmpty: true }) : null;
      const id = makeId("tok");
      const rawSecret = `hvd_sync_${crypto.randomBytes(32).toString("hex")}`;
      const tokenHash = sha256Hex(rawSecret);
      const nowMs = Date.now();
      const record = {
        tokenId: id,
        name: name ? String(name).trim().slice(0, 64) : `sync-${id.slice(4, 10)}`,
        driveId: state.driveId,
        folder: normFolder,
        access: normAccess,
        allowInstructionWrites: Boolean(allowInstructionWrites) && normAccess === "read_write",
        tokenHash,
        revoked: false,
        createdAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + ttl * 1000).toISOString(),
      };
      state.tokens[id] = record;
      saveDriveState(cfgRoot, state);
      return {
        tokenId: id,
        name: record.name,
        drive: state.slug,
        folder: record.folder,
        access: record.access,
        allowInstructionWrites: record.allowInstructionWrites,
        expiresAt: record.expiresAt,
        token: rawSecret, // Shown ONCE on create; never logged or persisted in plaintext.
      };
    }

    if (act === "extend") {
      const safeTokenId = assertSafeTokenId(tokenId);
      if (!ownHas(state.tokens, safeTokenId)) {
        throw new DriveError({
          code: "token_not_found",
          status: 404,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Sync token "${safeTokenId}" not found.`,
        });
      }
      const tok = state.tokens[safeTokenId];
      if (tok.revoked) {
        throw new DriveError({
          code: "key_revoked",
          status: 401,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Sync token "${safeTokenId}" has been revoked.`,
        });
      }
      const ttl = Math.max(300, Math.min(43200, Number(ttlSeconds) || 3600));
      tok.expiresAt = new Date(Date.now() + ttl * 1000).toISOString();
      saveDriveState(cfgRoot, state);
      return { tokenId: safeTokenId, expiresAt: tok.expiresAt, extended: true };
    }

    if (act === "revoke") {
      const safeTokenId = assertSafeTokenId(tokenId);
      if (!ownHas(state.tokens, safeTokenId)) {
        throw new DriveError({
          code: "token_not_found",
          status: 404,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Sync token "${safeTokenId}" not found.`,
        });
      }
      state.tokens[safeTokenId].revoked = true;
      state.tokens[safeTokenId].revokedAt = new Date().toISOString();
      saveDriveState(cfgRoot, state);
      return { tokenId: safeTokenId, revoked: true };
    }

    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid sandbox_token action "${action}". Expected create, list, extend, or revoke.`,
    });
  });
}

function isExecutableAvailable(binName, env = process.env) {
  const cleaned = String(binName || "").trim();
  if (!cleaned) return false;
  if (cleaned.includes(path.sep) || cleaned.includes("/")) {
    try {
      fs.accessSync(cleaned, fs.constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
  const pathEnv = String(env?.PATH || "");
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    try {
      fs.accessSync(path.join(dir, cleaned), fs.constants.X_OK);
      return true;
    } catch {}
  }
  return false;
}

export function doctorDrive({ drive = null, configRoot, homeDir = os.homedir(), env = process.env, cwd = process.cwd() } = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const reg = loadRegistry(cfgRoot);
  const targets = drive ? [resolveDriveRecord(cfgRoot, drive, { cwd })] : Object.values(reg.drives);
  const checks = [];

  for (const rec of targets) {
    const state = loadDriveState(cfgRoot, rec.driveId);
    const mountExists = fs.existsSync(state.mountPath);
    const stateDirMode = fs.statSync(path.join(cfgRoot, rec.driveId)).mode & 0o777;
    const remoteAuthFile = driveRemoteAuthFilePath(cfgRoot, rec.driveId);
    let remoteAuthProtected = true;
    let remoteAuthExists = false;
    if (fs.existsSync(remoteAuthFile)) {
      remoteAuthExists = true;
      const lst = fs.lstatSync(remoteAuthFile);
      remoteAuthProtected = !lst.isSymbolicLink() && lst.isFile() && (lst.mode & 0o077) === 0;
    }
    let remoteKind = "local";
    let remoteProvider = "local";
    try {
      const auth = loadRemoteAuth(cfgRoot, rec.driveId);
      const parsed = parseRemoteUri(state.remote || "local", {
        allowInsecureHttp: Boolean(auth?.allowInsecureHttp),
      });
      remoteKind = parsed.kind;
      remoteProvider = parsed.provider;
    } catch {
      remoteKind = "invalid";
      remoteProvider = "invalid";
    }
    const remoteInfo = buildSanitizedRemoteInfo({
      remote: state.remote || "local",
      slug: state.slug,
      encryption: state.encryption,
      remoteAuth: (() => {
        try {
          return loadRemoteAuth(cfgRoot, rec.driveId);
        } catch {
          return {};
        }
      })(),
      authFile: remoteAuthFile,
      env,
      homeDir,
    });
    const unresolvedConflicts = (state.conflicts || []).filter((c) => c.status === "unresolved").length;
    const heldDeletes = getUniqueHeldDeletePaths(state).length;
    const binaryChecks = {};
    if (remoteKind === "rclone") {
      binaryChecks.rcloneBinaryAvailable = isExecutableAvailable(env?.HIVRA_DRIVE_RCLONE_BIN || "rclone", env);
    } else if (remoteKind === "sftp") {
      binaryChecks.sftpBinaryAvailable = isExecutableAvailable(env?.HIVRA_DRIVE_SFTP_BIN || "sftp", env);
    }
    checks.push({
      slug: state.slug,
      driveId: state.driveId,
      mountPath: state.mountPath,
      mountExists,
      externalStateProtected: (stateDirMode & 0o077) === 0,
      remoteAuthExists,
      remoteAuthProtected,
      authFilePermissionsOk: remoteAuthProtected,
      secretGuardActive: true,
      zeroKext: true,
      remote: state.remote,
      remoteKind,
      remoteProvider,
      remoteInfo,
      ...binaryChecks,
      encryption: state.encryption,
      unresolvedConflicts,
      heldDeletes,
      excludedSecretCount: (state.excludedSecrets || []).length,
      rejectedEntryCount: (state.rejectedEntries || []).length,
      healthy: mountExists && (stateDirMode & 0o077) === 0 && remoteAuthProtected,
    });
  }

  return {
    configRoot: cfgRoot,
    driveCount: checks.length,
    allHealthy: checks.every((c) => c.healthy),
    checks,
  };
}

/**
 * Zero-kext POSIX directory watcher with 150ms debounce, echo suppression,
 * periodic reconciliation, and debounced remote `syncDrive()` with exponential backoff.
 */
export function startDriveWatcher({
  drive = null,
  debounceMs = DEFAULT_DEBOUNCE_MS,
  reconcileIntervalMs = 10_000,
  remoteSync = true,
  remoteSyncDebounceMs = 1_500,
  remotePollIntervalMs = 15_000,
  maxBackoffMs = 300_000,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  execFileImpl = undefined,
  onSync = null,
  onError = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const state = loadDriveState(cfgRoot, rec.driveId);
  const realRoot = resolveCanonicalDriveRoot(state.mountPath);
  const diskActorName =
    typeof env?.HIVRA_AGENT_NAME === "string" && env.HIVRA_AGENT_NAME.trim()
      ? env.HIVRA_AGENT_NAME.trim().slice(0, 64)
      : "fs-watch";

  let timer = null;
  let remoteTimer = null;
  let remoteSyncInFlight = false;
  let remoteSyncPending = false;
  let consecutiveFailures = 0;
  let nextAllowedRemoteSyncMs = 0;
  let closed = false;

  const shouldRemoteSyncNow = () => {
    if (!remoteSync || closed) return false;
    try {
      const st = loadDriveState(cfgRoot, rec.driveId);
      return Boolean(st.remote && st.remote !== "local");
    } catch {
      return false;
    }
  };

  const runRemoteSync = async ({ force = false } = {}) => {
    if (closed || !shouldRemoteSyncNow()) return null;
    if (remoteSyncInFlight) {
      remoteSyncPending = true;
      return null;
    }
    const now = Date.now();
    if (!force && now < nextAllowedRemoteSyncMs) {
      scheduleRemoteSync(nextAllowedRemoteSyncMs - now);
      return null;
    }
    if (force && remoteTimer) {
      clearTimeout(remoteTimer);
      remoteTimer = null;
    }
    remoteSyncInFlight = true;
    remoteSyncPending = false;
    try {
      const syncRes = await syncDrive({
        drive: rec.driveId,
        fetchImpl,
        lookupImpl,
        execFileImpl,
        configRoot: cfgRoot,
        homeDir,
        env,
        cwd,
      });
      consecutiveFailures = 0;
      nextAllowedRemoteSyncMs = 0;
      if (remoteTimer) {
        clearTimeout(remoteTimer);
        remoteTimer = null;
      }
      if (!closed && typeof onSync === "function") {
        onSync({ kind: "remote_sync", ...syncRes });
      }
      return syncRes;
    } catch (err) {
      consecutiveFailures += 1;
      const baseDelay = Math.max(250, Math.min(remoteSyncDebounceMs, 5_000));
      const backoffMs = Math.min(maxBackoffMs, baseDelay * Math.pow(2, consecutiveFailures - 1));
      nextAllowedRemoteSyncMs = Date.now() + backoffMs;
      if (!closed && typeof onError === "function") onError(err);
      if (!closed) {
        scheduleRemoteSync(backoffMs);
      }
      return null;
    } finally {
      remoteSyncInFlight = false;
      if (remoteSyncPending && !closed) {
        remoteSyncPending = false;
        scheduleRemoteSync(Math.max(50, remoteSyncDebounceMs));
      }
    }
  };

  const scheduleRemoteSync = (delayMs = remoteSyncDebounceMs) => {
    if (closed || !remoteSync) return;
    if (remoteTimer) clearTimeout(remoteTimer);
    remoteTimer = setTimeout(() => {
      remoteTimer = null;
      void runRemoteSync();
    }, Math.max(25, delayMs));
    remoteTimer.unref?.();
  };

  const runReconcile = () => {
    if (closed) return;
    try {
      const res = withDriveLock(cfgRoot, rec.driveId, () => {
        const st = loadDriveState(cfgRoot, rec.driveId);
        const recRes = reconcileDriveDiskLocked({
          configRoot: cfgRoot,
          state: st,
          actor: { kind: diskActorName === "fs-watch" ? "human" : "agent", agent: diskActorName },
        });
        saveDriveState(cfgRoot, st);
        return recRes;
      });
      if (typeof onSync === "function") onSync(res);
      if (
        remoteSync &&
        shouldRemoteSyncNow() &&
        ((res?.committed?.length || 0) > 0 || (res?.deleted?.length || 0) > 0)
      ) {
        scheduleRemoteSync(remoteSyncDebounceMs);
      }
    } catch (err) {
      if (typeof onError === "function") onError(err);
    }
  };

  const scheduleReconcile = () => {
    if (closed) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(runReconcile, Math.max(25, debounceMs));
    timer.unref?.();
  };

  let watcher = null;
  try {
    watcher = fs.watch(realRoot, { recursive: true }, (_eventType, filename) => {
      if (filename && String(filename).includes(".hivra-tmp-")) return;
      scheduleReconcile();
    });
  } catch {
    // Fallback to non-recursive watch + periodic reconciliation on platforms where recursive watch is unavailable.
    watcher = fs.watch(realRoot, () => scheduleReconcile());
  }

  const interval = setInterval(runReconcile, Math.max(1000, reconcileIntervalMs));
  interval.unref?.();

  let remotePollInterval = null;
  if (remoteSync) {
    remotePollInterval = setInterval(() => {
      void runRemoteSync();
    }, Math.max(1000, remotePollIntervalMs));
    remotePollInterval.unref?.();
  }

  return {
    driveId: rec.driveId,
    slug: rec.slug,
    mountPath: realRoot,
    remoteSync: Boolean(remoteSync),
    trigger: runReconcile,
    triggerRemoteSync: () => runRemoteSync({ force: true }),
    getBackoffState: () => ({
      consecutiveFailures,
      nextAllowedRemoteSyncMs,
      remoteSyncInFlight,
    }),
    close() {
      closed = true;
      if (timer) clearTimeout(timer);
      if (remoteTimer) clearTimeout(remoteTimer);
      clearInterval(interval);
      if (remotePollInterval) clearInterval(remotePollInterval);
      try {
        watcher?.close();
      } catch {}
    },
  };
}
