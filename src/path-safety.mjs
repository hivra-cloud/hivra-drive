import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import { normalizeSegmentLinear } from "./secret-guard.mjs";

export const MAX_SEGMENT_BYTES = 255;
export const MAX_PATH_BYTES = 1024;
export const MAX_PATH_DEPTH = 32;

const ILLEGAL_CHARS_PATTERN = /[:*?"<>|]/;
const WINDOWS_RESERVED_NAMES = new Set([
  "con",
  "prn",
  "aux",
  "nul",
  "com1",
  "com2",
  "com3",
  "com4",
  "com5",
  "com6",
  "com7",
  "com8",
  "com9",
  "lpt1",
  "lpt2",
  "lpt3",
  "lpt4",
  "lpt5",
  "lpt6",
  "lpt7",
  "lpt8",
  "lpt9",
]);

function hasControlChar(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function isWindowsReservedSegment(seg) {
  const normalized = normalizeSegmentLinear(seg);
  if (!normalized) return false;
  const dotIdx = normalized.indexOf(".");
  const rawStem = dotIdx === -1 ? normalized : normalized.slice(0, dotIdx);
  const stem = normalizeSegmentLinear(rawStem);
  return WINDOWS_RESERVED_NAMES.has(stem);
}

/**
 * D1-2: Strict canonical POSIX relative path validation.
 */
export function normalizeDriveRelPath(rawPath, { allowEmpty = false } = {}) {
  if (typeof rawPath !== "string") {
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Path must be a string.",
    });
  }
  const str = rawPath.trim();
  if (!str) {
    if (allowEmpty) return "";
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Path cannot be empty.",
    });
  }
  if (str.includes("\0") || hasControlChar(str)) {
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Path contains forbidden NUL or control characters.",
    });
  }
  if (str.startsWith("/") || str.startsWith("\\") || /^[A-Za-z]:/.test(str)) {
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Absolute paths are not allowed: "${rawPath}".`,
    });
  }
  if (str.includes("\\")) {
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Backslashes are not allowed in drive paths: "${rawPath}".`,
    });
  }

  const rawSegments = str.split("/");
  if (rawSegments.length > MAX_PATH_DEPTH) {
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Path exceeds maximum depth of ${MAX_PATH_DEPTH} segments.`,
    });
  }

  const cleanSegments = [];
  for (const rawSeg of rawSegments) {
    const trimmedSeg = rawSeg.trim();
    if (!rawSeg || !trimmedSeg || trimmedSeg === "." || trimmedSeg === "..") {
      throw new DriveError({
        code: "path_traversal",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Path traversal or empty segment rejected: "${rawPath}".`,
      });
    }
    const nfcSeg = rawSeg.normalize("NFC");
    const linearSeg = normalizeSegmentLinear(nfcSeg);
    if (!linearSeg || linearSeg === "." || linearSeg === "..") {
      throw new DriveError({
        code: "path_traversal",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Path traversal or empty segment rejected: "${rawPath}".`,
      });
    }
    if (ILLEGAL_CHARS_PATTERN.test(nfcSeg)) {
      throw new DriveError({
        code: "invalid_path",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Path segment contains illegal characters: "${nfcSeg}".`,
      });
    }
    if (Buffer.byteLength(nfcSeg, "utf8") > MAX_SEGMENT_BYTES) {
      throw new DriveError({
        code: "invalid_path",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Path segment exceeds ${MAX_SEGMENT_BYTES} UTF-8 bytes.`,
      });
    }
    if (isWindowsReservedSegment(nfcSeg)) {
      throw new DriveError({
        code: "invalid_path",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Path segment uses a reserved device name: "${nfcSeg}".`,
      });
    }
    cleanSegments.push(nfcSeg);
  }

  const canonical = cleanSegments.join("/");
  if (Buffer.byteLength(canonical, "utf8") > MAX_PATH_BYTES) {
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Path exceeds maximum length of ${MAX_PATH_BYTES} UTF-8 bytes.`,
    });
  }
  return canonical;
}

/**
 * Canonical case-folded path key for case-insensitive collision detection (D1-2).
 */
export function foldCasePath(relPath) {
  const canonical = normalizeDriveRelPath(relPath);
  return canonical
    .split("/")
    .map((seg) => normalizeSegmentLinear(seg))
    .join("/");
}

/**
 * Checks whether `candidateRelPath` collides case-insensitively with an existing
 * live path in `existingRelPaths` that has a different exact spelling.
 */
export function assertNoCaseCollision(candidateRelPath, existingRelPaths, { excludePath = null } = {}) {
  const canonical = normalizeDriveRelPath(candidateRelPath);
  const folded = foldCasePath(canonical);
  for (const existing of existingRelPaths) {
    if (existing === canonical || (excludePath && existing === excludePath)) continue;
    try {
      if (foldCasePath(existing) === folded) {
        throw new DriveError({
          code: "case_collision",
          status: 409,
          exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
          message: `Case-insensitive path collision between "${canonical}" and existing "${existing}".`,
          details: { path: canonical, existingPath: existing },
        });
      }
    } catch (err) {
      if (err instanceof DriveError) throw err;
    }
  }
}

function isSpecialOrNonRegular(st) {
  return (
    st.isSymbolicLink() ||
    st.isFIFO() ||
    st.isSocket() ||
    st.isCharacterDevice() ||
    st.isBlockDevice()
  );
}

/**
 * Resolves and validates the canonical drive root directory.
 */
export function resolveCanonicalDriveRoot(mountPath) {
  const resolved = path.resolve(String(mountPath || ""));
  const st = fs.lstatSync(resolved);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new DriveError({
      code: "invalid_mount_root",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Mount path must be a real directory (not a symlink): "${resolved}".`,
    });
  }
  return fs.realpathSync(resolved);
}

/**
 * Walks every ancestor component from `realRoot` down to the parent of `relPath`
 * via `lstatSync`, rejecting symlinks, special files, or non-directories.
 */
export function assertSafeAncestors(realRoot, relPath, { createParents = false, dirMode = 0o755 } = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  const parts = canonical.split("/");
  const parentParts = parts.slice(0, -1);
  let cursor = realRoot;

  for (const part of parentParts) {
    cursor = path.join(cursor, part);
    let st = null;
    try {
      st = fs.lstatSync(cursor);
    } catch (err) {
      if (err?.code === "ENOENT") {
        if (!createParents) {
          return { parentDir: path.join(realRoot, ...parentParts), targetPath: path.join(realRoot, ...parts), parentStat: null };
        }
        try {
          fs.mkdirSync(cursor, { mode: dirMode });
        } catch (mkErr) {
          if (mkErr?.code !== "EEXIST") throw mkErr;
        }
        st = fs.lstatSync(cursor);
      } else {
        throw err;
      }
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new DriveError({
        code: "symlink_or_unsafe_ancestor",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refused unsafe or symlinked ancestor directory for "${canonical}".`,
      });
    }
  }

  const parentStat = fs.lstatSync(cursor);
  if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
    throw new DriveError({
      code: "symlink_or_unsafe_ancestor",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Refused unsafe parent directory for "${canonical}".`,
    });
  }

  const targetPath = path.join(cursor, parts[parts.length - 1]);
  const relBack = path.relative(realRoot, targetPath);
  if (!relBack || relBack === ".." || relBack.startsWith(`..${path.sep}`) || path.isAbsolute(relBack)) {
    throw new DriveError({
      code: "path_escape",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Path escapes drive root: "${canonical}".`,
    });
  }

  return { parentDir: cursor, targetPath, parentStat };
}

/**
 * D1-2: TOCTOU-safe contained read using O_RDONLY | O_NOFOLLOW + fstat
 * checking S_ISREG and st.nlink === 1 (blocks symlink swaps and hardlink escapes).
 */
export function readFileSafeContained(realRoot, relPath, { maxBytes = 64 * 1024 * 1024 } = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  const { targetPath } = assertSafeAncestors(realRoot, canonical, { createParents: false });

  // Quick pre-check via lstat so special files (FIFOs!) never block open().
  let preStat;
  try {
    preStat = fs.lstatSync(targetPath);
  } catch (err) {
    if (err?.code === "ENOENT") {
      throw new DriveError({
        code: "not_found",
        status: 404,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `File not found: "${canonical}".`,
      });
    }
    throw err;
  }

  if (isSpecialOrNonRegular(preStat) || !preStat.isFile()) {
    throw new DriveError({
      code: "unsafe_file_type",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Refused reading non-regular or symlinked file: "${canonical}".`,
    });
  }
  if (preStat.nlink !== 1) {
    throw new DriveError({
      code: "hardlink_rejected",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Refused reading hardlinked file (nlink=${preStat.nlink}): "${canonical}".`,
    });
  }

  const openFlags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW || 0) |
    (fs.constants.O_NONBLOCK || 0);

  let fd;
  try {
    fd = fs.openSync(targetPath, openFlags);
  } catch (err) {
    if (err?.code === "ELOOP" || err?.code === "EMLINK") {
      throw new DriveError({
        code: "symlink_rejected",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refused following symbolic link: "${canonical}".`,
      });
    }
    if (err?.code === "ENOENT") {
      throw new DriveError({
        code: "not_found",
        status: 404,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `File not found: "${canonical}".`,
      });
    }
    throw err;
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || isSpecialOrNonRegular(st)) {
      throw new DriveError({
        code: "unsafe_file_type",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refused non-regular file descriptor: "${canonical}".`,
      });
    }
    if (st.nlink !== 1) {
      throw new DriveError({
        code: "hardlink_rejected",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refused hardlinked file (nlink=${st.nlink}): "${canonical}".`,
      });
    }
    if (st.size > maxBytes) {
      throw new DriveError({
        code: "file_too_large",
        status: 413,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `File "${canonical}" (${st.size} bytes) exceeds limit (${maxBytes} bytes).`,
        details: { maxFileBytes: maxBytes, sizeBytes: st.size },
      });
    }

    // Post-open intermediate-ancestor TOCTOU verification: ensure parent realpath stays inside realRoot
    // and targetPath still refers to the exact same inode we opened.
    const realParent = fs.realpathSync(path.dirname(targetPath));
    if (realParent !== realRoot && !realParent.startsWith(`${realRoot}${path.sep}`)) {
      throw new DriveError({
        code: "path_escape",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Ancestor directory escaped drive root during read of "${canonical}".`,
      });
    }
    const postTargetStat = fs.lstatSync(targetPath);
    if (postTargetStat.isSymbolicLink() || postTargetStat.ino !== st.ino || postTargetStat.dev !== st.dev) {
      throw new DriveError({
        code: "toctou_target_changed",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Target changed during read of "${canonical}".`,
      });
    }

    const chunks = [];
    let total = 0;
    const chunkBuf = Buffer.allocUnsafe(64 * 1024);
    while (true) {
      const bytesRead = fs.readSync(fd, chunkBuf, 0, chunkBuf.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new DriveError({
          code: "file_too_large",
          status: 413,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `File "${canonical}" exceeded limit (${maxBytes} bytes) during read.`,
          details: { maxFileBytes: maxBytes },
        });
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
    }
    return {
      buffer: Buffer.concat(chunks, total),
      stat: st,
    };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // Ignore close error.
    }
  }
}

/**
 * D1-2: TOCTOU-safe atomic materialization via O_CREAT | O_EXCL | O_NOFOLLOW
 * temp file (stripping setuid/setgid/sticky/world-write bits) + fsync +
 * parent lstat re-verification + atomic rename.
 */
export function materializeFileAtomic(realRoot, relPath, content, { mode = 0o644 } = {}) {
  const canonical = normalizeDriveRelPath(relPath);
  const buffer = Buffer.isBuffer(content) ? content : Buffer.from(String(content ?? ""), "utf8");
  const { parentDir, targetPath, parentStat } = assertSafeAncestors(realRoot, canonical, { createParents: true });

  // Refuse overwriting an existing symlink, special file, directory, or hardlink.
  try {
    const existingStat = fs.lstatSync(targetPath);
    if (isSpecialOrNonRegular(existingStat) || !existingStat.isFile()) {
      throw new DriveError({
        code: "unsafe_file_type",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refused overwriting symlink or non-regular path: "${canonical}".`,
      });
    }
    if (existingStat.nlink !== 1) {
      throw new DriveError({
        code: "hardlink_rejected",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Refused overwriting hardlinked file (nlink=${existingStat.nlink}): "${canonical}".`,
      });
    }
  } catch (err) {
    if (err instanceof DriveError) throw err;
    if (err?.code !== "ENOENT") throw err;
  }

  // Re-verify parent directory resolves strictly inside realRoot before creating temp file.
  const preRealParent = fs.realpathSync(parentDir);
  if (preRealParent !== realRoot && !preRealParent.startsWith(`${realRoot}${path.sep}`)) {
    throw new DriveError({
      code: "path_escape",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Parent directory escaped drive root before materializing "${canonical}".`,
    });
  }

  // Strip setuid (04000), setgid (02000), sticky (01000), and world-write (0002) bits.
  const safeMode = (mode & 0o775) & ~0o002;
  const tmpName = `.hivra-tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(6).toString("hex")}`;
  const tmpPath = path.join(parentDir, tmpName);
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);

  let fd;
  try {
    fd = fs.openSync(tmpPath, openFlags, safeMode);
    let offset = 0;
    while (offset < buffer.length) {
      const written = fs.writeSync(fd, buffer, offset, buffer.length - offset);
      offset += written;
    }
    try {
      fs.fchmodSync(fd, safeMode);
    } catch {
      // Ignore on filesystems without POSIX fchmod.
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;

    // Re-verify parent directory identity immediately before atomic rename.
    const postParentStat = fs.lstatSync(parentDir);
    if (
      postParentStat.isSymbolicLink() ||
      !postParentStat.isDirectory() ||
      postParentStat.ino !== parentStat.ino ||
      postParentStat.dev !== parentStat.dev
    ) {
      throw new DriveError({
        code: "toctou_parent_changed",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `Parent directory changed during materialization of "${canonical}".`,
      });
    }

    fs.renameSync(tmpPath, targetPath);
    const finalStat = fs.lstatSync(targetPath);
    return { targetPath, stat: finalStat };
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {}
    throw err;
  }
}

/**
 * Safely unlinks a file inside the drive after validating ancestors, non-symlink,
 * regular file, and nlink === 1.
 */
export function unlinkFileSafeContained(realRoot, relPath) {
  const canonical = normalizeDriveRelPath(relPath);
  const { targetPath } = assertSafeAncestors(realRoot, canonical, { createParents: false });
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err?.code === "ENOENT") return false;
    throw err;
  }
  if (isSpecialOrNonRegular(st) || !st.isFile()) {
    throw new DriveError({
      code: "unsafe_file_type",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Refused unlinking symlink or non-regular file: "${canonical}".`,
    });
  }
  if (st.nlink !== 1) {
    throw new DriveError({
      code: "hardlink_rejected",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `Refused unlinking hardlinked file: "${canonical}".`,
    });
  }
  fs.unlinkSync(targetPath);
  return true;
}

/**
 * Atomic 0o600 state file writer for `~/.config/hivra/drives/<driveId>/` (0o700 dir).
 */
export function writeStateFileAtomic(filePath, content, { mode = 0o600 } = {}) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {}
  const buffer = Buffer.isBuffer(content) ? content : Buffer.from(String(content ?? ""), "utf8");
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString("hex")}`;
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(tmpPath, openFlags, mode);
    let offset = 0;
    while (offset < buffer.length) {
      offset += fs.writeSync(fd, buffer, offset, buffer.length - offset);
    }
    try {
      fs.fchmodSync(fd, mode);
    } catch {}
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {}
    throw err;
  }
}
