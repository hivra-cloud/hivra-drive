/**
 * #3b Local / Mounted NAS / SMB / NFS Remote Driver (`file:///...`).
 *
 * Uses cross-process `withFileLock` + atomic temp-file + `rename` + content-hash ETag
 * CAS over a shared local or network-mounted POSIX directory (Synology, TrueNAS,
 * SMB, NFS, Tailscale mount, external volume) with symlink containment and
 * recursive-mount protection.
 */

import fs from "node:fs";
import path from "node:path";

import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { assertSafeAncestors, writeStateFileAtomic } from "../path-safety.mjs";
import { sha256Hex, withFileLock } from "../store.mjs";
import { createCasObjectRemoteDriver } from "./object-cas-core.mjs";
import { MAX_REMOTE_BLOB_BYTES, stripLeadingTrailingSlashes } from "./remote-driver.mjs";

const SAFE_OBJ_KEY_RE = /^[A-Za-z0-9._/-]+$/;

function normalizeObjectKey(relKey) {
  const cleaned = stripLeadingTrailingSlashes(relKey);
  if (!cleaned || !SAFE_OBJ_KEY_RE.test(cleaned) || cleaned.includes("..")) {
    throw new DriveError({
      code: "invalid_remote_key",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid remote object key "${relKey}".`,
    });
  }
  return cleaned;
}

function assertNonOverlappingMount(remoteRoot, mountPath) {
  if (!mountPath) return;
  const normRemote = path.resolve(remoteRoot);
  const normMount = path.resolve(mountPath);
  const relMountInRemote = path.relative(normRemote, normMount);
  const relRemoteInMount = path.relative(normMount, normRemote);
  const sameOrNested =
    normRemote === normMount ||
    (relMountInRemote !== "" && !relMountInRemote.startsWith("..") && !path.isAbsolute(relMountInRemote)) ||
    (relRemoteInMount !== "" && !relRemoteInMount.startsWith("..") && !path.isAbsolute(relRemoteInMount));
  if (sameOrNested) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `file:// remote path "${normRemote}" must not overlap with the mounted drive folder "${normMount}".`,
    });
  }
}

export function createFileObjectStore({ rootPath, mountPath = null } = {}) {
  const absRoot = path.resolve(String(rootPath || ""));
  assertNonOverlappingMount(absRoot, mountPath);
  fs.mkdirSync(absRoot, { recursive: true, mode: 0o700 });
  const realRoot = fs.realpathSync(absRoot);
  if (mountPath && fs.existsSync(mountPath)) {
    assertNonOverlappingMount(realRoot, fs.realpathSync(mountPath));
  }

  function resolveKeyPath(relKey) {
    const clean = normalizeObjectKey(relKey);
    const full = path.resolve(realRoot, clean);
    const rel = path.relative(realRoot, full);
    if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new DriveError({
        code: "path_traversal",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: "Remote file key escapes storage root.",
      });
    }
    return { clean, full };
  }

  function readFileContained(clean, full) {
    assertSafeAncestors(realRoot, clean);
    let fd;
    try {
      const pre = fs.lstatSync(full);
      if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink !== 1) {
        throw new DriveError({
          code: "unsafe_file_type",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: "Refused reading symlink or hardlinked object inside file:// remote.",
        });
      }
      fd = fs.openSync(
        full,
        fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0),
      );
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1) {
        throw new DriveError({
          code: "unsafe_file_type",
          status: 403,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: "Refused reading non-regular object inside file:// remote.",
        });
      }
      if (st.size > MAX_REMOTE_BLOB_BYTES) {
        throw new DriveError({
          code: "payload_too_large",
          status: 413,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `file:// remote object exceeds ${MAX_REMOTE_BLOB_BYTES} byte limit.`,
        });
      }
      return fs.readFileSync(fd);
    } catch (err) {
      if (err?.code === "ENOENT") return null;
      throw err;
    } finally {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {}
      }
    }
  }

  return {
    rootPath: realRoot,

    async withExclusiveLock(fn) {
      // Async-safe file lock using an exclusive lockfile in realRoot.
      const lockPath = path.join(realRoot, ".hivra-remote.lock");
      let result;
      // Acquire lock synchronously around state checks? Because fn() is async,
      // wrap synchronous lock operations or use async lock acquisition.
      const lockOwner = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      const openFlags =
        fs.constants.O_WRONLY |
        fs.constants.O_CREAT |
        fs.constants.O_EXCL |
        (fs.constants.O_NOFOLLOW || 0);
      const deadline = Date.now() + 15_000;
      let acquiredStat = null;

      while (true) {
        let fd;
        try {
          fd = fs.openSync(lockPath, openFlags, 0o600);
          fs.writeSync(fd, JSON.stringify({ pid: process.pid, at: Date.now(), lockOwner }));
          acquiredStat = fs.fstatSync(fd);
          fs.closeSync(fd);
          fd = undefined;
          break;
        } catch (err) {
          if (fd !== undefined) {
            try {
              fs.closeSync(fd);
            } catch {}
          }
          if (err?.code !== "EEXIST") throw err;
          try {
            const st = fs.lstatSync(lockPath);
            if (Date.now() - st.mtimeMs > 30_000) {
              // Serialize stale-lock reclamation and verify (dev, ino) before unlink so a fresh lock is never deleted!
              withFileLock(`${lockPath}.reclaim`, () => {
                try {
                  const curSt = fs.lstatSync(lockPath);
                  if (curSt.dev === st.dev && curSt.ino === st.ino && Date.now() - curSt.mtimeMs > 30_000) {
                    fs.unlinkSync(lockPath);
                  }
                } catch {}
              });
              continue;
            }
          } catch {}
          if (Date.now() > deadline) {
            throw new DriveError({
              code: "remote_lock_timeout",
              status: 503,
              exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
              message: "Timed out waiting for file:// remote lock.",
              retryable: true,
            });
          }
          await new Promise((r) => setTimeout(r, 15));
        }
      }

      try {
        result = await fn();
        return result;
      } finally {
        try {
          const cur = fs.lstatSync(lockPath);
          if (acquiredStat && cur.dev === acquiredStat.dev && cur.ino === acquiredStat.ino) {
            fs.unlinkSync(lockPath);
          }
        } catch {}
      }
    },

    async getObject(relKey) {
      const { clean, full } = resolveKeyPath(relKey);
      const body = readFileContained(clean, full);
      if (!body) return null;
      return { body, etag: sha256Hex(body) };
    },

    async putObject(relKey, buffer, { ifMatch = null, ifNoneMatch = null } = {}) {
      const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
      const { clean, full } = resolveKeyPath(relKey);
      return withFileLock(path.join(realRoot, ".hivra-put.lock"), () => {
        const existing = readFileContained(clean, full);
        if (ifNoneMatch === "*" && existing !== null) {
          return { etag: null, preconditionFailed: true };
        }
        if (ifMatch !== null) {
          const curEtag = existing !== null ? sha256Hex(existing) : null;
          if (curEtag !== ifMatch) {
            return { etag: null, preconditionFailed: true };
          }
        }
        assertSafeAncestors(realRoot, clean);
        writeStateFileAtomic(full, buf, { mode: 0o600 });
        return { etag: sha256Hex(buf), preconditionFailed: false };
      });
    },

    async listObjects(relPrefix = "") {
      const cleanPrefix = relPrefix ? normalizeObjectKey(relPrefix) : "";
      const startDir = cleanPrefix ? path.resolve(realRoot, cleanPrefix) : realRoot;
      if (cleanPrefix) {
        assertSafeAncestors(realRoot, cleanPrefix);
      }
      try {
        const startSt = fs.lstatSync(startDir);
        if (startSt.isSymbolicLink() || !startSt.isDirectory()) return [];
      } catch (err) {
        if (err?.code === "ENOENT") return [];
        throw err;
      }
      const out = [];
      function walk(dir, depth) {
        if (depth > 8) return;
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          if (ent.name.startsWith(".hivra-")) continue;
          const full = path.join(dir, ent.name);
          if (ent.isSymbolicLink()) continue;
          if (ent.isDirectory()) {
            walk(full, depth + 1);
          } else if (ent.isFile()) {
            out.push(path.relative(realRoot, full).replaceAll("\\", "/"));
          }
        }
      }
      walk(startDir, 0);
      out.sort();
      return out;
    },
  };
}

export function createFileRemoteDriver({ parsedRemote, slug, mountPath = null } = {}) {
  const store = createFileObjectStore({
    rootPath: parsedRemote.rootPath,
    mountPath,
  });
  return createCasObjectRemoteDriver(store, {
    kind: "file",
    provider: "file-nas",
    slug,
    isThirdPartyCloud: false,
  });
}
