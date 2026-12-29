/**
 * #3c SSH/SFTP Box Remote Driver (`sftp://[user@]host[:port]/path`).
 *
 * Zero server install required on the remote VPS/NAS/Mac mini:
 * - Strictly invokes `sftp` via `execFile` (NEVER shell interpolation).
 * - Uses `-b -` batch mode with `--` terminator before target host.
 * - Credentials NEVER appear in CLI argv (uses ssh-agent or identityFile from 0o600 remote-auth.json).
 * - Atomic temp-file upload + `rename` and atomic SFTP `mkdir .hivra.lock` CAS lock
 *   with content-hash ETag verification.
 */

import { execFile as nodeExecFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { sha256Hex } from "../store.mjs";
import { createCasObjectRemoteDriver } from "./object-cas-core.mjs";
import { MAX_REMOTE_BLOB_BYTES, stripLeadingTrailingSlashes, stripTrailingSlashes } from "./remote-driver.mjs";

const SAFE_SFTP_KEY_RE = /^[A-Za-z0-9._/-]+$/;
const CONTROL_OR_WS_RE = /[\x00-\x20\x7f"'`$;&|<>\\*?[\]]/;
const SFTP_LOCK_STALE_MS = 30_000;
const SFTP_EMPTY_LOCK_GRACE_MS = 3_000;

function formatBatchArg(rawPath) {
  const s = String(rawPath || "");
  if (/[\x00-\x1f\x7f\r\n"']/.test(s)) {
    throw new DriveError({
      code: "invalid_path",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Refused passing unsafe characters into SFTP batch script.",
    });
  }
  return /\s/.test(s) ? `"${s}"` : s;
}

function validateSftpRelKey(relKey) {
  const cleaned = stripLeadingTrailingSlashes(relKey);
  if (!cleaned || !SAFE_SFTP_KEY_RE.test(cleaned) || cleaned.includes("..") || cleaned.startsWith("-")) {
    throw new DriveError({
      code: "invalid_remote_key",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid SFTP object key "${relKey}".`,
    });
  }
  return cleaned;
}

function validateOptionalLocalPath(rawPath, label, { forbidWhitespace = false, forbidDevNull = false } = {}) {
  if (!rawPath) return null;
  const cleaned = String(rawPath).trim();
  if (
    !cleaned ||
    cleaned.startsWith("-") ||
    /[\x00-\x1f\x7f]/.test(cleaned) ||
    (forbidWhitespace && /[\s"'`]/.test(cleaned))
  ) {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid ${label} path.`,
    });
  }
  const resolved = path.resolve(cleaned);
  if (
    forbidDevNull &&
    (resolved === "/dev/null" || cleaned.toLowerCase() === "none" || cleaned.toLowerCase() === "nul")
  ) {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Refused insecure ${label} "${cleaned}" (disabling SSH host-key verification is forbidden).`,
    });
  }
  return resolved;
}

function execFileWithInput(execImpl, bin, args, { input = "", timeout = 30_000, env = process.env } = {}) {
  return new Promise((resolve, reject) => {
    const child = execImpl(
      bin,
      args,
      {
        encoding: "utf8",
        timeout,
        maxBuffer: 16 * 1024 * 1024,
        env,
      },
      (err, stdout, stderr) => {
        if (err) {
          if (err.code === "ENOENT") {
            reject(
              new DriveError({
                code: "sftp_not_installed",
                status: 400,
                exitCode: DRIVE_EXIT_CODES.VALIDATION,
                message:
                  "OpenSSH `sftp` binary not found in PATH. Install an OpenSSH client, or switch to Hivra Cloud (`hivra drive remote set hivra-cloud`) or `file://` / `https://`.",
                retryable: false,
              }),
            );
            return;
          }
          err.stdout = stdout;
          err.stderr = stderr;
          reject(err);
          return;
        }
        resolve({ stdout: String(stdout || ""), stderr: String(stderr || "") });
      },
    );
    if (child?.stdin) {
      child.stdin.end(input);
    }
  });
}

export function buildSftpExecArgs({
  user = null,
  host,
  port = 22,
  identityFile = null,
  knownHostsFile = null,
  strictHostKeyChecking = "yes",
} = {}) {
  const rawStrict = String(strictHostKeyChecking || "yes").trim().toLowerCase();
  if (rawStrict !== "yes" && rawStrict !== "accept-new") {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Unsupported strictHostKeyChecking "${strictHostKeyChecking}". Allowed values: "yes" (default) or "accept-new".`,
    });
  }
  const safeKnown = validateOptionalLocalPath(knownHostsFile, "SFTP knownHostsFile", {
    forbidWhitespace: true,
    forbidDevNull: true,
  });
  if (safeKnown && rawStrict === "accept-new") {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: 'Cannot combine custom knownHostsFile with strictHostKeyChecking="accept-new". Use strictHostKeyChecking="yes".',
    });
  }
  const args = [
    "-b",
    "-",
    "-o",
    "BatchMode=yes",
    "-o",
    `StrictHostKeyChecking=${rawStrict}`,
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "ConnectTimeout=15",
  ];
  if (port && Number(port) !== 22) {
    args.push("-P", String(Number(port)));
  }
  const safeKey = validateOptionalLocalPath(identityFile, "SFTP identityFile");
  if (safeKey) {
    args.push("-i", safeKey);
  }
  if (safeKnown) {
    args.push("-o", `UserKnownHostsFile=${safeKnown}`);
  }
  const rawUser = user ? String(user) : "";
  const rawHost = String(host || "");
  if (
    (rawUser && (rawUser.startsWith("-") || CONTROL_OR_WS_RE.test(rawUser))) ||
    !rawHost ||
    rawHost.startsWith("-") ||
    CONTROL_OR_WS_RE.test(rawHost)
  ) {
    throw new DriveError({
      code: "invalid_remote",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Invalid SFTP target host.",
    });
  }
  const hostTarget = rawHost.includes(":") ? `[${rawHost}]` : rawHost;
  const target = rawUser ? `${rawUser}@${hostTarget}` : hostTarget;
  args.push("--", target);
  return args;
}

export function createSftpObjectStore({
  parsedRemote,
  remoteAuth = {},
  lockStaleMs = SFTP_LOCK_STALE_MS,
  emptyLockGraceMs = SFTP_EMPTY_LOCK_GRACE_MS,
  execFileImpl = nodeExecFile,
  env = process.env,
} = {}) {
  // Security P1-3: NEVER read executable binary path from remote-auth.json (trusted env only).
  const sftpBin = String(env?.HIVRA_DRIVE_SFTP_BIN || "sftp").trim();
  if (!sftpBin || sftpBin.startsWith("-") || /[\x00-\x1f\x7f]/.test(sftpBin)) {
    throw new DriveError({
      code: "invalid_remote_auth",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Invalid SFTP binary path.",
    });
  }

  const remoteRoot = stripTrailingSlashes(parsedRemote.remotePath);
  const sftpArgs = buildSftpExecArgs({
    user: parsedRemote.user,
    host: parsedRemote.host,
    port: parsedRemote.port,
    identityFile:
      env?.HIVRA_DRIVE_SFTP_IDENTITY_FILE ||
      env?.HIVRA_DRIVE_SFTP_KEY_FILE ||
      remoteAuth?.identityFile ||
      null,
    knownHostsFile: env?.HIVRA_DRIVE_SFTP_KNOWN_HOSTS || remoteAuth?.knownHostsFile || null,
    strictHostKeyChecking: remoteAuth?.strictHostKeyChecking || "yes",
  });

  let dirsEnsured = false;

  async function runBatch(lines) {
    const script = `${lines.join("\n")}\n`;
    try {
      return await execFileWithInput(execFileImpl, sftpBin, sftpArgs, { input: script, env });
    } catch (err) {
      if (err instanceof DriveError) throw err;
      const msg = `${err?.stderr || ""} ${err?.message || ""}`.trim();
      if (/permission denied|publickey|host key verification failed|authentication/i.test(msg)) {
        throw new DriveError({
          code: "unauthorized",
          status: 401,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `SFTP authentication or host key check failed for "${parsedRemote.host}".`,
        });
      }
      throw new DriveError({
        code: "remote_unreachable",
        status: 503,
        exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
        message: `SFTP command failed on "${parsedRemote.host}": ${msg || "unknown error"}`,
        retryable: true,
      });
    }
  }

  async function ensureRemoteDirs() {
    if (dirsEnsured) return;
    const segs = remoteRoot.split("/").filter(Boolean);
    const lines = [];
    let acc = "";
    for (const seg of segs) {
      acc += `/${seg}`;
      lines.push(`-mkdir ${acc}`);
    }
    lines.push(`-mkdir ${remoteRoot}/blobs`, `-mkdir ${remoteRoot}/events`);
    await runBatch(lines);
    dirsEnsured = true;
  }

  async function downloadRawRemotePath(remoteFullPath, maxBytes = MAX_REMOTE_BLOB_BYTES) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-sftp-get-"));
    const localFile = path.join(tmpDir, "obj.bin");
    try {
      try {
        await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
          input: `get ${formatBatchArg(remoteFullPath)} ${formatBatchArg(localFile)}\n`,
          env,
        });
      } catch (err) {
        if (err instanceof DriveError) throw err;
        const msg = `${err?.stderr || ""} ${err?.message || ""}`;
        if (/not found|no such file|does not exist/i.test(msg)) {
          return null;
        }
        if (/permission denied|publickey|host key verification failed/i.test(msg)) {
          throw new DriveError({
            code: "unauthorized",
            status: 401,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `SFTP authentication failed for "${parsedRemote.host}".`,
          });
        }
        throw new DriveError({
          code: "remote_unreachable",
          status: 503,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `SFTP GET failed: ${msg.trim()}`,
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
          message: `SFTP object exceeds maximum size of ${maxBytes} bytes.`,
        });
      }
      const body = fs.readFileSync(localFile);
      return { body, etag: sha256Hex(body) };
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  async function downloadKeyWithSource(relKey) {
    const clean = validateSftpRelKey(relKey);
    const primary = await downloadRawRemotePath(`${remoteRoot}/${clean}`);
    if (primary) return { obj: primary, fromBackup: false };
    // Crash-recovery fallback: if a prior writer crashed mid-swap of head.json,
    // recover transparently from head.json.bak rather than resetting seq to 0.
    if (clean === "head.json") {
      const backup = await downloadRawRemotePath(`${remoteRoot}/head.json.bak`);
      if (backup) return { obj: backup, fromBackup: true };
    }
    return { obj: null, fromBackup: false };
  }

  async function downloadKey(relKey) {
    const { obj } = await downloadKeyWithSource(relKey);
    return obj;
  }

  async function reclaimStaleLockDir(lockDir) {
    // Atomically move .hivra.lock out of the way before removing so racing reclaimers
    // can NEVER delete a freshly acquired lock created by another peer!
    const staleDir = `${lockDir}.stale-${crypto.randomBytes(6).toString("hex")}`;
    try {
      await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
        input: `rename ${formatBatchArg(lockDir)} ${formatBatchArg(staleDir)}\n`,
        env,
      });
    } catch (err) {
      if (err instanceof DriveError) throw err;
      return false;
    }
    try {
      await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
        input: `-rm ${formatBatchArg(`${staleDir}/owner.json`)}\n-rmdir ${formatBatchArg(staleDir)}\n`,
        env,
      });
    } catch {}
    return true;
  }

  return {
    async withExclusiveLock(fn) {
      await ensureRemoteDirs();
      const lockDir = `${remoteRoot}/.hivra.lock`;
      const ownerPath = `${lockDir}/owner.json`;
      const lockToken = crypto.randomBytes(16).toString("hex");
      const deadline = Date.now() + 15_000;
      let locked = false;
      let missingOwnerSince = null;

      while (!locked) {
        try {
          await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
            input: `mkdir ${formatBatchArg(lockDir)}\n`,
            env,
          });
          locked = true;
          // Stamp unique lockToken + timestamp for fenced unlock & stale-lock recovery.
          const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-sftp-lck-"));
          const localOwner = path.join(tmpDir, "owner.json");
          try {
            fs.writeFileSync(
              localOwner,
              JSON.stringify({ pid: process.pid, at: Date.now(), lockToken }),
              { mode: 0o600 },
            );
            await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
              input: `put ${formatBatchArg(localOwner)} ${formatBatchArg(ownerPath)}\n`,
              env,
            });
          } catch (putOwnerErr) {
            locked = false;
            try {
              await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
                input: `-rmdir ${formatBatchArg(lockDir)}\n`,
                env,
              });
            } catch {}
            throw putOwnerErr;
          } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
          }
        } catch (err) {
          if (err instanceof DriveError) throw err;
          const msg = `${err?.stderr || ""} ${err?.message || ""}`;
          if (/permission denied|publickey|host key verification failed|authentication/i.test(msg)) {
            throw new DriveError({
              code: "unauthorized",
              status: 401,
              exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
              message: `SFTP authentication failed for "${parsedRemote.host}".`,
            });
          }
          // Check stale lock owner timestamp OR orphaned empty lock dir (crashed between mkdir and put owner.json).
          try {
            const ownerObj = await downloadRawRemotePath(ownerPath, 8192);
            if (ownerObj) {
              missingOwnerSince = null;
              let isStale = false;
              try {
                const parsedOwner = JSON.parse(ownerObj.body.toString("utf8"));
                isStale = !Number.isFinite(parsedOwner?.at) || Date.now() - parsedOwner.at > lockStaleMs;
              } catch {
                isStale = true;
              }
              if (isStale) {
                await reclaimStaleLockDir(lockDir);
                continue;
              }
            } else {
              if (missingOwnerSince === null) {
                missingOwnerSince = Date.now();
              } else if (Date.now() - missingOwnerSince >= emptyLockGraceMs) {
                missingOwnerSince = null;
                await reclaimStaleLockDir(lockDir);
                continue;
              }
            }
          } catch (probeErr) {
            if (probeErr instanceof DriveError) throw probeErr;
          }
          if (Date.now() > deadline) {
            throw new DriveError({
              code: "remote_lock_timeout",
              status: 503,
              exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
              message: `Timed out waiting for SFTP lock "${lockDir}".`,
              retryable: true,
            });
          }
          await new Promise((r) => setTimeout(r, 100));
        }
      }
      try {
        return await fn();
      } finally {
        // Fenced unlock: verify owner.json still carries OUR lockToken before releasing so
        // a reclaimed lock belonging to another active writer is NEVER deleted!
        try {
          const curOwner = await downloadRawRemotePath(ownerPath, 8192);
          if (curOwner) {
            const parsedOwner = JSON.parse(curOwner.body.toString("utf8"));
            if (parsedOwner?.lockToken === lockToken) {
              await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
                input: `-rm ${formatBatchArg(ownerPath)}\n-rmdir ${formatBatchArg(lockDir)}\n`,
                env,
              });
            }
          }
        } catch {}
      }
    },

    async getObject(relKey) {
      return downloadKey(relKey);
    },

    async putObject(relKey, buffer, { ifMatch = null, ifNoneMatch = null } = {}) {
      await ensureRemoteDirs();
      const clean = validateSftpRelKey(relKey);
      const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);

      let hadPrimary = false;
      let fromBackupOnly = false;
      if (ifNoneMatch === "*" || ifMatch !== null || clean === "head.json") {
        const { obj: existing, fromBackup } = await downloadKeyWithSource(clean);
        hadPrimary = existing !== null && !fromBackup;
        fromBackupOnly = existing !== null && fromBackup;
        if (ifNoneMatch === "*" && existing !== null) {
          return { etag: null, preconditionFailed: true };
        }
        if (ifMatch !== null && (existing === null || existing.etag !== ifMatch)) {
          return { etag: null, preconditionFailed: true };
        }
      }

      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-sftp-put-"));
      const localFile = path.join(tmpDir, "obj.bin");
      const remoteFinal = `${remoteRoot}/${clean}`;
      const remoteBak = `${remoteRoot}/${clean}.bak`;
      const remoteTmp = `${remoteRoot}/.hivra-tmp-${crypto.randomBytes(8).toString("hex")}`;
      try {
        fs.writeFileSync(localFile, buf, { mode: 0o600 });
        const batch = [`put ${formatBatchArg(localFile)} ${formatBatchArg(remoteTmp)}`];
        if (ifNoneMatch === "*") {
          // Immutable write: never remove existing target; rename fails if target raced into existence.
          batch.push(`rename ${formatBatchArg(remoteTmp)} ${formatBatchArg(remoteFinal)}`);
        } else if (clean === "head.json" && hadPrimary) {
          // Crash-safe backup-and-swap for head.json: preserve head.json.bak until new head.json is in place!
          batch.push(
            `-rm ${formatBatchArg(remoteBak)}`,
            `-rename ${formatBatchArg(remoteFinal)} ${formatBatchArg(remoteBak)}`,
            `rename ${formatBatchArg(remoteTmp)} ${formatBatchArg(remoteFinal)}`,
            `-rm ${formatBatchArg(remoteBak)}`,
          );
        } else if (clean === "head.json" && fromBackupOnly) {
          // Recovering from backup-only state (primary head.json missing): install new head.json
          // FIRST and only remove head.json.bak AFTER rename succeeds!
          batch.push(
            `rename ${formatBatchArg(remoteTmp)} ${formatBatchArg(remoteFinal)}`,
            `-rm ${formatBatchArg(remoteBak)}`,
          );
        } else {
          batch.push(
            `-rm ${formatBatchArg(remoteFinal)}`,
            `rename ${formatBatchArg(remoteTmp)} ${formatBatchArg(remoteFinal)}`,
          );
        }
        try {
          await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
            input: `${batch.join("\n")}\n`,
            env,
          });
        } catch (err) {
          if (err instanceof DriveError) throw err;
          // Clean up orphaned remote temp file on failure.
          try {
            await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
              input: `-rm ${formatBatchArg(remoteTmp)}\n`,
              env,
            });
          } catch {}
          // Only treat ifNoneMatch="*" failure as preconditionFailed when the target actually exists on remote!
          if (ifNoneMatch === "*") {
            const verifyExists = await downloadRawRemotePath(remoteFinal).catch(() => null);
            if (verifyExists !== null) {
              return { etag: null, preconditionFailed: true };
            }
          }
          const msg = `${err?.stderr || ""} ${err?.message || ""}`.trim();
          throw new DriveError({
            code: "remote_upload_failed",
            status: 503,
            exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
            message: `SFTP atomic PUT "${clean}" failed: ${msg}`,
            retryable: true,
          });
        }
        return { etag: sha256Hex(buf), preconditionFailed: false };
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    },

    async listObjects(relPrefix = "") {
      const clean = relPrefix ? validateSftpRelKey(relPrefix) : "";
      const targetDir = clean ? `${remoteRoot}/${clean}` : remoteRoot;
      try {
        const { stdout } = await execFileWithInput(execFileImpl, sftpBin, sftpArgs, {
          input: `ls -1 ${formatBatchArg(targetDir)}\n`,
          env,
        });
        const out = [];
        for (const rawLine of stdout.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (!line || line.startsWith("sftp>") || line.endsWith("/.") || line.endsWith("/..")) continue;
          const prefixBase = `${remoteRoot}/`;
          const rel = line.startsWith(prefixBase) ? line.slice(prefixBase.length) : clean ? `${clean}/${path.basename(line)}` : path.basename(line);
          if (SAFE_SFTP_KEY_RE.test(rel) && !rel.includes("..")) {
            out.push(rel);
          }
        }
        out.sort();
        return out;
      } catch (err) {
        if (err instanceof DriveError) throw err;
        const msg = `${err?.stderr || ""} ${err?.message || ""}`;
        if (/not found|no such file|does not exist/i.test(msg)) {
          return [];
        }
        throw new DriveError({
          code: "remote_sync_error",
          status: 503,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `SFTP listObjects("${clean}") failed: ${msg.trim()}`,
          retryable: true,
        });
      }
    },
  };
}

export function createSftpRemoteDriver({
  parsedRemote,
  slug,
  remoteAuth = {},
  execFileImpl = nodeExecFile,
  env = process.env,
} = {}) {
  const store = createSftpObjectStore({
    parsedRemote,
    remoteAuth,
    execFileImpl,
    env,
  });
  return createCasObjectRemoteDriver(store, {
    kind: "sftp",
    provider: "sftp",
    slug,
    isThirdPartyCloud: false,
  });
}
