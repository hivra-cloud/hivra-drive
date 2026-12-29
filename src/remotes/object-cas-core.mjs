/**
 * Shared Stateless CAS Object-Store Remote Driver.
 *
 * Powers S3-compatible buckets (s3/r2/gcs/b2/minio/tigris/spaces), WebDAV,
 * SSH/SFTP boxes, and mounted NAS/file:// folders with zero sidecar database:
 *
 *   <prefix>/blobs/<sha256>                 immutable content-addressed blobs (If-None-Match: *)
 *   <prefix>/events/<pad12(seq)>-<rev>.json immutable revision event log (If-None-Match: *)
 *   <prefix>/head.json                      atomic CAS head manifest (If-Match: <ETag>)
 *
 * Enforces every D1-1..D1-6 & P1-S4 invariant identically across all CAS backends:
 * - Secret relPath rejection (D1-1) & plaintext pre-push secret scan (D1-3)
 * - Case-insensitive path collision check against live remote files (D1-2)
 * - SHA-256 verification on every uploaded & downloaded blob (D1-5)
 * - Stable pinned driveId, locked encryption mode, unique revId (P1-S4)
 * - Disjoint-file automatic CAS rebase + same-file 409 revision_conflict handoff
 */

import { E2EE_AUTH_TAG_BYTES, E2EE_IV_BYTES, E2EE_MAGIC, E2EE_SALT_BYTES, E2EE_VERSION } from "../e2ee.mjs";
import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { assertNoCaseCollision, normalizeDriveRelPath } from "../path-safety.mjs";
import { isSecretRelPath } from "../secret-guard.mjs";
import { assertNoSecretsInBuffer } from "../secret-scanner.mjs";
import {
  isForbiddenProtoKey,
  makeId,
  ownGet,
  ownHas,
  sha256Hex,
  toNullProtoMap,
} from "../store.mjs";
import { MAX_REMOTE_BLOB_BYTES, MAX_REMOTE_JSON_BYTES, timingSafeSha256Equal } from "./remote-driver.mjs";

const MAX_INLINE_EVENTS = 2000;
const MAX_HEAD_CAS_RETRIES = 6;
const MIN_E2EE_ENVELOPE_BYTES = 4 + 1 + E2EE_SALT_BYTES + E2EE_IV_BYTES + E2EE_AUTH_TAG_BYTES;

function isValidE2eeEnvelopeHeader(buf) {
  return (
    Buffer.isBuffer(buf) &&
    buf.length >= MIN_E2EE_ENVELOPE_BYTES &&
    buf.subarray(0, 4).equals(E2EE_MAGIC) &&
    buf.readUInt8(4) === E2EE_VERSION
  );
}

export function padSeq(seq) {
  return String(Math.max(0, Number(seq) || 0)).padStart(12, "0");
}

export function eventObjectKey(seq, revId) {
  return `events/${padSeq(seq)}-${revId}.json`;
}

export function blobObjectKey(sha256) {
  const norm = String(sha256 || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(norm)) {
    throw new DriveError({
      code: "invalid_blob_hash",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Invalid blob SHA-256 digest.",
    });
  }
  return `blobs/${norm}`;
}

function hydrateHeadManifest(rawObj, fallbackSlug) {
  if (!rawObj || typeof rawObj !== "object" || Array.isArray(rawObj)) {
    throw new DriveError({
      code: "invalid_remote_manifest",
      status: 500,
      exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
      message: "Remote head.json manifest is malformed.",
    });
  }
  return {
    schemaVersion: 1,
    driveId: typeof rawObj.driveId === "string" && rawObj.driveId.trim() ? rawObj.driveId.trim() : makeId("drv"),
    slug: typeof rawObj.slug === "string" && rawObj.slug.trim() ? rawObj.slug.trim() : fallbackSlug,
    encryption: rawObj.encryption === "e2ee" ? "e2ee" : rawObj.encryption === "standard" ? "standard" : null,
    seq: Number.isInteger(rawObj.seq) && rawObj.seq >= 0 ? rawObj.seq : 0,
    files: toNullProtoMap(rawObj.files),
    seenRevs: toNullProtoMap(rawObj.seenRevs),
    events: Array.isArray(rawObj.events) ? rawObj.events : [],
    minInlineSeq: Number.isInteger(rawObj.minInlineSeq) ? rawObj.minInlineSeq : 1,
    updatedAt: rawObj.updatedAt || new Date().toISOString(),
  };
}

/**
 * Wraps any ObjectStore (`{ getObject, putObject, listObjects?, withExclusiveLock? }`)
 * into a full `RemoteStorageDriver` with atomic ETag CAS and immutable event log.
 */
export function createCasObjectRemoteDriver(store, { kind, provider, slug, isThirdPartyCloud = false } = {}) {
  async function runMaybeLocked(fn) {
    if (typeof store.withExclusiveLock === "function") {
      return store.withExclusiveLock(fn);
    }
    return fn();
  }

  async function readHead() {
    const obj = await store.getObject("head.json");
    if (!obj) return { head: null, etag: null };
    if (obj.body.length > MAX_REMOTE_JSON_BYTES) {
      throw new DriveError({
        code: "payload_too_large",
        status: 413,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Remote head.json exceeds ${MAX_REMOTE_JSON_BYTES} byte limit.`,
      });
    }
    let parsed;
    try {
      parsed = JSON.parse(obj.body.toString("utf8"));
    } catch {
      throw new DriveError({
        code: "invalid_remote_manifest",
        status: 500,
        exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
        message: "Failed to parse remote head.json.",
      });
    }
    return {
      head: hydrateHeadManifest(parsed, slug),
      etag: obj.etag || sha256Hex(obj.body),
    };
  }

  async function loadOlderEventsFromLog(cursor, limit, head) {
    if (typeof store.listObjects !== "function") {
      return { changes: [], lastScannedSeq: cursor, hasMore: false };
    }
    const listed = await store.listObjects("events/");
    const matching = [];
    for (const key of listed) {
      const m = key.match(/(?:^|\/)events\/(\d{12})-([a-zA-Z0-9_-]+)\.json$/);
      if (!m) continue;
      const seq = Number(m[1]);
      const revId = m[2];
      // P1-2: Strictly filter to committed events present in head.seenRevs at this exact seq
      // so orphaned aborted CAS-retry event objects are NEVER replayed!
      if (seq > cursor && ownGet(head.seenRevs, revId) === seq) {
        matching.push({ seq, revId, key: `events/${m[1]}-${m[2]}.json` });
      }
    }
    matching.sort((a, b) => a.seq - b.seq);
    const slice = matching.slice(0, limit);
    const out = [];
    let lastScannedSeq = cursor;
    for (const item of slice) {
      lastScannedSeq = Math.max(lastScannedSeq, item.seq);
      const evObj = await store.getObject(item.key);
      if (!evObj) continue;
      if (evObj.body.length > MAX_REMOTE_JSON_BYTES) {
        throw new DriveError({
          code: "payload_too_large",
          status: 413,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Remote event object "${item.key}" exceeds ${MAX_REMOTE_JSON_BYTES} byte limit.`,
        });
      }
      const parsed = JSON.parse(evObj.body.toString("utf8"));
      if (parsed.rev !== item.revId || parsed.seq !== item.seq) {
        throw new DriveError({
          code: "invalid_remote_change",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote event "${item.key}" metadata mismatch.`,
        });
      }
      if (parsed.driveId && parsed.driveId !== head.driveId) {
        throw new DriveError({
          code: "e2ee_decrypt_failed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote event driveId mismatch (expected "${head.driveId}", got "${parsed.driveId}").`,
        });
      }
      out.push(parsed);
    }
    return {
      changes: out,
      lastScannedSeq,
      hasMore: matching.length > slice.length || (lastScannedSeq > cursor && lastScannedSeq < head.seq),
    };
  }

  function synthesizeSnapshotChanges(cursor, limit, head) {
    // Fallback for stores without listObjects (e.g., WebDAV) when head.events was truncated past MAX_INLINE_EVENTS:
    // emit synthetic snapshot events for BOTH live files and delete tombstones committed in (cursor, minInlineSeq)
    // so offline clients returning past MAX_INLINE_EVENTS never retain or resurrect deleted files!
    const minInline = head.minInlineSeq || 1;
    const preInline = [];
    for (const [relPath, meta] of Object.entries(head.files || {})) {
      if (!meta || !meta.rev) continue;
      const seq = Number(meta.seq || 0);
      if (seq > cursor && seq < minInline) {
        const isDeleted = Boolean(meta.deleted);
        preInline.push({
          driveId: head.driveId,
          rev: meta.rev,
          seq,
          path: relPath,
          baseRev: null,
          blobSha256: isDeleted ? null : meta.sha256,
          blobId: isDeleted ? null : meta.blobId || meta.sha256,
          deleted: isDeleted,
          actor: { kind: "agent", agent: "remote" },
          mergeStrategy: "fast-forward",
          hasConflict: false,
          createdAt: meta.updatedAt || head.updatedAt,
        });
      }
    }
    preInline.sort((a, b) => a.seq - b.seq);
    const inlineAfter = head.events.filter((e) => e && typeof e.seq === "number" && e.seq > cursor);
    return [...preInline, ...inlineAfter].slice(0, limit);
  }

  return {
    getCapabilities() {
      return {
        kind,
        provider,
        supportsAtomicCas: true,
        supportsServerMerge: false,
        requiresE2eeRecommendation: Boolean(isThirdPartyCloud),
        concurrencyMode: "cas",
      };
    },

    async pullChanges({ cursor = 0, limit = 500, pinnedDriveId = null } = {}) {
      const { head } = await readHead();
      if (!head) {
        return {
          driveId: pinnedDriveId || null,
          encryption: "standard",
          changes: [],
          nextCursor: cursor,
          hasMore: false,
        };
      }
      if (pinnedDriveId && head.driveId !== pinnedDriveId) {
        throw new DriveError({
          code: "e2ee_decrypt_failed",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Remote driveId changed unexpectedly (pinned "${pinnedDriveId}", received "${head.driveId}").`,
        });
      }

      let changes;
      let nextCursor;
      let hasMore;
      if (head.events.length > 0 && cursor + 1 >= (head.minInlineSeq || 1)) {
        changes = head.events.filter((e) => e && typeof e.seq === "number" && e.seq > cursor).slice(0, limit);
        nextCursor = changes.length > 0 ? changes[changes.length - 1].seq : Math.max(cursor, head.seq);
        hasMore = changes.length > 0 && nextCursor < head.seq;
      } else if (typeof store.listObjects === "function") {
        const logRes = await loadOlderEventsFromLog(cursor, limit, head);
        changes = logRes.changes;
        nextCursor =
          changes.length > 0
            ? Math.max(logRes.lastScannedSeq, changes[changes.length - 1].seq)
            : logRes.lastScannedSeq > cursor
              ? logRes.lastScannedSeq
              : Math.max(cursor, head.seq);
        hasMore = logRes.hasMore || (changes.length > 0 && nextCursor < head.seq);
      } else {
        changes = synthesizeSnapshotChanges(cursor, limit, head);
        nextCursor = changes.length > 0 ? changes[changes.length - 1].seq : Math.max(cursor, head.seq);
        hasMore = changes.length > 0 && nextCursor < head.seq;
      }

      return {
        driveId: head.driveId,
        encryption: head.encryption || "standard",
        changes,
        nextCursor,
        hasMore,
      };
    },

    async fetchBlob({ sha256, relPath = "blob" } = {}) {
      const expected = String(sha256 || "").toLowerCase();
      const key = blobObjectKey(expected);
      const obj = await store.getObject(key);
      if (!obj) {
        throw new DriveError({
          code: "remote_blob_fetch_failed",
          status: 404,
          exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
          message: `Remote blob ${expected.slice(0, 12)} not found.`,
        });
      }
      if (obj.body.length > MAX_REMOTE_BLOB_BYTES) {
        throw new DriveError({
          code: "payload_too_large",
          status: 413,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Remote blob "${relPath}" exceeds ${MAX_REMOTE_BLOB_BYTES} byte limit.`,
        });
      }
      const actual = sha256Hex(obj.body);
      if (!timingSafeSha256Equal(actual, expected)) {
        throw new DriveError({
          code: "blob_sha256_mismatch",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
          message: `Downloaded blob digest mismatch for "${relPath}" (expected ${expected.slice(0, 12)}, got ${actual.slice(0, 12)}).`,
        });
      }
      return obj.body;
    },

    async putBlob({ sha256, buffer, relPath = "blob", encryption = "standard" } = {}) {
      const expected = String(sha256 || "").toLowerCase();
      const key = blobObjectKey(expected);
      const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
      if (relPath && relPath !== "blob") {
        const normRel = normalizeDriveRelPath(relPath);
        if (isSecretRelPath(normRel)) {
          throw new DriveError({
            code: "secret_file_excluded",
            status: 422,
            exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
            message: `Secret path "${normRel}" cannot be uploaded to remote.`,
          });
        }
      }
      const actual = sha256Hex(buf);
      if (!timingSafeSha256Equal(actual, expected)) {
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

      const res = await store.putObject(key, buf, {
        contentType: "application/octet-stream",
        ifNoneMatch: "*",
      });
      return {
        sha256: expected,
        sizeBytes: buf.length,
        existed: Boolean(res?.preconditionFailed),
      };
    },

    async ensureDriveId({ encryption = "standard", pinnedDriveId = null } = {}) {
      return runMaybeLocked(async () => {
        for (let attempt = 0; attempt < MAX_HEAD_CAS_RETRIES; attempt += 1) {
          const { head } = await readHead();
          if (head) {
            if (pinnedDriveId && head.driveId !== pinnedDriveId) {
              throw new DriveError({
                code: "e2ee_decrypt_failed",
                status: 400,
                exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
                message: `Remote driveId changed unexpectedly (pinned "${pinnedDriveId}", received "${head.driveId}").`,
              });
            }
            return head.driveId;
          }
          const created = {
            schemaVersion: 1,
            driveId: pinnedDriveId || makeId("drv"),
            slug,
            encryption: encryption === "e2ee" ? "e2ee" : "standard",
            seq: 0,
            files: Object.create(null),
            seenRevs: Object.create(null),
            events: [],
            minInlineSeq: 1,
            updatedAt: new Date().toISOString(),
          };
          const putRes = await store.putObject(
            "head.json",
            Buffer.from(`${JSON.stringify(created, null, 2)}\n`, "utf8"),
            { contentType: "application/json", ifNoneMatch: "*" },
          );
          if (!putRes?.preconditionFailed) {
            return created.driveId;
          }
        }
        throw new DriveError({
          code: "revision_conflict",
          status: 409,
          exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
          message: "Failed to initialize remote head.json due to concurrent creation.",
        });
      });
    },

    async commitRevision({
      path: rawPath,
      revId,
      baseRev = null,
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
          message: `Secret file "${relPath}" cannot be committed to remote.`,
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

      return runMaybeLocked(async () => {
        for (let attempt = 0; attempt < MAX_HEAD_CAS_RETRIES; attempt += 1) {
          const { head: existingHead, etag } = await readHead();
          const head = existingHead || {
            schemaVersion: 1,
            driveId: pinnedDriveId || makeId("drv"),
            slug,
            encryption: reqEnc,
            seq: 0,
            files: Object.create(null),
            seenRevs: Object.create(null),
            events: [],
            minInlineSeq: 1,
            updatedAt: new Date().toISOString(),
          };

          if (pinnedDriveId && head.driveId !== pinnedDriveId) {
            throw new DriveError({
              code: "e2ee_decrypt_failed",
              status: 400,
              exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
              message: `Remote driveId changed unexpectedly (pinned "${pinnedDriveId}", received "${head.driveId}").`,
            });
          }

          if (!head.encryption) {
            head.encryption = reqEnc;
          } else if (head.encryption !== reqEnc) {
            throw new DriveError({
              code: "encryption_mode_mismatch",
              status: 400,
              exitCode: DRIVE_EXIT_CODES.VALIDATION,
              message: `Remote drive "${slug}" is locked to "${head.encryption}" encryption mode.`,
            });
          }

          if (ownHas(head.seenRevs, revId)) {
            throw new DriveError({
              code: "duplicate_revision_id",
              status: 409,
              exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
              message: `Revision ID "${revId}" has already been committed.`,
            });
          }

          if (!deleted) {
            const livePaths = Object.entries(head.files)
              .filter(([, meta]) => meta && !meta.deleted)
              .map(([p]) => p);
            assertNoCaseCollision(relPath, livePaths);
          }

          const existing = ownGet(head.files, relPath) || null;
          const existingLive = existing && !existing.deleted ? existing : null;
          if (existingLive && existingLive.rev !== baseRev) {
            throw new DriveError({
              code: "revision_conflict",
              status: 409,
              exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
              message: `Commit conflict on "${relPath}": remote head is ${existingLive.rev} (expected ${baseRev || "none"}).`,
              details: { currentRev: existingLive.rev, headRev: existingLive.rev },
            });
          }

          const nextSeq = head.seq + 1;
          const nowIso = new Date().toISOString();
          const revRec = {
            driveId: head.driveId,
            rev: revId,
            seq: nextSeq,
            path: relPath,
            baseRev,
            blobSha256: normSha,
            blobId: deleted ? null : blobId || normSha,
            deleted: Boolean(deleted),
            actor: actor || { kind: "agent", agent: "local" },
            mergeStrategy: "fast-forward",
            hasConflict: false,
            createdAt: nowIso,
          };

          // Write immutable event object first (`If-None-Match: *`).
          const evPut = await store.putObject(
            eventObjectKey(nextSeq, revId),
            Buffer.from(`${JSON.stringify(revRec, null, 2)}\n`, "utf8"),
            { contentType: "application/json", ifNoneMatch: "*" },
          );
          if (evPut?.preconditionFailed) {
            continue;
          }

          head.seq = nextSeq;
          head.files[relPath] = {
            path: relPath,
            rev: revId,
            sha256: normSha,
            blobId: revRec.blobId,
            deleted: Boolean(deleted),
            seq: nextSeq,
            updatedAt: nowIso,
          };
          head.seenRevs[revId] = nextSeq;
          head.events.push(revRec);
          if (head.events.length > MAX_INLINE_EVENTS) {
            const overflow = head.events.length - MAX_INLINE_EVENTS;
            head.events = head.events.slice(overflow);
            head.minInlineSeq = head.events[0]?.seq || nextSeq;
          }
          head.updatedAt = nowIso;

          const headPayload = Buffer.from(`${JSON.stringify(head, null, 2)}\n`, "utf8");
          const headPut = await store.putObject("head.json", headPayload, {
            contentType: "application/json",
            ...(existingHead ? { ifMatch: etag } : { ifNoneMatch: "*" }),
          });
          if (headPut?.preconditionFailed) {
            // Concurrent writer updated head.json; loop to re-read head (auto-rebases disjoint files,
            // or throws 409 revision_conflict if the same file was concurrently updated).
            continue;
          }
          return revRec;
        }

        throw new DriveError({
          code: "revision_conflict",
          status: 409,
          exitCode: DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION,
          message: `Remote CAS contention on "${relPath}" after ${MAX_HEAD_CAS_RETRIES} attempts.`,
          retryable: true,
        });
      });
    },
  };
}
