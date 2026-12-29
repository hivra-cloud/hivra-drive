/**
 * D2-5: Cryptographic Contract for Opt-In Client-Side E2EE (encryption: "e2ee").
 *
 * - Per-blob key derived via HKDF-SHA256 with info = "hivra-drive:e2ee:v1:blob"
 *   and a random 16-byte salt per blob.
 * - Random 96-bit (12-byte) AES-256-GCM IV per blob (never reused).
 * - Canonical JSON AAD binding: ["hvd-e2ee-v1", driveId, blobId, revId, relPath].
 * - Storage objects keyed strictly by sha256(ciphertext envelope), NEVER sha256(plaintext).
 */

import crypto from "node:crypto";

import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";

export const E2EE_VERSION = 1;
export const E2EE_MAGIC = Buffer.from("HVDE", "ascii");
export const E2EE_HKDF_INFO = Buffer.from("hivra-drive:e2ee:v1:blob", "utf8");
export const E2EE_AAD_TAG = "hvd-e2ee-v1";
export const E2EE_SALT_BYTES = 16;
export const E2EE_IV_BYTES = 12;
export const E2EE_AUTH_TAG_BYTES = 16;
export const E2EE_KEY_BYTES = 32;

export function generateDriveKey() {
  return crypto.randomBytes(E2EE_KEY_BYTES);
}

export function decodeDriveKey(rawKey) {
  if (Buffer.isBuffer(rawKey)) {
    if (rawKey.length !== E2EE_KEY_BYTES) {
      throw new DriveError({
        code: "invalid_e2ee_key",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Drive E2EE key must be ${E2EE_KEY_BYTES} bytes.`,
      });
    }
    return rawKey;
  }
  if (typeof rawKey === "string") {
    const trimmed = rawKey.trim();
    const buf = /^[0-9a-f]{64}$/i.test(trimmed)
      ? Buffer.from(trimmed, "hex")
      : Buffer.from(trimmed, "base64");
    if (buf.length !== E2EE_KEY_BYTES) {
      throw new DriveError({
        code: "invalid_e2ee_key",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Drive E2EE key must decode to ${E2EE_KEY_BYTES} bytes.`,
      });
    }
    return buf;
  }
  throw new DriveError({
    code: "invalid_e2ee_key",
    status: 400,
    exitCode: DRIVE_EXIT_CODES.VALIDATION,
    message: "Missing or invalid drive E2EE key.",
  });
}

export function buildE2eeAad({ driveId, blobId, revId, relPath }) {
  for (const [label, val] of [
    ["driveId", driveId],
    ["blobId", blobId],
    ["revId", revId],
    ["relPath", relPath],
  ]) {
    if (typeof val !== "string" || val.length === 0) {
      throw new DriveError({
        code: "invalid_e2ee_aad",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `E2EE AAD field "${label}" must be a non-empty string.`,
      });
    }
  }
  return Buffer.from(JSON.stringify([E2EE_AAD_TAG, driveId, blobId, revId, relPath]), "utf8");
}

function deriveBlobKey(driveKeyBuf, saltBuf) {
  return Buffer.from(
    crypto.hkdfSync("sha256", driveKeyBuf, saltBuf, E2EE_HKDF_INFO, E2EE_KEY_BYTES),
  );
}

/**
 * Encrypts a plaintext buffer into a self-describing binary envelope:
 * [4B magic "HVDE"][1B version=1][16B salt][12B iv][16B authTag][ciphertext...]
 */
export function encryptBlob({ driveKey, plaintext, driveId, blobId, revId, relPath }) {
  const keyBuf = decodeDriveKey(driveKey);
  const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext ?? ""), "utf8");
  const aad = buildE2eeAad({ driveId, blobId, revId, relPath });
  const salt = crypto.randomBytes(E2EE_SALT_BYTES);
  const iv = crypto.randomBytes(E2EE_IV_BYTES);
  const blobKey = deriveBlobKey(keyBuf, salt);

  const cipher = crypto.createCipheriv("aes-256-gcm", blobKey, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const header = Buffer.allocUnsafe(4 + 1);
  E2EE_MAGIC.copy(header, 0);
  header.writeUInt8(E2EE_VERSION, 4);

  const envelope = Buffer.concat([header, salt, iv, authTag, ciphertext]);
  const ciphertextSha256 = crypto.createHash("sha256").update(envelope).digest("hex");

  return {
    version: E2EE_VERSION,
    alg: "aes-256-gcm-hkdf-sha256",
    saltHex: salt.toString("hex"),
    ivHex: iv.toString("hex"),
    authTagHex: authTag.toString("hex"),
    ciphertext,
    envelope,
    ciphertextSha256,
  };
}

/**
 * Verifies ciphertext envelope digest (if expectedCiphertextSha256 provided) and
 * decrypts with strict GCM tag + canonical JSON AAD verification.
 */
export function decryptBlob({
  driveKey,
  envelope,
  driveId,
  blobId,
  revId,
  relPath,
  expectedCiphertextSha256 = null,
}) {
  const keyBuf = decodeDriveKey(driveKey);
  const envBuf = Buffer.isBuffer(envelope) ? envelope : Buffer.from(envelope);
  const minLen = 4 + 1 + E2EE_SALT_BYTES + E2EE_IV_BYTES + E2EE_AUTH_TAG_BYTES;
  if (envBuf.length < minLen) {
    throw new DriveError({
      code: "e2ee_decrypt_failed",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: "Encrypted blob envelope is truncated or malformed.",
    });
  }

  if (expectedCiphertextSha256) {
    const actualSha = crypto.createHash("sha256").update(envBuf).digest("hex");
    const a = Buffer.from(actualSha, "utf8");
    const b = Buffer.from(String(expectedCiphertextSha256).toLowerCase(), "utf8");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new DriveError({
        code: "blob_sha256_mismatch",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: "Encrypted blob SHA-256 verification failed.",
      });
    }
  }

  if (!envBuf.subarray(0, 4).equals(E2EE_MAGIC) || envBuf.readUInt8(4) !== E2EE_VERSION) {
    throw new DriveError({
      code: "e2ee_decrypt_failed",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: "Unsupported or invalid E2EE envelope header.",
    });
  }

  let offset = 5;
  const salt = envBuf.subarray(offset, offset + E2EE_SALT_BYTES);
  offset += E2EE_SALT_BYTES;
  const iv = envBuf.subarray(offset, offset + E2EE_IV_BYTES);
  offset += E2EE_IV_BYTES;
  const authTag = envBuf.subarray(offset, offset + E2EE_AUTH_TAG_BYTES);
  offset += E2EE_AUTH_TAG_BYTES;
  const ciphertext = envBuf.subarray(offset);

  const aad = buildE2eeAad({ driveId, blobId, revId, relPath });
  const blobKey = deriveBlobKey(keyBuf, salt);

  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", blobKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new DriveError({
      code: "e2ee_decrypt_failed",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: "E2EE decryption failed: key, ciphertext, or AAD metadata mismatch.",
    });
  }
}
