export const DRIVE_EXIT_CODES = Object.freeze({
  OK: 0,
  VALIDATION: 2,
  AUTH_OR_FORBIDDEN: 3,
  CONFLICT_OR_ATTENTION: 4,
  NETWORK_UNREACHABLE: 5,
});

const SECRET_SCRUB_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|$)/g,
  /\b([a-z][a-z0-9+.-]{1,15}:\/\/)([^\s/@]{1,256})@/gi,
  /\b(Bearer|Basic)(\s+)[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(AWS4-HMAC-SHA256\s+Credential=)[^\s,]+/gi,
  /\b(Signature=)[0-9a-f]{16,}/gi,
  /([?&](?:X-Amz-Signature|X-Amz-Security-Token|X-Amz-Credential)=)([^&\s"']+)/gi,
  /\b((?:X-Amz-Security-Token|X-Amz-Signature|X-Amz-Credential)\s*[:=]\s*)[^\s,"']+/gi,
  /\b(?:hvk_live|hvk_test|hvd_sync|hvu|hvd|hvx|hvo|hvc)_[A-Za-z0-9_-]{8,}\b/g,
  /\bhvra_brain_v1_[A-Za-z0-9_-]{8,}\b/g,
  /\b(?:ghp|gho|github_pat|glpat)_[A-Za-z0-9_-]{8,}\b/g,
  /\b(?:sk-ant-|sk-or-|sk_live_|whsec_)[A-Za-z0-9_-]{12,}\b/g,
  /\bsk-[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  /\b(?:sbp|re)_[A-Za-z0-9_-]{12,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];

export function scrubDriveErrorText(raw) {
  let text = String(raw ?? "");
  for (const pattern of SECRET_SCRUB_PATTERNS) {
    if (pattern.source.includes(":\\/\\/")) {
      text = text.replace(pattern, "$1[redacted]@");
    } else if (pattern.source.includes("Bearer|Basic")) {
      text = text.replace(pattern, "$1$2[redacted]");
    } else if (
      pattern.source.includes("AWS4-HMAC-SHA256") ||
      pattern.source.includes("Signature=") ||
      pattern.source.includes("X-Amz-")
    ) {
      text = text.replace(pattern, "$1[redacted]");
    } else {
      text = text.replace(pattern, "[redacted]");
    }
  }
  return text;
}

export function exitCodeForStatus(status, code = "") {
  const c = String(code || "").toLowerCase();
  if (
    status === 401 ||
    status === 403 ||
    c === "unauthorized" ||
    c === "forbidden" ||
    c === "insufficient_scope" ||
    c === "protected_instruction_path" ||
    c === "read_only_drive" ||
    c === "key_revoked" ||
    c === "key_expired" ||
    c === "remote_auth_missing" ||
    c === "remote_auth_invalid" ||
    c === "remote_auth_failed" ||
    c === "remote_auth_insecure_perms" ||
    c === "remote_permission_denied" ||
    c === "remote_redirect_blocked" ||
    c === "remote_ssrf_blocked" ||
    c === "missing_remote_credentials" ||
    c === "insecure_remote_transport" ||
    c === "ssrf_endpoint_blocked" ||
    c === "credentials_in_uri_forbidden" ||
    c === "secret_cli_flag_forbidden"
  ) {
    return DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN;
  }
  if (
    status === 409 ||
    c === "revision_conflict" ||
    c === "remote_cas_conflict" ||
    c === "remote_integrity_mismatch" ||
    c === "bulk_delete_held" ||
    c === "needs_attention" ||
    c === "idempotency_conflict"
  ) {
    return DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION;
  }
  if (
    status === 502 ||
    status === 503 ||
    status === 504 ||
    c === "remote_unreachable" ||
    c === "remote_timeout" ||
    c === "remote_rate_limited" ||
    c === "network_error" ||
    c === "timeout" ||
    c === "remote_lock_timeout"
  ) {
    return DRIVE_EXIT_CODES.NETWORK_UNREACHABLE;
  }
  return DRIVE_EXIT_CODES.VALIDATION;
}

export class DriveError extends Error {
  constructor({
    code = "validation_error",
    message = "Drive operation failed.",
    status = 400,
    exitCode = null,
    details = null,
    retryable = false,
  } = {}) {
    super(scrubDriveErrorText(message));
    this.name = "DriveError";
    this.isDriveError = true;
    this.code = String(code || "validation_error");
    this.status = Number.isInteger(status) ? status : 400;
    this.exitCode = Number.isInteger(exitCode) ? exitCode : exitCodeForStatus(this.status, this.code);
    this.details = details && typeof details === "object" ? details : null;
    this.retryable = Boolean(retryable);
  }

  toJSON() {
    const out = {
      ok: false,
      code: this.code,
      status: this.status,
      error: this.message,
    };
    if (this.details) out.details = this.details;
    if (this.retryable) out.retryable = true;
    return out;
  }
}

export function toDriveError(err) {
  if (err instanceof DriveError || err?.isDriveError) return err;
  const code = typeof err?.code === "string" ? err.code : "drive_error";
  const status = typeof err?.status === "number" ? err.status : 400;
  const message =
    err instanceof Error
      ? err.message
      : typeof err?.message === "string" && err.message.length > 0
        ? err.message
        : String(err);
  if (code === "ECONNREFUSED" || code === "ENOTFOUND" || code === "ETIMEDOUT" || code === "EAI_AGAIN") {
    return new DriveError({
      code: "remote_unreachable",
      status: 503,
      exitCode: DRIVE_EXIT_CODES.NETWORK_UNREACHABLE,
      message,
      retryable: true,
    });
  }
  return new DriveError({
    code,
    status,
    message,
    details: err?.details && typeof err.details === "object" ? err.details : null,
  });
}
