/**
 * D1-3: Streaming Pre-Push Secret Content Scanner with Boundary Overlap.
 *
 * Scans text blobs in bounded chunks with overlap across chunk boundaries so
 * secrets split across chunks are always detected. Fails closed with redacted
 * diagnostics only ({ path, line, ruleId }) - never returns or logs secret bytes.
 */

import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";

export const DEFAULT_SCAN_CHUNK_BYTES = 64 * 1024;
export const DEFAULT_SCAN_OVERLAP_BYTES = 4096;

export const SECRET_SCAN_RULES = Object.freeze([
  {
    ruleId: "pem_private_key",
    pattern: /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/g,
  },
  {
    ruleId: "url_credentials",
    pattern: /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s/@:]{1,128}:[^\s/@]{1,128}@/gi,
  },
  {
    ruleId: "hivra_token",
    pattern: /\b(?:hvk_live|hvk_test|hvd_sync|hvu|hvd|hvx|hvo|hvc)_[A-Za-z0-9_-]{8,}\b|\bhvra_brain_v1_[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    ruleId: "provider_api_key",
    pattern: /\b(?:sk-ant-|sk-or-|sk_live_|whsec_)[A-Za-z0-9_-]{12,}\b|\bsk-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    ruleId: "git_provider_token",
    pattern: /\b(?:ghp|gho|github_pat|glpat)_[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    ruleId: "aws_access_key",
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    ruleId: "google_api_key",
    pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  },
  {
    ruleId: "slack_token",
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    ruleId: "supabase_or_resend_key",
    pattern: /\b(?:sbp|re)_[A-Za-z0-9_-]{12,}\b/g,
  },
  {
    ruleId: "jwt_bearer_token",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
]);

function countNewlines(str, endIdx) {
  let count = 0;
  for (let i = 0; i < endIdx; i += 1) {
    if (str.charCodeAt(i) === 10) count += 1;
  }
  return count;
}

export function createStreamingSecretScanner({
  relPath = "",
  overlapBytes = DEFAULT_SCAN_OVERLAP_BYTES,
  maxFindings = 20,
} = {}) {
  const findings = [];
  const seenKeys = new Set();
  let tail = "";
  let baseLineNumber = 1;

  function scanWindow(windowText, windowBaseLine) {
    for (const rule of SECRET_SCAN_RULES) {
      if (findings.length >= maxFindings) break;
      const re = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match;
      while ((match = re.exec(windowText)) !== null) {
        const line = windowBaseLine + countNewlines(windowText, match.index);
        const dedupeKey = `${rule.ruleId}:${line}`;
        if (!seenKeys.has(dedupeKey)) {
          seenKeys.add(dedupeKey);
          findings.push({
            path: relPath,
            line,
            ruleId: rule.ruleId,
          });
          if (findings.length >= maxFindings) break;
        }
        if (match[0].length === 0) re.lastIndex += 1;
      }
    }
  }

  return {
    push(chunk) {
      if (findings.length >= maxFindings) return;
      const text = Buffer.isBuffer(chunk) ? chunk.toString("latin1") : String(chunk ?? "");
      if (!text) return;
      const windowText = tail + text;
      const tailNewlines = countNewlines(tail, tail.length);
      const windowBaseLine = baseLineNumber - tailNewlines;
      scanWindow(windowText, windowBaseLine);
      baseLineNumber += countNewlines(text, text.length);
      tail = windowText.length > overlapBytes ? windowText.slice(windowText.length - overlapBytes) : windowText;
    },
    finish() {
      return {
        found: findings.length > 0,
        findings: [...findings],
      };
    },
  };
}

export function scanBufferForSecrets(
  buffer,
  relPath = "",
  { chunkBytes = DEFAULT_SCAN_CHUNK_BYTES, overlapBytes = DEFAULT_SCAN_OVERLAP_BYTES, maxFindings = 20 } = {},
) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(String(buffer ?? ""), "utf8");
  const scanner = createStreamingSecretScanner({ relPath, overlapBytes, maxFindings });
  const step = Math.max(1, Number(chunkBytes) || DEFAULT_SCAN_CHUNK_BYTES);
  for (let offset = 0; offset < buf.length; offset += step) {
    scanner.push(buf.subarray(offset, Math.min(buf.length, offset + step)));
  }
  return scanner.finish();
}

export async function scanStreamForSecrets(
  readable,
  relPath = "",
  { overlapBytes = DEFAULT_SCAN_OVERLAP_BYTES, maxFindings = 20 } = {},
) {
  const scanner = createStreamingSecretScanner({ relPath, overlapBytes, maxFindings });
  for await (const chunk of readable) {
    scanner.push(chunk);
  }
  return scanner.finish();
}

export function assertNoSecretsInBuffer(buffer, relPath = "", options = {}) {
  const result = scanBufferForSecrets(buffer, relPath, options);
  if (result.found) {
    const first = result.findings[0];
    throw new DriveError({
      code: "secret_detected_in_upload",
      status: 422,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Secret detected in "${relPath || "upload"}" (${first.ruleId} at line ${first.line}). Upload blocked; local file kept intact.`,
      details: {
        path: relPath,
        findings: result.findings,
      },
    });
  }
  return result;
}
