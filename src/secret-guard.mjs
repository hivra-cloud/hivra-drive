/**
 * D1-1 & D1-6: Unified Non-Overridable Secret-File Blocklist & Canonical
 * Protected Agent-Instruction Path Matcher.
 *
 * Linear-time normalization (Unicode NFC + ASCII case-fold + O(n) leading
 * whitespace & trailing dot/space strip loop; zero polynomial regexes).
 */

export function normalizeSegmentLinear(rawSegment) {
  const nfc = String(rawSegment ?? "").normalize("NFC");
  let start = 0;
  let end = nfc.length;
  while (start < end && nfc.charCodeAt(start) <= 32) {
    start += 1;
  }
  while (end > start) {
    const ch = nfc.charCodeAt(end - 1);
    if (ch === 46 || ch <= 32) {
      end -= 1;
    } else {
      break;
    }
  }
  const sliced = nfc.slice(start, end);
  // ASCII case-fold while preserving non-ASCII NFC characters cleanly.
  let out = "";
  for (let i = 0; i < sliced.length; i += 1) {
    const c = sliced.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      out += String.fromCharCode(c + 32);
    } else {
      out += sliced[i];
    }
  }
  return out;
}

export function splitAndNormalizeSegments(relPath) {
  const unified = String(relPath ?? "").replaceAll("\\", "/");
  return unified
    .split("/")
    .map((seg) => normalizeSegmentLinear(seg))
    .filter((seg) => seg.length > 0 && seg !== ".");
}

const EXACT_SECRET_SEGMENTS = new Set([
  ".env",
  ".ssh",
  ".aws",
  ".gnupg",
  ".npmrc",
  ".netrc",
  ".git-credentials",
  ".pypirc",
  ".pgpass",
  ".my.cnf",
  "credentials.json",
  "terraform.tfstate",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
]);

const SECRET_SUFFIXES = [
  ".pem",
  ".key",
  ".p12",
  ".pfx",
  ".token",
  ".jks",
  ".keystore",
  ".kdbx",
  ".ovpn",
  ".tfstate",
  ".tfstate.backup",
];

const SECRET_PREFIXES = [
  ".env.",
  "terraform.tfstate.",
  "id_rsa.",
  "id_ed25519.",
  "id_ecdsa.",
  "id_dsa.",
];

const SECRET_TWO_SEGMENT_PAIRS = new Set([
  ".kube/config",
  ".docker/config.json",
  ".git/credentials",
  ".git/config",
  ".hivra/cli.json",
  ".hivra/identity.json",
  ".claude/.credentials.json",
  ".codex/auth.json",
]);

/**
 * D1-1: Unified non-overridable secret-file blocklist.
 * Comprehensive non-overridable secret-file exclusion rules for local-only credentials.
 * `.hivraignore` negation patterns MUST NEVER override this check.
 */
export function isSecretRelPath(relPath) {
  const segs = splitAndNormalizeSegments(relPath);
  if (segs.length === 0) return false;

  for (let i = 0; i < segs.length; i += 1) {
    const seg = segs[i];
    if (EXACT_SECRET_SEGMENTS.has(seg)) return true;
    for (const prefix of SECRET_PREFIXES) {
      if (seg.startsWith(prefix)) return true;
    }
    for (const suffix of SECRET_SUFFIXES) {
      if (seg.endsWith(suffix)) return true;
    }
    if (seg.includes(".tfstate.")) return true;
    if (seg.endsWith("credentials.json")) return true;
    if (seg.includes("service-account") && seg.endsWith(".json")) {
      return true;
    }
    if (i + 1 < segs.length) {
      const pair = `${seg}/${segs[i + 1]}`;
      if (SECRET_TWO_SEGMENT_PAIRS.has(pair)) return true;
    }
  }
  return false;
}

const PROTECTED_INSTRUCTION_BASENAMES = new Set([
  "agents.md",
  "agents.override.md",
  "claude.md",
  "gemini.md",
  "copilot-instructions.md",
  ".mcp.json",
  ".cursorrules",
  ".windsurfrules",
  ".hivraignore",
]);

const PROTECTED_INSTRUCTION_DIRS = new Set([
  "instructions",
  "skills",
  ".claude",
  ".codex",
  ".cursor",
  ".agents",
  ".github",
  ".vscode",
  ".windsurf",
  ".hivra-drive",
]);

/**
 * D1-6: Canonical protected agent-instruction path matcher.
 * Enforced on NFC + ASCII case-folded + O(n) trailing-dot/space-stripped segments.
 */
export function isProtectedInstructionPath(relPath) {
  const segs = splitAndNormalizeSegments(relPath);
  if (segs.length === 0) return false;

  for (let i = 0; i < segs.length; i += 1) {
    const seg = segs[i];
    if (PROTECTED_INSTRUCTION_DIRS.has(seg)) return true;
    if (seg.startsWith(".clinerules")) return true;
    if (seg === ".git" && i + 1 < segs.length && segs[i + 1] === "hooks") {
      return true;
    }
  }

  const base = segs[segs.length - 1];
  if (PROTECTED_INSTRUCTION_BASENAMES.has(base)) return true;
  if (base.endsWith("skill.md")) return true;
  if (base.startsWith(".clinerules")) return true;

  return false;
}

export const DEFAULT_HIVRAIGNORE_LINES = Object.freeze([
  "# Default Hivra Drive ignore patterns.",
  "# Note: secret files (.env, private keys, credentials) are always excluded locally",
  "# and cannot be re-included via negation patterns.",
  "node_modules/",
  ".git/objects/",
  ".next/",
  "dist/",
  "build/",
  ".venv/",
  "__pycache__/",
  ".DS_Store",
  "Thumbs.db",
  "*.swp",
  "*.tmp",
]);

export const MAX_GLOB_PATTERN_LENGTH = 256;

/**
 * Linear/polynomial-time single-segment glob matcher (`*` and `?`, case-insensitive).
 * Uses a 2-pointer wildcard algorithm with zero RegExp backtracking (D1-4).
 */
export function matchGlobSegmentLinear(segment, pattern) {
  const t = String(segment ?? "").toLowerCase();
  const rawP = String(pattern ?? "").toLowerCase();
  if (rawP.length > MAX_GLOB_PATTERN_LENGTH) return false;
  let ti = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;
  while (ti < t.length) {
    if (pi < rawP.length && (rawP[pi] === "?" || rawP[pi] === t[ti])) {
      ti += 1;
      pi += 1;
    } else if (pi < rawP.length && rawP[pi] === "*") {
      while (pi + 1 < rawP.length && rawP[pi + 1] === "*") pi += 1;
      starIdx = pi;
      matchIdx = ti;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      ti = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < rawP.length && rawP[pi] === "*") pi += 1;
  return pi === rawP.length;
}

/**
 * Polynomial-time DP full-path glob matcher supporting `**` (cross-slash),
 * `*` (within segment), and `?` (single non-slash char), case-insensitive.
 * Zero RegExp backtracking (D1-4).
 */
export function matchGlobPathLinear(relPath, pattern) {
  const normPath = String(relPath ?? "").replaceAll("\\", "/");
  const normPat = String(pattern ?? "").replaceAll("\\", "/").trim();
  if (!normPat) return true;
  if (normPat.length > MAX_GLOB_PATTERN_LENGTH) return false;

  const hasSlash = normPat.includes("/");
  const target = (hasSlash ? normPath : normPath.slice(normPath.lastIndexOf("/") + 1)).toLowerCase();
  const pat = normPat.toLowerCase();

  // Fast path: no `**` and single segment.
  if (!hasSlash && !pat.includes("**")) {
    return matchGlobSegmentLinear(target, pat);
  }

  // Tokenize pattern collapsing redundant consecutive `*` / `**`.
  const tokens = [];
  for (let i = 0; i < pat.length; i += 1) {
    const ch = pat[i];
    if (ch === "*") {
      let stars = 1;
      while (i + 1 < pat.length && pat[i + 1] === "*") {
        stars += 1;
        i += 1;
      }
      const kind = stars >= 2 ? "**" : "*";
      if (tokens.length > 0 && tokens[tokens.length - 1].kind === kind) continue;
      if (kind === "**" && tokens.length > 0 && tokens[tokens.length - 1].kind === "*") {
        tokens[tokens.length - 1] = { kind: "**" };
        continue;
      }
      tokens.push({ kind });
    } else if (ch === "?") {
      tokens.push({ kind: "?" });
    } else {
      tokens.push({ kind: "lit", ch });
    }
  }

  const n = target.length;
  const m = tokens.length;
  let prev = new Uint8Array(m + 1);
  let curr = new Uint8Array(m + 1);
  prev[0] = 1;
  for (let j = 1; j <= m; j += 1) {
    const tk = tokens[j - 1];
    if (tk.kind === "*" || tk.kind === "**") {
      prev[j] = prev[j - 1];
    }
  }

  for (let i = 1; i <= n; i += 1) {
    const ch = target[i - 1];
    curr.fill(0);
    for (let j = 1; j <= m; j += 1) {
      const tk = tokens[j - 1];
      if (tk.kind === "**") {
        curr[j] = curr[j - 1] | prev[j];
      } else if (tk.kind === "*") {
        if (ch === "/") {
          curr[j] = curr[j - 1];
        } else {
          curr[j] = curr[j - 1] | prev[j];
        }
      } else if (tk.kind === "?") {
        if (ch !== "/") curr[j] = prev[j - 1];
      } else if (tk.ch === ch) {
        curr[j] = prev[j - 1];
      }
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[m] === 1;
}

function makeSegmentMatcher(pattern) {
  const pat = String(pattern ?? "");
  return {
    test(seg) {
      return matchGlobSegmentLinear(seg, pat);
    },
  };
}

function compileIgnoreRule(rawLine) {
  const line = String(rawLine ?? "").trim();
  if (!line || line.startsWith("#")) return null;
  if (line.length > MAX_GLOB_PATTERN_LENGTH * 2) return null;
  let negated = false;
  let body = line;
  if (body.startsWith("!")) {
    negated = true;
    body = body.slice(1).trim();
  }
  if (!body) return null;
  const dirOnly = body.endsWith("/");
  if (dirOnly) {
    let end = body.length;
    while (end > 0 && body[end - 1] === "/") end -= 1;
    body = body.slice(0, end);
  }
  const anchored = body.startsWith("/");
  if (anchored) body = body.slice(1);
  if (!body) return null;
  const hasSlash = body.includes("/");
  const rawParts = body.split("/").filter(Boolean);
  const parts = [];
  for (const p of rawParts) {
    if (p === "**") {
      if (parts[parts.length - 1] !== "**") parts.push("**");
    } else {
      parts.push(makeSegmentMatcher(p));
    }
  }
  return { negated, dirOnly, anchored, hasSlash, parts };
}

function matchSegmentsWithParts(segs, parts) {
  const memo = new Map();
  function walk(si, pi) {
    const key = si * (parts.length + 1) + pi;
    if (memo.has(key)) return memo.get(key);
    let res = false;
    if (pi === parts.length) {
      res = si === segs.length;
    } else if (parts[pi] === "**") {
      if (pi === parts.length - 1) {
        res = true;
      } else {
        for (let nextSi = si; nextSi <= segs.length; nextSi += 1) {
          if (walk(nextSi, pi + 1)) {
            res = true;
            break;
          }
        }
      }
    } else if (si < segs.length && parts[pi].test(segs[si])) {
      res = walk(si + 1, pi + 1);
    }
    memo.set(key, res);
    return res;
  }
  return walk(0, 0);
}

function ruleMatches(rule, segs, isDirectory) {
  if (rule.dirOnly) {
    // Matches either the directory itself or anything inside it.
    if (!rule.hasSlash && !rule.anchored) {
      const limit = isDirectory ? segs.length : segs.length - 1;
      for (let i = 0; i < limit; i += 1) {
        if (rule.parts[0].test(segs[i])) return true;
      }
      return false;
    }
    for (let len = rule.parts.length; len <= (isDirectory ? segs.length : segs.length - 1); len += 1) {
      if (matchSegmentsWithParts(segs.slice(0, len), rule.parts)) return true;
    }
    return false;
  }
  if (!rule.hasSlash && !rule.anchored) {
    const target = segs[segs.length - 1];
    return rule.parts[0].test(target);
  }
  return matchSegmentsWithParts(segs, rule.parts);
}

export function createIgnoreMatcher(ignoreContent = "") {
  const lines = String(ignoreContent || "").split(/\r?\n/);
  const rules = [];
  for (const line of lines) {
    const compiled = compileIgnoreRule(line);
    if (compiled) rules.push(compiled);
  }

  return function shouldIgnore(relPath, { isDirectory = false } = {}) {
    // D1-1: Non-overridable secret guard ALWAYS wins, even over `!` negation rules.
    if (isSecretRelPath(relPath)) {
      return { ignored: true, reason: "secret_guard" };
    }
    const segs = splitAndNormalizeSegments(relPath);
    if (segs.length === 0) return { ignored: false, reason: null };
    let ignored = false;
    for (const rule of rules) {
      if (ruleMatches(rule, segs, isDirectory)) {
        ignored = !rule.negated;
      }
    }
    return { ignored, reason: ignored ? "hivraignore" : null };
  };
}
