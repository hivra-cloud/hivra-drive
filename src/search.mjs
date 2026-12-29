/**
 * D1-4: ReDoS-Bounded Drive Search (rg primary + safe bounded fallback).
 *
 * Excludes `.hivra-drive/**`, secret files (D1-1), `.git/**`, and `node_modules/**`
 * by default so agents grepping a workspace never get false matches from internal
 * manifests/conflict logs or leak local secrets.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import {
  assertSafeAncestors,
  readFileSafeContained,
  resolveCanonicalDriveRoot,
} from "./path-safety.mjs";
import {
  isSecretRelPath,
  matchGlobPathLinear,
  MAX_GLOB_PATTERN_LENGTH,
  splitAndNormalizeSegments,
} from "./secret-guard.mjs";

export const DEFAULT_SEARCH_MAX_RESULTS = 50;
export const HARD_SEARCH_MAX_RESULTS = 200;
export const DEFAULT_SEARCH_MAX_FILE_BYTES = 5 * 1024 * 1024;
export const DEFAULT_SEARCH_TIMEOUT_MS = 5_000;
const MAX_REGEX_PATTERN_LENGTH = 200;
const MAX_FALLBACK_FILES = 5000;

function readQuantifierEnd(pattern, idx) {
  const ch = pattern[idx];
  if (ch === "+" || ch === "*") {
    return pattern[idx + 1] === "?" ? idx + 2 : idx + 1;
  }
  if (ch === "{") {
    const close = pattern.indexOf("}", idx + 1);
    if (close !== -1 && /^\{\d+(?:,\d*)?\}$/.test(pattern.slice(idx, close + 1))) {
      return pattern[close + 1] === "?" ? close + 2 : close + 1;
    }
  }
  return -1;
}

function isPotentiallyCatastrophicRegex(pattern) {
  if (pattern.length > MAX_REGEX_PATTERN_LENGTH) return true;
  if (/\\[1-9]/.test(pattern)) return true; // Backreferences force backtracking.

  // Stack-based analysis: reject any group containing a quantifier or alternation
  // that is itself quantified (+, *, {m,n}), and reject excessive chained quantifiers.
  const groupStack = [];
  let inCharClass = false;
  let totalQuantifiers = 0;
  let consecutiveQuantifiedAtoms = 0;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === "\\") {
      i += 1;
      consecutiveQuantifiedAtoms = 0;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      groupStack.push({ hasQuantifier: false, hasAlternation: false });
      consecutiveQuantifiedAtoms = 0;
      continue;
    }
    if (ch === "|") {
      if (groupStack.length > 0) groupStack[groupStack.length - 1].hasAlternation = true;
      consecutiveQuantifiedAtoms = 0;
      continue;
    }
    if (ch === ")") {
      const closed = groupStack.pop();
      const qEnd = readQuantifierEnd(pattern, i + 1);
      if (closed && qEnd !== -1) {
        if (closed.hasQuantifier || closed.hasAlternation) return true;
        if (groupStack.length > 0) groupStack[groupStack.length - 1].hasQuantifier = true;
        totalQuantifiers += 1;
        i = qEnd - 1;
      } else if (closed && closed.hasQuantifier && groupStack.length > 0) {
        groupStack[groupStack.length - 1].hasQuantifier = true;
      }
      continue;
    }
    const qEnd = readQuantifierEnd(pattern, i);
    if (qEnd !== -1) {
      totalQuantifiers += 1;
      consecutiveQuantifiedAtoms += 1;
      if (consecutiveQuantifiedAtoms >= 3 || totalQuantifiers > 12) return true;
      if (groupStack.length > 0) groupStack[groupStack.length - 1].hasQuantifier = true;
      i = qEnd - 1;
      continue;
    }
    // Check if next char quantifies this atom; otherwise reset chain counter.
    if (readQuantifierEnd(pattern, i + 1) === -1) {
      consecutiveQuantifiedAtoms = 0;
    }
  }
  return false;
}

function globMatches(relPath, pattern) {
  return matchGlobPathLinear(relPath, pattern);
}

const INTERNAL_EXCLUDED_SEGMENTS = new Set([".hivra-drive", ".git", "node_modules"]);

function isInternalExcluded(relPath) {
  const segs = splitAndNormalizeSegments(relPath);
  for (const seg of segs) {
    if (INTERNAL_EXCLUDED_SEGMENTS.has(seg)) return true;
  }
  if (isSecretRelPath(relPath)) return true;
  return false;
}

function isSafeContainedRegularFile(realRoot, relPath) {
  try {
    const { parentDir, targetPath } = assertSafeAncestors(realRoot, relPath, { createParents: false });
    const realParent = fs.realpathSync(parentDir);
    if (realParent !== realRoot && !realParent.startsWith(`${realRoot}${path.sep}`)) {
      return false;
    }
    const st = fs.lstatSync(targetPath);
    return !st.isSymbolicLink() && st.isFile() && st.nlink === 1;
  } catch {
    return false;
  }
}

function walkDriveFilesSafe(realRoot, currentDir = realRoot, depth = 0, acc = []) {
  if (depth > 32 || acc.length >= MAX_FALLBACK_FILES) return acc;
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return acc;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    if (acc.length >= MAX_FALLBACK_FILES) break;
    if (ent.isSymbolicLink()) continue;
    const full = path.join(currentDir, ent.name);
    const rel = path.relative(realRoot, full).replaceAll("\\", "/");
    if (isInternalExcluded(rel)) continue;
    let st;
    try {
      st = fs.lstatSync(full);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      walkDriveFilesSafe(realRoot, full, depth + 1, acc);
    } else if (st.isFile() && st.nlink === 1 && isSafeContainedRegularFile(realRoot, rel)) {
      acc.push(rel);
    }
  }
  return acc;
}

function searchWithRg({
  realRoot,
  query,
  mode,
  glob,
  maxResults,
  maxFileBytes,
  timeoutMs,
  revByPath,
}) {
  const args = [
    "--json",
    "--no-heading",
    "--color", "never",
    "--max-filesize", `${maxFileBytes}`,
    "--max-count", `${maxResults}`,
    "--glob", "!.hivra-drive/**",
    "--glob", "!.hivra-drive",
    "--glob", "!.git/**",
    "--glob", "!node_modules/**",
    "--no-follow",
  ];
  if (mode === "keyword") {
    args.push("--fixed-strings", "--ignore-case");
  }
  if (glob) {
    args.push("--glob", glob);
  }
  args.push("--", query, ".");

  let stdout = "";
  try {
    stdout = execFileSync("rg", args, {
      cwd: realRoot,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    if (err?.code === "ENOENT") return null; // rg not installed -> use safe fallback.
    if (err?.killed || err?.signal === "SIGTERM" || err?.code === "ETIMEDOUT") {
      throw new DriveError({
        code: "search_timeout",
        status: 408,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Search timed out after ${timeoutMs}ms.`,
      });
    }
    if (err?.status === 1) {
      return { matches: [], truncated: false };
    }
    if (err?.status === 2) {
      throw new DriveError({
        code: "invalid_search_query",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid search query: ${String(err?.stderr || "").trim() || "regex syntax error"}`,
      });
    }
    // Partial output on maxBuffer or other non-fatal errors -> fall back safely.
    if (typeof err?.stdout === "string" && err.stdout.length > 0) {
      stdout = err.stdout;
    } else {
      return null;
    }
  }

  const matches = [];
  let truncated = false;
  const safePathCache = new Map();
  for (const line of stdout.split("\n")) {
    if (!line.trim()) continue;
    let parsed;
    try {
      parsed = JSON.parse(line);
    } catch {
      continue;
    }
    if (parsed?.type !== "match") continue;
    const rawRel = String(parsed.data?.path?.text || "").replace(/^\.\//, "").replaceAll("\\", "/");
    if (!rawRel || isInternalExcluded(rawRel)) continue;
    // D1-2: Verify matched file is a contained regular file with safe ancestors and nlink === 1 (blocks hardlink/symlink exfil via rg).
    let pathAllowed = safePathCache.get(rawRel);
    if (pathAllowed === undefined) {
      pathAllowed = isSafeContainedRegularFile(realRoot, rawRel);
      safePathCache.set(rawRel, pathAllowed);
    }
    if (!pathAllowed) continue;
    const lineNum = Number(parsed.data?.line_number || 1);
    const submatch = Array.isArray(parsed.data?.submatches) ? parsed.data.submatches[0] : null;
    const column = Number((submatch?.start ?? 0) + 1);
    const snippet = String(parsed.data?.lines?.text || "").replace(/\r?\n$/, "").slice(0, 400);
    if (matches.length >= maxResults) {
      truncated = true;
      break;
    }
    matches.push({
      path: rawRel,
      line: lineNum,
      column,
      snippet,
      rev: revByPath.get(rawRel) || null,
    });
  }
  return { matches, truncated };
}

export function searchDriveDirectory({
  mountPath,
  query,
  mode = "keyword",
  glob = null,
  maxResults = DEFAULT_SEARCH_MAX_RESULTS,
  maxFileBytes = DEFAULT_SEARCH_MAX_FILE_BYTES,
  timeoutMs = DEFAULT_SEARCH_TIMEOUT_MS,
  revByPath = new Map(),
  forceFallback = false,
} = {}) {
  const normalizedMode = String(mode || "keyword").trim().toLowerCase();
  if (!["keyword", "regex", "glob"].includes(normalizedMode)) {
    throw new DriveError({
      code: "invalid_search_mode",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid search mode "${mode}". Expected keyword, regex, or glob.`,
    });
  }
  const q = String(query ?? "").trim();
  if (!q) {
    throw new DriveError({
      code: "invalid_search_query",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Search query cannot be empty.",
    });
  }
  const boundedMax = Math.max(1, Math.min(HARD_SEARCH_MAX_RESULTS, Number(maxResults) || DEFAULT_SEARCH_MAX_RESULTS));
  const boundedTimeout = Math.max(250, Math.min(15_000, Number(timeoutMs) || DEFAULT_SEARCH_TIMEOUT_MS));
  const realRoot = resolveCanonicalDriveRoot(mountPath);

  if (glob && String(glob).trim().length > MAX_GLOB_PATTERN_LENGTH) {
    throw new DriveError({
      code: "invalid_search_query",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Glob filter exceeds maximum length of ${MAX_GLOB_PATTERN_LENGTH} characters.`,
    });
  }

  if (normalizedMode === "glob") {
    if (q.length > MAX_GLOB_PATTERN_LENGTH) {
      throw new DriveError({
        code: "invalid_search_query",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Glob query exceeds maximum length of ${MAX_GLOB_PATTERN_LENGTH} characters.`,
      });
    }
    const files = walkDriveFilesSafe(realRoot);
    const matches = [];
    let truncated = false;
    for (const rel of files) {
      if (!globMatches(rel, q)) continue;
      if (glob && !globMatches(rel, glob)) continue;
      if (matches.length >= boundedMax) {
        truncated = true;
        break;
      }
      matches.push({
        path: rel,
        line: 0,
        column: 0,
        snippet: rel,
        rev: revByPath.get(rel) || null,
      });
    }
    return { matches, truncated };
  }

  if (normalizedMode === "regex" && q.length > MAX_REGEX_PATTERN_LENGTH) {
    throw new DriveError({
      code: "invalid_search_query",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Regex query exceeds maximum length of ${MAX_REGEX_PATTERN_LENGTH} characters.`,
    });
  }

  if (!forceFallback) {
    const rgRes = searchWithRg({
      realRoot,
      query: q,
      mode: normalizedMode,
      glob,
      maxResults: boundedMax,
      maxFileBytes,
      timeoutMs: boundedTimeout,
      revByPath,
    });
    if (rgRes !== null) return rgRes;
  }

  // Safe bounded fallback (no rg installed or forced fallback).
  let compiledRe = null;
  if (normalizedMode === "regex") {
    if (isPotentiallyCatastrophicRegex(q)) {
      throw new DriveError({
        code: "unsafe_regex_pattern",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "Regex rejected by ReDoS safety guard (nested quantifiers or backreferences).",
      });
    }
    try {
      compiledRe = new RegExp(q);
    } catch (err) {
      throw new DriveError({
        code: "invalid_search_query",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Invalid regular expression: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  const deadline = Date.now() + boundedTimeout;
  const files = walkDriveFilesSafe(realRoot);
  const needleLower = q.toLowerCase();
  const matches = [];
  let truncated = false;

  const vmSandbox = compiledRe ? vm.createContext({ re: compiledRe, line: "" }) : null;

  for (const rel of files) {
    if (Date.now() > deadline) {
      truncated = true;
      break;
    }
    if (glob && !globMatches(rel, glob)) continue;
    let buf;
    try {
      const read = readFileSafeContained(realRoot, rel, { maxBytes: maxFileBytes });
      buf = read.buffer;
    } catch {
      continue;
    }
    if (buf.includes(0)) continue; // Skip binary files.
    const lines = buf.toString("utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        truncated = true;
        break;
      }
      const lineText = lines[i];
      let col = -1;
      if (vmSandbox) {
        vmSandbox.line = lineText.slice(0, 8192);
        try {
          const matchIdx = vm.runInContext("(() => { const m = re.exec(line); return m ? m.index : -1; })()", vmSandbox, {
            timeout: Math.max(10, Math.min(250, remainingMs)),
          });
          if (typeof matchIdx === "number" && matchIdx >= 0) col = matchIdx + 1;
        } catch {
          truncated = true;
          break;
        }
      } else {
        const idx = lineText.toLowerCase().indexOf(needleLower);
        if (idx !== -1) col = idx + 1;
      }
      if (col !== -1) {
        if (matches.length >= boundedMax) {
          truncated = true;
          break;
        }
        matches.push({
          path: rel,
          line: i + 1,
          column: col,
          snippet: lineText.slice(0, 400),
          rev: revByPath.get(rel) || null,
        });
      }
    }
    if (truncated) break;
  }

  return { matches, truncated };
}
