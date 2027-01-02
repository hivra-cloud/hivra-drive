/**
 * ReDoS-Bounded Drive Search:
 * - Default `keyword` mode: zero-dependency tokenized Okapi BM25 + YAML frontmatter ranking.
 * - `exact` mode (`--exact`): contiguous literal substring match (rg primary + safe bounded fallback).
 * - `regex` mode (`--regex`): ReDoS-guarded regex search (rg primary + vm-timeout bounded fallback).
 * - `glob` mode: linear-time path glob matching.
 *
 * Excludes `.hivra-drive/**`, secret files, `.git/**`, and `node_modules/**`
 * by default so agents searching a workspace never get false matches from internal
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
const MAX_SEARCH_QUERY_LENGTH = 2048;
const MAX_REGEX_PATTERN_LENGTH = 200;
const MAX_FALLBACK_FILES = 5000;
const MAX_FRONTMATTER_BYTES = 16 * 1024;
const BM25_K1 = 1.5;
const BM25_B = 0.75;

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
  if (/\\[1-9]/.test(pattern)) return true;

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

export function tokenizeSearchText(text) {
  const raw = String(text || "").toLowerCase();
  const matches = raw.match(/[\p{L}\p{N}]+/gu);
  return matches || [];
}

const ALLOWED_FRONTMATTER_KEYS = new Set([
  "title",
  "tags",
  "summary",
  "description",
  "aliases",
  "author",
  "status",
  "category",
  "owner",
]);

function stripYamlScalarQuotes(raw) {
  const s = String(raw || "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1).trim();
  }
  return s;
}

export function parseMarkdownFrontmatter(text) {
  if (typeof text !== "string" || !text.startsWith("---")) return { frontmatter: null, bodyStartLine: 0 };
  const lines = text.split(/\r?\n/);
  if (lines[0].trim() !== "---") return { frontmatter: null, bodyStartLine: 0 };
  let closeIdx = -1;
  let totalBytes = 0;
  for (let i = 1; i < Math.min(lines.length, 120); i += 1) {
    totalBytes += lines[i].length + 1;
    if (totalBytes > MAX_FRONTMATTER_BYTES) return { frontmatter: null, bodyStartLine: 0 };
    if (lines[i].trim() === "---" || lines[i].trim() === "...") {
      closeIdx = i;
      break;
    }
  }
  if (closeIdx === -1) return { frontmatter: null, bodyStartLine: 0 };

  const fm = Object.create(null);
  let activeListKey = null;
  for (let i = 1; i < closeIdx; i += 1) {
    const line = lines[i];
    if (!line.trim() || line.trim().startsWith("#")) continue;
    const listItem = line.match(/^\s*-\s+(.*)$/);
    if (listItem && activeListKey) {
      const val = stripYamlScalarQuotes(listItem[1]);
      if (val) fm[activeListKey].push(val);
      continue;
    }
    activeListKey = null;
    const kv = line.match(/^([A-Za-z0-9_-]{1,32})\s*:\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1].toLowerCase();
    if (!ALLOWED_FRONTMATTER_KEYS.has(key)) continue;
    const rest = kv[2].trim();
    if (!rest) {
      fm[key] = [];
      activeListKey = key;
    } else if (rest.startsWith("[") && rest.endsWith("]")) {
      const items = rest
        .slice(1, -1)
        .split(",")
        .map((s) => stripYamlScalarQuotes(s))
        .filter(Boolean);
      fm[key] = items;
    } else {
      fm[key] = stripYamlScalarQuotes(rest);
    }
  }
  const plain = {};
  for (const key of Object.keys(fm)) {
    const val = fm[key];
    if (Array.isArray(val) ? val.length > 0 : Boolean(val)) {
      plain[key] = val;
    }
  }
  const hasFrontmatter = Object.keys(plain).length > 0;
  return {
    frontmatter: hasFrontmatter ? plain : null,
    bodyStartLine: hasFrontmatter ? closeIdx + 1 : 0,
  };
}

const SEARCH_STOP_WORDS = new Set([
  "a",
  "an",
  "and",
  "are",
  "as",
  "at",
  "be",
  "by",
  "for",
  "from",
  "in",
  "into",
  "is",
  "it",
  "of",
  "on",
  "or",
  "that",
  "the",
  "this",
  "to",
  "with",
]);

function searchWithBm25({
  realRoot,
  query,
  glob,
  maxResults,
  maxFileBytes,
  timeoutMs,
  revByPath,
}) {
  const rawQueryTokens = tokenizeSearchText(query);
  if (rawQueryTokens.length === 0) {
    return null; // Caller falls back to exact substring search for pure-punctuation queries.
  }
  const uniqueRawTerms = [...new Set(rawQueryTokens)];
  const nonStopTerms = uniqueRawTerms.filter((t) => !SEARCH_STOP_WORDS.has(t));
  const uniqueQueryTerms = nonStopTerms.length > 0 ? nonStopTerms : uniqueRawTerms;
  const queryTermSet = new Set(uniqueQueryTerms);
  const queryLower = query.toLowerCase();

  const deadline = Date.now() + timeoutMs;
  const files = walkDriveFilesSafe(realRoot);
  const docs = [];
  const docFreq = new Map();
  let totalDocLen = 0;
  let truncated = false;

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
    if (buf.includes(0)) continue;

    const text = buf.toString("utf8");
    const lines = text.split(/\r?\n/);
    const ext = path.posix.extname(rel).toLowerCase();
    const { frontmatter, bodyStartLine } =
      ext === ".md" || ext === ".mdx"
        ? parseMarkdownFrontmatter(text)
        : { frontmatter: null, bodyStartLine: 0 };

    const weightedTf = new Map();
    let docLen = 0;
    const addTokens = (tokens, weight) => {
      for (const tok of tokens) {
        docLen += 1;
        if (queryTermSet.has(tok)) {
          weightedTf.set(tok, (weightedTf.get(tok) || 0) + weight);
        }
      }
    };

    // Index all lines (including non-whitelisted frontmatter keys) at base weight 1.0,
    // plus incremental field boosts for path (2.5x), extracted frontmatter (+1.2x/+0.6x), and headings (1.5x).
    addTokens(tokenizeSearchText(rel), 2.5);
    if (frontmatter) {
      for (const [k, v] of Object.entries(frontmatter)) {
        const extraWeight = k === "title" || k === "tags" || k === "aliases" ? 1.2 : 0.6;
        const vals = Array.isArray(v) ? v.join(" ") : String(v);
        addTokens(tokenizeSearchText(vals), extraWeight);
      }
    }
    for (let i = 0; i < lines.length; i += 1) {
      const lineText = lines[i];
      const isHeading = i >= bodyStartLine && (ext === ".md" || ext === ".mdx") && /^\s*#{1,6}\s+/.test(lineText);
      addTokens(tokenizeSearchText(lineText), isHeading ? 1.5 : 1.0);
    }

    totalDocLen += Math.max(1, docLen);
    if (weightedTf.size === 0 && !text.toLowerCase().includes(queryLower) && !rel.toLowerCase().includes(queryLower)) {
      docs.push({ rel, docLen: Math.max(1, docLen), weightedTf: null });
      continue;
    }

    for (const term of weightedTf.keys()) {
      docFreq.set(term, (docFreq.get(term) || 0) + 1);
    }

    // Pick best matching line for snippet + column.
    let bestLineIdx = 0;
    let bestCol = 1;
    let bestLineScore = -1;
    let exactPhraseHit = rel.toLowerCase().includes(queryLower);
    for (let i = 0; i < lines.length; i += 1) {
      const lineText = lines[i];
      const lineLower = lineText.toLowerCase();
      const phrasePos = lineLower.indexOf(queryLower);
      if (phrasePos !== -1) {
        exactPhraseHit = true;
      }
      const lineTokens = tokenizeSearchText(lineText);
      const seenOnLine = new Set();
      let hits = 0;
      for (const tok of lineTokens) {
        if (queryTermSet.has(tok)) {
          hits += 1;
          seenOnLine.add(tok);
        }
      }
      if (hits === 0 && phrasePos === -1) continue;
      const lineScore = seenOnLine.size * 10 + hits + (phrasePos !== -1 ? 25 : 0);
      if (lineScore > bestLineScore) {
        bestLineScore = lineScore;
        bestLineIdx = i;
        if (phrasePos !== -1) {
          bestCol = phrasePos + 1;
        } else {
          let firstCol = -1;
          for (const term of seenOnLine) {
            const idx = lineLower.indexOf(term);
            if (idx !== -1 && (firstCol === -1 || idx < firstCol)) {
              firstCol = idx;
            }
          }
          bestCol = firstCol >= 0 ? firstCol + 1 : 1;
        }
      }
    }

    const snippetLine = (lines[bestLineIdx] ?? rel).slice(0, 400);
    docs.push({
      rel,
      docLen: Math.max(1, docLen),
      weightedTf,
      frontmatter,
      exactPhraseHit,
      line: bestLineIdx + 1,
      column: bestCol,
      snippet: snippetLine,
    });
  }

  const totalDocs = docs.length;
  if (totalDocs === 0) {
    return { matches: [], truncated };
  }
  const avgDocLen = totalDocLen / totalDocs;
  const scored = [];

  for (const doc of docs) {
    if (!doc.weightedTf) continue;
    let score = 0;
    const matchedTerms = [];
    for (const term of uniqueQueryTerms) {
      const tf = doc.weightedTf.get(term) || 0;
      if (tf <= 0) continue;
      matchedTerms.push(term);
      const df = docFreq.get(term) || 1;
      const idf = Math.log(1 + (totalDocs - df + 0.5) / (df + 0.5));
      const denom = tf + BM25_K1 * (1 - BM25_B + BM25_B * (doc.docLen / Math.max(1, avgDocLen)));
      score += idf * ((tf * (BM25_K1 + 1)) / denom);
    }
    if (matchedTerms.length === 0 && !doc.exactPhraseHit) continue;
    if (matchedTerms.length === 0) {
      // Substring-only fallback (e.g., partial word match) must always rank strictly below token matches.
      score = 0.05;
    } else {
      if (uniqueQueryTerms.length > 1) {
        const coverage = matchedTerms.length / uniqueQueryTerms.length;
        score *= 0.5 + 0.5 * coverage;
      }
      if (doc.exactPhraseHit) {
        score += 1.5;
      }
    }
    scored.push({
      path: doc.rel,
      line: doc.line,
      column: doc.column,
      snippet: doc.snippet,
      score: Math.round(score * 1000) / 1000,
      matchedTerms,
      ...(doc.frontmatter ? { frontmatter: doc.frontmatter } : {}),
      rev: revByPath.get(doc.rel) || null,
    });
  }

  scored.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.path.localeCompare(b.path)));
  // Prefer documents matching every non-stopword query term (AND semantics) whenever >= 1 document matches all terms;
  // fall back to ranked partial-match BM25 only when no document contains all query terms.
  const allTermMatches =
    uniqueQueryTerms.length > 1
      ? scored.filter((item) => item.matchedTerms.length === uniqueQueryTerms.length)
      : scored;
  const finalMatches = allTermMatches.length > 0 ? allTermMatches : scored;
  if (finalMatches.length > maxResults) {
    truncated = true;
  }
  return {
    matches: finalMatches.slice(0, maxResults),
    truncated,
  };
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
  if (mode === "exact") {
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
    if (err?.code === "ENOENT") return null;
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
  if (!["keyword", "exact", "regex", "glob"].includes(normalizedMode)) {
    throw new DriveError({
      code: "invalid_search_mode",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Invalid search mode "${mode}". Expected keyword, exact, regex, or glob.`,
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
  if (q.length > MAX_SEARCH_QUERY_LENGTH) {
    throw new DriveError({
      code: "invalid_search_query",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Search query exceeds maximum length of ${MAX_SEARCH_QUERY_LENGTH} characters.`,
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

  // Default `keyword` mode: zero-dep tokenized BM25 + frontmatter search.
  if (normalizedMode === "keyword") {
    const bm25Res = searchWithBm25({
      realRoot,
      query: q,
      glob,
      maxResults: boundedMax,
      maxFileBytes,
      timeoutMs: boundedTimeout,
      revByPath,
    });
    if (bm25Res !== null) return bm25Res;
  }

  const effectiveMode = normalizedMode === "keyword" ? "exact" : normalizedMode;

  if (effectiveMode === "regex" && q.length > MAX_REGEX_PATTERN_LENGTH) {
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
      mode: effectiveMode,
      glob,
      maxResults: boundedMax,
      maxFileBytes,
      timeoutMs: boundedTimeout,
      revByPath,
    });
    if (rgRes !== null) return rgRes;
  }

  let compiledRe = null;
  if (effectiveMode === "regex") {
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
    if (buf.includes(0)) continue;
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
