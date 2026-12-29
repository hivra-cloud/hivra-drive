/**
 * 5-Class Deterministic Multi-Agent Auto-Merge Engine (Section 3.2 & D1-4).
 *
 * Classes:
 * 1. .jsonl / .ndjson (jsonl-append) & .csv / .tsv (csv-row-union)
 * 2. .md / .mdx / AGENTS.md / CLAUDE.md / memory/** / skills/** (markdown-section-3way)
 * 3. .json / .yaml / .yml / .toml (json-key-3way; null-prototype maps, rejects
 *    __proto__/constructor/prototype, depth <= 32, parse cap <= 10 MiB)
 * 4. Source code & plain text (text-diff3)
 * 5. Overlapping same-line or binary collisions (binary-lww-logged):
 *    ZERO `<<<<<<<` conflict markers ever written to live files!
 */

import path from "node:path";

export const MAX_STRUCTURED_PARSE_BYTES = 10 * 1024 * 1024; // 10 MiB (D1-4)
export const MAX_STRUCTURED_DEPTH = 32; // D1-4
const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_LCS_CELLS = 2_000_000;

const BINARY_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".avif",
  ".mp4", ".webm", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".ogg", ".flac",
  ".pdf", ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar",
  ".wasm", ".exe", ".dll", ".so", ".dylib", ".bin", ".sqlite", ".db", ".woff", ".woff2", ".ttf", ".otf",
]);

export function isBinaryBuffer(buf, relPath = "") {
  const ext = path.extname(String(relPath || "")).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return true;
  if (!Buffer.isBuffer(buf) || buf.length === 0) return false;
  const probeLen = Math.min(buf.length, 8192);
  for (let i = 0; i < probeLen; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export function classifyFileForMerge(relPath, sampleBuf = null) {
  const norm = String(relPath || "").replaceAll("\\", "/");
  const lower = norm.toLowerCase();
  const base = path.posix.basename(lower);
  const ext = path.posix.extname(lower);

  if (sampleBuf && isBinaryBuffer(sampleBuf, norm)) return "binary";
  if (ext === ".jsonl" || ext === ".ndjson") return "jsonl";
  if (ext === ".csv" || ext === ".tsv") return "csv";
  if (
    ext === ".md" ||
    ext === ".mdx" ||
    base === "agents.md" ||
    base === "claude.md" ||
    base === "gemini.md" ||
    lower.startsWith("memory/") ||
    (lower.startsWith("skills/") && base.endsWith("skill.md"))
  ) {
    return "markdown";
  }
  if (ext === ".json") return "json";
  if (ext === ".yaml" || ext === ".yml") return "yaml";
  if (ext === ".toml") return "toml";
  if (BINARY_EXTENSIONS.has(ext)) return "binary";
  return "text";
}

function detectEol(text) {
  return String(text || "").includes("\r\n") ? "\r\n" : "\n";
}

function splitLinesPreserveTrailing(text) {
  const normalized = String(text ?? "").replaceAll("\r\n", "\n");
  const trailingNewline = normalized.endsWith("\n");
  if (normalized === "") return { lines: [], trailingNewline: false };
  const body = trailingNewline ? normalized.slice(0, -1) : normalized;
  return { lines: body.split("\n"), trailingNewline };
}

function joinLines(lines, trailingNewline, eol = "\n") {
  if (lines.length === 0) return "";
  return lines.join(eol) + (trailingNewline ? eol : "");
}

// ---------- Line-level LCS & 3-Way Diff3 ----------

function computeLcsMatches(a, b) {
  // Trim common prefix and suffix for speed and large-file safety.
  let prefix = 0;
  const minLen = Math.min(a.length, b.length);
  while (prefix < minLen && a[prefix] === b[prefix]) prefix += 1;

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const midA = a.slice(prefix, a.length - suffix);
  const midB = b.slice(prefix, b.length - suffix);

  if (midA.length * midB.length > MAX_LCS_CELLS) {
    return null; // Too large for O(nm) matrix; caller falls back cleanly.
  }

  const m = midA.length;
  const n = midB.length;
  const dp = new Uint32Array((m + 1) * (n + 1));
  const width = n + 1;
  for (let i = m - 1; i >= 0; i -= 1) {
    const rowOff = i * width;
    const nextRowOff = (i + 1) * width;
    const lineA = midA[i];
    for (let j = n - 1; j >= 0; j -= 1) {
      if (lineA === midB[j]) {
        dp[rowOff + j] = dp[nextRowOff + j + 1] + 1;
      } else {
        const down = dp[nextRowOff + j];
        const right = dp[rowOff + j + 1];
        dp[rowOff + j] = down >= right ? down : right;
      }
    }
  }

  const pairs = [];
  for (let k = 0; k < prefix; k += 1) pairs.push([k, k]);
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (midA[i] === midB[j]) {
      pairs.push([prefix + i, prefix + j]);
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * width + j] >= dp[i * width + j + 1]) {
      i += 1;
    } else {
      j += 1;
    }
  }
  for (let k = 0; k < suffix; k += 1) {
    pairs.push([a.length - suffix + k, b.length - suffix + k]);
  }
  return pairs;
}

function buildChangesFromBase(base, target) {
  const matches = computeLcsMatches(base, target);
  if (matches === null) return null;
  const changes = [];
  let prevB = 0;
  let prevT = 0;
  for (const [bIdx, tIdx] of matches) {
    if (bIdx > prevB || tIdx > prevT) {
      changes.push({
        baseStart: prevB,
        baseEnd: bIdx,
        replacement: target.slice(prevT, tIdx),
      });
    }
    prevB = bIdx + 1;
    prevT = tIdx + 1;
  }
  if (prevB < base.length || prevT < target.length) {
    changes.push({
      baseStart: prevB,
      baseEnd: base.length,
      replacement: target.slice(prevT),
    });
  }
  return changes;
}

function arraysEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function changesOverlap(c1, c2) {
  if (c1.baseStart === c1.baseEnd && c2.baseStart === c2.baseEnd) {
    return c1.baseStart === c2.baseStart;
  }
  if (c1.baseStart === c1.baseEnd) {
    return c1.baseStart >= c2.baseStart && c1.baseStart <= c2.baseEnd;
  }
  if (c2.baseStart === c2.baseEnd) {
    return c2.baseStart >= c1.baseStart && c2.baseStart <= c1.baseEnd;
  }
  return c1.baseStart < c2.baseEnd && c2.baseStart < c1.baseEnd;
}

export function mergeTextDiff3(baseText, oursText, theirsText) {
  if (oursText === theirsText) {
    return { text: oursText, hasConflict: false, mergeStrategy: "text-diff3" };
  }
  if (baseText === oursText) {
    return { text: theirsText, hasConflict: false, mergeStrategy: "text-diff3" };
  }
  if (baseText === theirsText) {
    return { text: oursText, hasConflict: false, mergeStrategy: "text-diff3" };
  }

  const eol = detectEol(oursText || theirsText || baseText);
  const baseSplit = splitLinesPreserveTrailing(baseText);
  const oursSplit = splitLinesPreserveTrailing(oursText);
  const theirsSplit = splitLinesPreserveTrailing(theirsText);

  const oursChanges = buildChangesFromBase(baseSplit.lines, oursSplit.lines);
  const theirsChanges = buildChangesFromBase(baseSplit.lines, theirsSplit.lines);
  if (oursChanges === null || theirsChanges === null) {
    return { text: oursText, hasConflict: true, mergeStrategy: "binary-lww-logged" };
  }

  const out = [];
  let basePos = 0;
  let oi = 0;
  let ti = 0;
  let hasConflict = false;

  while (oi < oursChanges.length || ti < theirsChanges.length) {
    const oc = oi < oursChanges.length ? oursChanges[oi] : null;
    const tc = ti < theirsChanges.length ? theirsChanges[ti] : null;

    if (oc && tc && changesOverlap(oc, tc)) {
      // Check exact identical edit.
      if (
        oc.baseStart === tc.baseStart &&
        oc.baseEnd === tc.baseEnd &&
        arraysEqual(oc.replacement, tc.replacement)
      ) {
        while (basePos < oc.baseStart) {
          out.push(baseSplit.lines[basePos]);
          basePos += 1;
        }
        out.push(...oc.replacement);
        basePos = oc.baseEnd;
        oi += 1;
        ti += 1;
        continue;
      }

      // True overlapping edit: collect connected overlapping cluster using genuine overlap
      // (strict `< clusterEnd` for non-empty ranges, matching changesOverlap), keep deterministic
      // winner (`ours`) with ZERO conflict markers in the live file!
      hasConflict = true;
      let clusterStart = Math.min(oc.baseStart, tc.baseStart);
      let clusterEnd = Math.max(oc.baseEnd, tc.baseEnd);
      const clusterOurs = [];
      const overlapsCluster = (ch) =>
        changesOverlap(ch, { baseStart: clusterStart, baseEnd: clusterEnd });
      let grew = true;
      while (grew) {
        grew = false;
        while (oi < oursChanges.length && overlapsCluster(oursChanges[oi])) {
          clusterOurs.push(oursChanges[oi]);
          clusterStart = Math.min(clusterStart, oursChanges[oi].baseStart);
          clusterEnd = Math.max(clusterEnd, oursChanges[oi].baseEnd);
          oi += 1;
          grew = true;
        }
        while (ti < theirsChanges.length && overlapsCluster(theirsChanges[ti])) {
          clusterStart = Math.min(clusterStart, theirsChanges[ti].baseStart);
          clusterEnd = Math.max(clusterEnd, theirsChanges[ti].baseEnd);
          ti += 1;
          grew = true;
        }
      }

      while (basePos < clusterStart) {
        out.push(baseSplit.lines[basePos]);
        basePos += 1;
      }
      // Reconstruct `ours` slice across [clusterStart, clusterEnd).
      let cur = clusterStart;
      for (const c of clusterOurs) {
        while (cur < c.baseStart) {
          out.push(baseSplit.lines[cur]);
          cur += 1;
        }
        out.push(...c.replacement);
        cur = c.baseEnd;
      }
      while (cur < clusterEnd) {
        out.push(baseSplit.lines[cur]);
        cur += 1;
      }
      basePos = clusterEnd;
      continue;
    }

    const pickOurs =
      oc &&
      (!tc ||
        oc.baseStart < tc.baseStart ||
        (oc.baseStart === tc.baseStart && oc.baseEnd <= tc.baseEnd));

    const chosen = pickOurs ? oc : tc;
    if (pickOurs) oi += 1;
    else ti += 1;

    while (basePos < chosen.baseStart) {
      out.push(baseSplit.lines[basePos]);
      basePos += 1;
    }
    out.push(...chosen.replacement);
    basePos = chosen.baseEnd;
  }

  while (basePos < baseSplit.lines.length) {
    out.push(baseSplit.lines[basePos]);
    basePos += 1;
  }

  const trailingNewline = oursSplit.trailingNewline || theirsSplit.trailingNewline || baseSplit.trailingNewline;
  return {
    text: joinLines(out, trailingNewline, eol),
    hasConflict,
    mergeStrategy: hasConflict ? "binary-lww-logged" : "text-diff3",
  };
}

// ---------- Class 1a: JSONL / NDJSON Row-Level 3-Way Union ----------

function splitNonEmptyRows(text) {
  return String(text ?? "")
    .replaceAll("\r\n", "\n")
    .split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line.trim().length > 0);
}

export function mergeJsonl3Way(baseText, oursText, theirsText) {
  const eol = detectEol(oursText || theirsText || baseText);
  const baseRows = splitNonEmptyRows(baseText);
  const oursRows = splitNonEmptyRows(oursText);
  const theirsRows = splitNonEmptyRows(theirsText);

  const oursSet = new Set(oursRows);
  const theirsSet = new Set(theirsRows);
  const baseSet = new Set(baseRows);

  const result = [];
  const emitted = new Set();

  // Keep base rows unless deleted by one side (while preserved by both -> keep).
  for (const row of baseRows) {
    const inOurs = oursSet.has(row);
    const inTheirs = theirsSet.has(row);
    if (inOurs && inTheirs) {
      if (!emitted.has(row)) {
        result.push(row);
        emitted.add(row);
      }
    }
  }

  // Append all new rows from theirs, then ours (100% lossless union, deduplicating identical rows).
  for (const row of theirsRows) {
    if (!baseSet.has(row) && !emitted.has(row)) {
      result.push(row);
      emitted.add(row);
    }
  }
  for (const row of oursRows) {
    if (!baseSet.has(row) && !emitted.has(row)) {
      result.push(row);
      emitted.add(row);
    }
  }

  return {
    text: result.length > 0 ? `${result.join(eol)}${eol}` : "",
    hasConflict: false,
    mergeStrategy: "jsonl-append",
  };
}

// ---------- Class 1b: CSV / TSV RFC-4180 Row-Level 3-Way Union ----------

export function parseDelimited(text, delimiter = ",") {
  const input = String(text ?? "").replaceAll("\r\n", "\n");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = "";
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  if (inQuotes) {
    return null; // Malformed unclosed quote; fail safely.
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  // Drop purely empty trailing lines.
  while (rows.length > 0 && rows[rows.length - 1].length === 1 && rows[rows.length - 1][0] === "") {
    rows.pop();
  }
  return rows;
}

export function serializeDelimited(rows, delimiter = ",", eol = "\n") {
  const encodeField = (val) => {
    const str = String(val ?? "");
    if (str.includes(delimiter) || str.includes('"') || str.includes("\n") || str.includes("\r")) {
      return `"${str.replaceAll('"', '""')}"`;
    }
    return str;
  };
  if (!rows || rows.length === 0) return "";
  return `${rows.map((r) => r.map(encodeField).join(delimiter)).join(eol)}${eol}`;
}

function canonicalRowString(row) {
  return JSON.stringify(row);
}

function findUniqueKeyColumnIndex(header, rowSets) {
  if (!Array.isArray(header) || header.length === 0) return -1;
  const preferredNames = ["id", "key", "slug", "task_id", "uuid"];
  const candidates = [];
  for (const name of preferredNames) {
    const idx = header.findIndex((h) => h.trim().toLowerCase() === name);
    if (idx !== -1 && !candidates.includes(idx)) candidates.push(idx);
  }
  if (!candidates.includes(0)) candidates.push(0);

  for (const idx of candidates) {
    let valid = true;
    let sawNonEmpty = false;
    for (const rows of rowSets) {
      const seen = new Set();
      for (const r of rows) {
        const key = String(r[idx] ?? "").trim();
        if (!key || seen.has(key)) {
          valid = false;
          break;
        }
        sawNonEmpty = true;
        seen.add(key);
      }
      if (!valid) break;
    }
    if (valid && sawNonEmpty) return idx;
  }
  return -1;
}

export function mergeCsv3Way(baseText, oursText, theirsText, { delimiter = "," } = {}) {
  const eol = detectEol(oursText || theirsText || baseText);
  const baseRows = parseDelimited(baseText, delimiter);
  const oursRows = parseDelimited(oursText, delimiter);
  const theirsRows = parseDelimited(theirsText, delimiter);

  if (!baseRows || !oursRows || !theirsRows) {
    return { text: oursText, hasConflict: true, mergeStrategy: "binary-lww-logged" };
  }
  if (oursRows.length === 0 && theirsRows.length === 0) {
    return { text: "", hasConflict: false, mergeStrategy: "csv-row-union" };
  }

  const header = baseRows[0] || oursRows[0] || theirsRows[0];
  const oursHeader = oursRows[0] || header;
  const theirsHeader = theirsRows[0] || header;

  // Verify headers match across non-empty files.
  if (
    (oursRows.length > 0 && canonicalRowString(oursHeader) !== canonicalRowString(header)) ||
    (theirsRows.length > 0 && canonicalRowString(theirsHeader) !== canonicalRowString(header))
  ) {
    return { text: oursText, hasConflict: true, mergeStrategy: "binary-lww-logged" };
  }

  const baseData = baseRows.slice(1);
  const oursData = oursRows.slice(1);
  const theirsData = theirsRows.slice(1);
  const keyIdx = findUniqueKeyColumnIndex(header, [baseData, oursData, theirsData]);

  if (keyIdx !== -1) {
    const baseMap = new Map(baseData.map((r) => [String(r[keyIdx]).trim(), r]));
    const oursMap = new Map(oursData.map((r) => [String(r[keyIdx]).trim(), r]));
    const theirsMap = new Map(theirsData.map((r) => [String(r[keyIdx]).trim(), r]));

    const orderedKeys = [];
    const seenKeys = new Set();
    for (const r of [...baseData, ...theirsData, ...oursData]) {
      const k = String(r[keyIdx]).trim();
      if (!seenKeys.has(k)) {
        seenKeys.add(k);
        orderedKeys.push(k);
      }
    }

    const mergedRows = [header];
    let hasConflict = false;

    for (const k of orderedKeys) {
      const b = baseMap.get(k);
      const o = oursMap.get(k);
      const t = theirsMap.get(k);
      const bStr = b ? canonicalRowString(b) : null;
      const oStr = o ? canonicalRowString(o) : null;
      const tStr = t ? canonicalRowString(t) : null;

      if (oStr === tStr) {
        if (o) mergedRows.push(o);
      } else if (oStr === bStr) {
        if (t) mergedRows.push(t);
      } else if (tStr === bStr) {
        if (o) mergedRows.push(o);
      } else if (b && o && t) {
        // Cell-level 3-way merge on the same keyed row.
        const maxCols = Math.max(header.length, b.length, o.length, t.length);
        const mergedCellRow = [];
        for (let c = 0; c < maxCols; c += 1) {
          const bv = b[c] ?? "";
          const ov = o[c] ?? "";
          const tv = t[c] ?? "";
          if (ov === tv) mergedCellRow.push(ov);
          else if (ov === bv) mergedCellRow.push(tv);
          else if (tv === bv) mergedCellRow.push(ov);
          else {
            hasConflict = true;
            mergedCellRow.push(ov);
          }
        }
        mergedRows.push(mergedCellRow);
      } else if (o && t) {
        // Both added the same new key with different payloads: keep deterministic winner + log conflict.
        hasConflict = true;
        mergedRows.push(o);
      } else {
        // One side edited while other deleted: keep the surviving edited row (lossless).
        mergedRows.push(o || t);
      }
    }

    return {
      text: serializeDelimited(mergedRows, delimiter, eol),
      hasConflict,
      mergeStrategy: "csv-row-union",
    };
  }

  // Fallback exact-row 3-way union (no unique key column).
  const baseSet = new Set(baseData.map(canonicalRowString));
  const oursSet = new Set(oursData.map(canonicalRowString));
  const theirsSet = new Set(theirsData.map(canonicalRowString));
  const mergedRows = [header];
  const emitted = new Set();

  for (const r of baseData) {
    const s = canonicalRowString(r);
    if (oursSet.has(s) && theirsSet.has(s) && !emitted.has(s)) {
      mergedRows.push(r);
      emitted.add(s);
    }
  }
  for (const r of theirsData) {
    const s = canonicalRowString(r);
    if (!baseSet.has(s) && !emitted.has(s)) {
      mergedRows.push(r);
      emitted.add(s);
    }
  }
  for (const r of oursData) {
    const s = canonicalRowString(r);
    if (!baseSet.has(s) && !emitted.has(s)) {
      mergedRows.push(r);
      emitted.add(s);
    }
  }

  return {
    text: serializeDelimited(mergedRows, delimiter, eol),
    hasConflict: false,
    mergeStrategy: "csv-row-union",
  };
}

export function applyCsvUpsert(existingText, { delimiter = ",", rowKey = "id", rows = [] } = {}) {
  const eol = detectEol(existingText || "\n");
  const parsed = existingText.trim() ? parseDelimited(existingText, delimiter) : [];
  if (parsed === null) {
    throw new Error("Existing CSV file has malformed quotes and cannot be upserted.");
  }

  let header = parsed.length > 0 ? [...parsed[0]] : [];
  const dataRows = parsed.length > 0 ? parsed.slice(1).map((r) => [...r]) : [];

  const incomingObjects = [];
  for (const item of rows) {
    if (Array.isArray(item)) {
      incomingObjects.push({ arrayRow: item.map((v) => String(v ?? "")) });
    } else if (item && typeof item === "object") {
      incomingObjects.push({ objRow: item });
      for (const k of Object.keys(item)) {
        if (!FORBIDDEN_PROTO_KEYS.has(k) && !header.includes(k)) {
          header.push(k);
        }
      }
    }
  }

  if (header.length === 0) {
    throw new Error("CSV upsert requires an existing header or object rows with column names.");
  }

  const keyIdx = header.findIndex((h) => h.trim().toLowerCase() === String(rowKey || "id").trim().toLowerCase());

  for (const entry of incomingObjects) {
    const rowArr = entry.arrayRow
      ? entry.arrayRow
      : header.map((col) => (Object.hasOwn(entry.objRow, col) ? String(entry.objRow[col] ?? "") : ""));

    if (keyIdx !== -1 && rowArr[keyIdx] !== undefined && String(rowArr[keyIdx]).trim() !== "") {
      const targetKey = String(rowArr[keyIdx]).trim();
      const existingIdx = dataRows.findIndex((r) => String(r[keyIdx] ?? "").trim() === targetKey);
      if (existingIdx !== -1) {
        // Preserve columns not explicitly supplied in objRow.
        if (entry.objRow) {
          const updated = header.map((col, idx) =>
            Object.hasOwn(entry.objRow, col) ? String(entry.objRow[col] ?? "") : String(dataRows[existingIdx][idx] ?? ""),
          );
          dataRows[existingIdx] = updated;
        } else {
          dataRows[existingIdx] = rowArr;
        }
        continue;
      }
    }
    dataRows.push(rowArr);
  }

  return serializeDelimited([header, ...dataRows], delimiter, eol);
}

// ---------- Class 2: Markdown Heading-Section 3-Way Merge ----------

function parseMarkdownSections(text) {
  const normalized = String(text ?? "").replaceAll("\r\n", "\n");
  const lines = normalized === "" ? [] : normalized.split("\n");
  const preambleLines = [];
  const sections = [];
  const headingCounts = new Map();
  let current = null;
  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;

  for (const line of lines) {
    const trimmed = line.trimStart();
    if (!inFence) {
      const openMatch = trimmed.match(/^(`{3,}|~{3,})/);
      if (openMatch) {
        const marker = openMatch[1];
        const info = trimmed.slice(marker.length);
        if (marker[0] !== "`" || !info.includes("`")) {
          inFence = true;
          fenceChar = marker[0];
          fenceLen = marker.length;
        }
      }
    } else {
      const closeMatch = fenceChar === "`"
        ? trimmed.match(/^(`{3,})[ \t]*$/)
        : trimmed.match(/^(~{3,})[ \t]*$/);
      if (closeMatch && closeMatch[1].length >= fenceLen) {
        inFence = false;
        fenceChar = "";
        fenceLen = 0;
      }
    }

    const headingMatch = !inFence ? line.match(/^(#{1,3})\s+(.+?)\s*$/) : null;
    if (headingMatch) {
      if (current) sections.push(current);
      const rawTitle = `${headingMatch[1]} ${headingMatch[2].trim()}`;
      const count = headingCounts.get(rawTitle) || 0;
      headingCounts.set(rawTitle, count + 1);
      const key = `${rawTitle}#${count}`;
      current = { key, headingLine: line, bodyLines: [] };
    } else if (current) {
      current.bodyLines.push(line);
    } else {
      preambleLines.push(line);
    }
  }
  if (current) sections.push(current);

  return {
    preamble: preambleLines.join("\n"),
    sections: sections.map((s) => ({
      key: s.key,
      headingLine: s.headingLine,
      body: s.bodyLines.join("\n"),
    })),
  };
}

export function mergeMarkdown3Way(baseText, oursText, theirsText) {
  if (oursText === theirsText) {
    return { text: oursText, hasConflict: false, mergeStrategy: "markdown-section-3way" };
  }
  if (baseText === oursText) {
    return { text: theirsText, hasConflict: false, mergeStrategy: "markdown-section-3way" };
  }
  if (baseText === theirsText) {
    return { text: oursText, hasConflict: false, mergeStrategy: "markdown-section-3way" };
  }

  const eol = detectEol(oursText || theirsText || baseText);
  const baseDoc = parseMarkdownSections(baseText);
  const oursDoc = parseMarkdownSections(oursText);
  const theirsDoc = parseMarkdownSections(theirsText);

  // If there are no headings at all, fall through to line-level diff3.
  if (
    baseDoc.sections.length === 0 &&
    oursDoc.sections.length === 0 &&
    theirsDoc.sections.length === 0
  ) {
    return mergeTextDiff3(baseText, oursText, theirsText);
  }

  let hasConflict = false;
  const preambleMerge = mergeTextDiff3(baseDoc.preamble, oursDoc.preamble, theirsDoc.preamble);
  if (preambleMerge.hasConflict) hasConflict = true;

  const baseMap = new Map(baseDoc.sections.map((s) => [s.key, s]));
  const oursMap = new Map(oursDoc.sections.map((s) => [s.key, s]));
  const theirsMap = new Map(theirsDoc.sections.map((s) => [s.key, s]));

  const orderedKeys = [];
  const seenKeys = new Set();
  for (const s of [...baseDoc.sections, ...theirsDoc.sections, ...oursDoc.sections]) {
    if (!seenKeys.has(s.key)) {
      seenKeys.add(s.key);
      orderedKeys.push(s.key);
    }
  }

  const mergedSections = [];
  for (const key of orderedKeys) {
    const b = baseMap.get(key);
    const o = oursMap.get(key);
    const t = theirsMap.get(key);

    if (o && t && o.body === t.body) {
      mergedSections.push(o);
      continue;
    }
    if (b && o && t) {
      if (o.body === b.body) {
        mergedSections.push(t);
      } else if (t.body === b.body) {
        mergedSections.push(o);
      } else {
        const secMerge = mergeTextDiff3(b.body, o.body, t.body);
        if (secMerge.hasConflict) hasConflict = true;
        mergedSections.push({ key, headingLine: o.headingLine, body: secMerge.text });
      }
      continue;
    }
    if (!b && o && t) {
      // Both added the same new section heading.
      const secMerge = mergeTextDiff3("", o.body, t.body);
      if (secMerge.hasConflict) hasConflict = true;
      mergedSections.push({ key, headingLine: o.headingLine, body: secMerge.text });
      continue;
    }
    if (b && !o && t) {
      // Ours deleted; keep only if theirs modified it.
      if (t.body !== b.body) mergedSections.push(t);
      continue;
    }
    if (b && o && !t) {
      // Theirs deleted; keep only if ours modified it.
      if (o.body !== b.body) mergedSections.push(o);
      continue;
    }
    if (!b && (o || t)) {
      mergedSections.push(o || t);
    }
  }

  const parts = [];
  if (preambleMerge.text.length > 0) {
    parts.push(preambleMerge.text.replace(/\n+$/, ""));
  }
  for (const sec of mergedSections) {
    const bodyTrimmedEnd = sec.body.replace(/\n+$/, "");
    parts.push(bodyTrimmedEnd ? `${sec.headingLine}\n${bodyTrimmedEnd}` : sec.headingLine);
  }
  let combined = parts.join("\n\n");
  if (combined.length > 0 && !combined.endsWith("\n")) combined += "\n";
  if (eol === "\r\n") combined = combined.replaceAll("\n", "\r\n");

  return {
    text: combined,
    hasConflict,
    mergeStrategy: "markdown-section-3way",
  };
}

// ---------- Class 3: Bounded JSON / YAML / TOML Key-Path 3-Way Merge (D1-4) ----------

function isPlainMap(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sanitizeStructuredValue(value, depth = 0) {
  if (depth > MAX_STRUCTURED_DEPTH) {
    throw new Error(`Structured document exceeds maximum nesting depth of ${MAX_STRUCTURED_DEPTH}.`);
  }
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeStructuredValue(item, depth + 1));
  }
  const clean = Object.create(null);
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new Error(`Forbidden prototype key "${key}" rejected.`);
    }
    clean[key] = sanitizeStructuredValue(value[key], depth + 1);
  }
  return clean;
}

export function parseJsonSafeBounded(text) {
  if (Buffer.byteLength(text, "utf8") > MAX_STRUCTURED_PARSE_BYTES) {
    throw new Error("JSON document exceeds 10 MiB structured parse cap.");
  }
  if (!String(text || "").trim()) return Object.create(null);
  const parsed = JSON.parse(text, (key, val) => {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new Error(`Forbidden prototype key "${key}" rejected.`);
    }
    return val;
  });
  return sanitizeStructuredValue(parsed, 0);
}

function parseScalarLiteral(raw) {
  const s = raw.trim();
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "null" || s === "~") return null;
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    if (s.startsWith('"')) {
      try {
        return JSON.parse(s);
      } catch {
        return s.slice(1, -1);
      }
    }
    return s.slice(1, -1).replaceAll("''", "'");
  }
  if (s === "{}") return Object.create(null);
  if (s === "[]") return [];
  if (s.startsWith("[") && s.endsWith("]")) {
    return JSON.parse(s);
  }
  return s;
}

export function parseSimpleYamlSafeBounded(text) {
  if (Buffer.byteLength(text, "utf8") > MAX_STRUCTURED_PARSE_BYTES) {
    throw new Error("YAML document exceeds 10 MiB structured parse cap.");
  }
  const lines = String(text ?? "").replaceAll("\r\n", "\n").split("\n");
  const root = Object.create(null);
  const stack = [{ indent: -1, container: root }];

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (trimmed === "---" || trimmed === "..." || trimmed.includes("&") || trimmed.includes("*")) {
      throw new Error("Complex YAML features fall back to safe text merge.");
    }
    if (rawLine.includes("\t")) {
      throw new Error("Tab indentation in YAML falls back to safe text merge.");
    }
    let indent = 0;
    while (indent < rawLine.length && rawLine[indent] === " ") indent += 1;

    while (stack.length > 1 && indent <= stack[stack.length - 1].indent) {
      stack.pop();
    }
    if (stack.length > MAX_STRUCTURED_DEPTH) {
      throw new Error("YAML exceeds maximum nesting depth.");
    }

    const parent = stack[stack.length - 1].container;
    if (trimmed.startsWith("- ")) {
      if (!Array.isArray(parent)) {
        throw new Error("Unexpected YAML sequence item.");
      }
      parent.push(parseScalarLiteral(trimmed.slice(2)));
      continue;
    }

    const colonIdx = trimmed.indexOf(":");
    if (colonIdx === -1) throw new Error("Unsupported YAML syntax.");
    const key = trimmed.slice(0, colonIdx).trim().replace(/^['"]|['"]$/g, "");
    if (!key || FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new Error(`Forbidden or invalid YAML key "${key}".`);
    }
    const rest = trimmed.slice(colonIdx + 1).trim();
    if (rest === "") {
      // Peek next non-empty line in O(1) amortized from i + 1 to see if child is array or map.
      let nextNonEmpty = "";
      for (let k = i + 1; k < lines.length; k += 1) {
        const candidate = lines[k].trim();
        if (candidate && !candidate.startsWith("#")) {
          nextNonEmpty = candidate;
          break;
        }
      }
      const child = nextNonEmpty.startsWith("- ") ? [] : Object.create(null);
      parent[key] = child;
      stack.push({ indent, container: child });
    } else if (rest === "|" || rest === ">") {
      throw new Error("Multiline YAML block scalar falls back to safe text merge.");
    } else {
      parent[key] = parseScalarLiteral(rest);
    }
  }
  return sanitizeStructuredValue(root, 0);
}

function serializeSimpleYaml(value, indent = 0) {
  const pad = " ".repeat(indent);
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (isPlainMap(item) || Array.isArray(item)) {
          return `${pad}- ${JSON.stringify(item)}`;
        }
        return `${pad}- ${typeof item === "string" ? JSON.stringify(item) : String(item)}`;
      })
      .join("\n");
  }
  const lines = [];
  for (const key of Object.keys(value)) {
    const val = value[key];
    if (isPlainMap(val) && Object.keys(val).length > 0) {
      lines.push(`${pad}${key}:`);
      lines.push(serializeSimpleYaml(val, indent + 2));
    } else if (Array.isArray(val) && val.length > 0) {
      lines.push(`${pad}${key}:`);
      lines.push(serializeSimpleYaml(val, indent + 2));
    } else if (typeof val === "string") {
      const safeBare = /^[A-Za-z0-9._/@-]+$/.test(val) && !["true", "false", "null", "~"].includes(val.toLowerCase());
      lines.push(`${pad}${key}: ${safeBare ? val : JSON.stringify(val)}`);
    } else {
      lines.push(`${pad}${key}: ${JSON.stringify(val)}`);
    }
  }
  return lines.join("\n");
}

export function parseSimpleTomlSafeBounded(text) {
  if (Buffer.byteLength(text, "utf8") > MAX_STRUCTURED_PARSE_BYTES) {
    throw new Error("TOML document exceeds 10 MiB structured parse cap.");
  }
  const lines = String(text ?? "").replaceAll("\r\n", "\n").split("\n");
  const root = Object.create(null);
  let target = root;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (trimmed.startsWith("[[")) {
      throw new Error("Array-of-tables TOML falls back cleanly.");
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      const pathParts = trimmed
        .slice(1, -1)
        .split(".")
        .map((p) => p.trim().replace(/^['"]|['"]$/g, ""));
      if (pathParts.length > MAX_STRUCTURED_DEPTH) {
        throw new Error("TOML exceeds maximum nesting depth.");
      }
      let cursor = root;
      for (const part of pathParts) {
        if (!part || FORBIDDEN_PROTO_KEYS.has(part)) {
          throw new Error(`Forbidden TOML table key "${part}".`);
        }
        if (!isPlainMap(cursor[part])) {
          cursor[part] = Object.create(null);
        }
        cursor = cursor[part];
      }
      target = cursor;
      continue;
    }

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx === -1) throw new Error("Unsupported TOML line.");
    const key = trimmed.slice(0, eqIdx).trim().replace(/^['"]|['"]$/g, "");
    if (!key || FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new Error(`Forbidden TOML key "${key}".`);
    }
    const rawVal = trimmed.slice(eqIdx + 1).trim();
    if (rawVal.startsWith('"""') || rawVal.startsWith("'''")) {
      throw new Error("Multiline TOML string falls back cleanly.");
    }
    target[key] = parseScalarLiteral(rawVal);
  }
  return sanitizeStructuredValue(root, 0);
}

function serializeSimpleToml(root) {
  const lines = [];
  const tables = [];

  const emitKv = (obj, dest) => {
    for (const key of Object.keys(obj)) {
      const val = obj[key];
      if (isPlainMap(val)) continue;
      dest.push(`${key} = ${JSON.stringify(val)}`);
    }
  };

  const collectTables = (obj, prefix = []) => {
    for (const key of Object.keys(obj)) {
      const val = obj[key];
      if (isPlainMap(val)) {
        const nextPrefix = [...prefix, key];
        tables.push({ header: nextPrefix.join("."), obj: val });
        collectTables(val, nextPrefix);
      }
    }
  };

  emitKv(root, lines);
  collectTables(root);
  for (const t of tables) {
    if (lines.length > 0) lines.push("");
    lines.push(`[${t.header}]`);
    emitKv(t.obj, lines);
  }
  return lines.length > 0 ? `${lines.join("\n")}\n` : "";
}

function deepEqualStructured(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== typeof b) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) {
      if (!deepEqualStructured(a[i], b[i])) return false;
    }
    return true;
  }
  if (typeof a === "object") {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    for (const k of keysA) {
      if (!Object.hasOwn(b, k) || !deepEqualStructured(a[k], b[k])) return false;
    }
    return true;
  }
  return false;
}

function mergeStructured3WayObjects(base, ours, theirs, depth = 0) {
  if (depth > MAX_STRUCTURED_DEPTH) {
    return { value: ours, hasConflict: true };
  }
  if (deepEqualStructured(ours, theirs)) {
    return { value: ours, hasConflict: false };
  }
  if (deepEqualStructured(ours, base)) {
    return { value: theirs, hasConflict: false };
  }
  if (deepEqualStructured(theirs, base)) {
    return { value: ours, hasConflict: false };
  }

  if (isPlainMap(ours) && isPlainMap(theirs)) {
    const baseObj = isPlainMap(base) ? base : Object.create(null);
    const out = Object.create(null);
    let hasConflict = false;
    const allKeys = new Set([
      ...Object.keys(baseObj),
      ...Object.keys(theirs),
      ...Object.keys(ours),
    ]);

    for (const key of allKeys) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) {
        hasConflict = true;
        continue;
      }
      const inB = Object.hasOwn(baseObj, key);
      const inO = Object.hasOwn(ours, key);
      const inT = Object.hasOwn(theirs, key);

      if (inO && inT) {
        const sub = mergeStructured3WayObjects(inB ? baseObj[key] : undefined, ours[key], theirs[key], depth + 1);
        out[key] = sub.value;
        if (sub.hasConflict) hasConflict = true;
      } else if (inO && !inT) {
        if (!inB) {
          out[key] = ours[key];
        } else if (!deepEqualStructured(ours[key], baseObj[key])) {
          // Ours modified while theirs deleted -> keep ours + log conflict.
          out[key] = ours[key];
          hasConflict = true;
        }
      } else if (!inO && inT) {
        if (!inB) {
          out[key] = theirs[key];
        } else if (!deepEqualStructured(theirs[key], baseObj[key])) {
          out[key] = theirs[key];
          hasConflict = true;
        }
      }
    }
    return { value: out, hasConflict };
  }

  // Same-key scalar/array divergence: keep deterministic winner (`ours`), zero syntax breakage.
  return { value: ours, hasConflict: true };
}

export function mergeStructured3Way(format, baseText, oursText, theirsText) {
  if (
    Buffer.byteLength(baseText, "utf8") > MAX_STRUCTURED_PARSE_BYTES ||
    Buffer.byteLength(oursText, "utf8") > MAX_STRUCTURED_PARSE_BYTES ||
    Buffer.byteLength(theirsText, "utf8") > MAX_STRUCTURED_PARSE_BYTES
  ) {
    return { text: oursText, hasConflict: true, mergeStrategy: "binary-lww-logged" };
  }

  try {
    const parse =
      format === "json"
        ? parseJsonSafeBounded
        : format === "yaml"
          ? parseSimpleYamlSafeBounded
          : parseSimpleTomlSafeBounded;

    const b = parse(baseText);
    const o = parse(oursText);
    const t = parse(theirsText);
    const merged = mergeStructured3WayObjects(b, o, t, 0);

    let serialized;
    if (format === "json") {
      serialized = `${JSON.stringify(merged.value, null, 2)}\n`;
      parseJsonSafeBounded(serialized); // Parse-verify output before commit!
    } else if (format === "yaml") {
      serialized = `${serializeSimpleYaml(merged.value)}\n`;
      parseSimpleYamlSafeBounded(serialized);
    } else {
      serialized = serializeSimpleToml(merged.value);
      parseSimpleTomlSafeBounded(serialized);
    }

    return {
      text: serialized,
      hasConflict: merged.hasConflict,
      mergeStrategy: "json-key-3way",
    };
  } catch {
    // Parse failure, prototype-pollution rejection, or >32 depth: fail safe to binary-lww-logged
    // (syntactically valid winner, ZERO conflict markers).
    return {
      text: oursText,
      hasConflict: true,
      mergeStrategy: "binary-lww-logged",
    };
  }
}

// ---------- Top-Level 5-Class Entry Point ----------

/**
 * Runs the 5-class deterministic auto-merge pipeline on (base, ours, theirs).
 * Guarantees ZERO `<<<<<<<` conflict markers in the returned `mergedBuffer`.
 */
export function runAutoMerge({ relPath, baseBuffer, oursBuffer, theirsBuffer }) {
  const baseBuf = Buffer.isBuffer(baseBuffer) ? baseBuffer : Buffer.from(baseBuffer || "");
  const oursBuf = Buffer.isBuffer(oursBuffer) ? oursBuffer : Buffer.from(oursBuffer || "");
  const theirsBuf = Buffer.isBuffer(theirsBuffer) ? theirsBuffer : Buffer.from(theirsBuffer || "");

  if (oursBuf.equals(theirsBuf)) {
    return { mergedBuffer: oursBuf, hasConflict: false, mergeStrategy: "fast-forward" };
  }
  if (baseBuf.equals(oursBuf)) {
    return { mergedBuffer: theirsBuf, hasConflict: false, mergeStrategy: "fast-forward" };
  }
  if (baseBuf.equals(theirsBuf)) {
    return { mergedBuffer: oursBuf, hasConflict: false, mergeStrategy: "fast-forward" };
  }

  if (
    isBinaryBuffer(baseBuf, relPath) ||
    isBinaryBuffer(oursBuf, relPath) ||
    isBinaryBuffer(theirsBuf, relPath)
  ) {
    return { mergedBuffer: oursBuf, hasConflict: true, mergeStrategy: "binary-lww-logged" };
  }

  const fileClass = classifyFileForMerge(relPath, oursBuf);
  const baseText = baseBuf.toString("utf8");
  const oursText = oursBuf.toString("utf8");
  const theirsText = theirsBuf.toString("utf8");

  let result;
  if (fileClass === "jsonl") {
    result = mergeJsonl3Way(baseText, oursText, theirsText);
  } else if (fileClass === "csv") {
    const delimiter = String(relPath || "").toLowerCase().endsWith(".tsv") ? "\t" : ",";
    result = mergeCsv3Way(baseText, oursText, theirsText, { delimiter });
  } else if (fileClass === "markdown") {
    result = mergeMarkdown3Way(baseText, oursText, theirsText);
  } else if (fileClass === "json" || fileClass === "yaml" || fileClass === "toml") {
    result = mergeStructured3Way(fileClass, baseText, oursText, theirsText);
  } else {
    result = mergeTextDiff3(baseText, oursText, theirsText);
  }

  return {
    mergedBuffer: Buffer.from(result.text, "utf8"),
    hasConflict: Boolean(result.hasConflict),
    mergeStrategy: result.mergeStrategy,
  };
}

/**
 * Generates a readable unified diff between two text revisions for `history`/`diff`.
 */
export function buildUnifiedDiff(textA, textB, { labelA = "a", labelB = "b", context = 3 } = {}) {
  const aLines = splitLinesPreserveTrailing(textA).lines;
  const bLines = splitLinesPreserveTrailing(textB).lines;
  const matches = computeLcsMatches(aLines, bLines);
  if (matches === null) {
    return `--- ${labelA}\n+++ ${labelB}\n@@ diff omitted: file too large for inline line diff @@\n`;
  }

  const ops = [];
  let ai = 0;
  let bi = 0;
  for (const [ma, mb] of matches) {
    while (ai < ma) {
      ops.push({ type: "-", line: aLines[ai], aLine: ai + 1, bLine: bi + 1 });
      ai += 1;
    }
    while (bi < mb) {
      ops.push({ type: "+", line: bLines[bi], aLine: ai + 1, bLine: bi + 1 });
      bi += 1;
    }
    ops.push({ type: " ", line: aLines[ai], aLine: ai + 1, bLine: bi + 1 });
    ai += 1;
    bi += 1;
  }
  while (ai < aLines.length) {
    ops.push({ type: "-", line: aLines[ai], aLine: ai + 1, bLine: bi + 1 });
    ai += 1;
  }
  while (bi < bLines.length) {
    ops.push({ type: "+", line: bLines[bi], aLine: ai + 1, bLine: bi + 1 });
    bi += 1;
  }

  const hasChanges = ops.some((o) => o.type !== " ");
  if (!hasChanges) return "";

  const out = [`--- ${labelA}`, `+++ ${labelB}`];
  const keep = new Array(ops.length).fill(false);
  for (let i = 0; i < ops.length; i += 1) {
    if (ops[i].type !== " ") {
      const start = Math.max(0, i - context);
      const end = Math.min(ops.length - 1, i + context);
      for (let j = start; j <= end; j += 1) keep[j] = true;
    }
  }

  let idx = 0;
  while (idx < ops.length) {
    if (!keep[idx]) {
      idx += 1;
      continue;
    }
    const start = idx;
    while (idx < ops.length && keep[idx]) idx += 1;
    const hunk = ops.slice(start, idx);
    const aStart = hunk[0].aLine;
    const bStart = hunk[0].bLine;
    const aCount = hunk.filter((o) => o.type !== "+").length;
    const bCount = hunk.filter((o) => o.type !== "-").length;
    out.push(`@@ -${aStart},${aCount} +${bStart},${bCount} @@`);
    for (const o of hunk) out.push(`${o.type}${o.line}`);
  }
  return `${out.join("\n")}\n`;
}
