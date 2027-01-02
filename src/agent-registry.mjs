/**
 * Canonical Zero-Dependency 23-Agent Registry & 4-Format Config Writer.
 *
 * Single source of truth shared between:
 *   - Standalone `@hivra/drive` (`hivra-drive link`, `init --link`, `doctor`)
 *   - Bundled CLI integrations (via CLI `--json`)
 *   - Native desktop apps (via CLI `--json`)
 *
 * Supports all 4 config formats:
 *   - `json-mcpServers` (15 agents)
 *   - `toml-codex` (2 agents: codex, grok-cli)
 *   - `json-opencode-mcp` (1 agent: opencode)
 *   - `skill-only` (5 agents: pi, hermes, zed, aider, openhands)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const LOCAL_STANDALONE_BIN_PATH = fileURLToPath(new URL("../bin/hivra-drive.mjs", import.meta.url));

import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import { getUniversalDriveSkillPath, HIVRA_DRIVE_SKILL_MD } from "./skill-content.mjs";

export const CANONICAL_AGENT_IDS = Object.freeze([
  "claude-desktop",
  "t3-code",
  "claude-code",
  "codex",
  "cursor",
  "windsurf",
  "antigravity",
  "gemini-cli",
  "opencode",
  "pi",
  "hermes",
  "grok-cli",
  "devin",
  "kiro",
  "factory-droid",
  "amp",
  "cline",
  "roo-code",
  "continue",
  "copilot-cli",
  "zed",
  "aider",
  "openhands",
]);

export const AGENT_TARGET_ALIASES = Object.freeze({
  claude: "claude-code",
  gemini: "gemini-cli",
  "open-code": "opencode",
  roo: "roo-code",
  copilot: "copilot-cli",
  t3: "t3-code",
  grok: "grok-cli",
  factory: "factory-droid",
});

const CANONICAL_AGENT_ID_SET = new Set(CANONICAL_AGENT_IDS);

export function resolveAgentTarget(raw) {
  const norm = String(raw || "").trim().toLowerCase();
  if (!norm) return null;
  if (norm === "all") return "all";
  if (CANONICAL_AGENT_ID_SET.has(norm)) return norm;
  if (Object.prototype.hasOwnProperty.call(AGENT_TARGET_ALIASES, norm)) {
    return AGENT_TARGET_ALIASES[norm];
  }
  return null;
}

function resolveT3CodePaths(homeDir, platform, env) {
  const candidates = [];
  if (platform === "darwin") {
    candidates.push({
      detectDir: path.join(homeDir, "Library", "Application Support", "T3 Code"),
      configPath: path.join(homeDir, "Library", "Application Support", "T3 Code", "mcp.json"),
    });
  } else if (platform === "win32") {
    const appData = env.APPDATA || path.join(homeDir, "AppData", "Roaming");
    candidates.push({
      detectDir: path.join(appData, "T3 Code"),
      configPath: path.join(appData, "T3 Code", "mcp.json"),
    });
  } else {
    candidates.push({
      detectDir: path.join(homeDir, ".config", "T3 Code"),
      configPath: path.join(homeDir, ".config", "T3 Code", "mcp.json"),
    });
  }
  candidates.push({
    detectDir: path.join(homeDir, ".t3"),
    configPath: path.join(homeDir, ".t3", "mcp.json"),
  });

  const existing = candidates.find(
    (c) => fs.existsSync(c.configPath) || fs.existsSync(c.detectDir),
  );
  return existing || candidates[candidates.length - 1];
}

function resolveClaudeDesktopPaths(homeDir, platform, env) {
  if (platform === "darwin") {
    const dir = path.join(homeDir, "Library", "Application Support", "Claude");
    return { detectDir: dir, configPath: path.join(dir, "claude_desktop_config.json") };
  }
  if (platform === "win32") {
    const appData = env.APPDATA || path.join(homeDir, "AppData", "Roaming");
    const dir = path.join(appData, "Claude");
    return { detectDir: dir, configPath: path.join(dir, "claude_desktop_config.json") };
  }
  const dir = path.join(homeDir, ".config", "Claude");
  return { detectDir: dir, configPath: path.join(dir, "claude_desktop_config.json") };
}

function resolveDevinPaths(homeDir, platform, env) {
  if (platform === "win32") {
    const appData = env.APPDATA || path.join(homeDir, "AppData", "Roaming");
    const dir = path.join(appData, "devin");
    return { detectDir: dir, configPath: path.join(dir, "mcp_config.json") };
  }
  const dir = path.join(homeDir, ".config", "devin");
  return { detectDir: dir, configPath: path.join(dir, "mcp_config.json") };
}

export function getCanonicalAgentDefinitions({
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  mode = "hivra",
} = {}) {
  const isDrive = mode === "hivra-drive" || mode === "drive";
  const t3 = resolveT3CodePaths(homeDir, platform, env);
  const claudeDesktop = resolveClaudeDesktopPaths(homeDir, platform, env);
  const devin = resolveDevinPaths(homeDir, platform, env);

  const continueHivraPath = path.join(homeDir, ".continue", "mcpServers", "hivra.json");
  const continueDrivePath = path.join(homeDir, ".continue", "mcpServers", "hivra-drive.json");

  return [
    {
      id: "claude-desktop",
      name: "Claude Desktop",
      format: "json-mcpServers",
      detectPaths: [claudeDesktop.configPath, claudeDesktop.detectDir],
      configPath: claudeDesktop.configPath,
      hivraConfigPath: claudeDesktop.configPath,
      driveSkillPath: null,
    },
    {
      id: "t3-code",
      name: "T3 Code",
      format: "json-mcpServers",
      detectPaths: [t3.configPath, t3.detectDir],
      configPath: t3.configPath,
      hivraConfigPath: t3.configPath,
      driveSkillPath: null,
    },
    {
      id: "claude-code",
      name: "Claude Code",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".claude.json"), path.join(homeDir, ".claude")],
      configPath: path.join(homeDir, ".claude.json"),
      hivraConfigPath: path.join(homeDir, ".claude.json"),
      skillPath: path.join(homeDir, ".claude", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".claude", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "codex",
      name: "Codex",
      format: "toml-codex",
      detectPaths: [path.join(homeDir, ".codex", "config.toml"), path.join(homeDir, ".codex")],
      configPath: path.join(homeDir, ".codex", "config.toml"),
      hivraConfigPath: path.join(homeDir, ".codex", "config.toml"),
      driveSkillPath: path.join(homeDir, ".codex", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "cursor",
      name: "Cursor",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".cursor", "mcp.json"), path.join(homeDir, ".cursor")],
      configPath: path.join(homeDir, ".cursor", "mcp.json"),
      hivraConfigPath: path.join(homeDir, ".cursor", "mcp.json"),
      skillPath: path.join(homeDir, ".cursor", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".cursor", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "windsurf",
      name: "Windsurf",
      format: "json-mcpServers",
      detectPaths: [
        path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
        path.join(homeDir, ".codeium", "windsurf"),
      ],
      configPath: path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
      hivraConfigPath: path.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
      driveSkillPath: null,
    },
    {
      id: "antigravity",
      name: "Antigravity",
      format: "json-mcpServers",
      detectPaths: [
        path.join(homeDir, ".gemini", "antigravity", "mcp_config.json"),
        path.join(homeDir, ".gemini", "antigravity"),
      ],
      configPath: path.join(homeDir, ".gemini", "antigravity", "mcp_config.json"),
      hivraConfigPath: path.join(homeDir, ".gemini", "antigravity", "mcp_config.json"),
      skillPath: path.join(homeDir, ".gemini", "antigravity", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".gemini", "antigravity", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "gemini-cli",
      name: "Gemini CLI",
      format: "json-mcpServers",
      detectPaths: [
        path.join(homeDir, ".gemini", "settings.json"),
        path.join(homeDir, ".gemini", "GEMINI.md"),
        path.join(homeDir, ".gemini", "oauth_creds.json"),
      ],
      configPath: path.join(homeDir, ".gemini", "settings.json"),
      hivraConfigPath: path.join(homeDir, ".gemini", "settings.json"),
      driveSkillPath: path.join(homeDir, ".gemini", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "opencode",
      name: "OpenCode",
      format: "json-opencode-mcp",
      detectPaths: [
        path.join(homeDir, ".config", "opencode", "opencode.json"),
        path.join(homeDir, ".config", "opencode"),
      ],
      configPath: path.join(homeDir, ".config", "opencode", "opencode.json"),
      hivraConfigPath: path.join(homeDir, ".config", "opencode", "opencode.json"),
      driveSkillPath: path.join(homeDir, ".config", "opencode", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "pi",
      name: "Pi",
      format: "skill-only",
      detectPaths: [path.join(homeDir, ".pi")],
      configPath: isDrive
        ? path.join(homeDir, ".pi", "skills", "hivra-drive", "SKILL.md")
        : path.join(homeDir, ".pi", "skills", "hivra-hub", "SKILL.md"),
      hivraConfigPath: path.join(homeDir, ".pi", "skills", "hivra-hub", "SKILL.md"),
      skillPath: path.join(homeDir, ".pi", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".pi", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "hermes",
      name: "Hermes",
      format: "skill-only",
      detectPaths: [path.join(homeDir, ".hermes")],
      configPath: isDrive
        ? path.join(homeDir, ".hermes", "skills", "hivra-drive", "SKILL.md")
        : path.join(homeDir, ".hermes", "skills", "hivra-hub", "SKILL.md"),
      hivraConfigPath: path.join(homeDir, ".hermes", "skills", "hivra-hub", "SKILL.md"),
      skillPath: path.join(homeDir, ".hermes", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".hermes", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "grok-cli",
      name: "Grok CLI",
      format: "toml-codex",
      detectPaths: [path.join(homeDir, ".grok", "config.toml"), path.join(homeDir, ".grok")],
      configPath: path.join(homeDir, ".grok", "config.toml"),
      hivraConfigPath: path.join(homeDir, ".grok", "config.toml"),
      skillPath: path.join(homeDir, ".grok", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".grok", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "devin",
      name: "Devin",
      format: "json-mcpServers",
      detectPaths: [devin.configPath, devin.detectDir],
      configPath: devin.configPath,
      hivraConfigPath: devin.configPath,
      skillPath: path.join(devin.detectDir, "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(devin.detectDir, "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "kiro",
      name: "Kiro",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".kiro", "settings", "mcp.json"), path.join(homeDir, ".kiro")],
      configPath: path.join(homeDir, ".kiro", "settings", "mcp.json"),
      hivraConfigPath: path.join(homeDir, ".kiro", "settings", "mcp.json"),
      driveSkillPath: null,
    },
    {
      id: "factory-droid",
      name: "Factory Droid",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".factory", "mcp.json"), path.join(homeDir, ".factory")],
      configPath: path.join(homeDir, ".factory", "mcp.json"),
      hivraConfigPath: path.join(homeDir, ".factory", "mcp.json"),
      driveSkillPath: null,
    },
    {
      id: "amp",
      name: "Amp",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".config", "amp", "settings.json"), path.join(homeDir, ".config", "amp")],
      configPath: path.join(homeDir, ".config", "amp", "settings.json"),
      hivraConfigPath: path.join(homeDir, ".config", "amp", "settings.json"),
      driveSkillPath: null,
    },
    {
      id: "cline",
      name: "Cline",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".cline", "mcp.json"), path.join(homeDir, ".cline")],
      configPath: path.join(homeDir, ".cline", "mcp.json"),
      hivraConfigPath: path.join(homeDir, ".cline", "mcp.json"),
      driveSkillPath: null,
    },
    {
      id: "roo-code",
      name: "Roo Code",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".roo", "mcp.json"), path.join(homeDir, ".roo")],
      configPath: path.join(homeDir, ".roo", "mcp.json"),
      hivraConfigPath: path.join(homeDir, ".roo", "mcp.json"),
      driveSkillPath: null,
    },
    {
      id: "continue",
      name: "Continue",
      format: "json-mcpServers",
      detectPaths: [continueHivraPath, continueDrivePath, path.join(homeDir, ".continue")],
      configPath: isDrive ? continueDrivePath : continueHivraPath,
      hivraConfigPath: continueHivraPath,
      driveSkillPath: null,
    },
    {
      id: "copilot-cli",
      name: "Copilot CLI",
      format: "json-mcpServers",
      detectPaths: [path.join(homeDir, ".copilot", "mcp-config.json"), path.join(homeDir, ".copilot")],
      configPath: path.join(homeDir, ".copilot", "mcp-config.json"),
      hivraConfigPath: path.join(homeDir, ".copilot", "mcp-config.json"),
      driveSkillPath: null,
    },
    {
      id: "zed",
      name: "Zed",
      format: "skill-only",
      detectPaths: [path.join(homeDir, ".config", "zed")],
      configPath: isDrive
        ? path.join(homeDir, ".config", "zed", "skills", "hivra-drive", "SKILL.md")
        : path.join(homeDir, ".config", "zed", "skills", "hivra-hub", "SKILL.md"),
      hivraConfigPath: path.join(homeDir, ".config", "zed", "skills", "hivra-hub", "SKILL.md"),
      skillPath: path.join(homeDir, ".config", "zed", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".config", "zed", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "aider",
      name: "Aider",
      format: "skill-only",
      detectPaths: [path.join(homeDir, ".aider.conf.yml")],
      configPath: isDrive
        ? path.join(homeDir, ".agents", "skills", "hivra-drive", "SKILL.md")
        : path.join(homeDir, ".agents", "skills", "hivra-hub", "SKILL.md"),
      hivraConfigPath: path.join(homeDir, ".agents", "skills", "hivra-hub", "SKILL.md"),
      skillPath: path.join(homeDir, ".agents", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".agents", "skills", "hivra-drive", "SKILL.md"),
    },
    {
      id: "openhands",
      name: "OpenHands",
      format: "skill-only",
      detectPaths: [path.join(homeDir, ".openhands")],
      configPath: isDrive
        ? path.join(homeDir, ".openhands", "skills", "hivra-drive", "SKILL.md")
        : path.join(homeDir, ".openhands", "skills", "hivra-hub", "SKILL.md"),
      hivraConfigPath: path.join(homeDir, ".openhands", "skills", "hivra-hub", "SKILL.md"),
      skillPath: path.join(homeDir, ".openhands", "skills", "hivra-hub", "SKILL.md"),
      driveSkillPath: path.join(homeDir, ".openhands", "skills", "hivra-drive", "SKILL.md"),
    },
  ];
}

export function parseTomlHeaderName(line) {
  const trimmed = String(line || "").trim();
  if (!trimmed.startsWith("[")) return null;
  const isArray = trimmed.startsWith("[[");
  const openLen = isArray ? 2 : 1;
  let inQuote = null;
  let escaped = false;
  for (let i = openLen; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (inQuote) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\" && inQuote === "\"") {
        escaped = true;
        continue;
      }
      if (ch === inQuote) inQuote = null;
      continue;
    }
    if (ch === "\"" || ch === "'") {
      inQuote = ch;
      continue;
    }
    if (ch === "]") {
      if (isArray) {
        if (trimmed[i + 1] !== "]") return null;
        const rest = trimmed.slice(i + 2).trim();
        if (rest && !rest.startsWith("#")) return null;
        return trimmed.slice(2, i).trim();
      }
      const rest = trimmed.slice(i + 1).trim();
      if (rest && !rest.startsWith("#")) return null;
      return trimmed.slice(1, i).trim();
    }
  }
  return null;
}

export function normalizeTomlHeaderSegments(headerName) {
  const raw = String(headerName || "").trim();
  if (!raw) return null;
  const segments = [];
  let i = 0;
  while (i < raw.length) {
    while (i < raw.length && (raw[i] === " " || raw[i] === "\t")) i += 1;
    if (i >= raw.length) return null;
    const ch = raw[i];
    if (ch === "\"" || ch === "'") {
      const quote = ch;
      i += 1;
      let seg = "";
      let closed = false;
      while (i < raw.length) {
        const c = raw[i];
        if (quote === "\"" && c === "\\") {
          if (i + 1 >= raw.length) return null;
          const next = raw[i + 1];
          if (next === "\"" || next === "\\") seg += next;
          else if (next === "n") seg += "\n";
          else if (next === "t") seg += "\t";
          else if (next === "r") seg += "\r";
          else seg += next;
          i += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          i += 1;
          break;
        }
        seg += c;
        i += 1;
      }
      if (!closed) return null;
      segments.push(seg);
    } else {
      const start = i;
      while (i < raw.length && raw[i] !== "." && raw[i] !== " " && raw[i] !== "\t") {
        i += 1;
      }
      const seg = raw.slice(start, i);
      if (!seg) return null;
      segments.push(seg);
    }
    while (i < raw.length && (raw[i] === " " || raw[i] === "\t")) i += 1;
    if (i < raw.length) {
      if (raw[i] !== ".") return null;
      i += 1;
      if (i >= raw.length) return null;
    }
  }
  return segments.length > 0 ? segments : null;
}

function tomlHeaderMatches(headerName, targetSegments, { exact = false } = {}) {
  const segs = normalizeTomlHeaderSegments(headerName);
  if (!segs || !targetSegments || segs.length < targetSegments.length) return false;
  if (exact && segs.length !== targetSegments.length) return false;
  for (let i = 0; i < targetSegments.length; i += 1) {
    if (segs[i] !== targetSegments[i]) return false;
  }
  return true;
}

function isDriveTomlHeader(headerName) {
  return (
    headerName !== null &&
    (tomlHeaderMatches(headerName, ["mcp_servers", "hivra_drive"]) ||
      tomlHeaderMatches(headerName, ["mcp_servers", "hivra-drive"]))
  );
}

function advanceTomlMultiQuote(line, initialMultiQuote) {
  let multiQuote = initialMultiQuote;
  let quote = null;
  let escaped = false;
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    if (multiQuote) {
      if (multiQuote === '"""' && escaped) {
        escaped = false;
        i += 1;
        continue;
      }
      if (multiQuote === '"""' && ch === "\\") {
        escaped = true;
        i += 1;
        continue;
      }
      if (line.slice(i, i + 3) === multiQuote) {
        const qChar = multiQuote[0];
        let runLen = 3;
        while (i + runLen < line.length && line[i + runLen] === qChar) runLen += 1;
        multiQuote = null;
        escaped = false;
        i += runLen <= 5 ? runLen : 3;
        continue;
      }
      i += 1;
      continue;
    }
    if (quote) {
      if (quote === "\"" && escaped) {
        escaped = false;
        i += 1;
        continue;
      }
      if (quote === "\"" && ch === "\\") {
        escaped = true;
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
        escaped = false;
      }
      i += 1;
      continue;
    }
    if (ch === "#") break;
    if (line.slice(i, i + 3) === '"""') {
      multiQuote = '"""';
      escaped = false;
      i += 3;
      continue;
    }
    if (line.slice(i, i + 3) === "'''") {
      multiQuote = "'''";
      escaped = false;
      i += 3;
      continue;
    }
    if (ch === "\"" || ch === "'") {
      quote = ch;
      escaped = false;
      i += 1;
      continue;
    }
    i += 1;
  }
  return multiQuote;
}

export function stripTomlSection(text, sectionHeader) {
  let s = 0;
  let e = sectionHeader.length;
  while (s < e && sectionHeader.charCodeAt(s) === 91) s += 1;
  while (e > s && sectionHeader.charCodeAt(e - 1) === 93) e -= 1;
  const targetName = sectionHeader.slice(s, e).trim();
  const targetSegments = normalizeTomlHeaderSegments(targetName);
  const lines = String(text || "").split(/\r?\n/);
  const kept = [];
  let skipping = false;
  let multiQuote = null;
  for (const line of lines) {
    if (!multiQuote) {
      const headerName = parseTomlHeaderName(line);
      if (headerName !== null) {
        skipping = targetSegments
          ? tomlHeaderMatches(headerName, targetSegments)
          : headerName === targetName || headerName.startsWith(`${targetName}.`);
      }
    }
    if (!skipping) kept.push(line);
    multiQuote = advanceTomlMultiQuote(line, multiQuote);
  }
  while (kept.length > 0 && kept[kept.length - 1].trim() === "") {
    kept.pop();
  }
  return kept.join("\n");
}

/**
 * Fail-closed zero-dependency TOML structural validator.
 * Rejects null bytes, unclosed quotes/multiline strings, unclosed/malformed
 * table headers, unbalanced brackets/braces, and bare non-assignment lines.
 */
export function validateTomlText(text) {
  const src = String(text ?? "");
  if (src.includes("\0")) {
    return { valid: false, reason: "TOML contains null byte" };
  }
  const lines = src.split(/\r?\n/);
  let multiQuote = null; // '"""' or "'''"
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx];
    const trimmed = line.trim();

    if (multiQuote) {
      let i = 0;
      let escaped = false;
      while (i < line.length) {
        const ch = line[i];
        if (multiQuote === '"""' && escaped) {
          escaped = false;
          i += 1;
          continue;
        }
        if (multiQuote === '"""' && ch === "\\") {
          escaped = true;
          i += 1;
          continue;
        }
        if (line.slice(i, i + 3) === multiQuote) {
          const qChar = multiQuote[0];
          let runLen = 3;
          while (i + runLen < line.length && line[i + runLen] === qChar) runLen += 1;
          multiQuote = null;
          i += runLen <= 5 ? runLen : 3;
          break;
        }
        i += 1;
      }
      if (multiQuote) continue;
      // Validate remainder of the line after closing multiline string.
      const rest = line.slice(i);
      const scanRes = scanTomlExpressionLine(rest, bracketDepth, braceDepth);
      if (!scanRes.valid) return { valid: false, reason: `Line ${lineIdx + 1}: ${scanRes.reason}` };
      bracketDepth = scanRes.bracketDepth;
      braceDepth = scanRes.braceDepth;
      multiQuote = scanRes.multiQuote;
      continue;
    }

    if (!trimmed || trimmed.startsWith("#")) continue;

    if (bracketDepth === 0 && braceDepth === 0 && trimmed.startsWith("[")) {
      const header = parseTomlHeaderName(trimmed);
      if (header === null || header.length === 0) {
        return { valid: false, reason: `Line ${lineIdx + 1}: malformed TOML table header` };
      }
      continue;
    }

    if (bracketDepth === 0 && braceDepth === 0) {
      // Must be a key = value line; find first unquoted '='.
      const eqPos = findUnquotedEquals(line);
      if (eqPos === -1) {
        return { valid: false, reason: `Line ${lineIdx + 1}: expected key = value assignment` };
      }
      const keyPart = line.slice(0, eqPos).trim();
      if (!keyPart) {
        return { valid: false, reason: `Line ${lineIdx + 1}: missing key before '='` };
      }
      const valPart = line.slice(eqPos + 1);
      const valTrimmed = valPart.trim();
      if (!valTrimmed || valTrimmed.startsWith("#")) {
        return { valid: false, reason: `Line ${lineIdx + 1}: missing value after '='` };
      }
      const scanRes = scanTomlExpressionLine(valPart, bracketDepth, braceDepth);
      if (!scanRes.valid) return { valid: false, reason: `Line ${lineIdx + 1}: ${scanRes.reason}` };
      bracketDepth = scanRes.bracketDepth;
      braceDepth = scanRes.braceDepth;
      multiQuote = scanRes.multiQuote;
      continue;
    }

    const scanRes = scanTomlExpressionLine(line, bracketDepth, braceDepth);
    if (!scanRes.valid) return { valid: false, reason: `Line ${lineIdx + 1}: ${scanRes.reason}` };
    bracketDepth = scanRes.bracketDepth;
    braceDepth = scanRes.braceDepth;
    multiQuote = scanRes.multiQuote;
  }

  if (multiQuote) return { valid: false, reason: "Unclosed multiline string in TOML" };
  if (bracketDepth !== 0) return { valid: false, reason: "Unclosed array bracket in TOML" };
  if (braceDepth !== 0) return { valid: false, reason: "Unclosed inline table brace in TOML" };
  return { valid: true };
}

function findUnquotedEquals(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\" && quote === "\"") {
        escaped = true;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "#") return -1;
    if (ch === "\"" || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "=") return i;
  }
  return -1;
}

function scanTomlExpressionLine(expr, initialBrackets, initialBraces) {
  let bracketDepth = initialBrackets;
  let braceDepth = initialBraces;
  let quote = null;
  let multiQuote = null;
  let escaped = false;

  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (multiQuote) {
      if (multiQuote === '"""' && escaped) {
        escaped = false;
        continue;
      }
      if (multiQuote === '"""' && ch === "\\") {
        escaped = true;
        continue;
      }
      if (expr.slice(i, i + 3) === multiQuote) {
        const qChar = multiQuote[0];
        let runLen = 3;
        while (i + runLen < expr.length && expr[i + runLen] === qChar) runLen += 1;
        multiQuote = null;
        i += (runLen <= 5 ? runLen : 3) - 1;
      }
      continue;
    }
    if (quote) {
      if (quote === "\"" && escaped) {
        escaped = false;
        continue;
      }
      if (quote === "\"" && ch === "\\") {
        escaped = true;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "#") break;
    if (expr.slice(i, i + 3) === '"""') {
      multiQuote = '"""';
      i += 2;
      continue;
    }
    if (expr.slice(i, i + 3) === "'''") {
      multiQuote = "'''";
      i += 2;
      continue;
    }
    if (ch === "\"" || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === "[") bracketDepth += 1;
    else if (ch === "]") {
      bracketDepth -= 1;
      if (bracketDepth < 0) return { valid: false, reason: "Unexpected ']'" };
    } else if (ch === "{") braceDepth += 1;
    else if (ch === "}") {
      braceDepth -= 1;
      if (braceDepth < 0) return { valid: false, reason: "Unexpected '}'" };
    }
  }
  if (quote) {
    return { valid: false, reason: "Unclosed quoted string" };
  }
  return { valid: true, bracketDepth, braceDepth, multiQuote };
}

function stripTrailingSlashes(value) {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end -= 1;
  return value.slice(0, end);
}

function normalizeComparablePath(value, platform = process.platform) {
  const slashes = stripTrailingSlashes(String(value || "").replace(/\\/g, "/"));
  return platform === "win32" ? slashes.toLowerCase() : slashes;
}

export function isTempDirPath(binPath, platform = process.platform) {
  if (!binPath || typeof binPath !== "string") return false;
  const pathMod = platform === "win32" ? path.win32 : path.posix;
  const resolved = platform === process.platform ? path.resolve(binPath) : pathMod.resolve(binPath);
  const candidates = new Set([normalizeComparablePath(resolved, platform)]);
  if (platform === process.platform) {
    try {
      candidates.add(normalizeComparablePath(fs.realpathSync(resolved), platform));
    } catch {}
  }

  const rawRoots = [os.tmpdir()];
  if (platform !== "win32") {
    rawRoots.push(
      "/tmp",
      path.posix.join("/private", "tmp"),
      "/var/tmp",
      path.posix.join("/private", "var", "tmp"),
    );
  }
  const tmpRoots = new Set();
  for (const root of rawRoots) {
    if (!root) continue;
    const norm = normalizeComparablePath(root, platform);
    if (norm) tmpRoots.add(norm);
    if (platform === process.platform) {
      try {
        const real = normalizeComparablePath(fs.realpathSync(root), platform);
        if (real) tmpRoots.add(real);
      } catch {}
    }
  }

  for (const candidate of candidates) {
    if (!candidate) continue;
    for (const tmpNorm of tmpRoots) {
      if (candidate === tmpNorm || candidate.startsWith(`${tmpNorm}/`)) return true;
    }
  }
  return false;
}

export function isEphemeralBinPath(binPath) {
  if (!binPath || typeof binPath !== "string") return true;
  const lower = binPath.replace(/\\/g, "/").toLowerCase();
  if (lower.includes("/_npx/") || lower.includes("/.npm/_npx/")) return true;
  if (lower.includes("/pnpm/dlx/") || lower.includes("/.bun/install/cache/")) return true;
  if (lower.includes("/.yarn/berry/cache/") || (lower.includes("/xfs-") && lower.includes("/dlx-"))) return true;
  if (lower.includes("/apptranslocation/")) return true;
  return false;
}

export function isExecutableOnPath(binName, env = process.env, platform = process.platform) {
  const pathVal = String(env?.PATH || "");
  if (!pathVal) return null;
  const dirs = pathVal.split(path.delimiter).filter(Boolean);
  const candidates = platform === "win32" ? [`${binName}.cmd`, `${binName}.exe`, binName] : [binName];
  for (const dir of dirs) {
    for (const name of candidates) {
      const full = path.join(dir, name);
      try {
        const st = fs.statSync(full);
        if (!st.isFile()) continue;
        if (platform !== "win32") fs.accessSync(full, fs.constants.X_OK);
        let real = full;
        try {
          real = fs.realpathSync(full);
        } catch {}
        if (
          isEphemeralBinPath(full) ||
          isEphemeralBinPath(real) ||
          isTempDirPath(full, platform) ||
          isTempDirPath(real, platform)
        ) {
          continue;
        }
        return full;
      } catch {}
    }
  }
  return null;
}

function resolveValidLocalScript(candidatePath) {
  if (!candidatePath || typeof candidatePath !== "string") return null;
  const abs = path.resolve(candidatePath);
  if (isEphemeralBinPath(abs)) return null;
  try {
    const real = fs.realpathSync(abs);
    const st = fs.statSync(real);
    if (st.isFile() && !isEphemeralBinPath(real)) {
      return abs;
    }
  } catch {}
  return null;
}

export function resolveStandaloneDriveMcpEntry({
  env = process.env,
  platform = process.platform,
  binPath = null,
} = {}) {
  const onPath = isExecutableOnPath("hivra-drive", env, platform);
  if (onPath && (!binPath || !isEphemeralBinPath(binPath))) {
    return { command: "hivra-drive", args: ["mcp"] };
  }
  const explicitLocal = resolveValidLocalScript(binPath);
  if (explicitLocal) {
    return { command: "node", args: [explicitLocal, "mcp"] };
  }
  // Prefer the checked-out/installed local package binary over unpublished `npx -y @hivra/drive`
  // unless the caller explicitly passed an ephemeral `_npx` cache path or invalid non-file path.
  if (binPath === null || binPath === undefined) {
    const selfLocal = resolveValidLocalScript(LOCAL_STANDALONE_BIN_PATH);
    if (selfLocal) {
      return { command: "node", args: [selfLocal, "mcp"] };
    }
  }
  return { command: "npx", args: ["-y", "@hivra/drive", "mcp"] };
}

export function resolveCliDriveMcpEntry({
  env = process.env,
  platform = process.platform,
  cliBinPath = null,
} = {}) {
  const onPath = isExecutableOnPath("hivra", env, platform);
  if (onPath && (!cliBinPath || !isEphemeralBinPath(cliBinPath))) {
    return { command: "hivra", args: ["drive", "mcp"] };
  }
  const explicitCli = resolveValidLocalScript(cliBinPath);
  if (explicitCli) {
    return { command: "node", args: [explicitCli, "drive", "mcp"] };
  }
  if (cliBinPath === null || cliBinPath === undefined) {
    const driveOnPath = isExecutableOnPath("hivra-drive", env, platform);
    if (driveOnPath) {
      return { command: "hivra-drive", args: ["mcp"] };
    }
    const selfLocal = resolveValidLocalScript(LOCAL_STANDALONE_BIN_PATH);
    if (selfLocal) {
      return { command: "node", args: [selfLocal, "mcp"] };
    }
  }
  return { command: "npx", args: ["-y", "@hivra/drive", "mcp"] };
}

function resolveAtomicWriteTarget(filePath, defaultMode = 0o600) {
  let targetPath = filePath;
  let mode = defaultMode;
  try {
    const lstat = fs.lstatSync(filePath);
    if (lstat.isSymbolicLink()) {
      try {
        targetPath = fs.realpathSync(filePath);
      } catch {
        targetPath = path.resolve(path.dirname(filePath), fs.readlinkSync(filePath));
      }
    }
    try {
      const st = fs.statSync(targetPath);
      mode = st.mode & 0o777;
    } catch {
      mode = defaultMode;
    }
  } catch {
    mode = defaultMode;
  }
  return { targetPath, mode };
}

function writeFileAtomicPreservingMode(filePath, content, { defaultMode = 0o600 } = {}) {
  const { targetPath, mode } = resolveAtomicWriteTarget(filePath, defaultMode);
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString("hex")}`,
  );
  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode, flag: "wx" });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(tmpPath, mode);
      } catch {}
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {}
    throw err;
  }
}

function backupExistingFile(filePath) {
  if (!fs.existsSync(filePath)) return null;
  let mode = 0o600;
  try {
    mode = fs.statSync(filePath).mode & 0o777;
  } catch {}
  const ts = Date.now();
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const candidate = attempt === 0 ? `${filePath}.bak.${ts}` : `${filePath}.bak.${ts}.${attempt}`;
    try {
      fs.copyFileSync(filePath, candidate, fs.constants.COPYFILE_EXCL);
      if (process.platform !== "win32") {
        try {
          fs.chmodSync(candidate, mode);
        } catch {}
      }
      return candidate;
    } catch (err) {
      if (err && err.code === "EEXIST") continue;
      throw err;
    }
  }
  throw new Error(`Unable to allocate unique backup path for ${filePath}`);
}

function readJsonObjectSafe(configPath) {
  if (!fs.existsSync(configPath)) return { existed: false, valid: true, data: {} };
  let raw;
  try {
    raw = fs.readFileSync(configPath, "utf8").trim();
  } catch {
    return { existed: true, valid: false, data: null };
  }
  if (!raw) return { existed: true, valid: true, data: {} };
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { existed: true, valid: false, data: null };
    }
    return { existed: true, valid: true, data: parsed };
  } catch {
    return { existed: true, valid: false, data: null };
  }
}

function readTomlSafe(configPath) {
  if (!fs.existsSync(configPath)) return { existed: false, valid: true, text: "" };
  let text;
  try {
    text = fs.readFileSync(configPath, "utf8");
  } catch {
    return { existed: true, valid: false, text: "" };
  }
  if (!validateTomlText(text).valid) {
    return { existed: true, valid: false, text };
  }
  return { existed: true, valid: true, text };
}

function isRestrictedMcpProfile(profile) {
  const norm = String(profile || "").trim().toLowerCase();
  return norm === "core" || norm === "minimal";
}

export function hasFullHivraMcpConfig(agent) {
  if (!agent || agent.format === "skill-only") return false;
  const checkPath = agent.hivraConfigPath || agent.configPath;
  if (!checkPath || !fs.existsSync(checkPath)) return false;

  if (agent.format === "toml-codex") {
    const toml = readTomlSafe(checkPath);
    if (!toml.valid) return false;
    const lines = toml.text.split(/\r?\n/);
    let hasHivra = false;
    let section = null;
    let isDisabled = false;
    let isRestricted = false;
    let collectingInlineEnv = false;
    let inlineEnvBuf = "";
    let multiQuote = null;
    for (const line of lines) {
      if (multiQuote) {
        multiQuote = advanceTomlMultiQuote(line, multiQuote);
        continue;
      }
      const header = parseTomlHeaderName(line);
      if (header !== null) {
        collectingInlineEnv = false;
        inlineEnvBuf = "";
        if (tomlHeaderMatches(header, ["mcp_servers", "hivra"], { exact: true })) {
          hasHivra = true;
          section = "hivra";
        } else if (tomlHeaderMatches(header, ["mcp_servers", "hivra", "env"], { exact: true })) {
          section = "hivra_env";
        } else {
          section = null;
        }
        continue;
      }
      if (section === "hivra") {
        if (/^\s*enabled\s*=\s*false(?:\s*(?:#.*)?)?$/i.test(line)) {
          isDisabled = true;
        }
        if (/^\s*disabled\s*=\s*true(?:\s*(?:#.*)?)?$/i.test(line)) {
          isDisabled = true;
        }
        if (/^\s*env\s*\.\s*(?:HIVRA_MCP_PROFILE|["']HIVRA_MCP_PROFILE["'])\s*=\s*["'](?:core|minimal)["'](?:\s*(?:#.*)?)?$/i.test(line)) {
          isRestricted = true;
        }
        if (/^\s*env\s*=\s*\{/.test(line)) {
          collectingInlineEnv = true;
          inlineEnvBuf = line;
        } else if (collectingInlineEnv) {
          inlineEnvBuf += ` ${line}`;
        }
        if (collectingInlineEnv) {
          if (/(?:^|[{,\s])(?:HIVRA_MCP_PROFILE|["']HIVRA_MCP_PROFILE["'])\s*=\s*["'](?:core|minimal)["'](?:\s*[,}]|$)/i.test(inlineEnvBuf)) {
            isRestricted = true;
          }
          if (line.includes("}")) {
            collectingInlineEnv = false;
            inlineEnvBuf = "";
          }
        }
      } else if (section === "hivra_env") {
        if (/^\s*(?:HIVRA_MCP_PROFILE|["']HIVRA_MCP_PROFILE["'])\s*=\s*["'](?:core|minimal)["'](?:\s*(?:#.*)?)?$/i.test(line)) {
          isRestricted = true;
        }
      }
      multiQuote = advanceTomlMultiQuote(line, multiQuote);
    }
    return hasHivra && !isDisabled && !isRestricted;
  }

  const parsed = readJsonObjectSafe(checkPath);
  if (!parsed.valid || !parsed.data) return false;

  if (agent.format === "json-opencode-mcp") {
    const entry = parsed.data?.mcp?.hivra;
    if (!entry || typeof entry !== "object") return false;
    if (entry.enabled === false || entry.disabled === true) return false;
    const profile = entry?.environment?.HIVRA_MCP_PROFILE || entry?.env?.HIVRA_MCP_PROFILE;
    return !isRestrictedMcpProfile(profile);
  }

  const entry = parsed.data?.mcpServers?.hivra;
  if (!entry || typeof entry !== "object") return false;
  if (entry.disabled === true || entry.enabled === false) return false;
  const profile = entry?.env?.HIVRA_MCP_PROFILE;
  return !isRestrictedMcpProfile(profile);
}

function isDriveConfiguredInAgent(agent) {
  if (!agent) return false;
  if (agent.format === "skill-only") {
    return Boolean(agent.driveSkillPath && fs.existsSync(agent.driveSkillPath));
  }
  if (!fs.existsSync(agent.configPath)) return false;
  if (agent.format === "toml-codex") {
    try {
      const text = fs.readFileSync(agent.configPath, "utf8");
      return text.split(/\r?\n/).some((line) => {
        const h = parseTomlHeaderName(line);
        return (
          h !== null &&
          (tomlHeaderMatches(h, ["mcp_servers", "hivra_drive"], { exact: true }) ||
            tomlHeaderMatches(h, ["mcp_servers", "hivra-drive"], { exact: true }))
        );
      });
    } catch {
      return false;
    }
  }
  const parsed = readJsonObjectSafe(agent.configPath);
  if (!parsed.valid || !parsed.data) return false;
  if (agent.format === "json-opencode-mcp") {
    return Boolean(parsed.data?.mcp?.["hivra-drive"]);
  }
  return Boolean(parsed.data?.mcpServers?.["hivra-drive"]);
}

export function detectCanonicalAgents({
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  mode = "hivra",
} = {}) {
  const defs = getCanonicalAgentDefinitions({ homeDir, platform, env, mode });
  return defs.map((def) => {
    const detected = def.detectPaths.some((p) => fs.existsSync(p));
    let configured = false;
    if (mode === "hivra-drive" || mode === "drive") {
      configured = isDriveConfiguredInAgent(def) || hasFullHivraMcpConfig(def);
    } else if (def.format === "toml-codex") {
      try {
        configured =
          fs.existsSync(def.configPath) &&
          fs
            .readFileSync(def.configPath, "utf8")
            .split(/\r?\n/)
            .some((line) => {
              const h = parseTomlHeaderName(line);
              return h !== null && tomlHeaderMatches(h, ["mcp_servers", "hivra"], { exact: true });
            });
      } catch {
        configured = false;
      }
    } else if (def.format === "json-opencode-mcp") {
      const parsed = readJsonObjectSafe(def.configPath);
      configured = Boolean(parsed.valid && parsed.data?.mcp?.hivra);
    } else if (def.format === "skill-only") {
      configured = detected && fs.existsSync(def.configPath);
    } else {
      const parsed = readJsonObjectSafe(def.configPath);
      configured = Boolean(parsed.valid && parsed.data?.mcpServers?.hivra);
    }
    return {
      ...def,
      detected,
      configured,
      skillPath: def.skillPath || null,
      driveSkillPath: def.driveSkillPath || null,
    };
  });
}

function writeSkillFileIdempotent(skillPath, content, { dryRun = false } = {}) {
  if (!skillPath) return { skillPath: null, status: "none" };
  let existing = null;
  if (fs.existsSync(skillPath)) {
    try {
      existing = fs.readFileSync(skillPath, "utf8");
    } catch {
      existing = null;
    }
  }
  if (existing === content) {
    return { skillPath, status: "already_installed" };
  }
  if (!dryRun) {
    writeFileAtomicPreservingMode(skillPath, content, { defaultMode: 0o644 });
  }
  return { skillPath, status: dryRun ? "would_install" : "installed" };
}

function removeSkillFile(skillPath, { dryRun = false } = {}) {
  if (!skillPath || !fs.existsSync(skillPath)) return { skillPath, removed: false };
  if (!dryRun) {
    fs.rmSync(skillPath, { force: true });
    try {
      const parent = path.dirname(skillPath);
      if (path.basename(parent) === "hivra-drive" && fs.readdirSync(parent).length === 0) {
        fs.rmdirSync(parent);
      }
    } catch {}
  }
  return { skillPath, removed: true };
}

export function installDriveSkillsForAgents({
  agents = null,
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  dryRun = false,
} = {}) {
  const universalPath = getUniversalDriveSkillPath(homeDir);
  const universal = writeSkillFileIdempotent(universalPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
  const defs = Array.isArray(agents)
    ? agents
    : detectCanonicalAgents({ homeDir, platform, env, mode: "hivra-drive" }).filter((a) => a.detected);
  const installedPaths = [universal.skillPath];
  const seen = new Set([path.resolve(universal.skillPath)]);
  for (const agent of defs) {
    if (!agent?.driveSkillPath) continue;
    const resolved = path.resolve(agent.driveSkillPath);
    if (seen.has(resolved)) continue;
    seen.add(resolved);
    writeSkillFileIdempotent(agent.driveSkillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
    installedPaths.push(agent.driveSkillPath);
  }
  return { universalSkillPath: universal.skillPath, universalSkillStatus: universal.status, installedPaths };
}

function formatTomlDriveBlock(entry) {
  const argsList = entry.args.map((a) => JSON.stringify(a)).join(", ");
  const lines = [
    "# hivra-drive-mcp-start",
    "[mcp_servers.hivra_drive]",
    `command = ${JSON.stringify(entry.command)}`,
    `args = [${argsList}]`,
  ];
  if (entry.env && Object.keys(entry.env).length > 0) {
    lines.push("", "[mcp_servers.hivra_drive.env]");
    for (const [k, v] of Object.entries(entry.env)) {
      const tomlKey = /^[A-Za-z0-9_-]+$/.test(k) ? k : JSON.stringify(k);
      lines.push(`${tomlKey} = ${JSON.stringify(String(v))}`);
    }
  }
  lines.push("# hivra-drive-mcp-end");
  return lines.join("\n");
}

function stripDriveTomlBlocks(text) {
  const lines = String(text || "").split(/\r?\n/);
  const inMultiQuoteBefore = new Array(lines.length);
  const isEndMarker = new Array(lines.length);
  let multiQuote = null;
  let lastEndIdx = -1;
  for (let i = 0; i < lines.length; i += 1) {
    inMultiQuoteBefore[i] = multiQuote !== null;
    const isEnd = !inMultiQuoteBefore[i] && lines[i].trim() === "# hivra-drive-mcp-end";
    isEndMarker[i] = isEnd;
    if (isEnd) lastEndIdx = i;
    multiQuote = advanceTomlMultiQuote(lines[i], multiQuote);
  }

  const kept = [];
  let inBlock = false;
  for (let i = 0; i < lines.length; i += 1) {
    if (!inBlock) {
      if (!inMultiQuoteBefore[i] && lines[i].trim() === "# hivra-drive-mcp-start" && i < lastEndIdx) {
        inBlock = true;
        continue;
      }
      kept.push(lines[i]);
      continue;
    }
    if (isEndMarker[i]) {
      inBlock = false;
      continue;
    }
    if (!inMultiQuoteBefore[i]) {
      const header = parseTomlHeaderName(lines[i]);
      if (header !== null && !isDriveTomlHeader(header)) {
        inBlock = false;
        kept.push(lines[i]);
        continue;
      }
    }
  }

  let cleaned = stripTomlSection(kept.join("\n"), "[mcp_servers.hivra_drive]");
  cleaned = stripTomlSection(cleaned, "[mcp_servers.hivra-drive]");
  return cleaned.trimEnd();
}

function hasTomlDriveEntry(text) {
  const lines = String(text || "").split(/\r?\n/);
  let multiQuote = null;
  let sawStart = false;
  for (const line of lines) {
    if (!multiQuote) {
      const trimmed = line.trim();
      if (trimmed === "# hivra-drive-mcp-start") sawStart = true;
      if (sawStart && trimmed === "# hivra-drive-mcp-end") return true;
      const header = parseTomlHeaderName(line);
      if (isDriveTomlHeader(header)) {
        return true;
      }
    }
    multiQuote = advanceTomlMultiQuote(line, multiQuote);
  }
  return false;
}

function formatOpencodeDriveEntry(entry) {
  const out = {
    type: "local",
    command: [entry.command, ...(Array.isArray(entry.args) ? entry.args : [])],
    enabled: true,
  };
  if (entry.env && Object.keys(entry.env).length > 0) {
    out.environment = { ...entry.env };
  }
  return out;
}

function linkSingleAgent(agent, entry, { dryRun = false, noSkill = false, dedupeWithFullHivraMcp = false } = {}) {
  const skillPath = !noSkill ? agent.driveSkillPath : null;

  if (agent.format === "skill-only") {
    if (noSkill) {
      return {
        target: agent.id,
        name: agent.name,
        format: agent.format,
        configPath: agent.configPath,
        skillPath: null,
        status: "skipped_no_skill",
        dryRun,
        backupPath: null,
      };
    }
    const skillRes = writeSkillFileIdempotent(agent.driveSkillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
    const status =
      skillRes.status === "already_installed"
        ? "already_linked"
        : dryRun
          ? "would_link"
          : "linked";
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.driveSkillPath,
      skillPath: agent.driveSkillPath,
      status,
      dryRun,
      backupPath: null,
    };
  }

  // Validate existing config FIRST so corrupt configs always fail closed as skipped_invalid_*.
  if (agent.format === "toml-codex") {
    const toml = readTomlSafe(agent.configPath);
    if (!toml.valid) {
      return {
        target: agent.id,
        name: agent.name,
        format: agent.format,
        configPath: agent.configPath,
        skillPath: null,
        status: "skipped_invalid_toml",
        dryRun,
        backupPath: null,
      };
    }
    const existed = toml.existed;
    const existing = toml.text;

    if (dedupeWithFullHivraMcp && hasFullHivraMcpConfig(agent)) {
      if (skillPath) writeSkillFileIdempotent(skillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
      return {
        target: agent.id,
        name: agent.name,
        format: agent.format,
        configPath: agent.configPath,
        skillPath,
        mcpSource: "hivra",
        status: "linked_via_hivra_mcp",
        dryRun,
        backupPath: null,
      };
    }

    const block = formatTomlDriveBlock(entry);
    const base = stripDriveTomlBlocks(existing);
    const nextText = base ? `${base}\n\n${block}\n` : `${block}\n`;
    const alreadyMatches = existed && nextText === existing;
    let backupPath = null;
    if (!dryRun && !alreadyMatches) {
      backupPath = backupExistingFile(agent.configPath);
      writeFileAtomicPreservingMode(agent.configPath, nextText, { defaultMode: 0o600 });
    }
    if (skillPath) writeSkillFileIdempotent(skillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.configPath,
      skillPath,
      status: alreadyMatches ? "already_linked" : dryRun ? "would_link" : "linked",
      dryRun,
      backupPath,
      diff: alreadyMatches ? null : { block },
    };
  }

  // JSON formats (`json-mcpServers` or `json-opencode-mcp`)
  const parsed = readJsonObjectSafe(agent.configPath);
  if (!parsed.valid) {
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.configPath,
      skillPath: null,
      status: "skipped_invalid_json",
      dryRun,
      backupPath: null,
    };
  }

  if (dedupeWithFullHivraMcp && hasFullHivraMcpConfig(agent)) {
    if (skillPath) writeSkillFileIdempotent(skillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.hivraConfigPath || agent.configPath,
      skillPath,
      mcpSource: "hivra",
      status: "linked_via_hivra_mcp",
      dryRun,
      backupPath: null,
    };
  }

  const existing = parsed.data;
  if (agent.format === "json-opencode-mcp") {
    const prevMcp =
      existing.mcp && typeof existing.mcp === "object" && !Array.isArray(existing.mcp)
        ? existing.mcp
        : {};
    const opencodeEntry = formatOpencodeDriveEntry(entry);
    const alreadyMatches =
      parsed.existed &&
      JSON.stringify(prevMcp["hivra-drive"] || null) === JSON.stringify(opencodeEntry);
    let backupPath = null;
    if (!dryRun && !alreadyMatches) {
      const nextDoc = {
        ...existing,
        mcp: {
          ...prevMcp,
          "hivra-drive": opencodeEntry,
        },
      };
      backupPath = backupExistingFile(agent.configPath);
      writeFileAtomicPreservingMode(agent.configPath, `${JSON.stringify(nextDoc, null, 2)}\n`, { defaultMode: 0o600 });
    }
    if (skillPath) writeSkillFileIdempotent(skillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.configPath,
      skillPath,
      status: alreadyMatches ? "already_linked" : dryRun ? "would_link" : "linked",
      dryRun,
      backupPath,
      diff: alreadyMatches ? null : { serverKey: "hivra-drive", entry: opencodeEntry },
    };
  }

  const prevServers =
    existing.mcpServers && typeof existing.mcpServers === "object" && !Array.isArray(existing.mcpServers)
      ? existing.mcpServers
      : {};
  const alreadyMatches =
    parsed.existed &&
    JSON.stringify(prevServers["hivra-drive"] || null) === JSON.stringify(entry);
  let backupPath = null;
  if (!dryRun && !alreadyMatches) {
    const nextDoc = {
      ...existing,
      mcpServers: {
        ...prevServers,
        "hivra-drive": entry,
      },
    };
    backupPath = backupExistingFile(agent.configPath);
    writeFileAtomicPreservingMode(agent.configPath, `${JSON.stringify(nextDoc, null, 2)}\n`, { defaultMode: 0o600 });
  }
  if (skillPath) writeSkillFileIdempotent(skillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
  return {
    target: agent.id,
    name: agent.name,
    format: agent.format,
    configPath: agent.configPath,
    skillPath,
    status: alreadyMatches ? "already_linked" : dryRun ? "would_link" : "linked",
    dryRun,
    backupPath,
    diff: alreadyMatches ? null : { serverKey: "hivra-drive", entry },
  };
}

function unlinkSingleAgent(agent, { dryRun = false, noSkill = false, removeUniversalSkill = false, universalSkillPath = null } = {}) {
  const removeAgentSkill = () => {
    if (noSkill || !agent.driveSkillPath) return false;
    const isSharedUniversal =
      universalSkillPath && path.resolve(agent.driveSkillPath) === path.resolve(universalSkillPath);
    if (isSharedUniversal && !removeUniversalSkill) return false;
    return removeSkillFile(agent.driveSkillPath, { dryRun }).removed;
  };

  if (agent.format === "skill-only") {
    const skillRemoved = removeAgentSkill();
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.driveSkillPath,
      skillPath: agent.driveSkillPath,
      status: skillRemoved ? (dryRun ? "would_unlink" : "unlinked") : "not_linked",
      dryRun,
      backupPath: null,
    };
  }

  if (!fs.existsSync(agent.configPath)) {
    const skillRemoved = removeAgentSkill();
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.configPath,
      skillPath: agent.driveSkillPath,
      status: skillRemoved ? (dryRun ? "would_unlink" : "unlinked") : "not_linked",
      dryRun,
      backupPath: null,
    };
  }

  if (agent.format === "toml-codex") {
    const toml = readTomlSafe(agent.configPath);
    if (!toml.valid) {
      return {
        target: agent.id,
        name: agent.name,
        format: agent.format,
        configPath: agent.configPath,
        skillPath: agent.driveSkillPath,
        status: "skipped_invalid_toml",
        dryRun,
        backupPath: null,
      };
    }
    const existing = toml.text;
    const stripped = stripDriveTomlBlocks(existing);
    const nextText = stripped ? `${stripped}\n` : "";
    const hasEntry = nextText !== existing && hasTomlDriveEntry(existing);
    let backupPath = null;
    if (hasEntry && !dryRun) {
      backupPath = backupExistingFile(agent.configPath);
      writeFileAtomicPreservingMode(agent.configPath, nextText, { defaultMode: 0o600 });
    }
    const skillRemoved = removeAgentSkill();
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.configPath,
      skillPath: agent.driveSkillPath,
      status: hasEntry || skillRemoved ? (dryRun ? "would_unlink" : "unlinked") : "not_linked",
      dryRun,
      backupPath,
    };
  }

  const parsed = readJsonObjectSafe(agent.configPath);
  if (!parsed.valid) {
    return {
      target: agent.id,
      name: agent.name,
      format: agent.format,
      configPath: agent.configPath,
      skillPath: agent.driveSkillPath,
      status: "skipped_invalid_json",
      dryRun,
      backupPath: null,
    };
  }

  const root = parsed.data;
  const containerKey = agent.format === "json-opencode-mcp" ? "mcp" : "mcpServers";
  const container =
    root[containerKey] && typeof root[containerKey] === "object" && !Array.isArray(root[containerKey])
      ? { ...root[containerKey] }
      : null;
  const hasEntry = Boolean(container && Object.prototype.hasOwnProperty.call(container, "hivra-drive"));
  let backupPath = null;
  if (hasEntry && !dryRun) {
    delete container["hivra-drive"];
    const nextDoc = { ...root, [containerKey]: container };
    backupPath = backupExistingFile(agent.configPath);
    writeFileAtomicPreservingMode(agent.configPath, `${JSON.stringify(nextDoc, null, 2)}\n`, { defaultMode: 0o600 });
  }
  const skillRemoved = removeAgentSkill();
  return {
    target: agent.id,
    name: agent.name,
    format: agent.format,
    configPath: agent.configPath,
    skillPath: agent.driveSkillPath,
    status: hasEntry || skillRemoved ? (dryRun ? "would_unlink" : "unlinked") : "not_linked",
    dryRun,
    backupPath,
  };
}

export function linkDriveAgents({
  target = "all",
  dryRun = false,
  noSkill = false,
  mode = "standalone",
  dedicatedMcp = false,
  mcpEntry = null,
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  cliBinPath = null,
  standaloneBinPath = null,
} = {}) {
  const resolvedTarget = resolveAgentTarget(target);
  if (!resolvedTarget) {
    throw new DriveError({
      code: "invalid_link_target",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Unknown link target "${target}". Valid targets: all, ${CANONICAL_AGENT_IDS.join(", ")} (aliases: ${Object.keys(AGENT_TARGET_ALIASES).join(", ")}).`,
    });
  }

  const allAgents = detectCanonicalAgents({ homeDir, platform, env, mode: "hivra-drive" });
  const entry =
    mcpEntry ||
    (mode === "cli"
      ? resolveCliDriveMcpEntry({ env, platform, cliBinPath })
      : resolveStandaloneDriveMcpEntry({ env, platform, binPath: standaloneBinPath }));
  const linkedScriptPath =
    entry?.command === "node" && Array.isArray(entry.args) && typeof entry.args[0] === "string"
      ? entry.args[0]
      : null;
  const candidateTempCloneNotice =
    linkedScriptPath && isTempDirPath(linkedScriptPath, platform)
      ? `Linked MCP points to a temporary directory (${linkedScriptPath}). Move the clone to a permanent folder or run \`npm install -g . && ${mode === "cli" ? "hivra drive link" : "hivra-drive link"}\` so MCP survives reboot.`
      : null;
  const shouldEmitTempCloneNotice = (list) =>
    !dryRun &&
    Boolean(candidateTempCloneNotice) &&
    list.some(
      (r) =>
        r &&
        r.format !== "skill-only" &&
        (r.status === "linked" || r.status === "already_linked"),
    );
  const dedupeWithFullHivraMcp = mode === "cli" && !dedicatedMcp;

  const universalSkillPath = getUniversalDriveSkillPath(homeDir);
  const universalExistedBefore = !noSkill && fs.existsSync(universalSkillPath);
  let universalMatchedBefore = false;
  if (universalExistedBefore) {
    try {
      universalMatchedBefore = fs.readFileSync(universalSkillPath, "utf8") === HIVRA_DRIVE_SKILL_MD;
    } catch {
      universalMatchedBefore = false;
    }
  }

  if (resolvedTarget === "all") {
    const detected = allAgents.filter((a) => a.detected);
    const results = detected.map((agent) =>
      linkSingleAgent(agent, entry, { dryRun, noSkill, dedupeWithFullHivraMcp }),
    );
    if (!noSkill) writeSkillFileIdempotent(universalSkillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
    const universalSkillStatus = noSkill
      ? "skipped"
      : universalMatchedBefore
        ? "already_installed"
        : dryRun
          ? "would_install"
          : "installed";
    const tempCloneNotice = shouldEmitTempCloneNotice(results) ? candidateTempCloneNotice : null;
    return {
      target: "all",
      dryRun,
      detectedCount: detected.length,
      universalSkillPath,
      universalSkillStatus,
      mcpEntry: entry,
      ...(tempCloneNotice ? { tempCloneNotice } : {}),
      results,
    };
  }

  const agent = allAgents.find((a) => a.id === resolvedTarget);
  if (!agent) {
    throw new DriveError({
      code: "invalid_link_target",
      status: 404,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Agent definition "${resolvedTarget}" not found.`,
    });
  }

  const result = linkSingleAgent(agent, entry, { dryRun, noSkill, dedupeWithFullHivraMcp });
  if (!noSkill) writeSkillFileIdempotent(universalSkillPath, HIVRA_DRIVE_SKILL_MD, { dryRun });
  const universalSkillStatus = noSkill
    ? "skipped"
    : universalMatchedBefore
      ? "already_installed"
      : dryRun
        ? "would_install"
        : "installed";
  const tempCloneNotice = shouldEmitTempCloneNotice([result]) ? candidateTempCloneNotice : null;
  return {
    target: String(target).trim().toLowerCase(),
    resolvedTarget,
    dryRun,
    detectedCount: agent.detected ? 1 : 0,
    universalSkillPath,
    universalSkillStatus,
    mcpEntry: entry,
    ...(tempCloneNotice ? { tempCloneNotice } : {}),
    results: [result],
  };
}

export function unlinkDriveAgents({
  target = "all",
  dryRun = false,
  noSkill = false,
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
} = {}) {
  const resolvedTarget = resolveAgentTarget(target);
  if (!resolvedTarget) {
    throw new DriveError({
      code: "invalid_link_target",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Unknown unlink target "${target}". Valid targets: all, ${CANONICAL_AGENT_IDS.join(", ")}.`,
    });
  }

  const allAgents = detectCanonicalAgents({ homeDir, platform, env, mode: "hivra-drive" });
  const universalSkillPath = getUniversalDriveSkillPath(homeDir);

  if (resolvedTarget === "all") {
    const universalExisted = !noSkill && fs.existsSync(universalSkillPath);
    const results = allAgents
      .filter((a) => a.detected || fs.existsSync(a.configPath) || (a.driveSkillPath && fs.existsSync(a.driveSkillPath)))
      .map((agent) =>
        unlinkSingleAgent(agent, {
          dryRun,
          noSkill,
          removeUniversalSkill: true,
          universalSkillPath,
        }),
      );
    const universalRemoved = !noSkill ? removeSkillFile(universalSkillPath, { dryRun }).removed : false;
    return {
      target: "all",
      unlink: true,
      dryRun,
      universalSkillPath,
      universalSkillRemoved: universalRemoved || universalExisted,
      results,
    };
  }

  const agent = allAgents.find((a) => a.id === resolvedTarget);
  const result = unlinkSingleAgent(agent, {
    dryRun,
    noSkill,
    removeUniversalSkill: false,
    universalSkillPath,
  });
  return {
    target: String(target).trim().toLowerCase(),
    resolvedTarget,
    unlink: true,
    dryRun,
    universalSkillPath,
    universalSkillRemoved: false,
    results: [result],
  };
}

export function inspectDriveAgentLinks({
  homeDir = os.homedir(),
  platform = process.platform,
  env = process.env,
  commandPrefix = "hivra-drive",
} = {}) {
  const allAgents = detectCanonicalAgents({ homeDir, platform, env, mode: "hivra-drive" });
  const detected = allAgents.filter((a) => a.detected);
  const linkedAgents = detected.filter((a) => a.configured).map((a) => a.id);
  const unlinkedDetectedAgents = detected.filter((a) => !a.configured).map((a) => a.id);
  const universalSkillPath = getUniversalDriveSkillPath(homeDir);
  const skillInstalled = fs.existsSync(universalSkillPath);
  const linkCmd = commandPrefix === "drive" ? "hivra drive link" : "hivra-drive link";
  const nextCommand = unlinkedDetectedAgents.length > 0 || !skillInstalled ? linkCmd : null;
  return {
    detectedAgents: detected.map((a) => a.id),
    linkedAgents,
    unlinkedDetectedAgents,
    skillInstalled,
    universalSkillPath,
    nextCommand,
  };
}

export function sanitizeInlineDriveText(value, maxLen = 160) {
  const cleaned = String(value ?? "")
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g, "")
    .replace(/\x1b[@-Z\\-_]/g, "")
    .replace(/[\u061c\u200b-\u200f\ufeff\u{e0000}-\u{e007f}]+/gu, "")
    .replace(/[\r\n\t\x00-\x1f\x7f\u0080-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3)}...` : cleaned;
}

/**
 * Read-only lookup of mounted Hivra Drives from registry.json without creating
 * any config directories on disk.
 */
export function listMountedDrivesReadOnly({
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
} = {}) {
  try {
    const explicit =
      (typeof configRoot === "string" && configRoot.trim()) ||
      (typeof env?.HIVRA_DRIVE_CONFIG_DIR === "string" && env.HIVRA_DRIVE_CONFIG_DIR.trim()) ||
      "";
    const base = explicit ? path.resolve(explicit) : path.join(homeDir, ".config", "hivra", "drives");
    const regFile = path.join(base, "registry.json");
    if (!fs.existsSync(regFile)) return [];
    const parsed = JSON.parse(fs.readFileSync(regFile, "utf8"));
    const drivesObj = parsed && typeof parsed === "object" && parsed.drives && typeof parsed.drives === "object"
      ? parsed.drives
      : {};
    return Object.values(drivesObj)
      .filter(
        (d) =>
          d &&
          typeof d === "object" &&
          d.mounted !== false &&
          typeof d.slug === "string" &&
          typeof d.mountPath === "string",
      )
      .map((d) => ({
        driveId: String(d.driveId || ""),
        slug: sanitizeInlineDriveText(d.slug),
        mountPath: sanitizeInlineDriveText(d.mountPath),
        remote: sanitizeInlineDriveText(typeof d.remote === "string" ? d.remote : "local") || "local",
        encryption: sanitizeInlineDriveText(typeof d.encryption === "string" ? d.encryption : "standard") || "standard",
      }))
      .filter((d) => d.slug.length > 0 && d.mountPath.length > 0);
  } catch {
    return [];
  }
}
