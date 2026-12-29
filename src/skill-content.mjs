/**
 * Zero-bloat progressive-disclosure skill content for Hivra Drive (<= 35 lines).
 * Installed to universal `~/.agents/skills/hivra-drive/SKILL.md` and each
 * detected coding agent's native skills directory.
 */

import path from "node:path";

export const UNIVERSAL_DRIVE_SKILL_REL = Object.freeze([".agents", "skills", "hivra-drive", "SKILL.md"]);

export function getUniversalDriveSkillPath(homeDir) {
  return path.join(homeDir, ...UNIVERSAL_DRIVE_SKILL_REL);
}

export const HIVRA_DRIVE_SKILL_MD = [
  "---",
  "name: hivra-drive",
  "description: Use Hivra Drive from any repo whenever the user asks for shared docs, notes, specs, brand assets, memory, cross-agent handoffs, or ~/HivraDrive files.",
  "---",
  "",
  "# Hivra Drive - Cross-Folder Shared Workspace",
  "",
  "Hivra Drive is a native POSIX shared folder synced across coding agents and devices. It works from any working directory.",
  "",
  "1. **Discover drives and files:** Call `hivra_drive_list` or `hivra_drive_search` (or run `hivra-drive list` / `hivra drive list` if using CLI-only tools) without needing to guess local paths.",
  "2. **Read and write safely:** Use `hivra_drive_read` and `hivra_drive_write` (deterministic auto-merge, immutable revision history, and 30-day soft trash).",
  "3. **Never write secrets:** Secret Guard blocks `.env`, private keys, and credential files from syncing. Keep secrets out of Drive.",
  "4. **Keep local repos and Drive distinct:** Do not overwrite unrelated files in the current repo when the user asked to update Hivra Drive, and do not write repo-only code into Drive unless asked.",
  "",
].join("\n");
