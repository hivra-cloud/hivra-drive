# Hivra Drive

Open-source, self-hostable shared drive for you and all your AI agents.

Start a project in Claude Code and finish it in Codex, OpenCode, Cursor, Windsurf, Cline, or Gemini CLI. Share `AGENTS.md`, `CLAUDE.md`, `instructions/`, `skills/`, `memory/`, `docs/`, and `projects/` across laptops, servers, isolated cloud sandboxes, and teams with deterministic concurrent-edit auto-merge and zero lock-in.

Run Hivra Drive free locally or self-hosted with zero account required, or connect Hivra Cloud (`https://hivra.cloud`) for hosted encrypted sync, web explorer, and isolated cloud sandboxes.

Repository: https://github.com/ashneil12/hivra-drive (see `LICENSE` in this repository).

## 30-Second Quickstart (1-Command Auto-Linking)

Hivra Drive works standalone and is also built directly into the Hivra CLI and desktop app. One command creates your drive and automatically connects all detected coding agents (Claude Code, Codex, OpenCode, Cursor, Windsurf, Cline, Gemini CLI, and 15+ more - 23 coding agents total) with automatic `.bak` backups and cross-folder discovery skills:

1. **Standalone CLI & MCP (`@hivra/drive`, Node >= 20, zero dependencies):**
   ```bash
   npx -y @hivra/drive init my-workspace --link
   ```
   Or link any newly installed coding agents later:
   ```bash
   npx -y @hivra/drive link
   ```
   Or install globally to use the `hivra-drive` command directly:
   ```bash
   npm install -g @hivra/drive
   hivra-drive init my-workspace --link
   ```
2. **Built into the Hivra CLI (`https://github.com/ashneil12/hivra`):**
   ```bash
   hivra drive init my-workspace --link
   ```
3. **Built into the Hivra Desktop App:**
   Enable Hivra Drive and link all detected coding agents in one click inside Hivra for macOS, Windows, and Linux.

Running `init` creates a real local POSIX folder at `~/HivraDrive/my-workspace` with the canonical cross-agent layout:

- `AGENTS.md` and `CLAUDE.md`
- `instructions/`, `skills/`, `memory/`, `docs/`, `projects/`
- `.hivraignore` and `.hivra-drive/manifest.json`

All sync state, immutable revision history, blobs, and keys stay outside the mounted folder under `~/.config/hivra/drives/<driveId>/` (`0700`/`0600`).

## Automatic 23-Agent Linking & Cross-Folder Discovery

Running `npx -y @hivra/drive link` (or `hivra-drive init my-workspace --link`):

- Detects all 23 supported coding agents across all 4 config formats (Claude Code, Claude Desktop, Codex, OpenCode, Cursor, Windsurf, Antigravity, Gemini CLI, T3 Code, Devin, Kiro, Factory Droid, Amp, Cline, Roo Code, Continue, Copilot CLI, Grok CLI, Pi, Hermes, Zed, Aider, OpenHands).
- Writes non-destructive MCP configs with timestamped `.bak.<epochMs>` backups, leaves all existing MCP servers untouched, and skips corrupt configs safely.
- Installs a lightweight cross-folder skill (`~/.agents/skills/hivra-drive/SKILL.md` plus native agent skill directories) and dynamically announces mounted drives in MCP `initialize.instructions` so agents opened in any unrelated repo know your Hivra Drive is available immediately.
- Never edits your personal `~/.claude/CLAUDE.md` or `~/.codex/AGENTS.md`.
- Reverses cleanly anytime with `npx -y @hivra/drive link --unlink`.

`hivra-drive mcp` exposes all 11 `hivra_drive_*` tools over stdio JSON-RPC (`hivra_drive_list`, `hivra_drive_read`, `hivra_drive_write`, `hivra_drive_search`, `hivra_drive_history`, `hivra_drive_restore`, `hivra_drive_move`, `hivra_drive_delete`, `hivra_drive_sync`, `hivra_drive_conflicts`, `hivra_drive_sandbox_token`).

<details>
<summary>Manual MCP configuration (fallback for unlisted editors)</summary>

If you use a custom MCP client not in the 23-agent auto-linker, add the stdio MCP entry below.

**JSON (`mcpServers` format - Claude Code, Cursor, Windsurf, Cline, Gemini CLI, etc.):**

```json
{
  "mcpServers": {
    "hivra-drive": {
      "command": "npx",
      "args": ["-y", "@hivra/drive", "mcp"]
    }
  }
}
```

**OpenCode (`~/.config/opencode/opencode.json`):**

```json
{
  "mcp": {
    "hivra-drive": {
      "type": "local",
      "command": ["npx", "-y", "@hivra/drive", "mcp"],
      "enabled": true
    }
  }
}
```

**Codex (`~/.codex/config.toml`):**

```toml
[mcp_servers.hivra_drive]
command = "npx"
args = ["-y", "@hivra/drive", "mcp"]
```

If you installed `@hivra/drive` globally, you can replace `"npx"` + `["-y", "@hivra/drive", "mcp"]` with `"hivra-drive"` + `["mcp"]`. If you use `@hivra/cli`, `hivra mcp` already includes all 11 Drive tools.

</details>

## Self-Hosted Sync Server

Run your own sync server over localhost, LAN, or Tailscale with zero third-party SaaS lock-in:

```bash
# Local loopback only (127.0.0.1:7420)
hivra-drive serve

# LAN or Tailscale with bearer auth from an environment variable
export HIVRA_DRIVE_TOKEN="replace-with-long-random-token"
hivra-drive serve --host 0.0.0.0 --port 7420 --auth-token-env HIVRA_DRIVE_TOKEN

# Backed by your own S3 or R2 bucket
hivra-drive serve --storage s3://my-bucket/hivra-drive --auth-token-env HIVRA_DRIVE_TOKEN
```

Non-loopback binds fail closed unless `--auth-token-env <VAR>` or `--auth-token-fd <fd>` is provided.

## Pluggable Storage (Zero Lock-In)

Same local folder, auto-merge engine, and secret guardrails across every backend:

| Mode | Remote URI / Command | Notes |
| --- | --- | --- |
| **Local Only** | `local` (default) | `$0` forever, zero account required |
| **Hivra Cloud** | `hivra-cloud` | Zero-config hosted sync, web explorer, and isolated cloud sandboxes (`https://hivra.cloud`) |
| **S3-Compatible** | `s3://`, `r2://`, `gcs://`, `b2://`, `minio://`, `tigris://`, `spaces://` | Pure Node AWS SigV4 with conditional writes (`If-None-Match` / `If-Match` CAS, no sidecar DB) |
| **Self-Hosted Server** | `https://your-server:7420` | Connects to `hivra-drive serve` |
| **Own Box / NAS** | `sftp://user@host/path`, `file:///mnt/nas/drive` | Zero-install SSH/SFTP or mounted SMB/NFS/NAS folder |
| **Cloud Drives (70+ apps)** | `webdavs://`, `webdav://`, `rclone://<remote>:<path>` | Native WebDAV ETag CAS and safe `rclone` bridge (Google Drive, Dropbox, OneDrive, Box, and more) |

Security note: Always pass remote credentials via environment variables, `--credentials-stdin`, or `--auth-fd <fd>` (stored `0600` under `~/.config/hivra/drives/<driveId>/remote-auth.json`), never via CLI flags.

## Core Capabilities

- **Zero-kext native POSIX folder:** Works on macOS, Linux, and Windows at native disk speed with no FUSE driver, no macOS Recovery Mode changes, and no root privileges.
- **5-class deterministic auto-merge:**
  1. `.csv`, `.tsv`, `.jsonl`, `.ndjson`: row-level 3-way union preserving concurrent appends.
  2. `.md`, `.mdx`, `AGENTS.md`, `CLAUDE.md`, `memory/**`, `skills/**/SKILL.md`: heading-section 3-way merge.
  3. `.json`, `.yaml`, `.yml`, `.toml`: bounded key-path 3-way merge with prototype-pollution rejection.
  4. Source code and plain text: line-level diff3 merge.
  5. Overlapping same-line or binary collisions: keeps a syntactically valid winner with zero conflict markers in live files and logs the competing revision to `.hivra-drive/conflicts.jsonl`.
- **Immutable history and 30-day soft trash:** Every write commits to a content-addressed DAG. Restore any historical or deleted file in one command.
- **Built-in safety guardrails:** Non-overridable secret-file exclusion (`.env`, private keys, credentials), streaming pre-push secret scanning, symlink and hardlink containment, sliding-window mass-delete circuit breaker, and protected instruction-path enforcement for sandbox sync tokens.
- **Optional client-side E2EE:** Pass `--e2ee` on `init` or `remote set` to keep encryption keys local to your devices.

## CLI Reference

```bash
hivra-drive init [name] [--path <dir>] [--remote <uri|hivra-cloud|local>] [--link|--no-link] [--connect] [--e2ee|--no-e2ee] [--credentials-stdin] [--json]
hivra-drive link [target|all] [--drive <slug>] [--dry-run] [--unlink] [--no-skill] [--json]
hivra-drive connect [slug] [remoteUri] [--drive <slug>] [--list] [--e2ee|--no-e2ee] [--credentials-stdin] [--json]
hivra-drive remote set <hivra-cloud|s3://...|r2://...|sftp://...|file://...|webdavs://...|rclone://...|local> [--drive <slug>] [--e2ee|--no-e2ee] [--credentials-stdin] [--json]
hivra-drive remote show [--drive <slug>] [--json]
hivra-drive remote clear-auth [--drive <slug>] [--json]
hivra-drive mount <slug> [dir] [--json]
hivra-drive unmount <slug> [--json]
hivra-drive status [slug] [--wait <sec>] [--min-rev <rev>] [--require-synced] [--json]
hivra-drive sync [slug] [--json]
hivra-drive list [subpath] [--drive <slug>] [--json]
hivra-drive read <path> [--drive <slug>] [--start-line <n>] [--line-count <n>] [--json]
hivra-drive write <path> <content> [--drive <slug>] [--base-rev <rev>] [--actor <agent>] [--json]
hivra-drive move <fromPath> <toPath> [--drive <slug>] [--json]
hivra-drive delete <path...> [--drive <slug>] [--confirm-bulk-delete] [--json]
hivra-drive search <query> [--drive <slug>] [--regex] [--glob <pattern>] [--json]
hivra-drive history <path> [--drive <slug>] [--limit <n>] [--json]
hivra-drive diff <path> <revA> [revB] [--drive <slug>] [--json]
hivra-drive restore <path> [rev] [--drive <slug>] [--from-trash] [--json]
hivra-drive conflicts [--drive <slug>] [--resolve <id> --keep ours|theirs|<path>] [--json]
hivra-drive confirm-deletes <slug> --count <n> [--json]
hivra-drive undo-deletes <slug> [--json]
hivra-drive token create|ls|extend|revoke [--drive <slug>] [--folder <subpath>] [--access read|read_write] [--ttl <300..43200>] [--json]
hivra-drive serve [--host 127.0.0.1] [--port 7420] [--data-dir <dir>] [--storage <s3://...>] [--auth-token-env <VAR> | --auth-token-fd <fd>]
hivra-drive watch [slug] [--drive <slug>]
hivra-drive mcp
hivra-drive doctor [--drive <slug>] [--json]
```

## Deterministic Exit Codes & JSON Output

Every command supports `--json` for structured machine-readable envelopes (`{ "ok": true, "command": "...", "data": ... }`).

| Exit Code | Meaning |
| --- | --- |
| `0` | Success |
| `2` | Validation or usage error |
| `3` | Auth, scope, or protected instruction-path denial |
| `4` | Conflict, held bulk deletes, or doctor attention needed |
| `5` | Remote unreachable or offline |

## Development

```bash
npm test
```

Requires Node.js `>= 20.0.0`. Zero runtime or dev dependencies.
