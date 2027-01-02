<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.png" />
    <img src="docs/assets/hero-dark.png" alt="Hivra Drive: shared live folder for every coding agent" width="860" />
  </picture>
</p>

# Hivra Drive

Normal cloud drives were built for people. Hivra Drive gives your laptop and every AI coding agent one live folder.

Start a build in Claude Code, hand part of it to Codex, Cursor, OpenCode, or Gemini CLI, and let them edit the same workspace without trampling each other's files. Your `.env` files and private keys stay local on your machine, and full revision history lets you roll back a bad edit in one command.

<p align="center">
  <img src="docs/assets/demo.gif" alt="Hivra Drive CLI quickstart demo" width="860" />
  <br />
  <sub>Real CLI execution: <code>hivra-drive init --link</code> (4 agents linked), concurrent <code>claude-code</code> + <code>codex</code> writes auto-merged via <code>markdown-section-3way</code>, <code>read</code>, <code>search</code>, and revision <code>history</code>.</sub>
</p>

Run Hivra Drive free locally or self-hosted with zero account required, or connect Hivra Cloud (`https://hivra.cloud`) for hosted encrypted sync, web explorer, and cloud sandboxes.

Repository: https://github.com/hivra-cloud/hivra-drive (see `LICENSE` in this repository).

## 60-Second Quick Start (Fresh Clone, Zero Dependencies)

Requires Node.js `>= 20.0.0`. Zero runtime or dev dependencies.

```bash
git clone https://github.com/hivra-cloud/hivra-drive.git
cd hivra-drive

# Option A: run directly from the checkout
node bin/hivra-drive.mjs init my-workspace --link

# Option B: install the `hivra-drive` command globally from source
npm install -g .
hivra-drive init my-workspace --link
```

Try a quick local write, search, and history check right after `init` (if you used Option A, substitute `node bin/hivra-drive.mjs` for `hivra-drive`):

```bash
hivra-drive write docs/welcome.md $'# Shared Notes\nHello from Hivra Drive.\n' --drive my-workspace
hivra-drive search "Hello" --drive my-workspace
hivra-drive history docs/welcome.md --drive my-workspace
hivra-drive status my-workspace
```

You can also use Hivra Drive from:

- **Hivra CLI (when Hivra Drive is bundled):** `hivra drive init my-workspace --link`
- **Hivra Desktop App:** Enable Hivra Drive and link all detected coding agents in one click.

Running `init` creates a real local POSIX folder at `~/HivraDrive/my-workspace` with the canonical cross-agent layout:

- `AGENTS.md` and `CLAUDE.md`
- `instructions/`, `skills/`, `memory/`, `docs/`, `projects/`
- `.hivraignore` and `.hivra-drive/manifest.json`

All sync state, immutable revision history, blobs, and keys stay outside the mounted folder under `~/.config/hivra/drives/<driveId>/` (`0700`/`0600`).

## Automatic 23-Agent Linking & Cross-Folder Discovery

Running `hivra-drive link` (or `node bin/hivra-drive.mjs init my-workspace --link`):

- Detects all 23 supported coding agents across all 4 config formats (Claude Code, Claude Desktop, Codex, OpenCode, Cursor, Windsurf, Antigravity, Gemini CLI, T3 Code, Devin, Kiro, Factory Droid, Amp, Cline, Roo Code, Continue, Copilot CLI, Grok CLI, Pi, Hermes, Zed, Aider, OpenHands).
- Writes working MCP configs pointing to `hivra-drive` on `PATH` (when installed with `npm install -g .`) or directly to `node <clone>/bin/hivra-drive.mjs mcp` (when run straight from a git clone).
- Creates timestamped `.bak.<epochMs>` backups, leaves all existing MCP servers untouched, and skips corrupt configs safely.
- Installs a lightweight cross-folder skill (`~/.agents/skills/hivra-drive/SKILL.md` plus native agent skill directories) and dynamically announces mounted drives in MCP `initialize.instructions` so agents opened in any unrelated repo know your Hivra Drive is available immediately.
- Never edits your personal `~/.claude/CLAUDE.md` or `~/.codex/AGENTS.md`.
- Reverses cleanly anytime with `hivra-drive link --unlink` (or `node bin/hivra-drive.mjs link --unlink`).

`hivra-drive mcp` exposes all 11 `hivra_drive_*` tools over stdio JSON-RPC (`hivra_drive_list`, `hivra_drive_read`, `hivra_drive_write`, `hivra_drive_search`, `hivra_drive_history`, `hivra_drive_restore`, `hivra_drive_move`, `hivra_drive_delete`, `hivra_drive_sync`, `hivra_drive_conflicts`, `hivra_drive_sandbox_token`).

<details>
<summary>Manual MCP configuration (fallback for unlisted editors)</summary>

If you use a custom MCP client not in the 23-agent auto-linker, add the stdio MCP entry below (after running `npm install -g .`; or replace `"hivra-drive"` + `["mcp"]` with `"node"` + `["/absolute/path/to/hivra-drive/bin/hivra-drive.mjs", "mcp"]`).

**JSON (`mcpServers` format - Claude Code, Cursor, Windsurf, Cline, Gemini CLI, etc.):**

```json
{
  "mcpServers": {
    "hivra-drive": {
      "command": "hivra-drive",
      "args": ["mcp"]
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
      "command": ["hivra-drive", "mcp"],
      "enabled": true
    }
  }
}
```

**Codex (`~/.codex/config.toml`):**

```toml
[mcp_servers.hivra_drive]
command = "hivra-drive"
args = ["mcp"]
```

If you use the full Hivra CLI from `https://github.com/hivra-cloud/hivra` (when Hivra Drive is bundled), `hivra mcp` already includes all 11 Drive tools.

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
| **Hivra Cloud** | `hivra-cloud` | Zero-config hosted sync, web explorer, and cloud sandboxes (`https://hivra.cloud`) |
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

## Self-Host Free vs. Hivra Cloud

| Path | Best for | Setup |
| --- | --- | --- |
| **Self-host free (this repo)** | Full local ownership on your own machine, server, or keys with zero Hivra account required | Clone this repo and run locally in under 60 seconds |
| **1-click managed ([Hivra Cloud](https://hivra.cloud))** | Skipping infra, key wiring, and server maintenance while running the full Hivra stack together | Sign in at [hivra.cloud](https://hivra.cloud) for managed cloud computers, sandboxes, and hosted tools |

## Hivra Open-Source Suite

Every Hivra module works standalone with zero account required, or together inside the full control plane ([`hivra-cloud/hivra`](https://github.com/hivra-cloud/hivra)):

| Repo | What it does |
| --- | --- |
| [`hivra-cloud/hivra`](https://github.com/hivra-cloud/hivra) | Self-hostable control plane, local-first CLI, desktop app, and full suite monorepo |
| [`hivra-cloud/hivra-drive`](https://github.com/hivra-cloud/hivra-drive) **(this repo)** | Agent-native file drive, local sync, and MCP server |
| [`hivra-cloud/hivra-memory`](https://github.com/hivra-cloud/hivra-memory) | Cross-agent persistent memory, local knowledge graph, and MCP bridge |
| [`hivra-cloud/hivra-fleet`](https://github.com/hivra-cloud/hivra-fleet) | Spare-laptop Host Mode service, LAN/tailnet discovery, and NAT-friendly host connector |
| [`hivra-cloud/hivra-sandbox`](https://github.com/hivra-cloud/hivra-sandbox) | Multi-provider isolated agent sandboxes, attestation verification, and audit chains |
| [`hivra-cloud/hivra-vault`](https://github.com/hivra-cloud/hivra-vault) | Deterministic secret redaction, capability file broker, and SSRF-safe egress proxy |
| [`hivra-cloud/hivra-mesh`](https://github.com/hivra-cloud/hivra-mesh) | Local multi-agent peer discovery, presence, wake queueing, and artifact relay |
| [`hivra-cloud/hivra-beam`](https://github.com/hivra-cloud/hivra-beam) | Secret-safe workspace bundles, local-to-cloud session moves, and Go PTY session runner |
| [`hivra-cloud/hivra-verify`](https://github.com/hivra-cloud/hivra-verify) | Machine-checkable goal contracts, diff audits, browser QA receipts, and failure ledgers |

## License

See [LICENSE](./LICENSE) for full license terms.
