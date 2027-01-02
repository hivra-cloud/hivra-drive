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

Run Hivra Drive free locally or self-hosted with zero account required, or connect Hivra Cloud (`https://hivra.cloud`) for hosted encrypted sync, web explorer, and isolated cloud sandboxes.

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

Try a quick local write, BM25 search, lease claim, and history check right after `init` (if you used Option A, substitute `node bin/hivra-drive.mjs` for `hivra-drive`):

```bash
hivra-drive write docs/welcome.md $'# Shared Notes\nHello from Hivra Drive.\n' --drive my-workspace
hivra-drive search "shared notes" --drive my-workspace
hivra-drive claim docs/welcome.md --actor claude-code --ttl 600 --drive my-workspace
hivra-drive history docs/welcome.md --drive my-workspace
hivra-drive status my-workspace
```

Running `init` creates a real local POSIX folder at `~/HivraDrive/my-workspace` (or pass a directory path directly, e.g. `hivra-drive init ./shared-workspace`) with the canonical cross-agent layout:

- `AGENTS.md` and `CLAUDE.md`
- `instructions/`, `skills/`, `memory/`, `docs/`, `projects/`
- `.hivraignore`, `.hivra-drive/manifest.json`, `.hivra-drive/conflicts.jsonl`, `.hivra-drive/leases.jsonl`

All sync state, immutable revision history, blobs, and keys stay outside the mounted folder under `~/.config/hivra/drives/<driveId>/` (`0700`/`0600`).

## Automatic 23-Agent Linking & Cross-Folder Discovery

Running `hivra-drive link` (or `node bin/hivra-drive.mjs init my-workspace --link`):

- Detects all 23 supported coding agents across all 4 config formats (Claude Code, Claude Desktop, Codex, OpenCode, Cursor, Windsurf, Antigravity, Gemini CLI, T3 Code, Devin, Kiro, Factory Droid, Amp, Cline, Roo Code, Continue, Copilot CLI, Grok CLI, Pi, Hermes, Zed, Aider, OpenHands).
- Writes working MCP configs pointing to `hivra-drive` on `PATH` (when installed with `npm install -g .`) or directly to `node <clone>/bin/hivra-drive.mjs mcp` (when run straight from a git clone).
- Creates timestamped `.bak.<epochMs>` backups, leaves all existing MCP servers untouched, and skips corrupt configs safely.
- Installs a lightweight cross-folder skill (`~/.agents/skills/hivra-drive/SKILL.md` plus native agent skill directories) and dynamically announces mounted drives in MCP `initialize.instructions` so agents opened in any unrelated repo know your Hivra Drive is available immediately.
- Automatically attributes writes using `actor` / `actorAgent`, MCP `initialize.clientInfo.name`, or `HIVRA_AGENT_NAME`.
- Never edits your personal `~/.claude/CLAUDE.md` or `~/.codex/AGENTS.md`.
- Reverses cleanly anytime with `hivra-drive link --unlink` (or `node bin/hivra-drive.mjs link --unlink`).

`hivra-drive mcp` exposes 14 `hivra_drive_*` tools over stdio JSON-RPC (`hivra_drive_list`, `hivra_drive_read`, `hivra_drive_write`, `hivra_drive_search`, `hivra_drive_history`, `hivra_drive_restore`, `hivra_drive_move`, `hivra_drive_delete`, `hivra_drive_sync`, `hivra_drive_conflicts`, `hivra_drive_sandbox_token`, `hivra_drive_claim`, `hivra_drive_release`, `hivra_drive_leases`).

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

</details>

## Background Watch & OS Daemon (`watch` / `daemon`)

Keep multiple machines and coding agents continuously in sync:

```bash
# Foreground watcher (reconciles disk edits + debounced remote sync with exponential backoff)
hivra-drive watch my-workspace

# Local disk reconciliation only (skip remote push/pull)
hivra-drive watch my-workspace --no-remote-sync

# Install as a background user service (launchd on macOS, systemd --user on Linux)
hivra-drive daemon install my-workspace
hivra-drive daemon status my-workspace
hivra-drive daemon stop my-workspace
```

## Self-Hosted Sync Server (HTTP-Only; Terminate TLS for LAN/Internet)

`hivra-drive serve` is a lightweight **HTTP-only** sync server (`node:http`).

- On loopback (`127.0.0.1`), `serve` automatically generates a `0600` bearer token at `<data-dir>/loopback-token` (pass `--allow-unauthenticated-loopback` only if you intentionally want unauthenticated localhost access).
- Non-loopback binds fail closed unless `--auth-token-env <VAR>` or `--auth-token-fd <fd>` provides a token of at least 32 characters.
- **Always terminate TLS in front of `serve` outside localhost** so bearer tokens and plaintext drives are never sent over unencrypted HTTP.

```bash
# 1. Local loopback with auto-generated 0600 bearer token
hivra-drive serve --host 127.0.0.1 --port 7420

# 2. Bind localhost behind a TLS reverse proxy with an explicit bearer token
export HIVRA_DRIVE_TOKEN="$(openssl rand -hex 32)"
hivra-drive serve --host 127.0.0.1 --port 7420 --auth-token-env HIVRA_DRIVE_TOKEN

# 3. Backed by your own S3 or R2 bucket
hivra-drive serve --host 127.0.0.1 --port 7420 --storage s3://my-bucket/hivra-drive --auth-token-env HIVRA_DRIVE_TOKEN
```

**TLS reverse proxy examples (Caddy or Tailscale Serve):**

```caddyfile
# Caddyfile (automatic HTTPS via Let's Encrypt)
drive.example.com {
  reverse_proxy 127.0.0.1:7420
}
```

```bash
# Tailscale Serve (automatic tailnet HTTPS certificate, zero open public ports)
tailscale serve --bg https / http://127.0.0.1:7420
```

Then connect clients over HTTPS:

```bash
hivra-drive remote set https://drive.example.com --drive my-workspace
```

## Pluggable Storage (Zero Lock-In)

Same local folder, auto-merge engine, and secret guardrails across every backend:

| Mode | Remote URI / Command | Notes |
| --- | --- | --- |
| **Local Only** | `local` (default) | `$0` forever, zero account required |
| **Hivra Cloud** | `hivra-cloud` | Zero-config hosted sync, web explorer, and isolated cloud sandboxes (`https://hivra.cloud`) |
| **S3-Compatible** | `s3://`, `r2://`, `gcs://`, `b2://`, `minio://`, `tigris://`, `spaces://` | Pure Node AWS SigV4 with conditional writes (`If-None-Match` / `If-Match` CAS, no sidecar DB) |
| **Self-Hosted Server** | `https://drive.example.com` (TLS proxy) or `http://127.0.0.1:7420` (loopback) | Connects to `hivra-drive serve` (HTTP-only; put behind Caddy/Tailscale TLS for LAN/Internet) |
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
- **Tokenized BM25 + frontmatter search:** Default `hivra-drive search` ranks multi-word queries across paths, Markdown YAML frontmatter (`title`, `tags`, `summary`), headings, and content, with `--exact` for literal substring matching and `--regex` for ReDoS-bounded regex search.
- **Multi-agent advisory TTL leases:** Agents coordinate edits with `claim`, `release`, and `leases` (stored in `.hivra-drive/leases.jsonl`) so concurrent workers avoid stepping on active handoffs.
- **Immutable history and 30-day soft trash:** Every write commits to a content-addressed DAG. Restore any historical or deleted file in one command.
- **Built-in safety guardrails:** Non-overridable secret-file exclusion (`.env`, private keys, credentials), streaming pre-push secret scanning, DNS-resolved SSRF protection, symlink and hardlink containment, sliding-window mass-delete circuit breaker, and protected instruction-path enforcement for sandbox sync tokens.
- **Optional client-side E2EE (`--e2ee`):** File contents are encrypted locally with HKDF-SHA256 + AES-256-GCM bound to canonical AAD (`driveId`, `blobId`, `revId`, `path`), keeping encryption keys on your devices. **Metadata scope:** relative file paths, revision IDs, timestamps, actor names, and ciphertext sizes remain visible in sync metadata (`state.json` / `head.json` / change logs) so sync and conflict tracking work without exposing file contents.

## CLI Reference

Run `hivra-drive <command> --help` for per-command flags and examples.

```bash
hivra-drive init [name|dir] [--path <dir>] [--remote <uri|hivra-cloud|local>] [--link|--no-link] [--connect] [--e2ee|--no-e2ee] [--credentials-stdin] [--json]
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
hivra-drive search <query> [--drive <slug>] [--exact|--regex] [--glob <pattern>] [--max <n>] [--json]
hivra-drive history <path> [--drive <slug>] [--limit <n>] [--json]
hivra-drive diff <path> <revA> [revB] [--drive <slug>] [--json]
hivra-drive restore <path> [rev] [--drive <slug>] [--from-trash] [--json]
hivra-drive conflicts [--drive <slug>] [--resolve <id> --keep ours|theirs|<path>] [--json]
hivra-drive claim <path> [--drive <slug>] [--actor <agent>] [--ttl <sec>] [--note <text>] [--force] [--json]
hivra-drive release <path|leaseId> [--drive <slug>] [--actor <agent>] [--force] [--json]
hivra-drive leases [path] [--drive <slug>] [--include-expired] [--json]
hivra-drive confirm-deletes <slug> --count <n> [--json]
hivra-drive undo-deletes <slug> [--json]
hivra-drive token create|ls|extend|revoke [--drive <slug>] [--folder <subpath>] [--access read|read_write] [--ttl <300..43200>] [--json]
hivra-drive serve [--host 127.0.0.1] [--port 7420] [--data-dir <dir>] [--storage <s3://...>] [--auth-token-env <VAR> | --auth-token-fd <fd> | --allow-unauthenticated-loopback]
hivra-drive watch [slug] [--drive <slug>] [--no-remote-sync]
hivra-drive daemon install|status|stop [slug] [--drive <slug>] [--no-remote-sync] [--dry-run] [--json]
hivra-drive mcp
hivra-drive doctor [--drive <slug>] [--json]
```

## Deterministic Exit Codes & JSON Output

Every command supports `--json` for structured machine-readable envelopes (`{ "ok": true|false, "command": "...", "data": ... }`). Non-zero exit codes always set `"ok": false`.

| Exit Code | Meaning |
| --- | --- |
| `0` | Success |
| `2` | Validation or usage error (including unknown flags) |
| `3` | Auth, scope, or protected instruction-path denial |
| `4` | Conflict, active lease contention, held bulk deletes, or doctor attention needed |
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
| **1-click managed ([Hivra Cloud](https://hivra.cloud))** | Skipping infra, key wiring, and server maintenance while running the full Hivra stack together | Sign in at [hivra.cloud](https://hivra.cloud) for managed cloud computers, isolated cloud sandboxes, and hosted tools |

## Public Hivra Repositories

| Repo | What it does |
| --- | --- |
| [`hivra-cloud/hivra`](https://github.com/hivra-cloud/hivra) | Self-hostable control plane, local-first CLI, and desktop app |
| [`hivra-cloud/hivra-drive`](https://github.com/hivra-cloud/hivra-drive) **(this repo)** | Standalone agent-native shared drive, auto-merge engine, self-hosted sync server, and stdio MCP |

## License

See [LICENSE](./LICENSE) for full license terms.
