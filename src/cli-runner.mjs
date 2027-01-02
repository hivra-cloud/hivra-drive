/**
 * Shared Drive CLI command runner used by both standalone `hivra-drive`
 * and `hivra drive` inside `@hivra/cli`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import {
  detectCanonicalAgents,
  inspectDriveAgentLinks,
  linkDriveAgents,
  unlinkDriveAgents,
} from "./agent-registry.mjs";
import { getDriveDaemonStatus, installDriveDaemon, stopDriveDaemon } from "./daemon.mjs";
import {
  clearDriveRemoteAuth,
  confirmHeldDeletes,
  deleteDriveFiles,
  doctorDrive,
  getDriveHistory,
  getDriveRemoteInfo,
  getDriveStatus,
  initDrive,
  listDrive,
  manageDriveConflicts,
  manageDriveSandboxToken,
  mountDrive,
  moveDriveFile,
  readDriveFile,
  restoreDriveFile,
  searchDrive,
  setDriveRemote,
  startDriveWatcher,
  syncDrive,
  undoHeldDeletes,
  unmountDrive,
  writeDriveFile,
} from "./drive-engine.mjs";
import { DRIVE_EXIT_CODES, DriveError, scrubDriveErrorText, toDriveError } from "./errors.mjs";
import { claimDrivePath, listDriveLeases, releaseDrivePath } from "./leases.mjs";
import { startDriveMcpStdio } from "./mcp.mjs";
import { writeStateFileAtomic } from "./path-safety.mjs";
import {
  assertNoSecretCliFlags,
  REMOTE_PROVIDER_CATALOG,
} from "./remotes/index.mjs";
import { createDriveSyncServer, DEFAULT_SERVE_HOST, DEFAULT_SERVE_PORT } from "./server.mjs";

export const DRIVE_HELP_TEXT = [
  "hivra-drive - Shared native POSIX drive for humans and AI agents",
  "",
  "Usage:",
  "  hivra-drive init [name|dir] [--path <dir>] [--remote <uri|hivra-cloud|local>] [--link|--no-link] [--connect] [--e2ee|--no-e2ee] [--auth-fd <fd>|--credentials-stdin] [--json]",
  "  hivra-drive connect [slug] [remoteUri] [--drive <slug>] [--list] [--provider <hivra-cloud|s3|own-box|cloud-drive|local>] [--endpoint <url>] [--region <region>] [--path-style] [--allow-insecure-http] [--e2ee|--no-e2ee] [--auth-fd <fd>|--credentials-stdin] [--json]",
  "  hivra-drive mount <slug|id> [localPath] [--json]",
  "  hivra-drive unmount <slug|id> [--json]",
  "  hivra-drive remote set <hivra-cloud|s3://...|r2://...|gcs://...|b2://...|minio://...|tigris://...|spaces://...|https://...|sftp://...|file://...|webdavs://...|rclone://...|local> [--drive <slug>] [--endpoint <url>] [--region <region>] [--path-style] [--allow-insecure-http] [--e2ee|--no-e2ee] [--clear-auth] [--auth-fd <fd>|--credentials-stdin] [--json]",
  "  hivra-drive remote show [--drive <slug>] [--json]",
  "  hivra-drive remote clear-auth [--drive <slug>] [--json]",
  "  hivra-drive link [target|all] [--drive <slug>] [--dry-run] [--unlink] [--no-skill] [--dedicated-mcp] [--json]",
  "  hivra-drive status [slug] [--drive <slug>] [--wait <sec>] [--min-rev <rev>] [--require-synced] [--json]",
  "  hivra-drive sync [slug] [--drive <slug>] [--json]",
  "  hivra-drive list [subpath] [--drive <slug>] [--json]",
  "  hivra-drive read <path> [--drive <slug>] [--start-line <n>] [--line-count <n>] [--json]",
  "  hivra-drive write <path> <content> [--drive <slug>] [--base-rev <rev>] [--actor <agent>] [--json]",
  "  hivra-drive move <fromPath> <toPath> [--drive <slug>] [--json]",
  "  hivra-drive delete <path...> [--drive <slug>] [--confirm-bulk-delete] [--json]",
  "  hivra-drive search <query> [--drive <slug>] [--exact|--regex] [--glob <pattern>] [--max <n>] [--json]",
  "  hivra-drive history <path> [--drive <slug>] [--limit <n>] [--json]",
  "  hivra-drive diff <path> <revA> [revB] [--drive <slug>] [--json]",
  "  hivra-drive restore <path> [rev] [--drive <slug>] [--from-trash] [--json]",
  "  hivra-drive conflicts [--drive <slug>] [--resolve <id> --keep <ours|theirs|path>] [--json]",
  "  hivra-drive claim <path> [--drive <slug>] [--actor <agent>] [--ttl <sec>] [--note <text>] [--force] [--json]",
  "  hivra-drive release <path|leaseId> [--drive <slug>] [--actor <agent>] [--force] [--json]",
  "  hivra-drive leases [path] [--drive <slug>] [--include-expired] [--json]",
  "  hivra-drive confirm-deletes <slug> --count <N> [--json]",
  "  hivra-drive undo-deletes <slug> [--json]",
  "  hivra-drive token create|ls|extend|revoke [--drive <slug>] [--folder <subpath>] [--access read|read_write] [--ttl <300..43200>] [--allow-instruction-writes] [--out <file>|--print] [--json]",
  "  hivra-drive serve [--host 127.0.0.1] [--port 7420] [--data-dir <dir>] [--storage <s3://...|r2://...>] [--storage-endpoint <url>] [--storage-region <region>] [--storage-path-style] [--allow-insecure-http] [--auth-token-env <VAR> | --auth-token-fd <fd> | --allow-unauthenticated-loopback]",
  "  hivra-drive watch [slug] [--drive <slug>] [--no-remote-sync]",
  "  hivra-drive daemon install|status|stop [slug] [--drive <slug>] [--no-remote-sync] [--remove] [--dry-run] [--json]",
  "  hivra-drive mcp",
  "  hivra-drive doctor [--drive <slug>] [--json]",
  "",
  "Remote Priority (Hivra Cloud First, Zero Lock-In):",
  "  1. Hivra Cloud (Recommended) : hivra-drive remote set hivra-cloud",
  "  2. S3-Compatible Bucket      : s3://, r2://, gcs://, b2://, minio://, tigris://, spaces://",
  "  3. Your Own Box / Server/NAS : https:// (hivra-drive serve behind TLS), sftp://, file://",
  "  4. Cloud Drive (70+ apps)    : webdavs://, webdav://, rclone://<remote>:<path>",
  "  5. Local Only                : local ($0 forever, no remote)",
  "",
  "Examples:",
  "  hivra-drive init my-workspace --link",
  "  hivra-drive init ./shared-notes",
  "  hivra-drive search \"authentication token\" --drive my-workspace",
  "  hivra-drive claim docs/spec.md --actor claude-code --ttl 600",
  "  hivra-drive watch my-workspace",
  "  hivra-drive <command> --help",
  "",
  "Exit codes:",
  "  0 success | 2 validation/usage | 3 auth/scope/protected-path | 4 conflict/lease/held-deletes | 5 remote unreachable",
  "",
  "Self-host free with zero account, or skip setup on Hivra Cloud: https://hivra.cloud",
].join("\n");

const SUBCOMMAND_HELP = Object.freeze({
  init: [
    "hivra-drive init - Initialize a local POSIX Hivra Drive",
    "",
    "Usage:",
    "  hivra-drive init [name|dir] [--path <dir>] [--remote <uri|hivra-cloud|local>] [--link|--no-link] [--connect] [--e2ee|--no-e2ee] [--auth-fd <fd>|--credentials-stdin] [--json]",
    "",
    "Notes:",
    "  Passing a directory path (for example ./workspace or /tmp/shared) auto-detects --path and derives the drive slug from the folder name.",
    "",
    "Examples:",
    "  hivra-drive init my-workspace --link",
    "  hivra-drive init ./agent-workspace --no-link",
    "  hivra-drive init team-docs --remote s3://my-bucket/team-docs --e2ee",
  ].join("\n"),
  link: [
    "hivra-drive link - Auto-link detected coding agents and install cross-folder skill",
    "",
    "Usage:",
    "  hivra-drive link [target|all] [--drive <slug>] [--dry-run] [--unlink] [--no-skill] [--dedicated-mcp] [--json]",
    "",
    "Examples:",
    "  hivra-drive link",
    "  hivra-drive link claude-code --dry-run",
    "  hivra-drive link --unlink",
  ].join("\n"),
  connect: [
    "hivra-drive connect - Connect a drive to Hivra Cloud or a BYO storage remote",
    "",
    "Usage:",
    "  hivra-drive connect [slug] [remoteUri] [--drive <slug>] [--list] [--provider <hivra-cloud|s3|own-box|cloud-drive|local>] [--endpoint <url>] [--region <region>] [--path-style] [--allow-insecure-http] [--e2ee|--no-e2ee] [--auth-fd <fd>|--credentials-stdin] [--json]",
    "",
    "Examples:",
    "  hivra-drive connect my-workspace --list",
    "  hivra-drive connect my-workspace s3://my-bucket/drive --e2ee",
  ].join("\n"),
  remote: [
    "hivra-drive remote - Inspect, update, or clear remote sync configuration",
    "",
    "Usage:",
    "  hivra-drive remote show [--drive <slug>] [--json]",
    "  hivra-drive remote set <uri|hivra-cloud|local> [--drive <slug>] [--endpoint <url>] [--region <region>] [--path-style] [--allow-insecure-http] [--e2ee|--no-e2ee] [--clear-auth] [--auth-fd <fd>|--credentials-stdin] [--json]",
    "  hivra-drive remote clear-auth [--drive <slug>] [--json]",
    "",
    "Examples:",
    "  hivra-drive remote show --drive my-workspace",
    "  hivra-drive remote set https://drive.example.com --drive my-workspace",
  ].join("\n"),
  mount: [
    "hivra-drive mount - Mount a configured drive at a local POSIX folder",
    "",
    "Usage:",
    "  hivra-drive mount <slug|id> [localPath] [--json]",
    "",
    "Examples:",
    "  hivra-drive mount my-workspace ~/HivraDrive/my-workspace",
  ].join("\n"),
  unmount: [
    "hivra-drive unmount - Mark a drive unmounted without deleting local files",
    "",
    "Usage:",
    "  hivra-drive unmount <slug|id> [--json]",
    "",
    "Examples:",
    "  hivra-drive unmount my-workspace",
  ].join("\n"),
  status: [
    "hivra-drive status - Show drive sync state, head revision, conflicts, and held deletes",
    "",
    "Usage:",
    "  hivra-drive status [slug] [--drive <slug>] [--wait <sec>] [--min-rev <rev>] [--require-synced] [--json]",
    "",
    "Examples:",
    "  hivra-drive status my-workspace --json",
    "  hivra-drive status my-workspace --require-synced",
  ].join("\n"),
  sync: [
    "hivra-drive sync - Reconcile local disk changes and push/pull with the configured remote",
    "",
    "Usage:",
    "  hivra-drive sync [slug] [--drive <slug>] [--json]",
    "",
    "Examples:",
    "  hivra-drive sync my-workspace",
    "  hivra-drive sync my-workspace --json",
  ].join("\n"),
  list: [
    "hivra-drive list - List tracked files inside a drive",
    "",
    "Usage:",
    "  hivra-drive list [subpath] [--drive <slug>] [--json]",
    "",
    "Examples:",
    "  hivra-drive list --drive my-workspace",
    "  hivra-drive list docs --drive my-workspace --json",
  ].join("\n"),
  read: [
    "hivra-drive read - Read a file or line slice from a drive",
    "",
    "Usage:",
    "  hivra-drive read <path> [--drive <slug>] [--start-line <n>] [--line-count <n>] [--json]",
    "",
    "Examples:",
    "  hivra-drive read docs/spec.md --drive my-workspace",
    "  hivra-drive read docs/spec.md --start-line 1 --line-count 40",
  ].join("\n"),
  write: [
    "hivra-drive write - Atomically write a file with 5-class auto-merge",
    "",
    "Usage:",
    "  hivra-drive write <path> <content> [--drive <slug>] [--patch-mode replace|append_row|csv_upsert] [--base-rev <rev>] [--actor <agent>] [--json]",
    "",
    "Examples:",
    "  hivra-drive write docs/notes.md \"# Notes\\nReady.\" --actor claude-code",
    "  hivra-drive write docs/log.jsonl '{\"event\":\"done\"}\\n' --patch-mode append_row",
  ].join("\n"),
  move: [
    "hivra-drive move - Move or rename a file while preserving its revision history",
    "",
    "Usage:",
    "  hivra-drive move <fromPath> <toPath> [--drive <slug>] [--json]",
    "",
    "Examples:",
    "  hivra-drive move docs/draft.md docs/final.md --drive my-workspace",
  ].join("\n"),
  delete: [
    "hivra-drive delete - Move files to 30-day soft trash (mass-delete breaker protected)",
    "",
    "Usage:",
    "  hivra-drive delete <path...> [--drive <slug>] [--confirm-bulk-delete] [--json]",
    "",
    "Examples:",
    "  hivra-drive delete docs/old.md --drive my-workspace",
  ].join("\n"),
  search: [
    "hivra-drive search - Search a drive with tokenized BM25 + frontmatter (default), --exact, or --regex",
    "",
    "Usage:",
    "  hivra-drive search <query> [--drive <slug>] [--exact|--regex] [--mode keyword|exact|regex|glob] [--glob <pattern>] [--max <n>] [--json]",
    "",
    "Examples:",
    "  hivra-drive search \"authentication token\" --drive my-workspace",
    "  hivra-drive search \"TODO:\" --exact --glob \"docs/**\"",
    "  hivra-drive search \"^##\\s+Plan\" --regex --json",
  ].join("\n"),
  history: [
    "hivra-drive history - View immutable per-file revision history and actor attribution",
    "",
    "Usage:",
    "  hivra-drive history <path> [--drive <slug>] [--limit <n>] [--json]",
    "",
    "Examples:",
    "  hivra-drive history docs/spec.md --limit 10 --json",
  ].join("\n"),
  diff: [
    "hivra-drive diff - Show a unified diff between two file revisions",
    "",
    "Usage:",
    "  hivra-drive diff <path> <revA> [revB] [--drive <slug>] [--json]",
    "",
    "Examples:",
    "  hivra-drive diff docs/spec.md rev_abc rev_def",
  ].join("\n"),
  restore: [
    "hivra-drive restore - Restore a file from history or 30-day soft trash",
    "",
    "Usage:",
    "  hivra-drive restore <path> [rev] [--drive <slug>] [--from-trash] [--json]",
    "",
    "Examples:",
    "  hivra-drive restore docs/spec.md rev_abc",
    "  hivra-drive restore docs/deleted.md --from-trash",
  ].join("\n"),
  conflicts: [
    "hivra-drive conflicts - List or resolve logged overlapping edit conflicts",
    "",
    "Usage:",
    "  hivra-drive conflicts [--drive <slug>] [--resolve <id> --keep <ours|theirs|path>] [--json]",
    "",
    "Examples:",
    "  hivra-drive conflicts --drive my-workspace --json",
    "  hivra-drive conflicts --resolve cnf_123 --keep ours",
  ].join("\n"),
  claim: [
    "hivra-drive claim - Acquire or renew a TTL advisory lease in .hivra-drive/leases.jsonl",
    "",
    "Usage:",
    "  hivra-drive claim <path> [--drive <slug>] [--actor <agent>] [--ttl <sec>] [--note <text>] [--force] [--json]",
    "",
    "Examples:",
    "  hivra-drive claim docs/spec.md --actor claude-code --ttl 600 --note \"Drafting API section\"",
    "  hivra-drive claim projects/app --actor codex --force",
  ].join("\n"),
  release: [
    "hivra-drive release - Release an active advisory lease by path or lease ID",
    "",
    "Usage:",
    "  hivra-drive release <path|leaseId> [--drive <slug>] [--actor <agent>] [--force] [--json]",
    "",
    "Examples:",
    "  hivra-drive release docs/spec.md --actor claude-code",
    "  hivra-drive release lse_abc123",
  ].join("\n"),
  leases: [
    "hivra-drive leases - List active advisory TTL leases",
    "",
    "Usage:",
    "  hivra-drive leases [path] [--drive <slug>] [--include-expired] [--json]",
    "",
    "Examples:",
    "  hivra-drive leases --drive my-workspace --json",
    "  hivra-drive leases docs --include-expired",
  ].join("\n"),
  "confirm-deletes": [
    "hivra-drive confirm-deletes - Confirm a held mass-delete batch",
    "",
    "Usage:",
    "  hivra-drive confirm-deletes <slug> --count <N> [--json]",
    "",
    "Examples:",
    "  hivra-drive confirm-deletes my-workspace --count 25",
  ].join("\n"),
  "undo-deletes": [
    "hivra-drive undo-deletes - Restore all files held by the mass-delete circuit breaker",
    "",
    "Usage:",
    "  hivra-drive undo-deletes <slug> [--json]",
    "",
    "Examples:",
    "  hivra-drive undo-deletes my-workspace",
  ].join("\n"),
  token: [
    "hivra-drive token - Create, list, extend, or revoke scoped Drive Sync Tokens",
    "",
    "Usage:",
    "  hivra-drive token create|ls|extend|revoke [--drive <slug>] [--folder <subpath>] [--access read|read_write] [--ttl <300..43200>] [--allow-instruction-writes] [--out <file>|--print] [--json]",
    "",
    "Examples:",
    "  hivra-drive token create --drive my-workspace --folder projects/app --ttl 3600 --out /tmp/tok",
    "  hivra-drive token ls --drive my-workspace --json",
  ].join("\n"),
  serve: [
    "hivra-drive serve - Run the HTTP-only self-hosted sync server (terminate TLS for LAN/Internet)",
    "",
    "Usage:",
    "  hivra-drive serve [--host 127.0.0.1] [--port 7420] [--data-dir <dir>] [--storage <s3://...|r2://...>] [--storage-endpoint <url>] [--storage-region <region>] [--storage-path-style] [--allow-insecure-http] [--auth-token-env <VAR> | --auth-token-fd <fd> | --allow-unauthenticated-loopback]",
    "",
    "Examples:",
    "  hivra-drive serve --host 127.0.0.1 --port 7420",
    "  HIVRA_DRIVE_TOKEN=$(openssl rand -hex 32) hivra-drive serve --host 127.0.0.1 --port 7420 --auth-token-env HIVRA_DRIVE_TOKEN",
  ].join("\n"),
  watch: [
    "hivra-drive watch - Watch local POSIX edits and run debounced remote sync with backoff",
    "",
    "Usage:",
    "  hivra-drive watch [slug] [--drive <slug>] [--no-remote-sync]",
    "",
    "Examples:",
    "  hivra-drive watch my-workspace",
    "  hivra-drive watch my-workspace --no-remote-sync",
  ].join("\n"),
  daemon: [
    "hivra-drive daemon - Install, inspect, or stop the background watch user service (launchd / systemd --user)",
    "",
    "Usage:",
    "  hivra-drive daemon install|status|stop [slug] [--drive <slug>] [--no-remote-sync] [--remove] [--dry-run] [--json]",
    "",
    "Examples:",
    "  hivra-drive daemon install my-workspace",
    "  hivra-drive daemon status my-workspace --json",
    "  hivra-drive daemon stop my-workspace --remove",
  ].join("\n"),
  mcp: [
    "hivra-drive mcp - Start the standalone stdio JSON-RPC MCP server (14 tools)",
    "",
    "Usage:",
    "  hivra-drive mcp",
    "",
    "Examples:",
    "  hivra-drive mcp",
  ].join("\n"),
  doctor: [
    "hivra-drive doctor - Check drive permissions, secret guard, remotes, and linked coding agents",
    "",
    "Usage:",
    "  hivra-drive doctor [--drive <slug>] [--json]",
    "",
    "Examples:",
    "  hivra-drive doctor --json",
  ].join("\n"),
});

const SUBCOMMAND_ALIASES = Object.freeze({
  ls: "list",
  mv: "move",
  rm: "delete",
});

const GLOBAL_FLAGS = new Set(["json", "help", "version"]);

const SUBCOMMAND_FLAGS = Object.freeze({
  init: new Set([
    "path",
    "remote",
    "link",
    "no-link",
    "connect",
    "e2ee",
    "no-e2ee",
    "allow-insecure-http",
    "endpoint",
    "region",
    "path-style",
    "auth-fd",
    "credentials-stdin",
    "dry-run",
    "no-skill",
    "dedicated-mcp",
  ]),
  link: new Set(["drive", "dry-run", "unlink", "no-skill", "dedicated-mcp"]),
  connect: new Set([
    "drive",
    "remote",
    "list",
    "provider",
    "endpoint",
    "region",
    "path-style",
    "allow-insecure-http",
    "e2ee",
    "no-e2ee",
    "clear-auth",
    "auth-fd",
    "credentials-stdin",
  ]),
  mount: new Set(["drive", "path"]),
  unmount: new Set(["drive"]),
  remote: new Set([
    "drive",
    "endpoint",
    "region",
    "path-style",
    "allow-insecure-http",
    "e2ee",
    "no-e2ee",
    "clear-auth",
    "auth-fd",
    "credentials-stdin",
  ]),
  status: new Set(["drive", "wait", "min-rev", "require-synced"]),
  sync: new Set(["drive"]),
  list: new Set(["drive"]),
  read: new Set(["drive", "start-line", "line-count"]),
  write: new Set(["drive", "content", "patch-mode", "base-rev", "actor"]),
  move: new Set(["drive"]),
  delete: new Set(["drive", "confirm-bulk-delete"]),
  search: new Set(["drive", "exact", "regex", "mode", "glob", "max"]),
  history: new Set(["drive", "limit"]),
  diff: new Set(["drive"]),
  restore: new Set(["drive", "from-trash"]),
  conflicts: new Set(["drive", "resolve", "keep"]),
  claim: new Set(["drive", "actor", "ttl", "note", "force"]),
  release: new Set(["drive", "actor", "force"]),
  leases: new Set(["drive", "include-expired"]),
  "confirm-deletes": new Set(["drive", "count"]),
  "undo-deletes": new Set(["drive"]),
  token: new Set(["drive", "id", "folder", "access", "ttl", "allow-instruction-writes", "name", "out", "print"]),
  serve: new Set([
    "host",
    "port",
    "data-dir",
    "storage",
    "storage-endpoint",
    "storage-region",
    "storage-path-style",
    "allow-insecure-http",
    "auth-token-env",
    "auth-token-fd",
    "allow-unauthenticated-loopback",
  ]),
  watch: new Set(["drive", "no-remote-sync"]),
  daemon: new Set(["drive", "no-remote-sync", "remove", "dry-run"]),
  mcp: new Set([]),
  doctor: new Set(["drive"]),
  help: new Set([]),
  version: new Set([]),
});

const BOOL_FLAGS = new Set([
  "json",
  "help",
  "version",
  "exact",
  "regex",
  "e2ee",
  "no-e2ee",
  "from-trash",
  "require-synced",
  "allow-instruction-writes",
  "print",
  "dry-run",
  "confirm-bulk-delete",
  "connect",
  "allow-insecure-http",
  "allow-unauthenticated-loopback",
  "path-style",
  "storage-path-style",
  "credentials-stdin",
  "clear-auth",
  "list",
  "link",
  "no-link",
  "unlink",
  "no-skill",
  "dedicated-mcp",
  "no-remote-sync",
  "force",
  "include-expired",
  "remove",
]);

function formatConnectPickerLines(slug, currentRemote = "local") {
  const lines = [
    `Connect "${slug}" to a sync remote (same local folder, auto-merge, and secret guard everywhere; current: ${currentRemote}):`,
    "",
  ];
  for (const p of REMOTE_PROVIDER_CATALOG) {
    lines.push(`  ${p.priority}. ${p.label}`);
    lines.push(`     ${p.summary}`);
    for (const ex of p.examples) {
      lines.push(`     -> ${ex}`);
    }
    lines.push("");
  }
  lines.push("Security note: Store credentials in env vars, --auth-fd <fd>, or --credentials-stdin (0600 ~/.config/hivra/drives/<driveId>/remote-auth.json), never in CLI flags or .hivra-drive/manifest.json.");
  return lines;
}

function readCredentialsFromFd(fdRaw) {
  const fdNum = Number(fdRaw);
  if (!Number.isInteger(fdNum) || fdNum < 0) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Invalid --auth-fd descriptor.",
    });
  }
  const rawBuf = fs.readFileSync(fdNum);
  if (rawBuf.length > 64 * 1024) {
    throw new DriveError({
      code: "payload_too_large",
      status: 413,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Credentials payload from --auth-fd exceeds 64 KiB limit.",
    });
  }
  const raw = rawBuf.toString("utf8").trim();
  if (!raw) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "--auth-fd expects a JSON object payload.",
    });
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new DriveError({
      code: "invalid_json",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Failed to parse JSON from --auth-fd.",
    });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "--auth-fd payload must be a JSON object.",
    });
  }
  return parsed;
}

async function readCredentialsFromStdin(stdin) {
  if (!stdin) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "No stdin stream available for --credentials-stdin.",
    });
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of stdin) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
    total += buf.length;
    if (total > 64 * 1024) {
      throw new DriveError({
        code: "payload_too_large",
        status: 413,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: "Credentials JSON from stdin exceeds 64 KiB limit.",
      });
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks, total).toString("utf8").trim();
  if (!raw) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "--credentials-stdin expects a JSON object on stdin.",
    });
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new DriveError({
      code: "invalid_json",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "Failed to parse JSON from --credentials-stdin.",
    });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DriveError({
      code: "validation_error",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: "--credentials-stdin payload must be a JSON object.",
    });
  }
  return parsed;
}

function createDefaultPromptFn(stdin, stdout) {
  return (question) =>
    new Promise((resolve) => {
      const rl = readline.createInterface({ input: stdin, output: stdout });
      rl.question(question, (answer) => {
        rl.close();
        resolve(String(answer || "").trim());
      });
    });
}

function readDrivePackageVersion() {
  try {
    const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    if (typeof pkg?.version === "string" && pkg.version.trim()) return pkg.version.trim();
  } catch {}
  return "0.1.0";
}

function formatDriveHelpText(commandPrefix, subcommand = null) {
  const cliLabel = commandPrefix === "hivra drive" ? "hivra drive" : "hivra-drive";
  const canonicalSub = subcommand ? SUBCOMMAND_ALIASES[subcommand] || subcommand : null;
  const raw = canonicalSub && SUBCOMMAND_HELP[canonicalSub] ? SUBCOMMAND_HELP[canonicalSub] : DRIVE_HELP_TEXT;
  if (cliLabel === "hivra-drive") return raw;
  return raw.replaceAll("hivra-drive", cliLabel);
}

function isLikelyDirectoryPathArg(raw) {
  const s = String(raw || "").trim();
  if (!s) return false;
  if (s === "." || s === ".." || s === "~") return true;
  if (s.startsWith("/") || s.startsWith("./") || s.startsWith("../") || s.startsWith("~/") || s.startsWith("~\\")) {
    return true;
  }
  if (/^[a-zA-Z]:[\\/]/.test(s)) return true;
  return s.includes("/") || s.includes("\\");
}

function assertKnownFlagsForSubcommand(sub, flags, cliLabel, rawFlagNames = {}) {
  const canonicalSub = SUBCOMMAND_ALIASES[sub] || sub;
  const allowed = SUBCOMMAND_FLAGS[canonicalSub];
  if (!allowed) return;
  for (const key of Object.keys(flags)) {
    if (GLOBAL_FLAGS.has(key) || allowed.has(key)) continue;
    const displayFlag = rawFlagNames[key] || (key.length === 1 ? `-${key}` : `--${key}`);
    const helpCmd = canonicalSub === "help" ? `${cliLabel} --help` : `${cliLabel} ${canonicalSub} --help`;
    throw new DriveError({
      code: "unknown_flag",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `Unknown flag "${displayFlag}"${canonicalSub !== "help" ? ` for "${canonicalSub}"` : ""}. Run \`${helpCmd}\` for usage.`,
      details: { flag: displayFlag, subcommand: canonicalSub },
    });
  }
}

const KNOWN_VALUE_FLAGS = new Set([
  "path",
  "remote",
  "drive",
  "provider",
  "endpoint",
  "region",
  "auth-fd",
  "wait",
  "min-rev",
  "start-line",
  "line-count",
  "content",
  "patch-mode",
  "base-rev",
  "actor",
  "mode",
  "glob",
  "max",
  "limit",
  "resolve",
  "keep",
  "ttl",
  "note",
  "count",
  "id",
  "folder",
  "access",
  "name",
  "out",
  "host",
  "port",
  "data-dir",
  "storage",
  "storage-endpoint",
  "storage-region",
  "auth-token-env",
  "auth-token-fd",
]);

function parseStrictBoolValue(rawVal, flagName) {
  const norm = String(rawVal || "").trim().toLowerCase();
  if (norm === "true" || norm === "1") return true;
  if (norm === "false" || norm === "0") return false;
  throw new DriveError({
    code: "validation_error",
    status: 400,
    exitCode: DRIVE_EXIT_CODES.VALIDATION,
    message: `Boolean flag "--${flagName}" expects true or false, got "${rawVal}".`,
  });
}

export function parseDriveArgs(argv) {
  const positionals = [];
  const flags = {};
  const rawFlagNames = {};
  const parseErrors = [];
  let afterDoubleDash = false;
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (afterDoubleDash) {
      positionals.push(tok);
      continue;
    }
    if (tok === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (tok === "-h") {
      flags.help = true;
      rawFlagNames.help = "-h";
      continue;
    }
    if (tok === "-v") {
      flags.version = true;
      rawFlagNames.version = "-v";
      continue;
    }
    if (tok.startsWith("--")) {
      const body = tok.slice(2);
      const eqIdx = body.indexOf("=");
      if (eqIdx !== -1) {
        const key = body.slice(0, eqIdx);
        const val = body.slice(eqIdx + 1);
        rawFlagNames[key] = `--${key}`;
        if (BOOL_FLAGS.has(key)) {
          try {
            flags[key] = parseStrictBoolValue(val, key);
          } catch (err) {
            parseErrors.push(err);
          }
        } else {
          flags[key] = val;
        }
      } else if (BOOL_FLAGS.has(body)) {
        flags[body] = true;
        rawFlagNames[body] = `--${body}`;
      } else if (KNOWN_VALUE_FLAGS.has(body)) {
        rawFlagNames[body] = `--${body}`;
        const nextTok = i + 1 < argv.length ? argv[i + 1] : undefined;
        if (nextTok === undefined || nextTok.startsWith("--") || /^-[a-zA-Z]/.test(nextTok)) {
          parseErrors.push(
            new DriveError({
              code: "validation_error",
              status: 400,
              exitCode: DRIVE_EXIT_CODES.VALIDATION,
              message: `Flag "--${body}" requires a value.`,
            }),
          );
        } else {
          flags[body] = nextTok;
          i += 1;
        }
      } else {
        rawFlagNames[body] = `--${body}`;
        if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
          flags[body] = argv[i + 1];
          i += 1;
        } else {
          flags[body] = true;
        }
      }
    } else if (/^-[a-zA-Z][a-zA-Z0-9_-]*(?:=.*)?$/.test(tok)) {
      const eqIdx = tok.indexOf("=");
      const rawName = eqIdx === -1 ? tok : tok.slice(0, eqIdx);
      const key = rawName.slice(1);
      flags[key] = eqIdx === -1 ? true : tok.slice(eqIdx + 1);
      rawFlagNames[key] = rawName;
    } else {
      positionals.push(tok);
    }
  }
  return { positionals, flags, rawFlagNames, parseErrors };
}

function deriveSlugFromDirectoryPath(absMountPath) {
  const base = path.basename(absMountPath);
  const cleaned = String(base || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return cleaned && /^[a-z0-9]/.test(cleaned) ? cleaned : "my-workspace";
}

function writeEnvelope(stdout, command, data, { json, ok = true, humanLines = [], scrubFn = scrubDriveErrorText }) {
  if (json) {
    stdout.write(`${scrubFn(JSON.stringify({ ok: Boolean(ok), command, data }))}\n`);
  } else if (humanLines.length > 0) {
    stdout.write(`${humanLines.join("\n")}\n`);
  } else {
    stdout.write(`${JSON.stringify(data, null, 2)}\n`);
  }
}

export async function runStandaloneDriveCli(
  argv,
  {
    stdin = process.stdin,
    stdout = process.stdout,
    stderr = process.stderr,
    configRoot,
    homeDir,
    platform = process.platform,
    env = process.env,
    cwd = process.cwd(),
    fetchImpl = globalThis.fetch,
    execFileImpl = undefined,
    promptFn = null,
    commandPrefix = "hivra-drive",
    standaloneBinPath = null,
    linkHandler = null,
    scrubFn = scrubDriveErrorText,
  } = {},
) {
  const { positionals, flags, rawFlagNames, parseErrors } = parseDriveArgs(argv);
  const hasExplicitSub = positionals.length > 0;
  const sub = positionals[0] || "help";
  const json = Boolean(flags.json);
  const cliLabel = commandPrefix === "hivra drive" ? "hivra drive" : "hivra-drive";
  const ctx = { configRoot, homeDir, env, cwd };

  try {
    assertNoSecretCliFlags(flags);
    if (parseErrors.length > 0) {
      throw parseErrors[0];
    }

    if (flags.version || sub === "version" || sub === "--version") {
      assertKnownFlagsForSubcommand("version", flags, cliLabel, rawFlagNames);
      const version = readDrivePackageVersion();
      writeEnvelope(stdout, `${commandPrefix}.version`, { name: cliLabel, version }, {
        json,
        scrubFn,
        humanLines: [`${cliLabel} v${version}`],
      });
      return DRIVE_EXIT_CODES.OK;
    }

    if (flags.help || sub === "help" || sub === "--help") {
      const helpTarget =
        sub === "help" || sub === "--help"
          ? positionals[1] || null
          : hasExplicitSub
            ? sub
            : null;
      if (helpTarget) {
        const canonicalTarget = SUBCOMMAND_ALIASES[helpTarget] || helpTarget;
        if (!SUBCOMMAND_HELP[canonicalTarget]) {
          throw toDriveError({
            code: "unknown_subcommand",
            status: 400,
            message: `Unknown drive command "${helpTarget}". Run \`${cliLabel} --help\` for usage.`,
          });
        }
        assertKnownFlagsForSubcommand(
          sub === "help" || sub === "--help" ? "help" : canonicalTarget,
          flags,
          cliLabel,
          rawFlagNames,
        );
        stdout.write(`${formatDriveHelpText(commandPrefix, canonicalTarget)}\n`);
        return DRIVE_EXIT_CODES.OK;
      }
      assertKnownFlagsForSubcommand("help", flags, cliLabel, rawFlagNames);
      stdout.write(`${formatDriveHelpText(commandPrefix)}\n`);
      return DRIVE_EXIT_CODES.OK;
    }

    assertKnownFlagsForSubcommand(sub, flags, cliLabel, rawFlagNames);

    switch (sub) {
      case "init": {
        if (flags.e2ee && flags["no-e2ee"]) {
          throw new DriveError({
            code: "conflicting_flags",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: "Cannot specify both --e2ee and --no-e2ee.",
          });
        }
        if (flags.link && flags["no-link"]) {
          throw new DriveError({
            code: "conflicting_flags",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: "Cannot specify both --link and --no-link.",
          });
        }
        const rawPos1 = String(positionals[1] || "").trim();
        let name = rawPos1 || "my-workspace";
        let mountPath = typeof flags.path === "string" ? flags.path : null;
        if (!mountPath && isLikelyDirectoryPathArg(rawPos1)) {
          const resolvedHome = path.resolve(homeDir || os.homedir());
          const expanded =
            rawPos1 === "~"
              ? resolvedHome
              : rawPos1.startsWith("~/") || rawPos1.startsWith("~\\")
                ? path.join(resolvedHome, rawPos1.slice(2))
                : rawPos1;
          const resolvedMount = path.resolve(cwd, expanded);
          if (resolvedMount === resolvedHome) {
            throw new DriveError({
              code: "validation_error",
              status: 400,
              exitCode: DRIVE_EXIT_CODES.VALIDATION,
              message: `Refusing to scaffold Hivra Drive directly inside home directory "${resolvedHome}". Pass a subfolder path such as ~/HivraDrive/my-workspace.`,
            });
          }
          mountPath = resolvedMount;
          name = deriveSlugFromDirectoryPath(mountPath);
        }
        const credentials =
          flags["auth-fd"] !== undefined
            ? readCredentialsFromFd(flags["auth-fd"])
            : flags["credentials-stdin"]
              ? await readCredentialsFromStdin(stdin)
              : null;
        const data = initDrive({
          name,
          mountPath,
          remote: typeof flags.remote === "string" ? flags.remote : "local",
          encryption: flags.e2ee ? "e2ee" : "standard",
          noE2ee: Boolean(flags["no-e2ee"]),
          allowInsecureHttp: Boolean(flags["allow-insecure-http"]),
          endpoint: typeof flags.endpoint === "string" ? flags.endpoint : null,
          region: typeof flags.region === "string" ? flags.region : null,
          pathStyle: flags["path-style"] ? true : null,
          credentials,
          ...ctx,
        });
        let finalData = data;
        // In interactive TTY mode (or when promptFn is supplied), `init --connect` without
        // `--remote` runs the interactive provider picker and connects the new drive immediately.
        const shouldInteractiveConnect =
          Boolean(flags.connect) &&
          !flags.remote &&
          !json &&
          (typeof promptFn === "function" || Boolean(stdin?.isTTY));
        if (shouldInteractiveConnect) {
          const ask = typeof promptFn === "function" ? promptFn : createDefaultPromptFn(stdin, stdout);
          stdout.write(
            `Created Hivra Drive "${data.slug}" at ${data.mountPath}\n\n${formatConnectPickerLines(data.slug, data.remote).join("\n")}\n\n`,
          );
          const choice = (await ask("Choose provider [1-5] (default 1 - Hivra Cloud): ")) || "1";
          let chosenUri = null;
          let chosenE2ee = Boolean(flags.e2ee);
          if (choice === "1" || choice.toLowerCase() === "hivra-cloud") {
            chosenUri = "hivra-cloud";
          } else if (choice === "5" || choice.toLowerCase() === "local") {
            chosenUri = "local";
          } else if (choice === "2" || choice === "3" || choice === "4") {
            const promptLabel =
              choice === "2"
                ? "Enter S3-compatible URI (s3://, r2://, gcs://, b2://, minio://, tigris://, spaces://): "
                : choice === "3"
                  ? "Enter server/box/NAS URI (https://, sftp://, file://): "
                  : "Enter Cloud Drive URI (webdavs://, webdav://, rclone://<remote>:<path>): ";
            chosenUri = await ask(promptLabel);
            if (!chosenUri) {
              throw new DriveError({
                code: "validation_error",
                status: 400,
                exitCode: DRIVE_EXIT_CODES.VALIDATION,
                message: "No remote URI provided.",
              });
            }
            if ((choice === "2" || choice === "4") && !chosenE2ee && !flags["no-e2ee"] && data.encryption !== "e2ee") {
              const e2eeAns = (await ask("Enable client-side E2EE before uploading to third-party cloud? [Y/n]: ")) || "y";
              chosenE2ee = !/^n(?:o)?$/i.test(e2eeAns);
            }
          } else {
            throw new DriveError({
              code: "validation_error",
              status: 400,
              exitCode: DRIVE_EXIT_CODES.VALIDATION,
              message: `Invalid provider selection "${choice}". Choose 1-5.`,
            });
          }
          const connected = setDriveRemote({
            drive: data.slug,
            remoteUrl: chosenUri,
            allowInsecureHttp: Boolean(flags["allow-insecure-http"]),
            endpoint: typeof flags.endpoint === "string" ? flags.endpoint : null,
            region: typeof flags.region === "string" ? flags.region : null,
            pathStyle: flags["path-style"] ? true : null,
            e2ee: chosenE2ee,
            noE2ee: Boolean(flags["no-e2ee"]),
            ...ctx,
          });
          finalData = {
            ...data,
            remote: connected.remote,
            remoteKind: connected.kind,
            remoteProvider: connected.provider,
            encryption: connected.encryption,
            remoteInfo: connected.remoteInfo,
            ...(connected.e2eeRecommendation ? { e2eeRecommendation: connected.e2eeRecommendation } : {}),
          };
        }
        const detectedAgents = detectCanonicalAgents({
          homeDir,
          platform,
          env,
          mode: "hivra-drive",
        }).filter((a) => a.detected);
        const defaultLinkCmd = `${cliLabel} link`;
        const invokeLink = (opts) =>
          typeof linkHandler === "function"
            ? linkHandler(opts)
            : linkDriveAgents({
                target: opts.target || "all",
                dryRun: Boolean(opts.dryRun),
                noSkill: Boolean(opts.noSkill),
                mode: "standalone",
                homeDir,
                platform,
                env,
                standaloneBinPath,
              });

        let linkResult = null;
        if (flags.link) {
          linkResult = invokeLink({
            target: "all",
            drive: finalData.slug,
            dryRun: Boolean(flags["dry-run"]),
            noSkill: Boolean(flags["no-skill"]),
            dedicatedMcp: Boolean(flags["dedicated-mcp"]),
          });
          finalData = { ...finalData, linkResult };
        } else if (
          !flags["no-link"] &&
          !json &&
          detectedAgents.length > 0 &&
          (typeof promptFn === "function" || Boolean(stdin?.isTTY))
        ) {
          const ask = typeof promptFn === "function" ? promptFn : createDefaultPromptFn(stdin, stdout);
          stdout.write(
            `\nDetected ${detectedAgents.length} coding agent(s): ${detectedAgents.map((a) => a.name).join(", ")}\n`,
          );
          const linkAns =
            (await ask("Link them to Hivra Drive now? (automatic .bak backups) [Y/n]: ")) || "y";
          if (!/^n(?:o)?$/i.test(linkAns)) {
            linkResult = invokeLink({
              target: "all",
              drive: finalData.slug,
              dryRun: false,
              noSkill: Boolean(flags["no-skill"]),
              dedicatedMcp: Boolean(flags["dedicated-mcp"]),
            });
            finalData = { ...finalData, linkResult };
          }
        } else if (!flags.link) {
          finalData = {
            ...finalData,
            detectedAgents: detectedAgents.map((a) => ({ id: a.id, name: a.name })),
            nextCommand: defaultLinkCmd,
          };
        }

        const hivraCloudHintLines =
          finalData.remote === "hivra-cloud"
            ? finalData.remoteInfo?.authConfigured
              ? [`  Cloud:   Run \`${cliLabel} sync ${finalData.slug}\` or attach to isolated cloud sandboxes with \`hivra sandbox new --drive ${finalData.slug}\`.`]
              : [`  Cloud:   Run \`hivra login\` before syncing (and optionally attach to isolated cloud sandboxes with \`hivra sandbox new --drive ${finalData.slug}\`).`]
            : [];
        const linkSummaryLines = linkResult
          ? [
              "",
              "Linked coding agents:",
              ...(linkResult.results.length === 0
                ? [`  - Universal skill installed: ${linkResult.universalSkillPath}`]
                : linkResult.results.map(
                    (r) =>
                      `  - ${r.name || r.target}: ${r.status}${r.skillPath ? ` (skill: ${r.skillPath})` : ""}${r.backupPath ? ` (backup: ${r.backupPath})` : ""}`,
                  )),
              ...(linkResult.tempCloneNotice ? [`  Note: ${linkResult.tempCloneNotice}`] : []),
              "Done - open Claude Code, Codex, or OpenCode in any folder and ask it to check your Hivra Drive.",
            ]
          : [
              "",
              "Next steps:",
              `  1. Auto-link all detected coding agents:  ${defaultLinkCmd}`,
              `  2. Check live sync & actor history anytime:  ${cliLabel} status ${finalData.slug}`,
              `  3. Connect Hivra Cloud (Recommended) or any BYO remote (S3/R2/SFTP/NAS/WebDAV/rclone):  ${cliLabel} connect ${finalData.slug}`,
            ];
        const humanLines = [
          `Created Hivra Drive "${finalData.slug}" (local-first, zero kernel extensions)`,
          `  Folder:  ${finalData.mountPath}`,
          `  Remote:  ${finalData.remote} (${finalData.encryption})`,
          `  Layout:  AGENTS.md, CLAUDE.md, instructions/, skills/, memory/, docs/, projects/`,
          `  Safety:  .env, private keys, and .git/config stay local-only`,
          ...hivraCloudHintLines,
          ...(finalData.e2eeRecommendation ? ["", `  Notice:  ${finalData.e2eeRecommendation.message}`] : []),
          ...linkSummaryLines,
        ];
        if (flags.connect && !json && !shouldInteractiveConnect) {
          humanLines.push("", ...formatConnectPickerLines(finalData.slug, finalData.remote));
        }
        writeEnvelope(
          stdout,
          `${commandPrefix}.init`,
          flags.connect ? { ...finalData, providers: REMOTE_PROVIDER_CATALOG } : finalData,
          { json, scrubFn, humanLines },
        );
        return DRIVE_EXIT_CODES.OK;
      }

      case "link": {
        const target = positionals[1] || "all";
        const dryRun = Boolean(flags["dry-run"]);
        const unlink = Boolean(flags.unlink);
        const noSkill = Boolean(flags["no-skill"]);
        const dedicatedMcp = Boolean(flags["dedicated-mcp"]);
        const drive = typeof flags.drive === "string" ? flags.drive : null;

        const data =
          typeof linkHandler === "function"
            ? linkHandler({ target, drive, dryRun, unlink, noSkill, dedicatedMcp })
            : unlink
              ? unlinkDriveAgents({ target, dryRun, noSkill, homeDir, platform, env })
              : linkDriveAgents({
                  target,
                  dryRun,
                  noSkill,
                  mode: "standalone",
                  homeDir,
                  platform,
                  env,
                  standaloneBinPath,
                });

        const humanLines = [];
        if (!data.results || data.results.length === 0) {
          if (unlink) {
            humanLines.push("No linked coding agents found to unlink.");
          } else {
            humanLines.push(
              `No coding agents detected yet. Installed universal skill at ${data.universalSkillPath}.`,
              `Run \`${cliLabel} link <agent>\` anytime after installing an agent.`,
            );
          }
        } else {
          for (const item of data.results) {
            if (item.target === "memory") {
              humanLines.push(
                `${item.dryRun ? "[dry-run] Would link" : "Linked"} Hivra Memory -> ${item.memoryDir} (${item.envVar})`,
              );
            } else {
              humanLines.push(
                `${item.target} (${item.configPath}): ${item.status}${item.skillPath ? ` (skill: ${item.skillPath})` : ""}${item.backupPath ? ` (backup: ${item.backupPath})` : ""}`,
              );
            }
          }
          if (!unlink && !dryRun) {
            if (data.tempCloneNotice) {
              humanLines.push(`Note: ${data.tempCloneNotice}`);
            }
            humanLines.push(
              "Done - open Claude Code, Codex, or OpenCode in any folder and ask it to check your Hivra Drive.",
            );
          }
        }

        writeEnvelope(stdout, `${commandPrefix}.link`, data, {
          json,
          scrubFn,
          humanLines,
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "connect": {
        if (flags.e2ee && flags["no-e2ee"]) {
          throw new DriveError({
            code: "conflicting_flags",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: "Cannot specify both --e2ee and --no-e2ee.",
          });
        }
        const driveFlag = typeof flags.drive === "string" ? flags.drive : null;
        let driveRef = driveFlag;
        let targetUri = typeof flags.remote === "string" ? flags.remote : null;
        const providerFlag = typeof flags.provider === "string" ? flags.provider.trim().toLowerCase() : null;

        if (!targetUri) {
          if (driveRef) {
            targetUri = positionals[1] || null;
          } else if (positionals.length >= 3) {
            driveRef = positionals[1];
            targetUri = positionals[2];
          } else if (positionals.length === 2) {
            const single = positionals[1];
            if (single === "hivra-cloud" || single === "local" || /^[a-z][a-z0-9+.-]*:\/\//i.test(single)) {
              targetUri = single;
            } else {
              driveRef = single;
            }
          }
        }

        if (!targetUri && providerFlag) {
          if (providerFlag === "1" || providerFlag === "hivra-cloud") {
            targetUri = "hivra-cloud";
          } else if (providerFlag === "5" || providerFlag === "local") {
            targetUri = "local";
          }
        }

        const remoteInfo = getDriveRemoteInfo({ drive: driveRef, ...ctx });
        let wantE2ee = Boolean(flags.e2ee);
        const wantNoE2ee = Boolean(flags["no-e2ee"]);

        if (!targetUri && flags.list) {
          writeEnvelope(
            stdout,
            `${commandPrefix}.connect`,
            {
              driveId: remoteInfo.driveId,
              slug: remoteInfo.slug,
              currentRemote: remoteInfo.remote,
              encryption: remoteInfo.encryption,
              remoteInfo: remoteInfo.remoteInfo,
              providers: REMOTE_PROVIDER_CATALOG,
            },
            {
              json,
              scrubFn,
              humanLines: formatConnectPickerLines(remoteInfo.slug, remoteInfo.remote),
            },
          );
          return DRIVE_EXIT_CODES.OK;
        }

        const canPrompt = !targetUri && !json && (typeof promptFn === "function" || Boolean(stdin?.isTTY));
        if (canPrompt) {
          const ask = typeof promptFn === "function" ? promptFn : createDefaultPromptFn(stdin, stdout);
          let choice = "";
          if (providerFlag === "2" || providerFlag === "s3") {
            choice = "2";
          } else if (providerFlag === "3" || providerFlag === "own-box") {
            choice = "3";
          } else if (providerFlag === "4" || providerFlag === "cloud-drive") {
            choice = "4";
          } else {
            stdout.write(`${formatConnectPickerLines(remoteInfo.slug, remoteInfo.remote).join("\n")}\n\n`);
            choice = (await ask("Choose provider [1-5] (default 1 - Hivra Cloud): ")) || "1";
          }
          if (choice === "1" || choice.toLowerCase() === "hivra-cloud") {
            targetUri = "hivra-cloud";
          } else if (choice === "5" || choice.toLowerCase() === "local") {
            targetUri = "local";
          } else if (choice === "2" || choice === "3" || choice === "4") {
            const promptLabel =
              choice === "2"
                ? "Enter S3-compatible URI (s3://, r2://, gcs://, b2://, minio://, tigris://, spaces://): "
                : choice === "3"
                  ? "Enter server/box/NAS URI (https://, sftp://, file://): "
                  : "Enter Cloud Drive URI (webdavs://, webdav://, rclone://<remote>:<path>): ";
            targetUri = await ask(promptLabel);
            if (!targetUri) {
              throw new DriveError({
                code: "validation_error",
                status: 400,
                exitCode: DRIVE_EXIT_CODES.VALIDATION,
                message: "No remote URI provided.",
              });
            }
            if ((choice === "2" || choice === "4") && !wantE2ee && !wantNoE2ee && remoteInfo.encryption !== "e2ee") {
              const e2eeAns = (await ask("Enable client-side E2EE before uploading to third-party cloud? [Y/n]: ")) || "y";
              wantE2ee = !/^n(?:o)?$/i.test(e2eeAns);
            }
          } else {
            throw new DriveError({
              code: "validation_error",
              status: 400,
              exitCode: DRIVE_EXIT_CODES.VALIDATION,
              message: `Invalid provider selection "${choice}". Choose 1-5.`,
            });
          }
        }

        if (!targetUri) {
          throw new DriveError({
            code: "interactive_tty_required",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message:
              `Interactive picker requires a TTY. Pass a remote URI directly (for example: ${cliLabel} remote set hivra-cloud --drive ${remoteInfo.slug}) or pass --list to view all 5 remote options.`,
            details: {
              choices: REMOTE_PROVIDER_CATALOG,
              nextCommand: `${cliLabel} remote set hivra-cloud --drive ${remoteInfo.slug}`,
            },
          });
        }

        const credentials =
          flags["auth-fd"] !== undefined
            ? readCredentialsFromFd(flags["auth-fd"])
            : flags["credentials-stdin"]
              ? await readCredentialsFromStdin(stdin)
              : null;
        const data = setDriveRemote({
          drive: remoteInfo.slug,
          remoteUrl: targetUri,
          allowInsecureHttp: Boolean(flags["allow-insecure-http"]),
          endpoint: typeof flags.endpoint === "string" ? flags.endpoint : null,
          region: typeof flags.region === "string" ? flags.region : null,
          pathStyle: flags["path-style"] ? true : null,
          e2ee: wantE2ee,
          noE2ee: wantNoE2ee,
          clearAuth: Boolean(flags["clear-auth"]),
          credentials,
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.connect`, data, {
          json,
          scrubFn,
          humanLines: [
            `Connected "${data.slug}" -> ${data.remote} (${data.providerPreset}, ${data.concurrencyMode}, ${data.encryption})`,
            ...(data.remote === "hivra-cloud"
              ? data.authConfigured
                ? [`Next step: run \`${cliLabel} sync ${data.slug}\` (or mount in isolated cloud sandboxes with \`hivra sandbox new --drive ${data.slug}\`).`]
                : [`Next step: run \`hivra login\` before syncing (and optionally mount in isolated cloud sandboxes with \`hivra sandbox new --drive ${data.slug}\`).`]
              : []),
            ...(data.e2eeWarning ? [`Notice: ${data.e2eeWarning}`] : []),
          ],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "mount": {
        const slug = positionals[1] || (typeof flags.drive === "string" ? flags.drive : null);
        const target = positionals[2] || (typeof flags.path === "string" ? flags.path : null);
        const data = mountDrive({ drive: slug, mountPath: target, ...ctx });
        writeEnvelope(stdout, `${commandPrefix}.mount`, data, {
          json,
          scrubFn,
          humanLines: [`Mounted Hivra Drive "${data.slug}" at ${data.mountPath}`],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "unmount": {
        const slug = positionals[1] || (typeof flags.drive === "string" ? flags.drive : null);
        const data = unmountDrive({ drive: slug, ...ctx });
        writeEnvelope(stdout, `${commandPrefix}.unmount`, data, {
          json,
          scrubFn,
          humanLines: [`Unmounted Hivra Drive "${data.slug}".`],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "remote": {
        const action = positionals[1] || "show";
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        if (action === "show" || action === "get") {
          const data = getDriveRemoteInfo({ drive, ...ctx });
          writeEnvelope(stdout, `${commandPrefix}.remote.show`, data, {
            json,
            scrubFn,
            humanLines: [
              `Drive      : ${data.slug}`,
              `Remote     : ${data.remote} (${data.provider}, ${data.concurrencyMode})`,
              `Encryption : ${data.encryption}`,
              `Auth File  : ${data.remoteAuthPath} (${Object.keys(data.remoteAuth || {}).length > 0 ? "configured, redacted" : "none"})`,
              ...(data.e2eeRecommendation ? [`Notice     : ${data.e2eeRecommendation.message}`] : []),
            ],
          });
          return DRIVE_EXIT_CODES.OK;
        }
        if (action === "clear-auth") {
          const data = clearDriveRemoteAuth({ drive, ...ctx });
          writeEnvelope(stdout, `${commandPrefix}.remote.clear-auth`, data, {
            json,
            scrubFn,
            humanLines: [
              data.removed
                ? `Removed external remote-auth.json for "${data.slug}".`
                : `No external remote-auth.json found for "${data.slug}".`,
            ],
          });
          return DRIVE_EXIT_CODES.OK;
        }
        if (action !== "set") {
          throw toDriveError({
            code: "validation_error",
            status: 400,
            message:
              `Usage: ${cliLabel} remote set|show|clear-auth <hivra-cloud|s3://...|r2://...|sftp://...|file://...|webdavs://...|rclone://...|local> [--drive <slug>]`,
          });
        }
        const remoteUrl = positionals[2];
        const credentials =
          flags["auth-fd"] !== undefined
            ? readCredentialsFromFd(flags["auth-fd"])
            : flags["credentials-stdin"]
              ? await readCredentialsFromStdin(stdin)
              : null;
        const data = setDriveRemote({
          drive,
          remoteUrl,
          allowInsecureHttp: Boolean(flags["allow-insecure-http"]),
          endpoint: typeof flags.endpoint === "string" ? flags.endpoint : null,
          region: typeof flags.region === "string" ? flags.region : null,
          pathStyle: flags["path-style"] ? true : null,
          e2ee: Boolean(flags.e2ee),
          noE2ee: Boolean(flags["no-e2ee"]),
          clearAuth: Boolean(flags["clear-auth"]),
          credentials,
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.remote.set`, data, {
          json,
          scrubFn,
          humanLines: [
            `Updated remote for "${data.slug}" -> ${data.remote} (${data.providerPreset}, ${data.concurrencyMode}, ${data.encryption})`,
            ...(data.remote === "hivra-cloud"
              ? data.authConfigured
                ? [`Next step: run \`${cliLabel} sync ${data.slug}\` (or mount in isolated cloud sandboxes with \`hivra sandbox new --drive ${data.slug}\`).`]
                : [`Next step: run \`hivra login\` before syncing (and optionally mount in isolated cloud sandboxes with \`hivra sandbox new --drive ${data.slug}\`).`]
              : []),
            ...(data.e2eeWarning ? [`Notice: ${data.e2eeWarning}`] : []),
          ],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "status": {
        const drive = typeof flags.drive === "string" ? flags.drive : positionals[1] || null;
        const data = await getDriveStatus({
          drive,
          waitSeconds: flags.wait ? Number(flags.wait) : 0,
          minRev: typeof flags["min-rev"] === "string" ? flags["min-rev"] : null,
          requireSynced: Boolean(flags["require-synced"]),
          ...ctx,
        });
        if (data.empty) {
          writeEnvelope(stdout, `${commandPrefix}.status`, data, {
            json,
            scrubFn,
            humanLines: [data.message],
          });
          return DRIVE_EXIT_CODES.OK;
        }
        const stateLabel =
          data.state === "attention_needed"
            ? `attention needed (${data.unresolvedConflicts} conflicts, ${data.heldDeleteCount} deletes held)`
            : data.state;
        const exitCode =
          data.state === "attention_needed" ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
        writeEnvelope(stdout, `${commandPrefix}.status`, data, {
          json,
          ok: exitCode === DRIVE_EXIT_CODES.OK,
          scrubFn,
          humanLines: [
            `Drive    : ${data.slug} (${data.remote}, ${data.encryption})`,
            `Folder   : ${data.mountPath}`,
            `State    : ${stateLabel}`,
            `Head Rev : ${data.shortHeadRev || "none"} (${data.liveFileCount} files)`,
            ...(data.excludedSecretCount > 0
              ? [`Secrets  : ${data.excludedSecretCount} local-only (excluded by secret guard)`]
              : []),
          ],
        });
        return exitCode;
      }

      case "sync": {
        const drive = typeof flags.drive === "string" ? flags.drive : positionals[1] || null;
        const data = await syncDrive({ drive, fetchImpl, execFileImpl, ...ctx });
        const exitCode =
          data.state === "attention_needed" ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
        writeEnvelope(stdout, `${commandPrefix}.sync`, data, {
          json,
          ok: exitCode === DRIVE_EXIT_CODES.OK,
          scrubFn,
          humanLines: [
            `Synced "${data.slug}" (${data.state}) - reconciled ${data.reconciledCount}, pushed ${data.pushedCount}, pulled ${data.pulledCount}`,
          ],
        });
        return exitCode;
      }

      case "list":
      case "ls": {
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const subpath = positionals[1] || "";
        const data = listDrive({ drive, subpath, ...ctx });
        writeEnvelope(stdout, `${commandPrefix}.list`, data, {
          json,
          scrubFn,
          humanLines: data.entries.map((e) => `${e.path} (${e.sizeBytes}B, ${e.rev.slice(0, 11)})`),
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "read": {
        const relPath = positionals[1];
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = readDriveFile({
          drive,
          path: relPath,
          startLine: flags["start-line"] ? Number(flags["start-line"]) : null,
          lineCount: flags["line-count"] ? Number(flags["line-count"]) : null,
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.read`, data, {
          json,
          scrubFn,
          humanLines: [data.content],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "write": {
        const relPath = positionals[1];
        const content = positionals[2] ?? (typeof flags.content === "string" ? flags.content : null);
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = writeDriveFile({
          drive,
          path: relPath,
          content,
          patchMode: typeof flags["patch-mode"] === "string" ? flags["patch-mode"] : "replace",
          baseRev: typeof flags["base-rev"] === "string" ? flags["base-rev"] : null,
          actorAgent:
            typeof flags.actor === "string"
              ? flags.actor
              : typeof env?.HIVRA_AGENT_NAME === "string" && env.HIVRA_AGENT_NAME.trim()
                ? env.HIVRA_AGENT_NAME.trim()
                : "cli",
          ...ctx,
        });
        const exitCode = data.conflictId ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
        writeEnvelope(stdout, `${commandPrefix}.write`, data, {
          json,
          ok: exitCode === DRIVE_EXIT_CODES.OK,
          scrubFn,
          humanLines: [`Wrote ${data.path} (${data.rev.slice(0, 11)}, ${data.mergeStrategy})`],
        });
        return exitCode;
      }

      case "move":
      case "mv": {
        const fromPath = positionals[1];
        const toPath = positionals[2];
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = moveDriveFile({ drive, fromPath, toPath, ...ctx });
        writeEnvelope(stdout, `${commandPrefix}.move`, data, {
          json,
          scrubFn,
          humanLines: [`Moved ${data.fromPath} -> ${data.toPath} (${data.rev.slice(0, 11)})`],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "delete":
      case "rm": {
        const targets = positionals.slice(1);
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = deleteDriveFiles({
          drive,
          paths: targets,
          confirmBulkDelete: Boolean(flags["confirm-bulk-delete"]),
          ...ctx,
        });
        const exitCode = data.held ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
        writeEnvelope(stdout, `${commandPrefix}.delete`, data, {
          json,
          ok: exitCode === DRIVE_EXIT_CODES.OK,
          scrubFn,
          humanLines: data.held
            ? [
                `Mass-delete breaker held ${data.heldCount} deletes (${data.heldBatchId}). Run \`${cliLabel} confirm-deletes\` or \`${cliLabel} undo-deletes\`.`,
              ]
            : [`Moved ${data.deleted.length} file(s) to 30-day soft trash.`],
        });
        return exitCode;
      }

      case "search": {
        if (flags.exact && flags.regex) {
          throw new DriveError({
            code: "conflicting_flags",
            status: 400,
            exitCode: DRIVE_EXIT_CODES.VALIDATION,
            message: "Cannot specify both --exact and --regex.",
          });
        }
        const query = positionals[1];
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const mode = flags.regex
          ? "regex"
          : flags.exact
            ? "exact"
            : typeof flags.mode === "string"
              ? flags.mode
              : "keyword";
        const data = searchDrive({
          drive,
          query,
          mode,
          glob: typeof flags.glob === "string" ? flags.glob : null,
          maxResults: flags.max ? Number(flags.max) : 50,
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.search`, data, {
          json,
          scrubFn,
          humanLines:
            data.matches.length === 0
              ? ["No matches found."]
              : data.matches.map((m) => `${m.path}:${m.line}:${m.column}  ${m.snippet}`),
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "history": {
        const relPath = positionals[1];
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = getDriveHistory({
          drive,
          path: relPath,
          limit: flags.limit ? Number(flags.limit) : 20,
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.history`, data, {
          json,
          scrubFn,
          humanLines: data.revisions.map(
            (r) => `${r.shortRev}  [${r.actor?.agent || "local"}]  ${r.mergeStrategy}  ${r.sizeBytes}B  ${r.createdAt}`,
          ),
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "diff": {
        const relPath = positionals[1];
        const revA = positionals[2];
        const revB = positionals[3] || null;
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = getDriveHistory({
          drive,
          path: relPath,
          diffFromRev: revA,
          diffToRev: revB,
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.diff`, data, {
          json,
          scrubFn,
          humanLines: [data.unifiedDiff || "(no differences)"],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "restore": {
        const relPath = positionals[1];
        const rev = positionals[2] || null;
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = restoreDriveFile({
          drive,
          path: relPath,
          rev,
          fromTrash: Boolean(flags["from-trash"]),
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.restore`, data, {
          json,
          scrubFn,
          humanLines: [
            `Restored ${data.path} from ${data.restoredFromRev.slice(0, 11)} -> new rev ${data.newRev.slice(0, 11)}`,
          ],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "conflicts": {
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const resolveId = typeof flags.resolve === "string" ? flags.resolve : null;
        const data = manageDriveConflicts({
          drive,
          action: resolveId ? "resolve" : "list",
          conflictId: resolveId,
          keep: typeof flags.keep === "string" ? flags.keep : "ours",
          allowFilePath: true,
          ...ctx,
        });
        const exitCode =
          !resolveId && data.unresolvedCount > 0 ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
        writeEnvelope(stdout, `${commandPrefix}.conflicts`, data, {
          json,
          ok: exitCode === DRIVE_EXIT_CODES.OK,
          scrubFn,
          humanLines: resolveId
            ? [`Resolved conflict ${data.conflictId} on ${data.path} (kept ${data.keep}) -> ${data.newRev.slice(0, 11)}`]
            : data.conflicts.length === 0
              ? ["No conflicts logged."]
              : data.conflicts.map((c) => `${c.id}  [${c.status}]  ${c.path}  (${c.mergeStrategy})`),
        });
        return exitCode;
      }

      case "claim": {
        const relPath = positionals[1];
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = claimDrivePath({
          drive,
          path: relPath,
          actor: typeof flags.actor === "string" ? flags.actor : null,
          ttlSeconds: flags.ttl !== undefined ? Number(flags.ttl) : undefined,
          note: typeof flags.note === "string" ? flags.note : null,
          force: Boolean(flags.force),
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.claim`, data, {
          json,
          scrubFn,
          humanLines: [
            `${data.renewed ? "Renewed" : "Claimed"} ${data.path} (${data.leaseId}, actor: ${data.actor}, expires: ${data.expiresAt})`,
          ],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "release": {
        const target = positionals[1];
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = releaseDrivePath({
          drive,
          path: target,
          actor: typeof flags.actor === "string" ? flags.actor : null,
          force: Boolean(flags.force),
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.release`, data, {
          json,
          scrubFn,
          humanLines:
            data.releasedCount === 0
              ? ["No matching active lease found."]
              : data.released.map((l) => `Released ${l.path} (${l.leaseId}, actor: ${l.actor})`),
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "leases": {
        const pathFilter = positionals[1] || null;
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const data = listDriveLeases({
          drive,
          path: pathFilter,
          includeExpired: Boolean(flags["include-expired"]),
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.leases`, data, {
          json,
          scrubFn,
          humanLines:
            data.leases.length === 0
              ? ["No active leases."]
              : data.leases.map(
                  (l) =>
                    `${l.leaseId}  ${l.active ? "active" : "expired"}  ${l.path}  [${l.actor}]  expires ${l.expiresAt}${l.note ? `  (${l.note})` : ""}`,
                ),
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "confirm-deletes": {
        const drive = positionals[1] || (typeof flags.drive === "string" ? flags.drive : null);
        const count = flags.count !== undefined ? Number(flags.count) : null;
        const data = confirmHeldDeletes({ drive, expectedCount: count, ...ctx });
        writeEnvelope(stdout, `${commandPrefix}.confirm-deletes`, data, {
          json,
          scrubFn,
          humanLines: [`Confirmed ${data.confirmed} held delete(s).`],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "undo-deletes": {
        const drive = positionals[1] || (typeof flags.drive === "string" ? flags.drive : null);
        const data = undoHeldDeletes({ drive, ...ctx });
        writeEnvelope(stdout, `${commandPrefix}.undo-deletes`, data, {
          json,
          scrubFn,
          humanLines: [`Restored ${data.restoredCount} file(s) from held deletes.`],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "token": {
        const actRaw = positionals[1] || "ls";
        const action = actRaw === "ls" ? "list" : actRaw;
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const tokenId = positionals[2] || (typeof flags.id === "string" ? flags.id : null);
        const data = manageDriveSandboxToken({
          action,
          drive,
          folder: typeof flags.folder === "string" ? flags.folder : null,
          access: typeof flags.access === "string" ? flags.access : "read_write",
          ttlSeconds: flags.ttl ? Number(flags.ttl) : 3600,
          allowInstructionWrites: Boolean(flags["allow-instruction-writes"]),
          tokenId,
          name: typeof flags.name === "string" ? flags.name : null,
          ...ctx,
        });
        if (action === "create" && typeof flags.out === "string" && flags.out.trim()) {
          const outFile = path.resolve(flags.out.trim());
          try {
            const existingSt = fs.lstatSync(outFile);
            if (existingSt.isSymbolicLink() || !existingSt.isFile()) {
              throw new DriveError({
                code: "unsafe_file_type",
                status: 403,
                exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
                message: `Refused writing sync token to symlink or non-regular path "${outFile}".`,
              });
            }
          } catch (err) {
            if (err instanceof DriveError) throw err;
            if (err?.code !== "ENOENT") throw err;
          }
          writeStateFileAtomic(outFile, `${data.token}\n`, { mode: 0o600 });
          const safeData = { ...data, token: undefined, tokenWrittenTo: outFile };
          writeEnvelope(stdout, `${commandPrefix}.token.${action}`, safeData, {
            json,
            scrubFn,
            humanLines: [`Created sync token ${data.tokenId} (${data.access}) written to ${outFile} (mode 0600)`],
          });
          return DRIVE_EXIT_CODES.OK;
        }
        if (action === "create" && json) {
          stdout.write(`${JSON.stringify({ ok: true, command: `${commandPrefix}.token.create`, data })}\n`);
          return DRIVE_EXIT_CODES.OK;
        }
        writeEnvelope(stdout, `${commandPrefix}.token.${action}`, data, {
          json,
          scrubFn,
          humanLines:
            action === "create"
              ? [
                  `Created sync token ${data.tokenId} (${data.access}, expires ${data.expiresAt})`,
                  ...(flags.print
                    ? [`Token: ${data.token}`]
                    : ["Pass --print or --out <file> to output the token secret once."]),
                ]
              : action === "list"
                ? data.tokens.length === 0
                  ? ["No sync tokens configured."]
                  : data.tokens.map(
                      (t) => `${t.tokenId}  ${t.access}  ${t.revoked ? "revoked" : "active"}  expires ${t.expiresAt}`,
                    )
                : [JSON.stringify(data)],
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "serve": {
        const host = typeof flags.host === "string" ? flags.host : DEFAULT_SERVE_HOST;
        const port = flags.port !== undefined ? Number(flags.port) : DEFAULT_SERVE_PORT;
        const dataDir = typeof flags["data-dir"] === "string" ? flags["data-dir"] : undefined;
        const storage = typeof flags.storage === "string" ? flags.storage : null;
        const srv = createDriveSyncServer({
          host,
          port,
          dataDir,
          storage,
          storageEndpoint: typeof flags["storage-endpoint"] === "string" ? flags["storage-endpoint"] : null,
          storageRegion: typeof flags["storage-region"] === "string" ? flags["storage-region"] : null,
          storagePathStyle: flags["storage-path-style"] ? true : null,
          allowInsecureHttp: Boolean(flags["allow-insecure-http"]),
          allowUnauthenticatedLoopback: Boolean(flags["allow-unauthenticated-loopback"]),
          fetchImpl,
          authTokenEnv: typeof flags["auth-token-env"] === "string" ? flags["auth-token-env"] : null,
          authTokenFd: flags["auth-token-fd"] !== undefined ? Number(flags["auth-token-fd"]) : null,
          env,
        });
        const info = await srv.listen();
        stdout.write(
          `Hivra Drive sync server (HTTP-only) listening on ${info.url} (auth: ${srv.authRequired ? "required" : "unauthenticated-loopback"}, storage: ${srv.storageMode})\n`,
        );
        if (srv.loopbackTokenFile) {
          stdout.write(
            `Loopback bearer token file (mode 0600): ${srv.loopbackTokenFile}\n`,
          );
        }
        await new Promise((resolve) => {
          const stop = () => void srv.close().finally(resolve);
          process.once("SIGINT", stop);
          process.once("SIGTERM", stop);
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "watch": {
        const drive = typeof flags.drive === "string" ? flags.drive : positionals[1] || null;
        const remoteSync = !flags["no-remote-sync"];
        const watcher = startDriveWatcher({
          drive,
          remoteSync,
          fetchImpl,
          execFileImpl,
          onError: (err) => {
            stderr.write(`${scrubFn(err instanceof Error ? err.message : String(err))}\n`);
          },
          ...ctx,
        });
        stdout.write(
          `Watching Hivra Drive "${watcher.slug}" at ${watcher.mountPath} (remote sync: ${remoteSync ? "enabled" : "disabled"})\n`,
        );
        await new Promise((resolve) => {
          const stop = () => {
            watcher.close();
            resolve();
          };
          process.once("SIGINT", stop);
          process.once("SIGTERM", stop);
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "daemon": {
        const action = (positionals[1] || "status").toLowerCase();
        const drive = typeof flags.drive === "string" ? flags.drive : positionals[2] || null;
        if (action === "install") {
          const data = installDriveDaemon({
            drive,
            remoteSync: !flags["no-remote-sync"],
            dryRun: Boolean(flags["dry-run"]),
            binPath: standaloneBinPath,
            platform,
            execFileImpl,
            ...ctx,
          });
          writeEnvelope(stdout, `${commandPrefix}.daemon.install`, data, {
            json,
            scrubFn,
            humanLines: [
              `${data.dryRun ? "[dry-run] Would install" : "Installed"} ${data.manager} service (${data.label}) at ${data.serviceFile}`,
              `  Command: ${data.command.join(" ")}`,
              ...(data.activationError ? [`  Note: service file written, activation reported: ${data.activationError}`] : []),
            ],
          });
          return DRIVE_EXIT_CODES.OK;
        }
        if (action === "status") {
          const data = getDriveDaemonStatus({
            drive,
            platform,
            execFileImpl,
            ...ctx,
          });
          writeEnvelope(stdout, `${commandPrefix}.daemon.status`, data, {
            json,
            scrubFn,
            humanLines: [
              `Daemon (${data.manager}) for "${data.slug}": ${data.installed ? (data.running ? "running" : `installed (${data.detail})`) : "not installed"}`,
              `  Service: ${data.serviceFile}`,
            ],
          });
          return DRIVE_EXIT_CODES.OK;
        }
        if (action === "stop") {
          const data = stopDriveDaemon({
            drive,
            remove: Boolean(flags.remove),
            platform,
            execFileImpl,
            ...ctx,
          });
          writeEnvelope(stdout, `${commandPrefix}.daemon.stop`, data, {
            json,
            scrubFn,
            humanLines: [
              `Stopped ${data.manager} service (${data.label})${data.removed ? " and removed service file" : ""}.`,
              ...(data.warning ? [`  Note: ${data.warning}`] : []),
            ],
          });
          return DRIVE_EXIT_CODES.OK;
        }
        throw new DriveError({
          code: "validation_error",
          status: 400,
          exitCode: DRIVE_EXIT_CODES.VALIDATION,
          message: `Usage: ${cliLabel} daemon install|status|stop [slug] [--drive <slug>] [--no-remote-sync] [--remove] [--dry-run] [--json]`,
        });
      }

      case "mcp": {
        startDriveMcpStdio(ctx);
        return DRIVE_EXIT_CODES.OK;
      }

      case "doctor": {
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const baseData = doctorDrive({ drive, ...ctx });
        const agentLinks = inspectDriveAgentLinks({ homeDir, platform, env, commandPrefix });
        const data = {
          ...baseData,
          linkedAgents: agentLinks.linkedAgents,
          unlinkedDetectedAgents: agentLinks.unlinkedDetectedAgents,
          skillInstalled: agentLinks.skillInstalled,
          universalSkillPath: agentLinks.universalSkillPath,
          ...(agentLinks.nextCommand ? { nextCommand: agentLinks.nextCommand } : {}),
        };
        const exitCode = data.allHealthy ? DRIVE_EXIT_CODES.OK : DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION;
        writeEnvelope(stdout, `${commandPrefix}.doctor`, data, {
          json,
          ok: exitCode === DRIVE_EXIT_CODES.OK,
          scrubFn,
          humanLines: [
            `Hivra Drive Doctor (${data.driveCount} drive(s), ${data.allHealthy ? "all healthy" : "attention needed"})`,
            ...data.checks.map(
              (c) => `  - ${c.slug}: ${c.healthy ? "OK" : "CHECK"} (${c.mountPath}, zero-kext, secret-guard active)`,
            ),
            `  - Agents linked: ${data.linkedAgents.length > 0 ? data.linkedAgents.join(", ") : "none"}`,
            ...(data.unlinkedDetectedAgents.length > 0
              ? [`  - Detected but unlinked: ${data.unlinkedDetectedAgents.join(", ")} (run: ${agentLinks.nextCommand})`]
              : []),
            `  - Cross-folder skill: ${data.skillInstalled ? `installed (${data.universalSkillPath})` : `missing (run: ${agentLinks.nextCommand})`}`,
          ],
        });
        return exitCode;
      }

      default:
        throw toDriveError({
          code: "unknown_subcommand",
          status: 400,
          message: `Unknown drive command "${sub}". Run \`${cliLabel} help\` for usage.`,
        });
    }
  } catch (err) {
    const driveErr = toDriveError(err);
    if (json) {
      stdout.write(`${scrubFn(JSON.stringify({ ...driveErr.toJSON(), command: `${commandPrefix}.${sub}` }))}\n`);
    } else {
      stderr.write(`${scrubFn(driveErr.message)} [${driveErr.code}]\n`);
    }
    return driveErr.exitCode;
  }
}
