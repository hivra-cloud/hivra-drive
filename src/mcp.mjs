/**
 * Canonical 14 Hivra Drive MCP Tools + Standalone Stdio JSON-RPC Server.
 */

import readline from "node:readline";

import { listMountedDrivesReadOnly } from "./agent-registry.mjs";
import {
  deleteDriveFiles,
  getDriveHistory,
  getDriveStatus,
  listDrive,
  manageDriveConflicts,
  manageDriveSandboxToken,
  moveDriveFile,
  readDriveFile,
  restoreDriveFile,
  searchDrive,
  syncDrive,
  writeDriveFile,
} from "./drive-engine.mjs";
import { toDriveError } from "./errors.mjs";
import { claimDrivePath, listDriveLeases, releaseDrivePath } from "./leases.mjs";

const PROTOCOL_VERSION = "2024-11-05";

export const HIVRA_DRIVE_MCP_TOOLS = Object.freeze([
  {
    name: "hivra_drive_list",
    description: "List mounted Hivra Drives and directory entries from any working directory (returns file sizes, revision IDs, hydration status, and protected instruction-path flags without needing local paths).",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Optional drive slug or ID." },
        path: { type: "string", description: "Optional relative folder prefix inside the drive." },
        depth: { type: "number", description: "Maximum directory traversal depth (1-32)." },
        includeStubs: { type: "boolean", description: "Include lazy metadata stubs (default true)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_read",
    description: "Read a file or line slice from a Hivra Drive (default cap 128 KiB), returning content, current revision ID, SHA-256 digest, and MIME type.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        path: { type: "string", description: "Relative POSIX path inside the drive." },
        startLine: { type: "number", description: "Optional 1-indexed starting line." },
        lineCount: { type: "number", description: "Optional maximum number of lines to return." },
        maxBytes: { type: "number", description: "Optional byte cap (default 131072)." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_write",
    description: "Atomically write, append rows, or upsert CSV records in a Hivra Drive with deterministic 5-class auto-merge and zero conflict markers in live files.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        path: { type: "string", description: "Relative POSIX path inside the drive." },
        content: { type: "string", description: "File content for replace or append_row mode." },
        patchMode: { type: "string", enum: ["replace", "append_row", "csv_upsert"], description: "Write mode (default replace)." },
        rowKey: { type: "string", description: "Key column name for csv_upsert (default id)." },
        rows: { type: "array", description: "Array of row objects, arrays, or JSONL strings for append_row or csv_upsert." },
        baseRev: { type: "string", description: "Optional base revision ID for CAS 3-way auto-merge." },
        actorAgent: { type: "string", description: "Actor attribution (e.g. claude-code, codex, cursor)." },
        actor: { type: "string", description: "Alias for actorAgent." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_search",
    description: "Run tokenized BM25 + frontmatter search (default), exact substring, ReDoS-bounded regex, or glob search across any mounted Hivra Drive from any working directory (excludes .hivra-drive/** and local secret files by default).",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        query: { type: "string", description: "Keyword, exact string, regex, or glob pattern to search for." },
        mode: { type: "string", enum: ["keyword", "exact", "regex", "glob"], description: "Search mode (default keyword BM25)." },
        glob: { type: "string", description: "Optional file glob filter." },
        maxResults: { type: "number", description: "Maximum number of matches to return (1-200)." },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_history",
    description: "Inspect immutable per-file revision history with actor attribution and optional unified diff between two revisions.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        path: { type: "string", description: "Relative POSIX path inside the drive." },
        limit: { type: "number", description: "Maximum revisions to return (default 20)." },
        diffFromRev: { type: "string", description: "Optional base revision ID to diff from." },
        diffToRev: { type: "string", description: "Optional target revision ID to diff to (defaults to latest)." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_restore",
    description: "Restore a file from an earlier revision or 30-day soft trash by committing a new immutable forward revision.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        path: { type: "string", description: "Relative POSIX path inside the drive." },
        rev: { type: "string", description: "Historical revision ID to restore." },
        fromTrash: { type: "boolean", description: "Restore the latest pre-deletion version from 30-day soft trash." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_conflicts",
    description: "List logged overlapping edit conflicts from .hivra-drive/conflicts.jsonl or resolve a conflict cleanly.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        action: { type: "string", enum: ["list", "resolve"], description: "Conflict action (default list)." },
        conflictId: { type: "string", description: "Conflict ID to resolve." },
        keep: { type: "string", enum: ["ours", "theirs", "custom"], description: "Resolution choice." },
        customContent: { type: "string", description: "Custom file contents when keep=custom." },
      },
      required: ["action"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_sync",
    description: "Reconcile local changes, push/pull remote sync when configured, and return live drive status.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        waitSeconds: { type: "number", description: "Optional wait window in seconds." },
        requireSynced: { type: "boolean", description: "Fail if drive requires attention or is not synced." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_move",
    description: "Atomically move or rename a file within a Hivra Drive while preserving its full revision DAG history.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        fromPath: { type: "string", description: "Current relative POSIX path." },
        toPath: { type: "string", description: "Destination relative POSIX path." },
        baseRev: { type: "string", description: "Optional expected source revision ID." },
      },
      required: ["fromPath", "toPath"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_delete",
    description: "Move files to 30-day soft trash. Automatically holds bulk deletes (>20 files, >25% of drive, or >20 deletes in 60s) in heldDeletes[] for human confirmation.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        paths: { type: "array", items: { type: "string" }, description: "Relative POSIX paths to delete." },
        confirmBulkDelete: { type: "boolean", description: "Explicitly confirm a bulk delete batch." },
      },
      required: ["paths"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_sandbox_token",
    description: "Create, list, extend, or revoke scoped short-lived Drive Sync Tokens for isolated cloud sandboxes (protected instruction paths default to read-only).",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["create", "list", "extend", "revoke"], description: "Token management action." },
        drive: { type: "string", description: "Drive slug or ID." },
        folder: { type: "string", description: "Optional subfolder restriction." },
        access: { type: "string", enum: ["read", "read_write"], description: "Token access level (default read_write)." },
        ttlSeconds: { type: "number", description: "Token lifetime in seconds (300..43200, default 3600)." },
        allowInstructionWrites: { type: "boolean", description: "Explicitly allow writes to protected instruction paths (default false)." },
        tokenId: { type: "string", description: "Token ID for extend or revoke." },
        name: { type: "string", description: "Human-friendly label for the sync token." },
      },
      required: ["action"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_claim",
    description: "Acquire or renew an advisory TTL lease on a drive file or folder in .hivra-drive/leases.jsonl so concurrent coding agents do not overlap active edits.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        path: { type: "string", description: "Relative POSIX file or folder path to claim." },
        actor: { type: "string", description: "Actor name (defaults to MCP clientInfo.name or HIVRA_AGENT_NAME)." },
        actorAgent: { type: "string", description: "Alias for actor." },
        ttlSeconds: { type: "number", description: "Lease duration in seconds (10..86400, default 300)." },
        note: { type: "string", description: "Optional short handoff note." },
        force: { type: "boolean", description: "Override an existing active lease held by another actor." },
      },
      required: ["path"],
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_release",
    description: "Release an active advisory lease by relative path or leaseId.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        path: { type: "string", description: "Relative POSIX path to release." },
        leaseId: { type: "string", description: "Optional lease ID (lse_...) to release." },
        actor: { type: "string", description: "Actor name releasing the lease." },
        actorAgent: { type: "string", description: "Alias for actor." },
        force: { type: "boolean", description: "Force-release a lease held by another actor." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "hivra_drive_leases",
    description: "List active advisory TTL leases from .hivra-drive/leases.jsonl.",
    inputSchema: {
      type: "object",
      properties: {
        drive: { type: "string", description: "Drive slug or ID." },
        path: { type: "string", description: "Optional relative path prefix filter." },
        includeExpired: { type: "boolean", description: "Include expired leases (default false)." },
      },
      additionalProperties: false,
    },
  },
]);

export const HIVRA_DRIVE_MCP_TOOL_NAMES = new Set(HIVRA_DRIVE_MCP_TOOLS.map((t) => t.name));

export const HIVRA_DRIVE_READ_ONLY_TOOLS = new Set([
  "hivra_drive_list",
  "hivra_drive_read",
  "hivra_drive_search",
  "hivra_drive_history",
  "hivra_drive_leases",
]);

function resolveMcpActor(args = {}, ctx = {}) {
  const envObj = ctx?.env || process.env;
  // When a host/sandbox pins ctx.actorAgent or runs under isSandboxToken, never let
  // untrusted tool arguments spoof another actor's identity.
  const pinnedActor = typeof ctx?.actorAgent === "string" && ctx.actorAgent.trim() ? ctx.actorAgent : null;
  const candidates =
    ctx?.isSandboxToken || pinnedActor
      ? [pinnedActor, ctx?.clientInfoName, envObj?.HIVRA_AGENT_NAME]
      : [args?.actorAgent, args?.actor, ctx?.clientInfoName, envObj?.HIVRA_AGENT_NAME];
  for (const cand of candidates) {
    if (typeof cand === "string" && cand.trim()) {
      return cand.trim().replace(/[\r\n\t]+/g, " ").slice(0, 64);
    }
  }
  return "mcp-agent";
}

function formatToolResult(payload, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    ...(isError ? { isError: true } : {}),
  };
}

export async function callDriveMcpTool(name, args = {}, ctx = {}) {
  const opts = {
    configRoot: ctx.configRoot,
    homeDir: ctx.homeDir,
    env: ctx.env || process.env,
    cwd: ctx.cwd || process.cwd(),
  };

  try {
    switch (name) {
      case "hivra_drive_list":
        return formatToolResult(
          listDrive({
            drive: args?.drive ?? null,
            subpath: args?.path ?? "",
            depth: args?.depth ?? 10,
            includeStubs: args?.includeStubs !== false,
            ...opts,
          }),
        );

      case "hivra_drive_read":
        return formatToolResult(
          readDriveFile({
            drive: args?.drive ?? null,
            path: args?.path,
            startLine: args?.startLine ?? null,
            lineCount: args?.lineCount ?? null,
            maxBytes: args?.maxBytes,
            ...opts,
          }),
        );

      case "hivra_drive_write":
        return formatToolResult(
          writeDriveFile({
            drive: args?.drive ?? null,
            path: args?.path,
            content: args?.content ?? null,
            patchMode: args?.patchMode || "replace",
            rowKey: args?.rowKey || "id",
            rows: args?.rows ?? null,
            baseRev: args?.baseRev ?? null,
            actorAgent: resolveMcpActor(args, ctx),
            isSandboxToken: Boolean(ctx.isSandboxToken),
            allowInstructionWrites: Boolean(ctx.allowInstructionWrites),
            ...opts,
          }),
        );

      case "hivra_drive_search":
        return formatToolResult(
          searchDrive({
            drive: args?.drive ?? null,
            query: args?.query,
            mode: args?.mode || "keyword",
            glob: args?.glob ?? null,
            maxResults: args?.maxResults ?? 50,
            ...opts,
          }),
        );

      case "hivra_drive_history":
        return formatToolResult(
          getDriveHistory({
            drive: args?.drive ?? null,
            path: args?.path,
            limit: args?.limit ?? 20,
            diffFromRev: args?.diffFromRev ?? null,
            diffToRev: args?.diffToRev ?? null,
            ...opts,
          }),
        );

      case "hivra_drive_restore":
        return formatToolResult(
          restoreDriveFile({
            drive: args?.drive ?? null,
            path: args?.path,
            rev: args?.rev ?? null,
            fromTrash: Boolean(args?.fromTrash),
            actorAgent: resolveMcpActor(args, ctx),
            isSandboxToken: Boolean(ctx.isSandboxToken),
            allowInstructionWrites: Boolean(ctx.allowInstructionWrites),
            ...opts,
          }),
        );

      case "hivra_drive_conflicts":
        return formatToolResult(
          manageDriveConflicts({
            drive: args?.drive ?? null,
            action: args?.action || "list",
            conflictId: args?.conflictId ?? null,
            keep: args?.keep ?? null,
            customContent: args?.customContent ?? null,
            allowFilePath: false,
            actorAgent: resolveMcpActor(args, ctx),
            isSandboxToken: Boolean(ctx.isSandboxToken),
            allowInstructionWrites: Boolean(ctx.allowInstructionWrites),
            ...opts,
          }),
        );

      case "hivra_drive_sync": {
        const res = await syncDrive({
          drive: args?.drive ?? null,
          fetchImpl: ctx.fetchImpl || globalThis.fetch,
          ...opts,
        });
        if (typeof args?.waitSeconds === "number" && args.waitSeconds > 0) {
          const waited = await getDriveStatus({
            drive: args?.drive ?? null,
            waitSeconds: args.waitSeconds,
            requireSynced: Boolean(args?.requireSynced),
            ...opts,
          });
          return formatToolResult({ ...res, ...waited });
        }
        if (args?.requireSynced && res.state !== "synced") {
          return formatToolResult({ ok: false, code: "needs_attention", ...res }, true);
        }
        return formatToolResult(res);
      }

      case "hivra_drive_move":
        return formatToolResult(
          moveDriveFile({
            drive: args?.drive ?? null,
            fromPath: args?.fromPath,
            toPath: args?.toPath,
            baseRev: args?.baseRev ?? null,
            actorAgent: resolveMcpActor(args, ctx),
            isSandboxToken: Boolean(ctx.isSandboxToken),
            allowInstructionWrites: Boolean(ctx.allowInstructionWrites),
            ...opts,
          }),
        );

      case "hivra_drive_delete":
        return formatToolResult(
          deleteDriveFiles({
            drive: args?.drive ?? null,
            paths: args?.paths,
            // MCP agents cannot self-confirm bulk deletes; require human `hivra-drive confirm-deletes`.
            confirmBulkDelete: false,
            actorAgent: resolveMcpActor(args, ctx),
            isSandboxToken: Boolean(ctx.isSandboxToken),
            allowInstructionWrites: Boolean(ctx.allowInstructionWrites),
            ...opts,
          }),
        );

      case "hivra_drive_sandbox_token":
        return formatToolResult(
          manageDriveSandboxToken({
            action: args?.action || "list",
            drive: args?.drive ?? null,
            folder: args?.folder ?? null,
            access: args?.access || "read_write",
            ttlSeconds: args?.ttlSeconds ?? 3600,
            allowInstructionWrites: Boolean(args?.allowInstructionWrites),
            tokenId: args?.tokenId ?? null,
            name: args?.name ?? null,
            isSandboxToken: Boolean(ctx.isSandboxToken),
            ...opts,
          }),
        );

      case "hivra_drive_claim":
        return formatToolResult(
          claimDrivePath({
            drive: args?.drive ?? null,
            path: args?.path,
            actor: resolveMcpActor(args, ctx),
            ttlSeconds: args?.ttlSeconds,
            note: args?.note ?? null,
            force: Boolean(args?.force),
            isSandboxToken: Boolean(ctx.isSandboxToken),
            allowInstructionWrites: Boolean(ctx.allowInstructionWrites),
            ...opts,
          }),
        );

      case "hivra_drive_release":
        return formatToolResult(
          releaseDrivePath({
            drive: args?.drive ?? null,
            path: args?.path ?? null,
            leaseId: args?.leaseId ?? null,
            actor: resolveMcpActor(args, ctx),
            force: Boolean(args?.force),
            isSandboxToken: Boolean(ctx.isSandboxToken),
            allowInstructionWrites: Boolean(ctx.allowInstructionWrites),
            ...opts,
          }),
        );

      case "hivra_drive_leases":
        return formatToolResult(
          listDriveLeases({
            drive: args?.drive ?? null,
            path: args?.path ?? null,
            includeExpired: Boolean(args?.includeExpired),
            ...opts,
          }),
        );

      default:
        return formatToolResult({ ok: false, code: "unknown_tool", error: `Unknown Hivra Drive tool: ${name}` }, true);
    }
  } catch (err) {
    const driveErr = toDriveError(err);
    return formatToolResult(driveErr.toJSON(), true);
  }
}

const MAX_INLINE_DRIVES = 3;

export function buildDriveMcpInstructions({ configRoot, homeDir, env = process.env } = {}) {
  const drives = listMountedDrivesReadOnly({ configRoot, homeDir, env });
  if (drives.length === 0) {
    return "No Hivra Drive mounted yet; user can run `hivra-drive init`.";
  }
  const shown = drives.slice(0, MAX_INLINE_DRIVES).map((d) => `${d.slug} (${d.mountPath})`);
  const extra = drives.length > MAX_INLINE_DRIVES ? ` (+${drives.length - MAX_INLINE_DRIVES} more; call hivra_drive_list)` : "";
  return `Mounted Hivra Drives: ${shown.join(", ")}${extra}. Even when working in another repo, use hivra_drive_list / hivra_drive_search / hivra_drive_read / hivra_drive_write whenever the user asks for shared cross-agent docs, memory, skills, or handoffs.`;
}

export function buildDriveSessionStartLine({ configRoot, homeDir, env = process.env } = {}) {
  const drives = listMountedDrivesReadOnly({ configRoot, homeDir, env });
  if (drives.length === 0) return null;
  const shown = drives.slice(0, MAX_INLINE_DRIVES).map((d) => `${d.slug} (${d.mountPath})`);
  const extra = drives.length > MAX_INLINE_DRIVES ? ` (+${drives.length - MAX_INLINE_DRIVES} more)` : "";
  return `[HIVRA DRIVE] Mounted: ${shown.join(", ")}${extra}. Use hivra_drive_list / hivra_drive_search for shared cross-agent files, skills, or handoffs.`;
}

export async function handleDriveMcpMessage(msg, ctx = {}) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
  }
  const isNotification = !Object.hasOwn(msg, "id") || msg.id === undefined;
  if (msg.method === "notifications/initialized" || msg.method === "notifications/cancelled") {
    return null;
  }
  if (msg.method === "initialize") {
    if (ctx && typeof ctx === "object" && Object.isExtensible(ctx)) {
      const rawClientName = msg.params?.clientInfo?.name;
      const cleaned =
        typeof rawClientName === "string" && rawClientName.trim()
          ? rawClientName.trim().replace(/[\r\n\t]+/g, " ").slice(0, 64)
          : null;
      ctx.clientInfoName = cleaned;
    }
    const driveSummary = buildDriveMcpInstructions(ctx);
    return {
      jsonrpc: "2.0",
      id: msg.id ?? null,
      result: {
        protocolVersion: typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: "hivra-drive", version: "0.1.0" },
        instructions: [
          "Hivra Drive standalone MCP server: shared native POSIX drive for humans and AI agents with 5-class auto-merge, immutable history, 30-day soft trash, and secret isolation.",
          driveSummary,
        ].join("\n"),
      },
    };
  }
  if (msg.method === "ping") {
    return isNotification ? null : { jsonrpc: "2.0", id: msg.id, result: {} };
  }
  if (msg.method === "tools/list") {
    return isNotification ? null : { jsonrpc: "2.0", id: msg.id, result: { tools: HIVRA_DRIVE_MCP_TOOLS } };
  }
  if (msg.method === "tools/call") {
    const toolName = msg.params?.name;
    const rawArgs = msg.params?.arguments;
    if (
      typeof toolName !== "string" ||
      !toolName.trim() ||
      (rawArgs !== undefined && (typeof rawArgs !== "object" || rawArgs === null || Array.isArray(rawArgs)))
    ) {
      return isNotification
        ? null
        : { jsonrpc: "2.0", id: msg.id, error: { code: -32602, message: "Invalid params" } };
    }
    const result = await callDriveMcpTool(toolName, rawArgs ?? {}, ctx);
    return isNotification ? null : { jsonrpc: "2.0", id: msg.id, result };
  }
  if (isNotification) return null;
  return { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `Method not found: ${msg.method}` } };
}

export function startDriveMcpStdio({
  configRoot,
  homeDir,
  env = process.env,
  cwd = process.cwd(),
  input = process.stdin,
  output = process.stdout,
} = {}) {
  const ctx = { configRoot, homeDir, env, cwd };
  const rl = readline.createInterface({ input, crlfDelay: Infinity, terminal: false });
  const safeWrite = (payload) => {
    if (output.destroyed || output.writableEnded) return;
    try {
      output.write(`${JSON.stringify(payload)}\n`);
    } catch {}
  };
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      safeWrite({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }
    void (async () => {
      const resp = await handleDriveMcpMessage(parsed, ctx);
      if (resp !== null) safeWrite(resp);
    })().catch(() => {});
  });
  return rl;
}
