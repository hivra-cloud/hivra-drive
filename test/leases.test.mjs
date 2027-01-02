import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { getDriveHistory, initDrive } from "../src/drive-engine.mjs";
import { claimDrivePath, listDriveLeases, releaseDrivePath } from "../src/leases.mjs";
import { handleDriveMcpMessage } from "../src/mcp.mjs";

function makeTempEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-drive-leases-"));
  const homeDir = path.join(root, "home");
  const configRoot = path.join(homeDir, ".config", "hivra", "drives");
  fs.mkdirSync(homeDir, { recursive: true });
  return { root, homeDir, configRoot, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

test("TTL leases: claim, renew, overlap conflict, expiry takeover, force override, and release", () => {
  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "lease-ws", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "lease-ws", homeDir: ctx.homeDir, configRoot: ctx.configRoot };
    const t0 = 1_770_000_000_000;

    // Acquire lease
    const c1 = claimDrivePath({ ...opts, path: "docs/spec.md", actor: "claude-code", ttlSeconds: 300, note: "Drafting API", nowMs: t0 });
    assert.equal(c1.renewed, false);
    assert.equal(c1.actor, "claude-code");
    assert.ok(fs.existsSync(path.join(info.mountPath, ".hivra-drive", "leases.jsonl")));

    // Same actor renews idempotently
    const c2 = claimDrivePath({ ...opts, path: "docs/spec.md", actor: "claude-code", ttlSeconds: 600, nowMs: t0 + 10_000 });
    assert.equal(c2.renewed, true);
    assert.equal(c2.leaseId, c1.leaseId);

    // Competing actor blocked on exact path and overlapping parent folder
    assert.throws(
      () => claimDrivePath({ ...opts, path: "docs/spec.md", actor: "codex", ttlSeconds: 300, nowMs: t0 + 20_000 }),
      { code: "path_already_claimed", exitCode: 4 },
    );
    assert.throws(
      () => claimDrivePath({ ...opts, path: "docs", actor: "codex", ttlSeconds: 300, nowMs: t0 + 20_000 }),
      { code: "path_already_claimed", exitCode: 4 },
    );

    // Foreign actor cannot release without force
    assert.throws(
      () => releaseDrivePath({ ...opts, path: "docs/spec.md", actor: "codex", nowMs: t0 + 20_000 }),
      { code: "lease_owned_by_other_actor", exitCode: 3 },
    );

    // After TTL expiry, another actor can claim cleanly
    const c3 = claimDrivePath({ ...opts, path: "docs/spec.md", actor: "codex", ttlSeconds: 120, nowMs: t0 + 700_000 });
    assert.equal(c3.actor, "codex");
    assert.equal(c3.renewed, false);

    // Force override replaces active lease
    const c4 = claimDrivePath({ ...opts, path: "docs/spec.md", actor: "cursor", ttlSeconds: 120, force: true, nowMs: t0 + 705_000 });
    assert.equal(c4.overriddenLeaseId, c3.leaseId);

    const listed = listDriveLeases({ ...opts, nowMs: t0 + 710_000 });
    assert.equal(listed.activeCount, 1);
    assert.equal(listed.leases[0].actor, "cursor");

    const rel = releaseDrivePath({ ...opts, path: c4.leaseId, actor: "cursor", nowMs: t0 + 715_000 });
    assert.equal(rel.releasedCount, 1);
    assert.equal(listDriveLeases({ ...opts, nowMs: t0 + 716_000 }).activeCount, 0);

    // Secret path claim is rejected; case-insensitive overlap and sandbox/env-actor guards enforced
    assert.throws(
      () => claimDrivePath({ ...opts, path: ".env", actor: "claude-code", nowMs: t0 }),
      { code: "secret_file_excluded" },
    );
    claimDrivePath({ ...opts, path: "docs/CaseCheck.md", actor: "claude-code", ttlSeconds: 300, nowMs: t0 });
    assert.throws(
      () => claimDrivePath({ ...opts, path: "docs/casecheck.md", actor: "codex", ttlSeconds: 300, nowMs: t0 + 1000 }),
      { code: "path_already_claimed", exitCode: 4 },
    );
    assert.throws(
      () => releaseDrivePath({ ...opts, path: "docs/CaseCheck.md", env: { HIVRA_AGENT_NAME: "codex" }, nowMs: t0 + 1000 }),
      { code: "lease_owned_by_other_actor", exitCode: 3 },
    );
    assert.throws(
      () => claimDrivePath({ ...opts, path: "AGENTS.md", actor: "sandbox", isSandboxToken: true, nowMs: t0 }),
      { code: "protected_instruction_path", exitCode: 3 },
    );
    assert.throws(
      () => claimDrivePath({ ...opts, path: "docs/CaseCheck.md", actor: "sandbox", isSandboxToken: true, force: true, nowMs: t0 + 1000 }),
      { code: "insufficient_scope", exitCode: 3 },
    );
  } finally {
    ctx.cleanup();
  }
});

test("MCP attribution supports actor alias, initialize.clientInfo.name, HIVRA_AGENT_NAME, and lease tools", async () => {
  const ctx = makeTempEnv();
  try {
    initDrive({ name: "mcp-attr", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const sessionCtx = { homeDir: ctx.homeDir, configRoot: ctx.configRoot, env: { HIVRA_AGENT_NAME: "env-agent" } };

    // 1. initialize captures clientInfo.name
    const initResp = await handleDriveMcpMessage(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "claude-code", version: "2.0" } },
      },
      sessionCtx,
    );
    assert.ok(initResp.result.capabilities.tools);

    // 2. Write with omitted actor uses clientInfo.name ("claude-code")
    await handleDriveMcpMessage(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "hivra_drive_write", arguments: { drive: "mcp-attr", path: "docs/handoff.md", content: "# Step 1\n" } },
      },
      sessionCtx,
    );

    // 3. Write with `actor` alias (not only `actorAgent`) is honored
    await handleDriveMcpMessage(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "hivra_drive_write",
          arguments: { drive: "mcp-attr", path: "docs/handoff.md", content: "# Step 2\n", actor: "codex-cli" },
        },
      },
      sessionCtx,
    );

    // 4. Separate uninitialized session falls back to HIVRA_AGENT_NAME
    const envOnlyCtx = { homeDir: ctx.homeDir, configRoot: ctx.configRoot, env: { HIVRA_AGENT_NAME: "gemini-cli" } };
    await handleDriveMcpMessage(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "hivra_drive_write", arguments: { drive: "mcp-attr", path: "docs/handoff.md", content: "# Step 3\n" } },
      },
      envOnlyCtx,
    );

    const hist = getDriveHistory({ drive: "mcp-attr", path: "docs/handoff.md", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const actors = hist.revisions.map((r) => r.actor.agent);
    assert.deepEqual(actors, ["gemini-cli", "codex-cli", "claude-code"]);

    // 5. MCP claim / leases / release roundtrip uses session clientInfo.name
    const claimResp = await handleDriveMcpMessage(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "hivra_drive_claim", arguments: { drive: "mcp-attr", path: "docs/handoff.md", ttlSeconds: 300 } },
      },
      sessionCtx,
    );
    assert.equal(claimResp.result.structuredContent.actor, "claude-code");

    const listResp = await handleDriveMcpMessage(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "hivra_drive_leases", arguments: { drive: "mcp-attr" } },
      },
      sessionCtx,
    );
    assert.equal(listResp.result.structuredContent.activeCount, 1);

    const relResp = await handleDriveMcpMessage(
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "hivra_drive_release", arguments: { drive: "mcp-attr", path: "docs/handoff.md" } },
      },
      sessionCtx,
    );
    assert.equal(relResp.result.structuredContent.releasedCount, 1);
  } finally {
    ctx.cleanup();
  }
});
