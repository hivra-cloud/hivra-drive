import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { resolveStandaloneDriveMcpEntry } from "../src/agent-registry.mjs";
import { runStandaloneDriveCli } from "../src/cli-runner.mjs";
import {
  getDriveStatus,
  initDrive,
  manageDriveConflicts,
  readDriveFile,
  setDriveRemote,
  syncDrive,
  writeDriveFile,
} from "../src/drive-engine.mjs";
import { createDriveSyncServer } from "../src/server.mjs";

function makeTempEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-drive-cli-"));
  const homeDir = path.join(root, "home");
  const configRoot = path.join(homeDir, ".config", "hivra", "drives");
  fs.mkdirSync(homeDir, { recursive: true });
  return { root, homeDir, configRoot, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

async function runCli(argv, extra = {}) {
  let out = "";
  let err = "";
  const code = await runStandaloneDriveCli(argv, {
    commandPrefix: "hivra-drive",
    stdout: { write: (s) => (out += s) },
    stderr: { write: (s) => (err += s) },
    ...extra,
  });
  return { code, out, err };
}

test("CLI rejects unknown flags with exit 2 in both text and --json modes and serves per-subcommand --help with Examples:", async () => {
  const ctx = makeTempEnv();
  try {
    // Root unknown flag (text and --json)
    const r1 = await runCli(["--bogus-flag"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(r1.code, 2);
    assert.match(r1.err, /unknown_flag/i);

    const r2 = await runCli(["--bogus-flag", "--json"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(r2.code, 2);
    const j2 = JSON.parse(r2.out);
    assert.equal(j2.ok, false);
    assert.equal(j2.code, "unknown_flag");

    // Subcommand unknown flag (text and --json)
    const r3 = await runCli(["status", "--unknown-flag"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(r3.code, 2);
    assert.match(r3.err, /unknown_flag/i);

    const r4 = await runCli(["status", "--unknown-flag", "--json"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(r4.code, 2);
    const j4 = JSON.parse(r4.out);
    assert.equal(j4.ok, false);
    assert.equal(j4.code, "unknown_flag");

    // help / --help with unknown flag, missing option value, and --bool=invalid must all exit 2
    assert.equal((await runCli(["help", "--bogus"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot })).code, 2);
    assert.equal((await runCli(["init", "--bogus", "--help"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot })).code, 2);
    assert.equal((await runCli(["status", "--drive", "--json"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot })).code, 2);
    assert.equal((await runCli(["status", "--json=maybe"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot })).code, 2);
    assert.equal((await runCli(["init", "-verbose"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot })).code, 2);

    // Per-subcommand --help prints focused help with Examples: (not the full root listing)
    const hSearch = await runCli(["search", "--help"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(hSearch.code, 0);
    assert.match(hSearch.out, /hivra-drive search -/);
    assert.match(hSearch.out, /Examples:/);
    assert.equal(hSearch.out.includes("hivra-drive daemon install"), false);

    const hClaim = await runCli(["help", "claim"], { homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(hClaim.code, 0);
    assert.match(hClaim.out, /hivra-drive claim -/);
    assert.match(hClaim.out, /Examples:/);
  } finally {
    ctx.cleanup();
  }
});

test("CLI init auto-detects directory path arguments, scaffolds hivra-drive hints, and prefers local binary for MCP", async () => {
  const ctx = makeTempEnv();
  try {
    // Empty status message points to hivra-drive (not unshipped hivra drive)
    const emptyStatus = await getDriveStatus({ homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(emptyStatus.empty, true);
    assert.match(emptyStatus.message, /hivra-drive init/);
    assert.equal(emptyStatus.message.includes("hivra drive"), false);

    // Passing a directory path to init auto-detects mountPath and derives slug
    const targetDir = path.join(ctx.root, "custom-shared-dir");
    const initRes = await runCli(["init", targetDir, "--no-link", "--json"], {
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(initRes.code, 0);
    const parsed = JSON.parse(initRes.out);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.data.slug, "custom-shared-dir");
    assert.equal(fs.realpathSync(parsed.data.mountPath), fs.realpathSync(targetDir));

    // Scaffolded AGENTS.md and CLAUDE.md reference hivra-drive (not hivra drive)
    const agentsMd = fs.readFileSync(path.join(targetDir, "AGENTS.md"), "utf8");
    const claudeMd = fs.readFileSync(path.join(targetDir, "CLAUDE.md"), "utf8");
    assert.match(agentsMd, /hivra-drive status --json/);
    assert.match(claudeMd, /hivra-drive sync --json/);
    assert.equal(agentsMd.includes("hivra drive "), false);
    assert.equal(claudeMd.includes("hivra drive "), false);

    // resolveStandaloneDriveMcpEntry without binPath resolves local package bin/hivra-drive.mjs instead of unpublished npx
    const localMcp = resolveStandaloneDriveMcpEntry({ env: { PATH: "/nonexistent-bin-dir" } });
    assert.equal(localMcp.command, "node");
    assert.ok(localMcp.args[0].endsWith(path.join("bin", "hivra-drive.mjs")));
    assert.equal(localMcp.args[1], "mcp");
  } finally {
    ctx.cleanup();
  }
});

test("Pull collision records winnerSide='theirs', resolves --keep ours/theirs accurately, and exit-4 JSON envelopes set ok: false", async () => {
  const ctx = makeTempEnv();
  const srv = createDriveSyncServer({
    host: "127.0.0.1",
    port: 0,
    dataDir: path.join(ctx.root, "collision-srv"),
  });
  const addr = await srv.listen();
  try {
    const hA = path.join(ctx.root, "home-a");
    const cA = path.join(hA, ".config", "hivra", "drives");
    const hB = path.join(ctx.root, "home-b");
    const cB = path.join(hB, ".config", "hivra", "drives");
    const env = { ...process.env, HIVRA_DRIVE_AUTH_TOKEN: srv.authToken };

    initDrive({ name: "col-ws", homeDir: hA, configRoot: cA, env });
    setDriveRemote({ drive: "col-ws", remoteUrl: addr.url, homeDir: hA, configRoot: cA, env });
    writeDriveFile({ drive: "col-ws", path: "docs/line.txt", content: "base-line\n", actorAgent: "agent-a", homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "col-ws", homeDir: hA, configRoot: cA, env });

    initDrive({ name: "col-ws", homeDir: hB, configRoot: cB, env });
    setDriveRemote({ drive: "col-ws", remoteUrl: addr.url, homeDir: hB, configRoot: cB, env });
    await syncDrive({ drive: "col-ws", homeDir: hB, configRoot: cB, env });

    // Machine A updates same line and pushes to remote
    writeDriveFile({ drive: "col-ws", path: "docs/line.txt", content: "remote-winner-line\n", actorAgent: "agent-a", homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "col-ws", homeDir: hA, configRoot: cA, env });

    // Machine B makes a conflicting local edit on the same line, then syncs via CLI --json
    writeDriveFile({ drive: "col-ws", path: "docs/line.txt", content: "local-loser-line\n", actorAgent: "agent-b", homeDir: hB, configRoot: cB });
    const syncCli = await runCli(["sync", "col-ws", "--json"], { homeDir: hB, configRoot: cB, env });
    assert.equal(syncCli.code, 4);
    const syncJson = JSON.parse(syncCli.out);
    assert.equal(syncJson.ok, false, "Exit-4 sync JSON envelope must return ok: false");

    // status --json and conflicts --json on exit 4 must also return ok: false
    const statusCli = await runCli(["status", "col-ws", "--json"], { homeDir: hB, configRoot: cB, env });
    assert.equal(statusCli.code, 4);
    assert.equal(JSON.parse(statusCli.out).ok, false);

    const cnfCli = await runCli(["conflicts", "--drive", "col-ws", "--json"], { homeDir: hB, configRoot: cB, env });
    assert.equal(cnfCli.code, 4);
    const cnfJson = JSON.parse(cnfCli.out);
    assert.equal(cnfJson.ok, false);
    assert.equal(cnfJson.data.conflicts.length, 1);
    const cnf = cnfJson.data.conflicts[0];
    assert.equal(cnf.winnerSide, "theirs", "Pull collision where remote overwrites local must record winnerSide: 'theirs'");

    // Resolving with --keep ours MUST restore Machine B's local edits!
    manageDriveConflicts({
      drive: "col-ws",
      action: "resolve",
      conflictId: cnf.id,
      keep: "ours",
      homeDir: hB,
      configRoot: cB,
    });
    const afterKeepOurs = readDriveFile({ drive: "col-ws", path: "docs/line.txt", homeDir: hB, configRoot: cB });
    assert.equal(afterKeepOurs.content, "local-loser-line\n");
  } finally {
    await srv.close();
    ctx.cleanup();
  }
});
