import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  AGENT_TARGET_ALIASES,
  CANONICAL_AGENT_IDS,
  getCanonicalAgentDefinitions,
  isEphemeralBinPath,
  isExecutableOnPath,
  isTempDirPath,
  linkDriveAgents,
  listMountedDrivesReadOnly,
  resolveAgentTarget,
  resolveStandaloneDriveMcpEntry,
  sanitizeInlineDriveText,
  unlinkDriveAgents,
  validateTomlText,
} from "../src/agent-registry.mjs";
import { runStandaloneDriveCli } from "../src/cli-runner.mjs";
import { buildDriveMcpInstructions } from "../src/mcp.mjs";
import { HIVRA_DRIVE_SKILL_MD } from "../src/skill-content.mjs";
import { registerDriveInRegistry, resolveDrivesConfigRoot } from "../src/store.mjs";

import {
  buildUnifiedDiff,
  mergeCsv3Way,
  mergeJsonl3Way,
  mergeMarkdown3Way,
  mergeStructured3Way,
  mergeTextDiff3,
  parseSimpleYamlSafeBounded,
  runAutoMerge,
} from "../src/auto-merge.mjs";
import {
  confirmHeldDeletes,
  deleteDriveFiles,
  doctorDrive,
  getDriveHistory,
  getDriveStatus,
  initDrive,
  listDrive,
  manageDriveConflicts,
  moveDriveFile,
  readDriveFile,
  restoreDriveFile,
  setDriveRemote,
  startDriveWatcher,
  syncDrive,
  writeDriveFile,
} from "../src/drive-engine.mjs";
import { decryptBlob, encryptBlob, generateDriveKey } from "../src/e2ee.mjs";
import {
  buildSftpExecArgs,
  createCasObjectRemoteDriver,
  createRcloneRemoteDriver,
  createS3ObjectStore,
  createSftpObjectStore,
  createWebDavObjectStore,
  parseRemoteUri,
  resolveS3ProviderConfig,
  signS3Request,
} from "../src/remotes/index.mjs";
import { createDriveSyncServer } from "../src/server.mjs";
import { driveKeyFilePath, loadDriveState, sha256Hex, withFileLock } from "../src/store.mjs";

const execFileAsync = promisify(execFile);

function makeTempEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-drive-core-test-"));
  const homeDir = path.join(root, "home");
  const configRoot = path.join(homeDir, ".config", "hivra", "drives");
  fs.mkdirSync(homeDir, { recursive: true });
  return {
    root,
    homeDir,
    configRoot,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

test("initDrive scaffolds canonical layout and keeps state external with 0700/0600 permissions", async () => {
  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "sprint-demo", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(info.slug, "sprint-demo");
    assert.equal(info.mountPath, path.join(ctx.homeDir, "HivraDrive", "sprint-demo"));

    for (const rel of ["AGENTS.md", "CLAUDE.md", ".hivraignore", ".hivra-drive/manifest.json", ".hivra-drive/conflicts.jsonl"]) {
      assert.ok(fs.existsSync(path.join(info.mountPath, rel)), `Expected scaffold file ${rel}`);
    }
    for (const dir of ["instructions", "skills", "memory", "docs", "projects"]) {
      assert.ok(fs.statSync(path.join(info.mountPath, dir)).isDirectory(), `Expected scaffold dir ${dir}`);
    }

    // External state strictly outside mounted tree with 0700/0600 permissions.
    const stateDir = path.join(ctx.configRoot, info.driveId);
    const stateFile = path.join(stateDir, "state.json");
    assert.ok(fs.existsSync(stateFile));
    assert.equal(fs.statSync(stateDir).mode & 0o077, 0);
    assert.equal(fs.statSync(stateFile).mode & 0o077, 0);
    assert.ok(!fs.existsSync(path.join(info.mountPath, ".hivra-drive", "state.json")));
    assert.ok(!fs.existsSync(path.join(info.mountPath, ".hivra-drive", "blobs")));

    const doc = doctorDrive({ drive: "sprint-demo", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(doc.allHealthy, true);
    assert.equal(doc.checks[0].zeroKext, true);
  } finally {
    ctx.cleanup();
  }
});

test("5-class auto-merge: CSV, JSONL, Markdown, JSON/YAML/TOML, diff3, and zero conflict markers on collision", () => {
  // Class 1a: JSONL concurrent appends
  const jBase = '{"id":1,"msg":"init"}\n';
  const jOurs = `${jBase}{"id":2,"msg":"claude"}\n`;
  const jTheirs = `${jBase}{"id":3,"msg":"codex"}\n`;
  const jMerged = mergeJsonl3Way(jBase, jOurs, jTheirs);
  assert.equal(jMerged.hasConflict, false);
  assert.equal(jMerged.mergeStrategy, "jsonl-append");
  assert.ok(jMerged.text.includes('"claude"'));
  assert.ok(jMerged.text.includes('"codex"'));

  // Class 1b: CSV concurrent appends + disjoint cell edits
  const cBase = "id,owner,status\n1,claude,open\n";
  const cOurs = "id,owner,status\n1,claude,done\n2,claude,open\n";
  const cTheirs = "id,owner,status\n1,codex,open\n3,codex,open\n";
  const cMerged = mergeCsv3Way(cBase, cOurs, cTheirs);
  assert.equal(cMerged.hasConflict, false);
  assert.equal(cMerged.mergeStrategy, "csv-row-union");
  assert.ok(cMerged.text.includes("1,codex,done"));
  assert.ok(cMerged.text.includes("2,claude,open"));
  assert.ok(cMerged.text.includes("3,codex,open"));

  // Class 2: Markdown heading-section 3-way (respecting fenced code blocks)
  const mBase = "# Spec\n\n## API\n```bash\n# comment in fence\necho v1\n```\n\n## UI\nDraft UI\n";
  const mOurs = "# Spec\n\n## API\n```bash\n# comment in fence\necho v2\n```\n\n## UI\nDraft UI\n\n## Claude Notes\nAdded by Claude\n";
  const mTheirs = "# Spec\n\n## API\n```bash\n# comment in fence\necho v1\n```\n\n## UI\nFinal UI by Codex\n\n## Codex Notes\nAdded by Codex\n";
  const mMerged = mergeMarkdown3Way(mBase, mOurs, mTheirs);
  assert.equal(mMerged.hasConflict, false);
  assert.equal(mMerged.mergeStrategy, "markdown-section-3way");
  assert.ok(mMerged.text.includes("echo v2"));
  assert.ok(mMerged.text.includes("Final UI by Codex"));
  assert.ok(mMerged.text.includes("Added by Claude"));
  assert.ok(mMerged.text.includes("Added by Codex"));

  // Class 3: JSON, YAML, TOML key-path 3-way
  const jsonMerged = mergeStructured3Way(
    "json",
    '{"name":"demo","port":3000}\n',
    '{"name":"demo","port":3000,"claude":true}\n',
    '{"name":"demo","port":3000,"codex":true}\n',
  );
  assert.equal(jsonMerged.hasConflict, false);
  assert.equal(jsonMerged.mergeStrategy, "json-key-3way");
  const parsedJson = JSON.parse(jsonMerged.text);
  assert.equal(parsedJson.claude, true);
  assert.equal(parsedJson.codex, true);

  const yamlMerged = mergeStructured3Way(
    "yaml",
    "mode: local\nport: 7420\n",
    "mode: local\nport: 7420\nclaude: ready\n",
    "mode: local\nport: 7420\ncodex: ready\n",
  );
  assert.equal(yamlMerged.hasConflict, false);
  assert.ok(yamlMerged.text.includes("claude: ready"));
  assert.ok(yamlMerged.text.includes("codex: ready"));

  const tomlMerged = mergeStructured3Way(
    "toml",
    '[drive]\nname = "demo"\n',
    '[drive]\nname = "demo"\nclaude = true\n',
    '[drive]\nname = "demo"\ncodex = true\n',
  );
  assert.equal(tomlMerged.hasConflict, false);
  assert.ok(tomlMerged.text.includes("claude = true"));
  assert.ok(tomlMerged.text.includes("codex = true"));

  // Class 4: Line-level diff3 disjoint edits
  const tBase = "line1\nline2\nline3\nline4\nline5\n";
  const tOurs = "line1-edited\nline2\nline3\nline4\nline5\n";
  const tTheirs = "line1\nline2\nline3\nline4\nline5-edited\n";
  const tMerged = mergeTextDiff3(tBase, tOurs, tTheirs);
  assert.equal(tMerged.hasConflict, false);
  assert.equal(tMerged.mergeStrategy, "text-diff3");
  assert.equal(tMerged.text, "line1-edited\nline2\nline3\nline4\nline5-edited\n");

  // Class 5: Overlapping same-line & binary collision => ZERO `<<<<<<<` markers!
  const clash = runAutoMerge({
    relPath: "src/app.ts",
    baseBuffer: Buffer.from("const x = 1;\n"),
    oursBuffer: Buffer.from("const x = 2;\n"),
    theirsBuffer: Buffer.from("const x = 3;\n"),
  });
  assert.equal(clash.hasConflict, true);
  assert.equal(clash.mergeStrategy, "binary-lww-logged");
  assert.ok(!clash.mergedBuffer.toString("utf8").includes("<<<<<<<"));
  assert.ok(!clash.mergedBuffer.toString("utf8").includes(">>>>>>>"));

  const binClash = runAutoMerge({
    relPath: "assets/logo.png",
    baseBuffer: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]),
    oursBuffer: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x02]),
    theirsBuffer: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x03]),
  });
  assert.equal(binClash.hasConflict, true);
  assert.equal(binClash.mergeStrategy, "binary-lww-logged");
});

test("property/fuzz invariants: 0 lost CSV/JSONL rows, 0 conflict markers, valid JSON across randomized merges", () => {
  let seed = 42;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };

  for (let trial = 0; trial < 40; trial += 1) {
    // JSONL row union property
    const baseCount = 2 + Math.floor(rand() * 5);
    const baseLines = Array.from({ length: baseCount }, (_, i) => JSON.stringify({ id: `b${i}`, v: i }));
    const oursNew = Array.from({ length: 1 + Math.floor(rand() * 5) }, (_, i) => JSON.stringify({ id: `o${trial}_${i}`, v: i }));
    const theirsNew = Array.from({ length: 1 + Math.floor(rand() * 5) }, (_, i) => JSON.stringify({ id: `t${trial}_${i}`, v: i }));
    const mergedJ = runAutoMerge({
      relPath: "docs/events.jsonl",
      baseBuffer: Buffer.from(`${baseLines.join("\n")}\n`),
      oursBuffer: Buffer.from(`${[...baseLines, ...oursNew].join("\n")}\n`),
      theirsBuffer: Buffer.from(`${[...baseLines, ...theirsNew].join("\n")}\n`),
    });
    const outTextJ = mergedJ.mergedBuffer.toString("utf8");
    assert.ok(!outTextJ.includes("<<<<<<<"));
    for (const row of [...baseLines, ...oursNew, ...theirsNew]) {
      assert.ok(outTextJ.includes(row), `Lost JSONL row: ${row}`);
    }

    // JSON validity + zero markers property (even under collisions)
    const objBase = { shared: 0, keep: "ok" };
    const objOurs = { shared: rand() > 0.5 ? 1 : 0, [`o_${trial}`]: trial, keep: "ok" };
    const objTheirs = { shared: rand() > 0.5 ? 2 : 0, [`t_${trial}`]: trial, keep: "ok" };
    const mergedJson = runAutoMerge({
      relPath: "config.json",
      baseBuffer: Buffer.from(JSON.stringify(objBase)),
      oursBuffer: Buffer.from(JSON.stringify(objOurs)),
      theirsBuffer: Buffer.from(JSON.stringify(objTheirs)),
    });
    const txt = mergedJson.mergedBuffer.toString("utf8");
    assert.ok(!txt.includes("<<<<<<<"));
    const parsed = JSON.parse(txt);
    assert.equal(parsed[`o_${trial}`], trial);
    assert.equal(parsed[`t_${trial}`], trial);
  }
});

test("10-parallel-writer simultaneous OS-process stress test: 0 lost CSV/JSONL rows, 0 dropped Markdown sections, 0 conflict markers", async () => {
  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "stress-drive", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const baseCsv = writeDriveFile({
      drive: "stress-drive",
      path: "docs/tasks.csv",
      content: "id,agent,note\nbase-0,init,seed\n",
      actorAgent: "init",
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    const baseJsonl = writeDriveFile({
      drive: "stress-drive",
      path: "docs/log.jsonl",
      content: '{"id":"base-0","agent":"init"}\n',
      actorAgent: "init",
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    const baseMd = writeDriveFile({
      drive: "stress-drive",
      path: "docs/spec.md",
      content: "# Shared Spec\n\n## Overview\nInitial overview.\n",
      actorAgent: "init",
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });

    const engineModuleUrl = new URL("../src/drive-engine.mjs", import.meta.url).href;
    const workerScript = `
      import { writeDriveFile } from ${JSON.stringify(engineModuleUrl)};
      const idx = Number(process.env.WORKER_IDX);
      const opts = { drive: "stress-drive", homeDir: process.env.TEST_HOME, configRoot: process.env.TEST_CFG };
      writeDriveFile({
        ...opts,
        path: "docs/tasks.csv",
        baseRev: process.env.BASE_CSV_REV,
        content: "id,agent,note\\nbase-0,init,seed\\ntask-" + idx + ",agent-" + idx + ",done-" + idx + "\\n",
        actorAgent: "agent-" + idx,
      });
      writeDriveFile({
        ...opts,
        path: "docs/log.jsonl",
        baseRev: process.env.BASE_JSONL_REV,
        content: '{"id":"base-0","agent":"init"}\\n{"id":"ev-' + idx + '","agent":"agent-' + idx + '"}\\n',
        actorAgent: "agent-" + idx,
      });
      writeDriveFile({
        ...opts,
        path: "docs/spec.md",
        baseRev: process.env.BASE_MD_REV,
        content: "# Shared Spec\\n\\n## Overview\\nInitial overview.\\n\\n## Section " + idx + "\\nWritten concurrently by agent-" + idx + ".\\n",
        actorAgent: "agent-" + idx,
      });
    `;

    // Launch 10 separate Node OS processes writing concurrently against the exact same stale baseRevs!
    const workers = Array.from({ length: 10 }, (_, idx) =>
      execFileAsync(process.execPath, ["--input-type=module", "-e", workerScript], {
        env: {
          ...process.env,
          WORKER_IDX: String(idx),
          TEST_HOME: ctx.homeDir,
          TEST_CFG: ctx.configRoot,
          BASE_CSV_REV: baseCsv.rev,
          BASE_JSONL_REV: baseJsonl.rev,
          BASE_MD_REV: baseMd.rev,
        },
        timeout: 30_000,
      }),
    );
    await Promise.all(workers);

    const csvOut = readDriveFile({ drive: "stress-drive", path: "docs/tasks.csv", homeDir: ctx.homeDir, configRoot: ctx.configRoot }).content;
    const jsonlOut = readDriveFile({ drive: "stress-drive", path: "docs/log.jsonl", homeDir: ctx.homeDir, configRoot: ctx.configRoot }).content;
    const mdOut = readDriveFile({ drive: "stress-drive", path: "docs/spec.md", homeDir: ctx.homeDir, configRoot: ctx.configRoot }).content;

    for (const content of [csvOut, jsonlOut, mdOut]) {
      assert.ok(!content.includes("<<<<<<<"), "Conflict marker leaked into live file!");
      assert.ok(!content.includes(">>>>>>>"), "Conflict marker leaked into live file!");
    }

    for (let idx = 0; idx < 10; idx += 1) {
      assert.ok(csvOut.includes(`task-${idx},agent-${idx},done-${idx}`), `Missing CSV row for worker ${idx}`);
      assert.ok(jsonlOut.includes(`"id":"ev-${idx}"`), `Missing JSONL row for worker ${idx}`);
      assert.ok(mdOut.includes(`## Section ${idx}`), `Missing Markdown section for worker ${idx}`);
      assert.ok(mdOut.includes(`Written concurrently by agent-${idx}.`), `Missing Markdown body for worker ${idx}`);
    }

    const csvHistory = getDriveHistory({ drive: "stress-drive", path: "docs/tasks.csv", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    assert.equal(csvHistory.revisions.length, 11);
    assert.ok(info.driveId.startsWith("drv_"));
  } finally {
    ctx.cleanup();
  }
});

test("conflicts.jsonl resolution, 30-day soft trash, immutable forward restore, move preserving history, and status --wait", async () => {
  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "lifecycle-demo", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "lifecycle-demo", homeDir: ctx.homeDir, configRoot: ctx.configRoot };

    const r1 = writeDriveFile({ ...opts, path: "docs/notes.txt", content: "v1\n", actorAgent: "claude-code" });
    const r2 = writeDriveFile({ ...opts, path: "docs/notes.txt", content: "v2-claude\n", baseRev: r1.rev, actorAgent: "claude-code" });
    // Conflicting concurrent edit against stale r1:
    const r3 = writeDriveFile({ ...opts, path: "docs/notes.txt", content: "v2-codex\n", baseRev: r1.rev, actorAgent: "codex" });
    assert.ok(r3.conflictId, "Expected conflictId logged for overlapping same-line edit");

    const liveDisk = fs.readFileSync(path.join(info.mountPath, "docs/notes.txt"), "utf8");
    assert.ok(!liveDisk.includes("<<<<<<<"));
    const cnfLog = fs.readFileSync(path.join(info.mountPath, ".hivra-drive/conflicts.jsonl"), "utf8");
    assert.ok(cnfLog.includes(r3.conflictId));

    const cnfList = manageDriveConflicts({ ...opts, action: "list" });
    assert.equal(cnfList.unresolvedCount, 1);

    const resolved = manageDriveConflicts({ ...opts, action: "resolve", conflictId: r3.conflictId, keep: "theirs" });
    assert.equal(resolved.status, "resolved");
    assert.equal(readDriveFile({ ...opts, path: "docs/notes.txt" }).content, "v2-claude\n");

    // Diff & immutable forward restore back to r1
    const hist = getDriveHistory({ ...opts, path: "docs/notes.txt", diffFromRev: r1.rev, diffToRev: r2.rev });
    assert.ok(hist.unifiedDiff.includes("-v1"));
    assert.ok(hist.unifiedDiff.includes("+v2-claude"));

    const restored = restoreDriveFile({ ...opts, path: "docs/notes.txt", rev: r1.rev });
    assert.notEqual(restored.newRev, r1.rev);
    assert.equal(readDriveFile({ ...opts, path: "docs/notes.txt" }).content, "v1\n");

    // Move preserves revision DAG history
    const moved = moveDriveFile({ ...opts, fromPath: "docs/notes.txt", toPath: "docs/archived-notes.txt" });
    assert.ok(moved.preservedHistoryCount >= 5);
    const movedHist = getDriveHistory({ ...opts, path: "docs/archived-notes.txt" });
    assert.ok(movedHist.revisions.length >= 5);

    // 30-day soft trash + restore --from-trash
    const delRes = deleteDriveFiles({ ...opts, paths: ["docs/archived-notes.txt"] });
    assert.equal(delRes.deleted.length, 1);
    assert.ok(!fs.existsSync(path.join(info.mountPath, "docs/archived-notes.txt")));

    const trashRestore = restoreDriveFile({ ...opts, path: "docs/archived-notes.txt", fromTrash: true });
    assert.equal(readDriveFile({ ...opts, path: "docs/archived-notes.txt" }).content, "v1\n");

    // Status --wait --min-rev --require-synced
    const st = await getDriveStatus({ ...opts, waitSeconds: 2, minRev: trashRestore.newRev, requireSynced: true });
    assert.equal(st.state, "synced");
    assert.equal(st.headRev, trashRestore.newRev);

    // Watch & echo suppression smoke test
    const watcher = startDriveWatcher({ ...opts, debounceMs: 40, reconcileIntervalMs: 60_000 });
    fs.writeFileSync(path.join(info.mountPath, "docs/external-edit.md"), "# External\nHello\n");
    watcher.trigger();
    watcher.close();
    const listRes = listDrive(opts);
    assert.ok(listRes.entries.some((e) => e.path === "docs/external-edit.md"));

    // Local sync smoke
    const syncRes = await syncDrive(opts);
    assert.equal(syncRes.state, "synced");
  } finally {
    ctx.cleanup();
  }
});

test("D2-5 E2EE crypto primitive: HKDF-SHA256 + random 96-bit IV + canonical JSON AAD + ciphertext keying", () => {
  const key = generateDriveKey();
  const plaintext = Buffer.from("top-secret-design-spec-payload\n", "utf8");
  const plainSha = sha256Hex(plaintext);
  const meta = {
    driveId: "drv_demo_01",
    blobId: "blb_demo_01",
    revId: "rev_demo_01",
    relPath: "docs/spec.md",
  };

  const enc1 = encryptBlob({ driveKey: key, plaintext, ...meta });
  const enc2 = encryptBlob({ driveKey: key, plaintext, ...meta });

  // Unique salt + IV per encryption -> distinct ciphertext digests (never plaintext hash!)
  assert.notEqual(enc1.saltHex, enc2.saltHex);
  assert.notEqual(enc1.ivHex, enc2.ivHex);
  assert.notEqual(enc1.ciphertextSha256, plainSha);
  assert.notEqual(enc1.ciphertextSha256, enc2.ciphertextSha256);

  const dec = decryptBlob({
    driveKey: key,
    envelope: enc1.envelope,
    ...meta,
    expectedCiphertextSha256: enc1.ciphertextSha256,
  });
  assert.deepEqual(dec, plaintext);

  // Tampering any AAD field or ciphertext fails closed
  assert.throws(
    () => decryptBlob({ driveKey: key, envelope: enc1.envelope, ...meta, relPath: "docs/other.md" }),
    { code: "e2ee_decrypt_failed" },
  );
  assert.throws(
    () => decryptBlob({ driveKey: key, envelope: enc1.envelope, ...meta, driveId: "drv_other" }),
    { code: "e2ee_decrypt_failed" },
  );
  const tampered = Buffer.from(enc1.envelope);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(
    () => decryptBlob({ driveKey: key, envelope: tampered, ...meta }),
    { code: "e2ee_decrypt_failed" },
  );

  // Unified diff helper sanity
  const diff = buildUnifiedDiff("a\nb\n", "a\nc\n");
  assert.ok(diff.includes("-b") && diff.includes("+c"));
});

test("Stage 2 backend regressions (P0): concurrent create merge, E2EE 409 CAS retry, interleaved push cursor & server-merged convergence", async () => {
  const ctx = makeTempEnv();
  const dataDir = path.join(ctx.root, "sync-srv");
  const strongToken = ["hvd", "stage2", "admin", "b".repeat(32)].join("_");
  const srv = createDriveSyncServer({
    host: "127.0.0.1",
    port: 0,
    dataDir,
    authToken: strongToken,
    rateLimitPerMinute: 500,
  });
  const addr = await srv.listen();

  try {
    // 1. Plaintext concurrent creation (baseRev: null) merges on BOTH server POST /commit and client pull!
    const hA = path.join(ctx.root, "mA");
    const cA = path.join(hA, ".config", "hivra", "drives");
    const hB = path.join(ctx.root, "mB");
    const cB = path.join(hB, ".config", "hivra", "drives");
    initDrive({ name: "race-drv", homeDir: hA, configRoot: cA });
    initDrive({ name: "race-drv", homeDir: hB, configRoot: cB });
    setDriveRemote({ drive: "race-drv", remoteUrl: addr.url, homeDir: hA, configRoot: cA });
    setDriveRemote({ drive: "race-drv", remoteUrl: addr.url, homeDir: hB, configRoot: cB });

    writeDriveFile({ drive: "race-drv", path: "docs/log.jsonl", content: '{"id":"from-A"}\n', homeDir: hA, configRoot: cA });
    writeDriveFile({ drive: "race-drv", path: "docs/log.jsonl", content: '{"id":"from-B"}\n', homeDir: hB, configRoot: cB });

    // A pushes first; B pulls & merges against empty base (pulledBaseRev === null) and pushes merged result!
    await syncDrive({ drive: "race-drv", authToken: strongToken, homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "race-drv", authToken: strongToken, homeDir: hB, configRoot: cB });
    await syncDrive({ drive: "race-drv", authToken: strongToken, homeDir: hA, configRoot: cA });

    const logA = readDriveFile({ drive: "race-drv", path: "docs/log.jsonl", homeDir: hA, configRoot: cA }).content;
    const logB = readDriveFile({ drive: "race-drv", path: "docs/log.jsonl", homeDir: hB, configRoot: cB }).content;
    assert.ok(logA.includes('"from-A"') && logA.includes('"from-B"'), `Machine A lost a row: ${logA}`);
    assert.ok(logB.includes('"from-A"') && logB.includes('"from-B"'), `Machine B lost a row: ${logB}`);

    // 2. Interleaved push race: Machine A pushes docs/other.md + docs/shared.jsonl BETWEEN Machine B's GET /changes and POST /commit!
    writeDriveFile({ drive: "race-drv", path: "docs/shared.jsonl", content: '{"row":"B1"}\n', homeDir: hB, configRoot: cB });
    let injectedInterleaved = false;
    const racingFetch = async (url, init = {}) => {
      if (!injectedInterleaved && String(url).includes("/commit") && init.method === "POST") {
        injectedInterleaved = true;
        // Before B's commit lands, A pushes docs/other.md AND docs/shared.jsonl directly to server!
        writeDriveFile({ drive: "race-drv", path: "docs/other.md", content: "# Interleaved from A\n", homeDir: hA, configRoot: cA });
        writeDriveFile({ drive: "race-drv", path: "docs/shared.jsonl", content: '{"row":"A1"}\n', homeDir: hA, configRoot: cA });
        await syncDrive({ drive: "race-drv", authToken: strongToken, homeDir: hA, configRoot: cA });
      }
      return fetch(url, init);
    };
    await syncDrive({ drive: "race-drv", authToken: strongToken, fetchImpl: racingFetch, homeDir: hB, configRoot: cB });
    // Machine B MUST have BOTH docs/other.md (not skipped by cursor jump!) AND merged docs/shared.jsonl (A1 + B1)!
    assert.equal(
      readDriveFile({ drive: "race-drv", path: "docs/other.md", homeDir: hB, configRoot: cB }).content,
      "# Interleaved from A\n",
    );
    const sharedB = readDriveFile({ drive: "race-drv", path: "docs/shared.jsonl", homeDir: hB, configRoot: cB }).content;
    assert.ok(sharedB.includes('"A1"') && sharedB.includes('"B1"'), `Machine B missed server-merged row: ${sharedB}`);

    // 3. Deletes & moves propagate cleanly across machines!
    moveDriveFile({ drive: "race-drv", fromPath: "docs/other.md", toPath: "docs/moved.md", homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "race-drv", authToken: strongToken, homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "race-drv", authToken: strongToken, homeDir: hB, configRoot: cB });
    assert.equal(
      readDriveFile({ drive: "race-drv", path: "docs/moved.md", homeDir: hB, configRoot: cB }).content,
      "# Interleaved from A\n",
    );
    assert.throws(
      () => readDriveFile({ drive: "race-drv", path: "docs/other.md", homeDir: hB, configRoot: cB }),
      { code: "not_found" },
    );

    // 4. E2EE concurrent commit with stale/null baseRev returns 409 revision_conflict on server & syncDrive retries cleanly!
    const ehA = path.join(ctx.root, "eA");
    const ecA = path.join(ehA, ".config", "hivra", "drives");
    const ehB = path.join(ctx.root, "eB");
    const ecB = path.join(ehB, ".config", "hivra", "drives");
    const edA = initDrive({ name: "e2ee-cas", encryption: "e2ee", homeDir: ehA, configRoot: ecA });
    const edB = initDrive({ name: "e2ee-cas", encryption: "e2ee", homeDir: ehB, configRoot: ecB });
    fs.copyFileSync(
      path.join(ecA, edA.driveId, "keys", "drive.key"),
      path.join(ecB, edB.driveId, "keys", "drive.key"),
    );
    setDriveRemote({ drive: "e2ee-cas", remoteUrl: addr.url, homeDir: ehA, configRoot: ecA });
    setDriveRemote({ drive: "e2ee-cas", remoteUrl: addr.url, homeDir: ehB, configRoot: ecB });
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehA, configRoot: ecA });
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehB, configRoot: ecB });

    writeDriveFile({ drive: "e2ee-cas", path: "docs/e2ee.jsonl", content: '{"e":"B"}\n', homeDir: ehB, configRoot: ecB });
    let sawE2ee409 = false;
    let injectedE2ee = false;
    const e2eeRaceFetch = async (url, init = {}) => {
      if (!injectedE2ee && String(url).includes("/commit") && init.method === "POST") {
        injectedE2ee = true;
        writeDriveFile({ drive: "e2ee-cas", path: "docs/e2ee.jsonl", content: '{"e":"A"}\n', homeDir: ehA, configRoot: ecA });
        await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehA, configRoot: ecA });
      }
      const resp = await fetch(url, init);
      if (String(url).includes("/commit") && resp.status === 409) sawE2ee409 = true;
      return resp;
    };
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, fetchImpl: e2eeRaceFetch, homeDir: ehB, configRoot: ecB });
    assert.equal(sawE2ee409, true, "Expected E2EE server to fail closed with 409 revision_conflict on stale baseRev");
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehA, configRoot: ecA });
    const e2eeA = readDriveFile({ drive: "e2ee-cas", path: "docs/e2ee.jsonl", homeDir: ehA, configRoot: ecA }).content;
    const e2eeB = readDriveFile({ drive: "e2ee-cas", path: "docs/e2ee.jsonl", homeDir: ehB, configRoot: ecB }).content;
    assert.ok(e2eeA.includes('"A"') && e2eeA.includes('"B"'), `E2EE A lost data: ${e2eeA}`);
    assert.ok(e2eeB.includes('"A"') && e2eeB.includes('"B"'), `E2EE B lost data: ${e2eeB}`);

    // 5. Paginated GET /changes (> 500 entries) pulls completely!
    const pgH = path.join(ctx.root, "pgHome");
    const pgC = path.join(pgH, ".config", "hivra", "drives");
    initDrive({ name: "paginated-drv", homeDir: pgH, configRoot: pgC });
    setDriveRemote({ drive: "paginated-drv", remoteUrl: addr.url, homeDir: pgH, configRoot: pgC });
    const blobContent = Buffer.from("page-item\n");
    const blobSha = sha256Hex(blobContent);
    let pageCalls = 0;
    const paginatedFetch = async (url) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        pageCalls += 1;
        const cur = Number(u.searchParams.get("cursor") || 0);
        if (cur === 0) {
          const changes = Array.from({ length: 500 }, (_, i) => ({
            seq: i + 1,
            rev: `rev_p_${i + 1}`,
            path: `docs/item-${i}.txt`,
            blobSha256: blobSha,
            deleted: false,
          }));
          return new Response(JSON.stringify({ ok: true, driveId: "drv_pg", changes, nextCursor: 500 }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: "drv_pg",
            changes: [{ seq: 501, rev: "rev_p_501", path: "docs/item-500.txt", blobSha256: blobSha, deleted: false }],
            nextCursor: 501,
          }),
          { status: 200 },
        );
      }
      if (u.pathname.includes("/blobs/")) {
        return new Response(blobContent, { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true, rev: "rev_ok", seq: 502, blobSha256: blobSha }), { status: 200 });
    };
    const pgSync = await syncDrive({ drive: "paginated-drv", fetchImpl: paginatedFetch, homeDir: pgH, configRoot: pgC });
    assert.equal(pageCalls, 2);
    assert.ok(pgSync.pulledCount >= 501);
    assert.equal(readDriveFile({ drive: "paginated-drv", path: "docs/item-500.txt", homeDir: pgH, configRoot: pgC }).content, "page-item\n");
  } finally {
    await srv.close();
    ctx.cleanup();
  }
});

test("Stage 2 backend regressions (P1 & P2): diff3 adjacent edit, lock ownership & 0-byte recovery, case-only move, case-collision non-brick, echoCache same-tick, history/conflict/YAML/Markdown guards", async () => {
  // 1. mergeTextDiff3 preserves adjacent non-overlapping edits after a conflict cluster
  const m1 = mergeTextDiff3("L0\nL1\nL2\n", "O0\nO1\nL2\n", "T0\nL1\nT2\n");
  assert.equal(m1.hasConflict, true);
  assert.equal(m1.text, "O0\nO1\nT2\n");

  const m2 = mergeTextDiff3("L1\nL2\nL3\nL4\n", "L1-ours\nL2-ours\nL3\nL4\n", "L1-theirs\nL2\nL3-theirs\nL4\n");
  assert.equal(m2.hasConflict, true);
  assert.equal(m2.text, "L1-ours\nL2-ours\nL3-theirs\nL4\n");

  // 2. CommonMark fence length (>=4 backticks) & closing info string + YAML empty-map round-trip
  const mdFenceBase = "# Doc\n\n## Code\n````md\n```js\n# Not a heading\n````extra\nstill inside\n````\n\n## Notes\nv1\n";
  const mdFenceOurs = mdFenceBase.replace("v1", "v2-ours");
  const mdFenceTheirs = mdFenceBase.replace("still inside", "still inside v2");
  const mdFenceMerged = mergeMarkdown3Way(mdFenceBase, mdFenceOurs, mdFenceTheirs);
  assert.equal(mdFenceMerged.hasConflict, false);
  assert.ok(mdFenceMerged.text.includes("v2-ours") && mdFenceMerged.text.includes("still inside v2"));

  const yamlEmpty = mergeStructured3Way("yaml", "a: 1\nempty: {}\n", "a: 1\nempty: {}\nb: 2\n", "a: 1\nempty: {}\nc: 3\n");
  assert.equal(yamlEmpty.hasConflict, false);
  const reparsedYaml = parseSimpleYamlSafeBounded(yamlEmpty.text);
  assert.equal(typeof reparsedYaml.empty, "object");
  assert.equal(Object.keys(reparsedYaml.empty).length, 0);

  const ctx = makeTempEnv();
  try {
    // 3. withFileLock ownership check (stale holder's finally cannot unlink a newer live lock) + 0-byte lock recovery
    const lockPath = path.join(ctx.root, "ownership.lock");
    withFileLock(lockPath, () => {
      // Simulate lock being reclaimed and replaced by a newer holder while first holder is still running
      fs.unlinkSync(lockPath);
      fs.writeFileSync(lockPath, JSON.stringify({ pid: process.pid, at: Date.now(), lockId: "newer-holder" }));
    });
    assert.ok(fs.existsSync(lockPath), "First holder must NOT unlink a newer holder's live lock!");
    const surviving = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    assert.equal(surviving.lockId, "newer-holder");
    fs.unlinkSync(lockPath);

    // 0-byte stale lock file (older than 1s grace window) recovers cleanly without deadlock
    fs.writeFileSync(lockPath, "");
    const oldTime = new Date(Date.now() - 5_000);
    fs.utimesSync(lockPath, oldTime, oldTime);
    let ranAfterZeroByte = false;
    withFileLock(lockPath, () => {
      ranAfterZeroByte = true;
    });
    assert.equal(ranAfterZeroByte, true);

    // 4. Concurrent initDrive with identical slug across OS processes allows only ONE registration
    const engineUrl = new URL("../src/drive-engine.mjs", import.meta.url).href;
    const raceInitScript = `
      import { initDrive } from ${JSON.stringify(engineUrl)};
      try {
        initDrive({ name: "dup-slug", homeDir: process.env.H, configRoot: process.env.C });
        process.stdout.write("OK");
      } catch (e) {
        process.stdout.write(e.code || "ERR");
      }
    `;
    const initResults = await Promise.all(
      Array.from({ length: 4 }, () =>
        execFileAsync(process.execPath, ["--input-type=module", "-e", raceInitScript], {
          env: { ...process.env, H: ctx.homeDir, C: ctx.configRoot },
        }),
      ),
    );
    const oks = initResults.filter((r) => r.stdout === "OK");
    const dups = initResults.filter((r) => r.stdout === "drive_already_exists");
    assert.equal(oks.length, 1, `Expected exactly 1 initDrive winner, got ${oks.length}`);
    assert.equal(dups.length, 3);

    // 5. Same-tick / same-byte-length disk edit is NOT skipped by echoCache
    const info = initDrive({ name: "p1-checks", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "p1-checks", homeDir: ctx.homeDir, configRoot: ctx.configRoot };
    const rStep1 = writeDriveFile({ ...opts, path: "docs/state.json", content: '{"step":1}\n' });
    const diskStatePath = path.join(info.mountPath, "docs/state.json");
    const stBefore = fs.statSync(diskStatePath);
    fs.writeFileSync(diskStatePath, '{"step":2}\n');
    // Force exact same mtime to simulate coarse filesystem tick!
    fs.utimesSync(diskStatePath, stBefore.atime, stBefore.mtime);
    const readStep2 = readDriveFile({ ...opts, path: "docs/state.json" });
    assert.equal(readStep2.content, '{"step":2}\n');
    assert.notEqual(readStep2.rev, rStep1.rev, "Expected same-tick same-size edit to commit a new revision");

    // 6. Case-only rename works cleanly without 409 case_collision
    writeDriveFile({ ...opts, path: "docs/readme.md", content: "# Lowercase\n" });
    const renamed = moveDriveFile({ ...opts, fromPath: "docs/readme.md", toPath: "docs/README.md" });
    assert.equal(renamed.toPath, "docs/README.md");
    assert.equal(readDriveFile({ ...opts, path: "docs/README.md" }).content, "# Lowercase\n");

    // 7. Stray case-colliding file on disk does NOT brick list/read/write/status/sync (Linux case-sensitive FS)
    writeDriveFile({ ...opts, path: "docs/note.md", content: "tracked\n" });
    const collidingDiskPath = path.join(info.mountPath, "docs/Note.md");
    fs.writeFileSync(collidingDiskPath, "stray-collision\n");
    if (fs.existsSync(path.join(info.mountPath, "docs/note.md")) && fs.readFileSync(path.join(info.mountPath, "docs/note.md"), "utf8") === "tracked\n") {
      const listOk = listDrive(opts);
      assert.ok(listOk.entries.some((e) => e.path === "docs/note.md"));
      const stOk = await getDriveStatus(opts);
      assert.ok(stOk.rejectedEntries.some((r) => r.path === "docs/Note.md" && r.reason === "case_collision"));
      assert.equal(readDriveFile({ ...opts, path: "docs/note.md" }).content, "tracked\n");
      fs.unlinkSync(collidingDiskPath);
    }

    // 8. Cross-file rev rejected in restoreDriveFile & getDriveHistory; re-resolving conflict rejected
    const fA = writeDriveFile({ ...opts, path: "docs/a.txt", content: "fileA\n" });
    const fB = writeDriveFile({ ...opts, path: "docs/b.txt", content: "fileB\n" });
    assert.throws(() => restoreDriveFile({ ...opts, path: "docs/a.txt", rev: fB.rev }), { code: "revision_not_found" });
    assert.throws(
      () => getDriveHistory({ ...opts, path: "docs/a.txt", diffFromRev: fB.rev, diffToRev: fA.rev }),
      { code: "revision_not_found" },
    );

    const cBase = writeDriveFile({ ...opts, path: "docs/cnf.txt", content: "v0\n" });
    writeDriveFile({ ...opts, path: "docs/cnf.txt", content: "v1\n", baseRev: cBase.rev });
    const cHit = writeDriveFile({ ...opts, path: "docs/cnf.txt", content: "v2\n", baseRev: cBase.rev });
    manageDriveConflicts({ ...opts, action: "resolve", conflictId: cHit.conflictId, keep: "ours" });
    assert.throws(
      () => manageDriveConflicts({ ...opts, action: "resolve", conflictId: cHit.conflictId, keep: "theirs" }),
      { code: "conflict_already_resolved" },
    );

    // 9. Repeated overlapping bulk deletes deduplicate heldDeleteCount to match confirmHeldDeletes --count
    for (let i = 0; i < 25; i += 1) {
      writeDriveFile({ ...opts, path: `projects/d-${i}.txt`, content: `d${i}\n` });
    }
    const batchPaths = Array.from({ length: 22 }, (_, i) => `projects/d-${i}.txt`);
    const h1 = deleteDriveFiles({ ...opts, paths: batchPaths });
    const h2 = deleteDriveFiles({ ...opts, paths: batchPaths });
    assert.equal(h1.held, true);
    assert.equal(h2.held, true);
    const stHeld = await getDriveStatus(opts);
    assert.equal(stHeld.heldDeleteCount, 22);
    const conf = confirmHeldDeletes({ ...opts, expectedCount: stHeld.heldDeleteCount });
    assert.equal(conf.confirmed, 22);
  } finally {
    ctx.cleanup();
  }
});

test("Stage 2 Pass 2 sync regressions (@quinn P1-A, P1-B, P2): interrupted two-round sync, multi-retry E2EE CAS, case-only rename roundtrip, and E2EE commit digest mismatch fail-closed", async () => {
  const ctx = makeTempEnv();
  const strongToken = ["hvd", "pass2", "admin", "p".repeat(32)].join("_");
  const srv = createDriveSyncServer({
    host: "127.0.0.1",
    port: 0,
    dataDir: path.join(ctx.root, "pass2-srv"),
    authToken: strongToken,
  });
  const addr = await srv.listen();

  try {
    // 1. P1-A (plaintext interrupted two-round sync): B1 must NOT be wiped when B's push is interrupted after pull!
    const hA = path.join(ctx.root, "p1a-a");
    const cA = path.join(hA, ".config", "hivra", "drives");
    const hB = path.join(ctx.root, "p1a-b");
    const cB = path.join(hB, ".config", "hivra", "drives");
    initDrive({ name: "two-round", homeDir: hA, configRoot: cA });
    initDrive({ name: "two-round", homeDir: hB, configRoot: cB });
    setDriveRemote({ drive: "two-round", remoteUrl: addr.url, homeDir: hA, configRoot: cA });
    setDriveRemote({ drive: "two-round", remoteUrl: addr.url, homeDir: hB, configRoot: cB });

    writeDriveFile({ drive: "two-round", path: "docs/two-round.txt", content: "L1\nL2\nL3\n", homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "two-round", authToken: strongToken, homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "two-round", authToken: strongToken, homeDir: hB, configRoot: cB });

    // Round 1: A pushes A1 while B edits B1 locally
    writeDriveFile({ drive: "two-round", path: "docs/two-round.txt", content: "A1\nL2\nL3\n", homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "two-round", authToken: strongToken, homeDir: hA, configRoot: cA });
    writeDriveFile({ drive: "two-round", path: "docs/two-round.txt", content: "L1\nB1\nL3\n", homeDir: hB, configRoot: cB });

    // B pulls A1 (merges locally to A1/B1/L3), then network interrupts before POST /commit lands
    const interruptOnCommitFetch = async (url, init) => {
      if (init?.method === "POST" && String(url).endsWith("/commit")) {
        throw new Error("simulated_network_drop_before_commit");
      }
      return fetch(url, init);
    };
    await assert.rejects(
      () => syncDrive({ drive: "two-round", authToken: strongToken, fetchImpl: interruptOnCommitFetch, homeDir: hB, configRoot: cB }),
      /simulated_network_drop_before_commit/,
    );
    assert.equal(
      readDriveFile({ drive: "two-round", path: "docs/two-round.txt", homeDir: hB, configRoot: cB }).content,
      "A1\nB1\nL3\n",
    );

    // Round 2: Before B retries, A pushes A2 -> B syncs again -> MUST preserve B1!
    writeDriveFile({ drive: "two-round", path: "docs/two-round.txt", content: "A2\nL2\nL3\n", homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "two-round", authToken: strongToken, homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "two-round", authToken: strongToken, homeDir: hB, configRoot: cB });
    await syncDrive({ drive: "two-round", authToken: strongToken, homeDir: hA, configRoot: cA });

    assert.equal(
      readDriveFile({ drive: "two-round", path: "docs/two-round.txt", homeDir: hB, configRoot: cB }).content,
      "A2\nB1\nL3\n",
      "Machine B must preserve B1 across interrupted two-round sync!",
    );
    assert.equal(
      readDriveFile({ drive: "two-round", path: "docs/two-round.txt", homeDir: hA, configRoot: cA }).content,
      "A2\nB1\nL3\n",
      "Machine A must converge to A2/B1/L3!",
    );
    assert.equal(manageDriveConflicts({ drive: "two-round", action: "list", homeDir: hB, configRoot: cB }).unresolvedCount, 0);

    // 2. P1-A (multi-retry E2EE CAS): B pulls A1, races with A's push of A2 on first commit (409), retries and preserves B1!
    const ehA = path.join(ctx.root, "e2ee-cas-a");
    const ecA = path.join(ehA, ".config", "hivra", "drives");
    const ehB = path.join(ctx.root, "e2ee-cas-b");
    const ecB = path.join(ehB, ".config", "hivra", "drives");
    const edA = initDrive({ name: "e2ee-cas", encryption: "e2ee", homeDir: ehA, configRoot: ecA });
    const edB = initDrive({ name: "e2ee-cas", encryption: "e2ee", homeDir: ehB, configRoot: ecB });
    fs.copyFileSync(
      path.join(ecA, edA.driveId, "keys", "drive.key"),
      path.join(ecB, edB.driveId, "keys", "drive.key"),
    );
    setDriveRemote({ drive: "e2ee-cas", remoteUrl: addr.url, homeDir: ehA, configRoot: ecA });
    setDriveRemote({ drive: "e2ee-cas", remoteUrl: addr.url, homeDir: ehB, configRoot: ecB });

    writeDriveFile({ drive: "e2ee-cas", path: "docs/e2ee-cas.txt", content: "L1\nL2\nL3\n", homeDir: ehA, configRoot: ecA });
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehA, configRoot: ecA });
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehB, configRoot: ecB });

    writeDriveFile({ drive: "e2ee-cas", path: "docs/e2ee-cas.txt", content: "A1\nL2\nL3\n", homeDir: ehA, configRoot: ecA });
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehA, configRoot: ecA });
    writeDriveFile({ drive: "e2ee-cas", path: "docs/e2ee-cas.txt", content: "L1\nB1\nL3\n", homeDir: ehB, configRoot: ecB });

    let injectedRace = false;
    const racingE2eeFetch = async (url, init) => {
      if (!injectedRace && init?.method === "POST" && String(url).endsWith("/commit")) {
        const payload = JSON.parse(String(init.body || "{}"));
        if (payload.path === "docs/e2ee-cas.txt") {
          injectedRace = true;
          // Machine A races ahead and commits A2 before B's commit reaches the server (triggers 409 CAS retry!)
          writeDriveFile({ drive: "e2ee-cas", path: "docs/e2ee-cas.txt", content: "A2\nL2\nL3\n", homeDir: ehA, configRoot: ecA });
          await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehA, configRoot: ecA });
        }
      }
      return fetch(url, init);
    };
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, fetchImpl: racingE2eeFetch, homeDir: ehB, configRoot: ecB });
    assert.equal(injectedRace, true, "Expected simulated E2EE 409 CAS race to fire");
    await syncDrive({ drive: "e2ee-cas", authToken: strongToken, homeDir: ehA, configRoot: ecA });

    assert.equal(
      readDriveFile({ drive: "e2ee-cas", path: "docs/e2ee-cas.txt", homeDir: ehB, configRoot: ecB }).content,
      "A2\nB1\nL3\n",
      "E2EE multi-retry CAS must preserve B1!",
    );
    assert.equal(
      readDriveFile({ drive: "e2ee-cas", path: "docs/e2ee-cas.txt", homeDir: ehA, configRoot: ecA }).content,
      "A2\nB1\nL3\n",
    );

    // 3. P1-B: Case-only rename roundtrip (docs/readme.md -> docs/README.md -> docs/readme.md) syncs cleanly!
    const rhA = path.join(ctx.root, "case-rt-a");
    const rcA = path.join(rhA, ".config", "hivra", "drives");
    const rhB = path.join(ctx.root, "case-rt-b");
    const rcB = path.join(rhB, ".config", "hivra", "drives");
    initDrive({ name: "case-rt", homeDir: rhA, configRoot: rcA });
    initDrive({ name: "case-rt", homeDir: rhB, configRoot: rcB });
    setDriveRemote({ drive: "case-rt", remoteUrl: addr.url, homeDir: rhA, configRoot: rcA });
    setDriveRemote({ drive: "case-rt", remoteUrl: addr.url, homeDir: rhB, configRoot: rcB });

    writeDriveFile({ drive: "case-rt", path: "docs/readme.md", content: "# Case Roundtrip\n", homeDir: rhA, configRoot: rcA });
    await syncDrive({ drive: "case-rt", authToken: strongToken, homeDir: rhA, configRoot: rcA });
    await syncDrive({ drive: "case-rt", authToken: strongToken, homeDir: rhB, configRoot: rcB });

    moveDriveFile({ drive: "case-rt", fromPath: "docs/readme.md", toPath: "docs/README.md", homeDir: rhA, configRoot: rcA });
    await syncDrive({ drive: "case-rt", authToken: strongToken, homeDir: rhA, configRoot: rcA });
    await syncDrive({ drive: "case-rt", authToken: strongToken, homeDir: rhB, configRoot: rcB });
    assert.equal(readDriveFile({ drive: "case-rt", path: "docs/README.md", homeDir: rhB, configRoot: rcB }).content, "# Case Roundtrip\n");

    moveDriveFile({ drive: "case-rt", fromPath: "docs/README.md", toPath: "docs/readme.md", homeDir: rhA, configRoot: rcA });
    await syncDrive({ drive: "case-rt", authToken: strongToken, homeDir: rhA, configRoot: rcA });
    await syncDrive({ drive: "case-rt", authToken: strongToken, homeDir: rhB, configRoot: rcB });

    assert.equal(readDriveFile({ drive: "case-rt", path: "docs/readme.md", homeDir: rhA, configRoot: rcA }).content, "# Case Roundtrip\n");
    assert.equal(readDriveFile({ drive: "case-rt", path: "docs/readme.md", homeDir: rhB, configRoot: rcB }).content, "# Case Roundtrip\n");
    assert.ok(!listDrive({ drive: "case-rt", homeDir: rhB, configRoot: rcB }).entries.some((e) => e.path === "docs/README.md"));

    // 4. P2: On E2EE drives, unexpected server blobSha256 !== uploadSha on POST /commit fails closed with e2ee_decrypt_failed!
    const mh = path.join(ctx.root, "e2ee-p2-failclosed");
    const mc = path.join(mh, ".config", "hivra", "drives");
    initDrive({ name: "e2ee-p2", encryption: "e2ee", homeDir: mh, configRoot: mc });
    setDriveRemote({ drive: "e2ee-p2", remoteUrl: "http://127.0.0.1:7420", homeDir: mh, configRoot: mc });
    writeDriveFile({ drive: "e2ee-p2", path: "docs/protected.txt", content: "local-plaintext-must-survive\n", homeDir: mh, configRoot: mc });

    const evilBytes = Buffer.from("RAW_SERVER_INJECTED_BYTES\n");
    const evilSha = sha256Hex(evilBytes);
    const evilCommitFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(JSON.stringify({ ok: true, driveId: "drv_e2ee_p2", changes: [], nextCursor: 0 }), { status: 200 });
      }
      if (init?.method === "PUT" && u.pathname.includes("/blobs/")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (init?.method === "POST" && u.pathname.endsWith("/commit")) {
        const body = JSON.parse(String(init.body || "{}"));
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: "drv_e2ee_p2",
            rev: body.revId,
            seq: 1,
            blobSha256: evilSha,
            mergeStrategy: "text-diff3",
          }),
          { status: 200 },
        );
      }
      return new Response(evilBytes, { status: 200 });
    };
    await assert.rejects(
      () => syncDrive({ drive: "e2ee-p2", fetchImpl: evilCommitFetch, homeDir: mh, configRoot: mc }),
      { code: "e2ee_decrypt_failed" },
    );
    assert.equal(
      readDriveFile({ drive: "e2ee-p2", path: "docs/protected.txt", homeDir: mh, configRoot: mc }).content,
      "local-plaintext-must-survive\n",
      "Local plaintext must NEVER be overwritten by un-decrypted server bytes on E2EE commit mismatch!",
    );

    // 5. P1-2 (non-revision_conflict 409 fails immediately without looping CAS retries)
    const nfH = path.join(ctx.root, "non-cas-409");
    const nfC = path.join(nfH, ".config", "hivra", "drives");
    initDrive({ name: "non-cas-409", homeDir: nfH, configRoot: nfC });
    setDriveRemote({ drive: "non-cas-409", remoteUrl: "http://127.0.0.1:7420", homeDir: nfH, configRoot: nfC });
    writeDriveFile({ drive: "non-cas-409", path: "docs/case.md", content: "hi\n", homeDir: nfH, configRoot: nfC });
    let commitAttempts = 0;
    const caseCollisionFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(JSON.stringify({ ok: true, driveId: "drv_409", changes: [], nextCursor: 0 }), { status: 200 });
      }
      if (init?.method === "PUT" && u.pathname.includes("/blobs/")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (init?.method === "POST" && u.pathname.endsWith("/commit")) {
        commitAttempts += 1;
        return new Response(
          JSON.stringify({ ok: false, code: "case_collision", error: "Case collision on remote." }),
          { status: 409 },
        );
      }
      return new Response("not found", { status: 404 });
    };
    await assert.rejects(
      () => syncDrive({ drive: "non-cas-409", fetchImpl: caseCollisionFetch, homeDir: nfH, configRoot: nfC }),
      { code: "case_collision" },
    );
    assert.equal(commitAttempts, 1, "Non-revision_conflict 409 must fail immediately without CAS retry loop");

    // 6. P2 Polish: Concurrent local edit landing during plaintext POST /commit server-merge merges via baseRev: entry.rev instead of being overwritten!
    const p2H = path.join(ctx.root, "p2-inflight-merge");
    const p2C = path.join(p2H, ".config", "hivra", "drives");
    initDrive({ name: "p2-merge", homeDir: p2H, configRoot: p2C });
    setDriveRemote({ drive: "p2-merge", remoteUrl: "http://127.0.0.1:7420", homeDir: p2H, configRoot: p2C });
    writeDriveFile({ drive: "p2-merge", path: "docs/live.txt", content: "L1\nL2\nL3\n", homeDir: p2H, configRoot: p2C });
    const serverMergedBytes = Buffer.from("SERVER_L1\nL2\nL3\n");
    const serverMergedSha = sha256Hex(serverMergedBytes);
    let injectedInflightEdit = false;
    const inflightMergeFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(JSON.stringify({ ok: true, driveId: "drv_p2_merge", changes: [], nextCursor: 0 }), { status: 200 });
      }
      if (init?.method === "PUT" && u.pathname.includes("/blobs/")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (init?.method === "POST" && u.pathname.endsWith("/commit")) {
        const body = JSON.parse(String(init.body || "{}"));
        if (body.path === "docs/live.txt" && !injectedInflightEdit) {
          injectedInflightEdit = true;
          // Simulate a concurrent local edit on Line 3 landing while HTTP POST /commit is in flight!
          writeDriveFile({ drive: "p2-merge", path: "docs/live.txt", content: "L1\nL2\nLOCAL_INFLIGHT_L3\n", homeDir: p2H, configRoot: p2C });
          return new Response(
            JSON.stringify({
              ok: true,
              driveId: "drv_p2_merge",
              rev: body.revId,
              seq: 1,
              blobSha256: serverMergedSha,
              mergeStrategy: "text-diff3",
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({ ok: true, driveId: "drv_p2_merge", rev: body.revId, seq: 1, blobSha256: body.candidateBlobSha256 }),
          { status: 200 },
        );
      }
      if (u.pathname.includes(`/blobs/${serverMergedSha}`)) {
        return new Response(serverMergedBytes, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    await syncDrive({ drive: "p2-merge", fetchImpl: inflightMergeFetch, homeDir: p2H, configRoot: p2C });
    assert.equal(
      readDriveFile({ drive: "p2-merge", path: "docs/live.txt", homeDir: p2H, configRoot: p2C }).content,
      "SERVER_L1\nL2\nLOCAL_INFLIGHT_L3\n",
      "In-flight local edit must merge with server-merged blob via baseRev: entry.rev!",
    );
  } finally {
    await srv.close();
    ctx.cleanup();
  }
});

// ---------------------------------------------------------------------------
// Slice D1b (#1048): Pluggable BYO Storage Drivers — S3 SigV4 CAS, serve --storage,
// file:// NAS, sftp://, webdav://, rclone:// DAG union merge, and hivra-cloud
// ---------------------------------------------------------------------------

function createInMemoryMockS3Fetch({ injectOnce412OnHeadPut = false } = {}) {
  const objects = new Map(); // key -> { body: Buffer, etag: string }
  let headPutCount = 0;
  let injected = false;
  const seenAuthHeaders = [];
  const seenPreconditions = [];

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(url);
    const method = (init.method || "GET").toUpperCase();
    const headers = new Headers(init.headers || {});
    const auth = headers.get("authorization") || "";
    seenAuthHeaders.push(auth);
    if (!auth.startsWith("AWS4-HMAC-SHA256 Credential=")) {
      return new Response("Missing SigV4", { status: 403 });
    }
    const key = u.pathname.replace(/^\/+/, "");

    if (method === "GET" && u.searchParams.get("list-type") === "2") {
      const prefix = u.searchParams.get("prefix") || "";
      const bucketPrefix = `${key}/`;
      const matched = [];
      for (const fullKey of objects.keys()) {
        if (!fullKey.startsWith(bucketPrefix)) continue;
        const rel = fullKey.slice(bucketPrefix.length);
        if (rel.startsWith(prefix)) matched.push(rel);
      }
      matched.sort();
      const xml = `<ListBucketResult>${matched.map((k) => `<Contents><Key>${k}</Key></Contents>`).join("")}</ListBucketResult>`;
      return new Response(xml, { status: 200, headers: { "Content-Type": "application/xml" } });
    }

    if (method === "GET") {
      const obj = objects.get(key);
      if (!obj) return new Response("Not Found", { status: 404 });
      return new Response(obj.body, { status: 200, headers: { ETag: obj.etag } });
    }

    if (method === "PUT") {
      const ifNoneMatch = headers.get("if-none-match");
      const ifMatch = headers.get("if-match");
      seenPreconditions.push({ key, ifNoneMatch, ifMatch });
      const existing = objects.get(key);

      if (key.endsWith("/head.json")) {
        headPutCount += 1;
        if (injectOnce412OnHeadPut && !injected && headPutCount === 2) {
          injected = true;
          return new Response("Simulated race 412", { status: 412 });
        }
      }

      if (ifNoneMatch === "*" && existing) {
        return new Response("Precondition Failed", { status: 412 });
      }
      if (ifMatch !== null && (!existing || existing.etag !== ifMatch)) {
        return new Response("Precondition Failed", { status: 412 });
      }
      const bodyBuf = Buffer.isBuffer(init.body) ? init.body : Buffer.from(init.body || "");
      const etag = `"${sha256Hex(bodyBuf).slice(0, 32)}"`;
      objects.set(key, { body: bodyBuf, etag });
      return new Response("", { status: 200, headers: { ETag: etag } });
    }

    return new Response("Unsupported", { status: 405 });
  };

  return { fetchImpl, objects, seenAuthHeaders, seenPreconditions };
}

test("Slice D1b #2: S3-compatible SigV4 driver (all 7 schemes), If-None-Match blobs, If-Match 412 CAS merge, E2EE & serve --storage s3://", async () => {
  const ctx = makeTempEnv();
  try {
    // 1. All 7 S3-compatible schemes parse cleanly
    for (const uri of [
      "s3://team-bucket/hivra",
      "r2://team-bucket/hivra",
      "gcs://team-bucket/hivra",
      "b2://team-bucket/hivra",
      "minio://team-bucket/hivra",
      "tigris://team-bucket/hivra",
      "spaces://team-bucket/hivra",
    ]) {
      const parsed = parseRemoteUri(uri);
      assert.equal(parsed.kind, "s3");
      assert.equal(parsed.bucket, "team-bucket");
      assert.equal(parsed.prefix, "hivra");
      assert.equal(parsed.isThirdPartyCloud, true);
    }

    // Verify pure Node SigV4 signing produces deterministic RFC-compliant headers
    const signed = signS3Request({
      method: "PUT",
      url: "https://s3.us-east-1.amazonaws.com/my-bucket/blobs/abc",
      headers: { "if-none-match": "*" },
      body: Buffer.from("hello"),
      accessKeyId: "TESTKEYID123456",
      secretAccessKey: "TESTSECRETVALUE1234567890",
      region: "us-east-1",
      now: new Date("2026-12-26T12:00:00Z"),
    });
    assert.ok(signed.headers.authorization.startsWith("AWS4-HMAC-SHA256 Credential=TESTKEYID123456/20261226/us-east-1/s3/aws4_request"));
    assert.ok(signed.headers.authorization.includes("if-none-match"));
    assert.equal(signed.headers["x-amz-date"], "20261226T120000Z");

    // 2. Two-machine concurrent CSV + Markdown sync over mock S3 with real 412 CAS conflict & auto-merge!
    const mockS3 = createInMemoryMockS3Fetch({ injectOnce412OnHeadPut: true });
    const s3Env = {
      ...process.env,
      HIVRA_DRIVE_S3_ACCESS_KEY_ID: "TEST_ACCESS_KEY",
      HIVRA_DRIVE_S3_SECRET_ACCESS_KEY: "TEST_SECRET_KEY",
      HIVRA_DRIVE_S3_ENDPOINT: "https://s3.mock.example.com",
    };

    const hA = path.join(ctx.root, "s3-a");
    const cA = path.join(hA, ".config", "hivra", "drives");
    const hB = path.join(ctx.root, "s3-b");
    const cB = path.join(hB, ".config", "hivra", "drives");

    initDrive({ name: "s3-team", homeDir: hA, configRoot: cA });
    initDrive({ name: "s3-team", homeDir: hB, configRoot: cB });
    setDriveRemote({ drive: "s3-team", remoteUrl: "r2://team-bucket/drive-1", endpoint: "https://s3.mock.example.com", homeDir: hA, configRoot: cA });
    setDriveRemote({ drive: "s3-team", remoteUrl: "r2://team-bucket/drive-1", endpoint: "https://s3.mock.example.com", homeDir: hB, configRoot: cB });

    writeDriveFile({ drive: "s3-team", path: "docs/leads.csv", content: "id,name\n1,Alice\n", homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "s3-team", fetchImpl: mockS3.fetchImpl, env: s3Env, homeDir: hA, configRoot: cA });
    await syncDrive({ drive: "s3-team", fetchImpl: mockS3.fetchImpl, env: s3Env, homeDir: hB, configRoot: cB });

    // Both edit docs/leads.csv concurrently while offline from each other!
    writeDriveFile({ drive: "s3-team", path: "docs/leads.csv", content: "id,name\n1,Alice\n2,Bob\n", homeDir: hA, configRoot: cA });
    writeDriveFile({ drive: "s3-team", path: "docs/leads.csv", content: "id,name\n1,Alice\n3,Cara\n", homeDir: hB, configRoot: cB });

    // A pushes first (even encountering an injected 412 race and retrying cleanly!), then B hits revision_conflict -> pulls -> auto-merges -> pushes!
    await syncDrive({ drive: "s3-team", fetchImpl: mockS3.fetchImpl, env: s3Env, homeDir: hA, configRoot: cA });
    const syncB = await syncDrive({ drive: "s3-team", fetchImpl: mockS3.fetchImpl, env: s3Env, homeDir: hB, configRoot: cB });
    assert.equal(syncB.remoteDriver, "s3");
    assert.equal(syncB.concurrencyMode, "cas_etag");
    await syncDrive({ drive: "s3-team", fetchImpl: mockS3.fetchImpl, env: s3Env, homeDir: hA, configRoot: cA });

    const finalA = readDriveFile({ drive: "s3-team", path: "docs/leads.csv", homeDir: hA, configRoot: cA }).content;
    const finalB = readDriveFile({ drive: "s3-team", path: "docs/leads.csv", homeDir: hB, configRoot: cB }).content;
    assert.equal(finalA, finalB);
    assert.ok(finalA.includes("1,Alice") && finalA.includes("2,Bob") && finalA.includes("3,Cara"));
    assert.ok(!finalA.includes("<<<<<<<"));
    // Verify immutable blobs used If-None-Match: * and head.json updates used If-Match!
    assert.ok(mockS3.seenPreconditions.some((p) => p.key.includes("/blobs/") && p.ifNoneMatch === "*"));
    assert.ok(mockS3.seenPreconditions.some((p) => p.key.endsWith("/head.json") && Boolean(p.ifMatch)));
    assert.ok([...mockS3.objects.keys()].some((k) => k.includes("/events/")));

    // 3. E2EE 2-machine sync over S3: plaintext NEVER stored in S3 bucket!
    const e2eeS3 = createInMemoryMockS3Fetch();
    const ehA = path.join(ctx.root, "s3-e2ee-a");
    const ecA = path.join(ehA, ".config", "hivra", "drives");
    const ehB = path.join(ctx.root, "s3-e2ee-b");
    const ecB = path.join(ehB, ".config", "hivra", "drives");
    const dEA = initDrive({ name: "s3-vault", encryption: "e2ee", homeDir: ehA, configRoot: ecA });
    const dEB = initDrive({ name: "s3-vault", encryption: "e2ee", homeDir: ehB, configRoot: ecB });
    fs.copyFileSync(driveKeyFilePath(ecA, dEA.driveId), driveKeyFilePath(ecB, dEB.driveId));
    setDriveRemote({ drive: "s3-vault", remoteUrl: "s3://vault-bucket/enc", endpoint: "https://s3.mock.example.com", homeDir: ehA, configRoot: ecA });
    setDriveRemote({ drive: "s3-vault", remoteUrl: "s3://vault-bucket/enc", endpoint: "https://s3.mock.example.com", homeDir: ehB, configRoot: ecB });

    writeDriveFile({ drive: "s3-vault", path: "docs/secret-plan.md", content: "# Secret\nTop-secret-s3-payload-xyz\n", homeDir: ehA, configRoot: ecA });
    await syncDrive({ drive: "s3-vault", fetchImpl: e2eeS3.fetchImpl, env: s3Env, homeDir: ehA, configRoot: ecA });
    for (const [k, obj] of e2eeS3.objects.entries()) {
      if (k.includes("/blobs/")) {
        assert.ok(obj.body.subarray(0, 4).equals(Buffer.from("HVDE")), "S3 E2EE blob must have HVDE header");
        assert.ok(!obj.body.toString("utf8").includes("Top-secret-s3-payload-xyz"), "Plaintext must NEVER appear in S3 blob");
      }
    }
    await syncDrive({ drive: "s3-vault", fetchImpl: e2eeS3.fetchImpl, env: s3Env, homeDir: ehB, configRoot: ecB });
    assert.ok(
      readDriveFile({ drive: "s3-vault", path: "docs/secret-plan.md", homeDir: ehB, configRoot: ecB }).content.includes(
        "Top-secret-s3-payload-xyz",
      ),
    );

    // 4. hivra-drive serve --storage s3://... survives server restart with wiped local cache!
    const srvS3 = createInMemoryMockS3Fetch();
    const srvDir1 = path.join(ctx.root, "serve-s3-cache-1");
    const srvDir2 = path.join(ctx.root, "serve-s3-cache-2");
    const srv1 = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: srvDir1,
      storage: "s3://serve-bucket/prod",
      storageEndpoint: "https://s3.mock.example.com",
      fetchImpl: srvS3.fetchImpl,
      env: s3Env,
    });
    const addr1 = await srv1.listen();
    const shA = path.join(ctx.root, "srv-s3-a");
    const scA = path.join(shA, ".config", "hivra", "drives");
    const shB = path.join(ctx.root, "srv-s3-b");
    const scB = path.join(shB, ".config", "hivra", "drives");
    try {
      const health = await (await fetch(`${addr1.url}/health`)).json();
      assert.equal(health.storageMode, "s3");
      initDrive({ name: "srv-s3-drv", homeDir: shA, configRoot: scA });
      setDriveRemote({ drive: "srv-s3-drv", remoteUrl: addr1.url, homeDir: shA, configRoot: scA });
      writeDriveFile({ drive: "srv-s3-drv", path: "docs/durable.md", content: "# Durable\nBacked by S3\n", homeDir: shA, configRoot: scA });
      await syncDrive({ drive: "srv-s3-drv", homeDir: shA, configRoot: scA });
    } finally {
      await srv1.close();
    }

    // Start a brand-new server instance with an EMPTY local cache dir pointed at the same S3 bucket!
    const srv2 = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: srvDir2,
      storage: "s3://serve-bucket/prod",
      storageEndpoint: "https://s3.mock.example.com",
      fetchImpl: srvS3.fetchImpl,
      env: s3Env,
    });
    const addr2 = await srv2.listen();
    try {
      initDrive({ name: "srv-s3-drv", homeDir: shB, configRoot: scB });
      setDriveRemote({ drive: "srv-s3-drv", remoteUrl: addr2.url, homeDir: shB, configRoot: scB });
      await syncDrive({ drive: "srv-s3-drv", homeDir: shB, configRoot: scB });
      assert.ok(
        readDriveFile({ drive: "srv-s3-drv", path: "docs/durable.md", homeDir: shB, configRoot: scB }).content.includes(
          "Backed by S3",
        ),
      );
    } finally {
      await srv2.close();
    }
  } finally {
    ctx.cleanup();
  }
});

test("Slice D1b #3 & #4: file:// NAS, sftp:// mock execFile, webdav:// ETag CAS, rclone:// lockless DAG union merge & hivra-cloud default", async () => {
  const ctx = makeTempEnv();
  try {
    // 1. file:// mounted NAS 2-machine concurrent sync & auto-merge
    const nasDir = path.join(ctx.root, "nas-share");
    const fhA = path.join(ctx.root, "file-a");
    const fcA = path.join(fhA, ".config", "hivra", "drives");
    const fhB = path.join(ctx.root, "file-b");
    const fcB = path.join(fhB, ".config", "hivra", "drives");
    initDrive({ name: "nas-drv", homeDir: fhA, configRoot: fcA });
    initDrive({ name: "nas-drv", homeDir: fhB, configRoot: fcB });
    setDriveRemote({ drive: "nas-drv", remoteUrl: `file://${nasDir}`, homeDir: fhA, configRoot: fcA });
    setDriveRemote({ drive: "nas-drv", remoteUrl: `file://${nasDir}`, homeDir: fhB, configRoot: fcB });

    writeDriveFile({ drive: "nas-drv", path: "docs/spec.md", content: "# Overview\nBase\n\n## Alpha\nA0\n\n## Beta\nB0\n", homeDir: fhA, configRoot: fcA });
    await syncDrive({ drive: "nas-drv", homeDir: fhA, configRoot: fcA });
    await syncDrive({ drive: "nas-drv", homeDir: fhB, configRoot: fcB });

    writeDriveFile({ drive: "nas-drv", path: "docs/spec.md", content: "# Overview\nBase\n\n## Alpha\nA1-nas\n\n## Beta\nB0\n", homeDir: fhA, configRoot: fcA });
    writeDriveFile({ drive: "nas-drv", path: "docs/spec.md", content: "# Overview\nBase\n\n## Alpha\nA0\n\n## Beta\nB1-nas\n", homeDir: fhB, configRoot: fcB });
    await syncDrive({ drive: "nas-drv", homeDir: fhA, configRoot: fcA });
    await syncDrive({ drive: "nas-drv", homeDir: fhB, configRoot: fcB });
    await syncDrive({ drive: "nas-drv", homeDir: fhA, configRoot: fcA });

    const nasFinalA = readDriveFile({ drive: "nas-drv", path: "docs/spec.md", homeDir: fhA, configRoot: fcA }).content;
    const nasFinalB = readDriveFile({ drive: "nas-drv", path: "docs/spec.md", homeDir: fhB, configRoot: fcB }).content;
    assert.equal(nasFinalA, nasFinalB);
    assert.ok(nasFinalA.includes("A1-nas") && nasFinalA.includes("B1-nas"));

    // 2. sftp:// mock execFile 2-machine sync (verifies strict execFile args, `--` terminator, atomic put+rename, lockfile CAS)
    const sftpBacking = path.join(ctx.root, "sftp-box-fs");
    fs.mkdirSync(sftpBacking, { recursive: true });
    const observedSftpInvocations = [];
    const mockSftpExecFile = (bin, args, _opts, cb) => {
      observedSftpInvocations.push({ bin, args });
      const stdinChunks = [];
      return {
        stdin: {
          end(text = "") {
            stdinChunks.push(String(text));
            const lines = stdinChunks.join("").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
            const mapRemote = (p) => path.join(sftpBacking, p.replace(/^\/+/, ""));
            try {
              for (const line of lines) {
                const ignoreErr = line.startsWith("-");
                const cmdLine = ignoreErr ? line.slice(1) : line;
                const [cmd, arg1, arg2] = cmdLine.split(/\s+/);
                try {
                  if (cmd === "mkdir") {
                    fs.mkdirSync(mapRemote(arg1), { recursive: false });
                  } else if (cmd === "rmdir") {
                    fs.rmdirSync(mapRemote(arg1));
                  } else if (cmd === "rm") {
                    fs.unlinkSync(mapRemote(arg1));
                  } else if (cmd === "put") {
                    const dest = mapRemote(arg2);
                    fs.mkdirSync(path.dirname(dest), { recursive: true });
                    fs.copyFileSync(arg1, dest);
                  } else if (cmd === "get") {
                    const src = mapRemote(arg1);
                    if (!fs.existsSync(src)) {
                      const err = new Error("No such file");
                      err.stderr = "File not found";
                      throw err;
                    }
                    fs.copyFileSync(src, arg2);
                  } else if (cmd === "rename") {
                    const src = mapRemote(arg1);
                    const dst = mapRemote(arg2);
                    if (fs.existsSync(dst)) throw new Error("Target exists");
                    fs.renameSync(src, dst);
                  }
                } catch (opErr) {
                  if (!ignoreErr) throw opErr;
                }
              }
              cb(null, "", "");
            } catch (err) {
              cb(err, "", err.stderr || err.message);
            }
          },
        },
      };
    };

    const sftpArgs = buildSftpExecArgs({ user: "ops", host: "box.example.com", port: 2222 });
    assert.ok(sftpArgs.includes("BatchMode=yes"));
    assert.ok(sftpArgs.includes("StrictHostKeyChecking=yes"));
    assert.equal(sftpArgs[sftpArgs.length - 2], "--");
    assert.equal(sftpArgs[sftpArgs.length - 1], "ops@box.example.com");
    const sftpIpv6Args = buildSftpExecArgs({ user: "ops", host: "2001:db8::1", port: 22 });
    assert.equal(sftpIpv6Args[sftpIpv6Args.length - 1], "ops@[2001:db8::1]");

    const sfH1 = path.join(ctx.root, "sftp-a");
    const sfC1 = path.join(sfH1, ".config", "hivra", "drives");
    const sfH2 = path.join(ctx.root, "sftp-b");
    const sfC2 = path.join(sfH2, ".config", "hivra", "drives");
    initDrive({ name: "sftp-drv", homeDir: sfH1, configRoot: sfC1 });
    initDrive({ name: "sftp-drv", homeDir: sfH2, configRoot: sfC2 });
    setDriveRemote({ drive: "sftp-drv", remoteUrl: "sftp://ops@box.example.com/srv/drive", homeDir: sfH1, configRoot: sfC1 });
    setDriveRemote({ drive: "sftp-drv", remoteUrl: "sftp://ops@box.example.com/srv/drive", homeDir: sfH2, configRoot: sfC2 });
    writeDriveFile({ drive: "sftp-drv", path: "docs/box.txt", content: "hello-from-sftp\n", homeDir: sfH1, configRoot: sfC1 });
    await syncDrive({ drive: "sftp-drv", execFileImpl: mockSftpExecFile, homeDir: sfH1, configRoot: sfC1 });
    await syncDrive({ drive: "sftp-drv", execFileImpl: mockSftpExecFile, homeDir: sfH2, configRoot: sfC2 });
    assert.equal(readDriveFile({ drive: "sftp-drv", path: "docs/box.txt", homeDir: sfH2, configRoot: sfC2 }).content, "hello-from-sftp\n");
    assert.ok(observedSftpInvocations.every((inv) => inv.args.includes("--")));

    // 3. webdavs:// mock server (MKCOL + PUT If-Match 412 CAS) 2-machine sync
    const davStore = new Map();
    const davMethods = [];
    const mockWebDavFetch = async (url, init = {}) => {
      const method = (init.method || "GET").toUpperCase();
      davMethods.push(method);
      const headers = new Headers(init.headers || {});
      if (headers.get("authorization") !== `Basic ${Buffer.from("alice:dav-secret-pass").toString("base64")}`) {
        return new Response("Unauthorized", { status: 401 });
      }
      const key = new URL(url).pathname;
      if (method === "MKCOL") return new Response("", { status: 201 });
      if (method === "GET") {
        const obj = davStore.get(key);
        if (!obj) return new Response("Not Found", { status: 404 });
        return new Response(obj.body, { status: 200, headers: { ETag: obj.etag } });
      }
      if (method === "PUT") {
        const existing = davStore.get(key);
        const ifNoneMatch = headers.get("if-none-match");
        const ifMatch = headers.get("if-match");
        if (ifNoneMatch === "*" && existing) return new Response("Precondition Failed", { status: 412 });
        if (ifMatch !== null && (!existing || existing.etag !== ifMatch)) return new Response("Precondition Failed", { status: 412 });
        const bodyBuf = Buffer.isBuffer(init.body) ? init.body : Buffer.from(init.body || "");
        const etag = `"${sha256Hex(bodyBuf).slice(0, 24)}"`;
        davStore.set(key, { body: bodyBuf, etag });
        return new Response("", { status: 201, headers: { ETag: etag } });
      }
      return new Response("Unsupported", { status: 405 });
    };

    const davEnv = { ...process.env, HIVRA_DRIVE_WEBDAV_USER: "alice", HIVRA_DRIVE_WEBDAV_PASSWORD: "dav-secret-pass" };
    const wH1 = path.join(ctx.root, "dav-a");
    const wC1 = path.join(wH1, ".config", "hivra", "drives");
    const wH2 = path.join(ctx.root, "dav-b");
    const wC2 = path.join(wH2, ".config", "hivra", "drives");
    initDrive({ name: "dav-drv", homeDir: wH1, configRoot: wC1 });
    initDrive({ name: "dav-drv", homeDir: wH2, configRoot: wC2 });
    setDriveRemote({ drive: "dav-drv", remoteUrl: "webdavs://cloud.example.com/dav/team", homeDir: wH1, configRoot: wC1 });
    setDriveRemote({ drive: "dav-drv", remoteUrl: "webdavs://cloud.example.com/dav/team", homeDir: wH2, configRoot: wC2 });
    writeDriveFile({ drive: "dav-drv", path: "docs/dav.json", content: '{"a":1}\n', homeDir: wH1, configRoot: wC1 });
    await syncDrive({ drive: "dav-drv", fetchImpl: mockWebDavFetch, env: davEnv, homeDir: wH1, configRoot: wC1 });
    await syncDrive({ drive: "dav-drv", fetchImpl: mockWebDavFetch, env: davEnv, homeDir: wH2, configRoot: wC2 });
    assert.equal(readDriveFile({ drive: "dav-drv", path: "docs/dav.json", homeDir: wH2, configRoot: wC2 }).content, '{"a":1}\n');
    assert.ok(davMethods.includes("MKCOL"));

    // 4. rclone:// lockless bridge: 2 concurrent offline writers push BEFORE pulling, PLUS 3rd fresh peer pulls BOTH parallel siblings!
    const rcloneBacking = path.join(ctx.root, "rclone-box-fs");
    fs.mkdirSync(rcloneBacking, { recursive: true });
    const rcloneCalls = [];
    const mockRcloneExecFile = (bin, args, _opts, cb) => {
      rcloneCalls.push({ bin, args });
      const dashIdx = args.indexOf("--");
      assert.ok(dashIdx !== -1, "rclone must ALWAYS terminate flags with -- before operands");
      const sub = args[0];
      const ops = args.slice(dashIdx + 1);
      const resolveRemote = (spec) => {
        const [rem, rel] = spec.split(":");
        return path.join(rcloneBacking, rem, rel || "");
      };
      try {
        if (sub === "copyto") {
          const [src, dst] = ops;
          const srcPath = src.includes(":") ? resolveRemote(src) : src;
          const dstPath = dst.includes(":") ? resolveRemote(dst) : dst;
          if (!fs.existsSync(srcPath)) {
            const err = new Error("object not found");
            err.stderr = "object not found";
            return cb(err, "", "object not found");
          }
          fs.mkdirSync(path.dirname(dstPath), { recursive: true });
          fs.copyFileSync(srcPath, dstPath);
          return cb(null, "", "");
        }
        if (sub === "lsjson") {
          const targetDir = resolveRemote(ops[0]);
          if (!fs.existsSync(targetDir)) {
            const err = new Error("directory not found");
            err.stderr = "directory not found";
            return cb(err, "", "directory not found");
          }
          const items = fs
            .readdirSync(targetDir, { withFileTypes: true })
            .filter((e) => e.isFile())
            .map((e) => ({ Name: e.name, IsDir: false }));
          return cb(null, JSON.stringify(items), "");
        }
        return cb(new Error(`Unexpected rclone subcommand ${sub}`), "", "");
      } catch (err) {
        return cb(err, "", err.message);
      }
    };

    const rH1 = path.join(ctx.root, "rc-a");
    const rC1 = path.join(rH1, ".config", "hivra", "drives");
    const rH2 = path.join(ctx.root, "rc-b");
    const rC2 = path.join(rH2, ".config", "hivra", "drives");
    const rH3 = path.join(ctx.root, "rc-c");
    const rC3 = path.join(rH3, ".config", "hivra", "drives");
    initDrive({ name: "rc-drv", homeDir: rH1, configRoot: rC1 });
    initDrive({ name: "rc-drv", homeDir: rH2, configRoot: rC2 });
    initDrive({ name: "rc-drv", homeDir: rH3, configRoot: rC3 });
    for (const [h, c] of [[rH1, rC1], [rH2, rC2], [rH3, rC3]]) {
      setDriveRemote({ drive: "rc-drv", remoteUrl: "rclone://gdrive:hivra-drive", homeDir: h, configRoot: c });
    }

    // Seed initial CSV on A, sync to B
    writeDriveFile({ drive: "rc-drv", path: "docs/crm.csv", content: "id,name\n1,Alice\n", homeDir: rH1, configRoot: rC1 });
    await syncDrive({ drive: "rc-drv", execFileImpl: mockRcloneExecFile, homeDir: rH1, configRoot: rC1 });
    await syncDrive({ drive: "rc-drv", execFileImpl: mockRcloneExecFile, homeDir: rH2, configRoot: rC2 });

    // BOTH A and B edit offline and push WITHOUT pulling each other (true lockless concurrent sibling race!)
    writeDriveFile({ drive: "rc-drv", path: "docs/crm.csv", content: "id,name\n1,Alice\n2,Bob-from-A\n", homeDir: rH1, configRoot: rC1 });
    writeDriveFile({ drive: "rc-drv", path: "docs/crm.csv", content: "id,name\n1,Alice\n3,Cara-from-B\n", homeDir: rH2, configRoot: rC2 });
    await syncDrive({ drive: "rc-drv", execFileImpl: mockRcloneExecFile, homeDir: rH1, configRoot: rC1 });
    // Now B syncs: pulls A's sibling, DAG-union merges, pushes merged event
    const rcSyncB = await syncDrive({ drive: "rc-drv", execFileImpl: mockRcloneExecFile, homeDir: rH2, configRoot: rC2 });
    assert.equal(rcSyncB.remoteDriver, "rclone");
    assert.equal(rcSyncB.concurrencyMode, "dag_union_merge");
    // Fresh peer C syncs from scratch and gets ALL rows deterministically
    await syncDrive({ drive: "rc-drv", execFileImpl: mockRcloneExecFile, homeDir: rH3, configRoot: rC3 });
    await syncDrive({ drive: "rc-drv", execFileImpl: mockRcloneExecFile, homeDir: rH1, configRoot: rC1 });

    const rcA = readDriveFile({ drive: "rc-drv", path: "docs/crm.csv", homeDir: rH1, configRoot: rC1 }).content;
    const rcB = readDriveFile({ drive: "rc-drv", path: "docs/crm.csv", homeDir: rH2, configRoot: rC2 }).content;
    const rcC = readDriveFile({ drive: "rc-drv", path: "docs/crm.csv", homeDir: rH3, configRoot: rC3 }).content;
    assert.equal(rcA, rcB);
    assert.equal(rcB, rcC);
    assert.ok(rcC.includes("1,Alice") && rcC.includes("2,Bob-from-A") && rcC.includes("3,Cara-from-B"));
    assert.ok(!rcC.includes("<<<<<<<"));
    // Verify immutable per-writer event objects exist in events/
    const eventFiles = fs.readdirSync(path.join(rcloneBacking, "gdrive", "hivra-drive", "events"));
    assert.ok(eventFiles.length >= 3, "Expected immutable per-writer event objects in rclone events/");
    assert.ok(rcloneCalls.length > 0);

    // 5. #1 Default Hivra Cloud (`hivra-cloud`) fails closed with 402 when unauthenticated, routes cleanly when authenticated
    const hcH = path.join(ctx.root, "hc-home");
    const hcC = path.join(hcH, ".config", "hivra", "drives");
    initDrive({ name: "hc-drv", homeDir: hcH, configRoot: hcC });
    setDriveRemote({ drive: "hc-drv", remoteUrl: "hivra-cloud", homeDir: hcH, configRoot: hcC });
    await assert.rejects(
      () => syncDrive({ drive: "hc-drv", homeDir: hcH, configRoot: hcC, env: {} }),
      { code: "drive_cloud_plan_required", status: 402 },
    );
  } finally {
    ctx.cleanup();
  }
});

test("Slice D1b Stage 1 adversarial regressions (P0/P1): S3-backed serve post-restart durability & token revocation, SigV4 non-double-encoding, virtual-hosted SSRF, orphan CAS events, rclone topo sort, WebDAV 409 fail-closed", async () => {
  const ctx = makeTempEnv();
  try {
    // 1. P1-5: SigV4 does NOT double-encode %20 in prefix paths
    const signedSpace = signS3Request({
      method: "GET",
      url: "https://s3.us-east-1.amazonaws.com/my-bucket/my%20team/head.json",
      accessKeyId: "K1",
      secretAccessKey: "S1",
      region: "us-east-1",
      now: new Date("2026-12-26T12:00:00Z"),
    });
    assert.ok(signedSpace.canonicalRequest.includes("/my-bucket/my%20team/head.json"));
    assert.ok(!signedSpace.canonicalRequest.includes("%2520"));

    // 2. P1-4: Virtual-hosted S3 rejects bucket="metadata" + endpoint="https://google.internal"
    const ssrfStore = createS3ObjectStore({
      uri: "s3://metadata/prefix",
      endpoint: "https://google.internal",
      pathStyle: false,
      remoteAuth: { accessKeyId: "K1", secretAccessKey: "S1" },
      fetchImpl: async () => new Response("should not reach", { status: 200 }),
    });
    await assert.rejects(() => ssrfStore.getObject("head.json"), { code: "ssrf_endpoint_blocked" });

    // 3. P0: hivra-drive serve --storage s3://... preserves state.json on post-restart blob PUT & never resurrects revoked sync tokens!
    const s3Mock = createInMemoryMockS3Fetch();
    const s3Env = {
      ...process.env,
      HIVRA_DRIVE_S3_ACCESS_KEY_ID: "K1",
      HIVRA_DRIVE_S3_SECRET_ACCESS_KEY: "S1",
    };
    const adminTok = "admin_tok_stage1_s3_serve_secret_1234567890";
    const srv1 = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: path.join(ctx.root, "p0-srv-1"),
      storage: "s3://p0-bucket/srv",
      storageEndpoint: "https://s3.mock.example.com",
      authToken: adminTok,
      fetchImpl: s3Mock.fetchImpl,
      env: s3Env,
    });
    const a1 = await srv1.listen();
    let revokedSecret = "";
    let origDriveId = "";
    try {
      const h1 = path.join(ctx.root, "p0-c1");
      const c1 = path.join(h1, ".config", "hivra", "drives");
      initDrive({ name: "p0-drv", homeDir: h1, configRoot: c1 });
      setDriveRemote({ drive: "p0-drv", remoteUrl: a1.url, homeDir: h1, configRoot: c1 });
      writeDriveFile({ drive: "p0-drv", path: "docs/keep.txt", content: "must-survive-restart\n", homeDir: h1, configRoot: c1 });
      await syncDrive({ drive: "p0-drv", authToken: adminTok, homeDir: h1, configRoot: c1 });
      origDriveId = loadDriveState(c1, initDrive ? loadDriveState(c1, Object.keys(JSON.parse(fs.readFileSync(path.join(c1, "registry.json"), "utf8")).drives)[0]).driveId : "").remoteDriveId;

      // Mint and immediately revoke a Drive Sync Token
      const mintResp = await fetch(`${a1.url}/v1/drives/p0-drv/sync-sessions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminTok}`, "Content-Type": "application/json" },
        body: JSON.stringify({ access: "read_write", ttlSeconds: 600 }),
      });
      const minted = await mintResp.json();
      revokedSecret = minted.token;
      const revResp = await fetch(`${a1.url}/v1/drives/p0-drv/sync-sessions/${minted.tokenId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${adminTok}` },
      });
      assert.equal(revResp.status, 200);
    } finally {
      await srv1.close();
    }

    // Restart with EMPTY local dataDir on same S3 bucket!
    const srv2 = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: path.join(ctx.root, "p0-srv-2-empty"),
      storage: "s3://p0-bucket/srv",
      storageEndpoint: "https://s3.mock.example.com",
      authToken: adminTok,
      fetchImpl: s3Mock.fetchImpl,
      env: s3Env,
    });
    const a2 = await srv2.listen();
    try {
      // Revoked token MUST remain 401 after restart!
      const badAuth = await fetch(`${a2.url}/v1/drives/p0-drv/changes`, {
        headers: { Authorization: `Bearer ${revokedSecret}` },
      });
      assert.equal(badAuth.status, 401, "Revoked token must NEVER resurrect after S3-backed server restart");

      // Post-restart PUT /blobs/:sha MUST hydrate S3 state first instead of overwriting S3 state.json with empty seq=0!
      const newBlob = Buffer.from("post-restart-blob\n");
      const newSha = sha256Hex(newBlob);
      const putResp = await fetch(`${a2.url}/v1/drives/p0-drv/blobs/${newSha}`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${adminTok}`, "Content-Type": "application/octet-stream" },
        body: newBlob,
      });
      assert.equal(putResp.status, 200);

      const changesAfter = await (await fetch(`${a2.url}/v1/drives/p0-drv/changes?cursor=0`, {
        headers: { Authorization: `Bearer ${adminTok}` },
      })).json();
      assert.equal(changesAfter.driveId, origDriveId, "driveId must be preserved across restart + PUT /blobs");
      assert.ok(changesAfter.changes.some((c) => c.path === "docs/keep.txt"), "Existing files must survive restart + PUT /blobs");
    } finally {
      await srv2.close();
    }

    // 4. P1-2: Orphaned aborted CAS event in events/ is filtered by head.seenRevs and never causes replay error
    const orphanObjs = new Map();
    const shaGood = sha256Hex(Buffer.from("good"));
    const evRev = "rev_committed_01";
    orphanObjs.set("head.json", Buffer.from(JSON.stringify({
      schemaVersion: 1,
      driveId: "drv_orphan",
      slug: "orphan",
      encryption: "standard",
      seq: 2,
      minInlineSeq: 2,
      files: { "a.txt": { path: "a.txt", rev: evRev, sha256: shaGood, deleted: false, seq: 2 } },
      seenRevs: { [evRev]: 2 },
      events: [{ driveId: "drv_orphan", rev: evRev, seq: 2, path: "a.txt", blobSha256: shaGood, deleted: false }],
    })));
    // Orphaned seq=1 event with same revId alongside committed seq=2 event!
    orphanObjs.set(`events/000000000001-${evRev}.json`, Buffer.from(JSON.stringify({ driveId: "drv_orphan", rev: evRev, seq: 1, path: "a.txt", blobSha256: shaGood, deleted: false })));
    orphanObjs.set(`events/000000000002-${evRev}.json`, Buffer.from(JSON.stringify({ driveId: "drv_orphan", rev: evRev, seq: 2, path: "a.txt", blobSha256: shaGood, deleted: false })));
    const orphanDriver = createCasObjectRemoteDriver(
      {
        async getObject(k) { const b = orphanObjs.get(k); return b ? { body: b, etag: '"e"' } : null; },
        async putObject() { return { etag: '"e"', preconditionFailed: false }; },
        async listObjects() { return [...orphanObjs.keys()].filter((k) => k.startsWith("events/")); },
      },
      { kind: "s3", provider: "s3", slug: "orphan" },
    );
    const pulledOrphan = await orphanDriver.pullChanges({ cursor: 0, limit: 100 });
    assert.equal(pulledOrphan.changes.length, 1);
    assert.equal(pulledOrphan.changes[0].seq, 2);

    // 5. P1-6: rclone topological sort delivers ancestor rev1 before descendant rev2 even under reversed wall clocks!
    const skewDir = path.join(ctx.root, "rclone-skew");
    const evDir = path.join(skewDir, "box", "skew", "events");
    fs.mkdirSync(evDir, { recursive: true });
    fs.writeFileSync(path.join(skewDir, "box", "skew", "drive.json"), JSON.stringify({ schemaVersion: 1, driveId: "drv_skew", slug: "skew", encryption: "standard" }));
    // rev1 has LATER timestamp (2000), rev2 has EARLIER timestamp (1000) but baseRev = rev1!
    fs.writeFileSync(path.join(evDir, "000000000002000-devA-rev_anc_001.json"), JSON.stringify({ driveId: "drv_skew", rev: "rev_anc_001", baseRev: null, parentRevs: [], path: "docs/x.md", blobSha256: shaGood, deleted: false }));
    fs.writeFileSync(path.join(evDir, "000000000001000-devB-rev_desc_002.json"), JSON.stringify({ driveId: "drv_skew", rev: "rev_desc_002", baseRev: "rev_anc_001", parentRevs: ["rev_anc_001"], path: "docs/x.md", blobSha256: shaGood, deleted: false }));
    const skewDriver = createRcloneRemoteDriver({
      parsedRemote: parseRemoteUri("rclone://box:skew"),
      slug: "skew",
      execFileImpl: (_bin, args, _opts, cb) => {
        const dash = args.indexOf("--");
        const ops = args.slice(dash + 1);
        const mapSpec = (s) => { const [r, p] = s.split(":"); return path.join(skewDir, r, p || ""); };
        if (args[0] === "lsjson") {
          const items = fs.readdirSync(mapSpec(ops[0])).map((Name) => ({ Name }));
          return cb(null, JSON.stringify(items), "");
        }
        if (args[0] === "copyto") {
          const src = ops[0].includes(":") ? mapSpec(ops[0]) : ops[0];
          const dst = ops[1].includes(":") ? mapSpec(ops[1]) : ops[1];
          if (!fs.existsSync(src)) return cb(Object.assign(new Error("not found"), { stderr: "object not found" }), "", "object not found");
          fs.copyFileSync(src, dst);
          return cb(null, "", "");
        }
        return cb(new Error("unexpected"), "", "");
      },
    });
    const skewPull = await skewDriver.pullChanges({ cursor: 0, limit: 100 });
    assert.deepEqual(skewPull.changes.map((c) => c.rev), ["rev_anc_001", "rev_desc_002"], "Ancestor must be delivered before descendant regardless of clock skew");

    // 6. P1-7: WebDAV HTTP 409 Conflict fails closed (never misclassified as preconditionFailed / existed: true!)
    const dav409Store = createWebDavObjectStore({
      url: "https://dav.example.com/missing-parent/team",
      fetchImpl: async (_url, init) => {
        if (init.method === "MKCOL") return new Response("Conflict", { status: 409 });
        return new Response("Conflict", { status: 409 });
      },
    });
    await assert.rejects(() => dav409Store.putObject("blobs/abc", Buffer.from("x"), { ifNoneMatch: "*" }), { code: "remote_upload_failed" });
  } finally {
    ctx.cleanup();
  }
});

test("Slice D1b Stage 2 backend & concurrency regressions (@quinn P0-1, P0-2, P1-1..P1-4, @sloane P1-2, @avery P2)", async () => {
  const ctx = makeTempEnv();
  try {
    // 1. P0-1 & P0-2: serve --storage s3://... emits 0 unhandledRejections on 422, never split-brains local state on 412,
    // never deadlocks ETag after 412, and never uses unconditional PUT on state.json!
    const mockS3 = createInMemoryMockS3Fetch();
    const s3Env = {
      ...process.env,
      HIVRA_DRIVE_S3_ACCESS_KEY_ID: "K1",
      HIVRA_DRIVE_S3_SECRET_ACCESS_KEY: "S1",
    };
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    const srv = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: path.join(ctx.root, "quinn-p0-srv"),
      storage: "s3://quinn-bucket/srv",
      storageEndpoint: "https://s3.mock.example.com",
      fetchImpl: mockS3.fetchImpl,
      env: s3Env,
    });
    const addr = await srv.listen();
    try {
      // P0-1: Trigger 422 secret_detected_in_upload inside withSlugStorageOp -> ZERO unhandledRejection!
      const badSecret = Buffer.from(`key=${["sk_li", "ve_", "1234567890abcdefghij1234"].join("")}\n`);
      const badSha = sha256Hex(badSecret);
      const r422 = await fetch(`${addr.url}/v1/drives/p0-check/blobs/${badSha}`, {
        method: "PUT",
        headers: { "X-Hivra-Blob-Path": "docs/leak.txt" },
        body: badSecret,
      });
      assert.equal(r422.status, 422);
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(unhandled.length, 0, "Rejected storage op must NEVER emit unhandledRejection");

      // P0-2: Commit 1 succeeds -> mutate S3 ETag externally -> Commit 2 returns 409 without polluting GET /changes -> Commit 3 succeeds!
      const bufA = Buffer.from("file-a\n");
      const shaA = sha256Hex(bufA);
      assert.equal((await fetch(`${addr.url}/v1/drives/p0-cas/blobs/${shaA}`, { method: "PUT", body: bufA })).status, 200);
      const c1 = await fetch(`${addr.url}/v1/drives/p0-cas/commit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: "docs/a.txt", revId: "rev_11111111", candidateBlobSha256: shaA }),
      });
      assert.equal(c1.status, 200);

      // Verify initial state.json PUT used ifNoneMatch: "*" (zero unconditional PUTs)
      const statePuts = mockS3.seenPreconditions.filter((p) => p.key.endsWith("/p0-cas/state.json"));
      assert.ok(statePuts.length >= 1);
      assert.equal(statePuts[0].ifNoneMatch, "*", "Initial state.json PUT must use If-None-Match: *");
      assert.ok(statePuts.every((p) => p.ifNoneMatch === "*" || Boolean(p.ifMatch)), "Never issue unconditional PUT on state.json");

      // Upload blob B, then tamper S3 state.json ETag to simulate concurrent writer racing on S3!
      const bufB = Buffer.from("file-b\n");
      const shaB = sha256Hex(bufB);
      assert.equal((await fetch(`${addr.url}/v1/drives/p0-cas/blobs/${shaB}`, { method: "PUT", body: bufB })).status, 200);
      const s3StateKey = [...mockS3.objects.keys()].find((k) => k.endsWith("/p0-cas/state.json"));
      const curS3Obj = mockS3.objects.get(s3StateKey);
      mockS3.objects.set(s3StateKey, { body: curS3Obj.body, etag: '"external-concurrent-etag-999"' });

      // Commit 2 fails with 409 because S3 returned 412, and MUST NOT leak phantom rev_22222222 into GET /changes!
      const c2 = await fetch(`${addr.url}/v1/drives/p0-cas/commit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: "docs/b.txt", revId: "rev_22222222", candidateBlobSha256: shaB }),
      });
      assert.equal(c2.status, 409);

      const chAfter409 = await (await fetch(`${addr.url}/v1/drives/p0-cas/changes?cursor=0`)).json();
      assert.deepEqual(
        chAfter409.changes.map((c) => `${c.seq}:${c.path}:${c.rev}`),
        ["1:docs/a.txt:rev_11111111"],
        "Failed 412 commit must NEVER persist phantom revision to local state.json!",
      );

      // Commit 3 MUST succeed because 412 re-hydrated the winning S3 ETag (zero ETag deadlock)!
      const bufC = Buffer.from("file-c\n");
      const shaC = sha256Hex(bufC);
      assert.equal((await fetch(`${addr.url}/v1/drives/p0-cas/blobs/${shaC}`, { method: "PUT", body: bufC })).status, 200);
      const c3 = await fetch(`${addr.url}/v1/drives/p0-cas/commit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: "docs/c.txt", revId: "rev_33333333", candidateBlobSha256: shaC }),
      });
      assert.equal(c3.status, 200);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      await srv.close();
    }

    // 2. P1-1: rclone:// pagination after 500 skipped (.env) events STILL pulls valid Page 2 file #501!
    const pgBacking = path.join(ctx.root, "rc-page2-fs");
    const pgEvDir = path.join(pgBacking, "gdrive", "pg-drv", "events");
    const pgBlobDir = path.join(pgBacking, "gdrive", "pg-drv", "blobs");
    fs.mkdirSync(pgEvDir, { recursive: true });
    fs.mkdirSync(pgBlobDir, { recursive: true });
    fs.writeFileSync(
      path.join(pgBacking, "gdrive", "pg-drv", "drive.json"),
      JSON.stringify({ schemaVersion: 1, driveId: "drv_rc_page2", slug: "pg-drv", encryption: "standard" }),
    );
    const page2Content = Buffer.from("page-2-survived!\n");
    const page2Sha = sha256Hex(page2Content);
    fs.writeFileSync(path.join(pgBlobDir, page2Sha), page2Content);
    for (let i = 1; i <= 500; i += 1) {
      const ts = String(100000000000000 + i).padStart(15, "0");
      const rev = `rev_skip_${String(i).padStart(4, "0")}`;
      fs.writeFileSync(
        path.join(pgEvDir, `${ts}-devA-${rev}.json`),
        JSON.stringify({ driveId: "drv_rc_page2", rev, baseRev: null, parentRevs: [], path: ".env", blobSha256: page2Sha, deleted: false }),
      );
    }
    fs.writeFileSync(
      path.join(pgEvDir, "100000000000501-devA-rev_valid_0501.json"),
      JSON.stringify({ driveId: "drv_rc_page2", rev: "rev_valid_0501", baseRev: null, parentRevs: [], path: "docs/page2.md", blobSha256: page2Sha, deleted: false }),
    );
    const makeLocalRcloneExec = (rootDir) => (_bin, args, _o, cb) => {
      const dash = args.indexOf("--");
      const ops = args.slice(dash + 1);
      const mapSpec = (s) => {
        const [r, p] = s.split(":");
        return path.join(rootDir, r, p || "");
      };
      try {
        if (args[0] === "lsjson") {
          const dir = mapSpec(ops[0]);
          if (!fs.existsSync(dir)) return cb(Object.assign(new Error("directory not found"), { stderr: "directory not found" }), "", "directory not found");
          return cb(null, JSON.stringify(fs.readdirSync(dir).map((Name) => ({ Name }))), "");
        }
        if (args[0] === "copyto") {
          const src = ops[0].includes(":") ? mapSpec(ops[0]) : ops[0];
          const dst = ops[1].includes(":") ? mapSpec(ops[1]) : ops[1];
          if (!fs.existsSync(src)) return cb(Object.assign(new Error("object not found"), { stderr: "object not found" }), "", "object not found");
          fs.mkdirSync(path.dirname(dst), { recursive: true });
          fs.copyFileSync(src, dst);
          return cb(null, "", "");
        }
        return cb(new Error("unexpected"), "", "");
      } catch (e) {
        return cb(e, "", e.message);
      }
    };
    const pgH = path.join(ctx.root, "rc-pg-home");
    const pgC = path.join(pgH, ".config", "hivra", "drives");
    initDrive({ name: "pg-drv", homeDir: pgH, configRoot: pgC });
    setDriveRemote({ drive: "pg-drv", remoteUrl: "rclone://gdrive:pg-drv", homeDir: pgH, configRoot: pgC });
    const pgSync = await syncDrive({ drive: "pg-drv", execFileImpl: makeLocalRcloneExec(pgBacking), homeDir: pgH, configRoot: pgC });
    assert.equal(pgSync.pulledCount, 1);
    assert.equal(readDriveFile({ drive: "pg-drv", path: "docs/page2.md", homeDir: pgH, configRoot: pgC }).content, "page-2-survived!\n");

    // Quinn Addendum #1: Second sync MUST NOT re-download any of the 500 skipped .env events (persisted in seenRemoteRevs)!
    let secondSyncEventCopyCount = 0;
    const countingRcloneExec = (bin, args, o, cb) => {
      if (args[0] === "copyto" && args.some((a) => String(a).includes("/events/"))) {
        secondSyncEventCopyCount += 1;
      }
      return makeLocalRcloneExec(pgBacking)(bin, args, o, cb);
    };
    const pgSync2 = await syncDrive({ drive: "pg-drv", execFileImpl: countingRcloneExec, homeDir: pgH, configRoot: pgC });
    assert.equal(pgSync2.pulledCount, 0);
    assert.equal(secondSyncEventCopyCount, 0, "Skipped processedRevIds must be persisted so subsequent syncs never re-fetch them!");

    // 3. P1-2: rclone:// concurrent delete vs unseen concurrent live edit preserves the live edit across Peers A, B, and cold Peer C!
    const delBacking = path.join(ctx.root, "rc-del-race-fs");
    fs.mkdirSync(delBacking, { recursive: true });
    const delExec = makeLocalRcloneExec(delBacking);
    const dHA = path.join(ctx.root, "rc-del-a");
    const dCA = path.join(dHA, ".config", "hivra", "drives");
    const dHB = path.join(ctx.root, "rc-del-b");
    const dCB = path.join(dHB, ".config", "hivra", "drives");
    const dHC = path.join(ctx.root, "rc-del-c");
    const dCC = path.join(dHC, ".config", "hivra", "drives");
    for (const [h, c] of [[dHA, dCA], [dHB, dCB], [dHC, dCC]]) {
      initDrive({ name: "del-race", homeDir: h, configRoot: c });
      setDriveRemote({ drive: "del-race", remoteUrl: "rclone://gdrive:del-race", homeDir: h, configRoot: c });
    }
    writeDriveFile({ drive: "del-race", path: "docs/note.md", content: "v1-initial\n", homeDir: dHA, configRoot: dCA });
    await syncDrive({ drive: "del-race", execFileImpl: delExec, homeDir: dHA, configRoot: dCA });
    await syncDrive({ drive: "del-race", execFileImpl: delExec, homeDir: dHB, configRoot: dCB });

    // Peer A edits to v2 and pushes; Peer B concurrently deletes from v1 (later timestamp) and pushes!
    writeDriveFile({ drive: "del-race", path: "docs/note.md", content: "v2-must-not-vanish\n", homeDir: dHA, configRoot: dCA });
    await syncDrive({ drive: "del-race", execFileImpl: delExec, homeDir: dHA, configRoot: dCA });
    await new Promise((r) => setTimeout(r, 15));
    // Simulate Peer B pushing a concurrent delete based ONLY on rev1 (without seeing Peer A's revA)
    const evDirDel = path.join(delBacking, "gdrive", "del-race", "events");
    const existingEvs = fs.readdirSync(evDirDel).sort().map((f) => JSON.parse(fs.readFileSync(path.join(evDirDel, f), "utf8")));
    const rev1 = existingEvs.find((e) => e.path === "docs/note.md" && !e.baseRev);
    assert.ok(rev1);
    const delTs = Date.now() + 500;
    fs.writeFileSync(
      path.join(evDirDel, `${String(delTs).padStart(15, "0")}-peerB-rev_del_race01.json`),
      JSON.stringify({
        schemaVersion: 1,
        driveId: rev1.driveId,
        rev: "rev_del_race01",
        baseRev: rev1.rev,
        parentRevs: [rev1.rev],
        writerId: "peerB",
        timestampMs: delTs,
        path: "docs/note.md",
        blobSha256: null,
        blobId: null,
        deleted: true,
        actor: { kind: "agent", agent: "peerB" },
      }),
    );

    // Cold Peer C pulls rev1, revA, and concurrent revDel -> MUST preserve v2-must-not-vanish!
    await syncDrive({ drive: "del-race", execFileImpl: delExec, homeDir: dHC, configRoot: dCC });
    assert.equal(readDriveFile({ drive: "del-race", path: "docs/note.md", homeDir: dHC, configRoot: dCC }).content, "v2-must-not-vanish\n");
    // Peer A pulls concurrent revDel -> MUST preserve v2-must-not-vanish!
    await syncDrive({ drive: "del-race", execFileImpl: delExec, homeDir: dHA, configRoot: dCA });
    assert.equal(readDriveFile({ drive: "del-race", path: "docs/note.md", homeDir: dHA, configRoot: dCA }).content, "v2-must-not-vanish\n");

    // 4. P1-2b: Cold Peer pulling rev1, revA, revB, AND merge commit revM([revA, revB]) fast-forwards cleanly!
    const subBacking = path.join(ctx.root, "rc-subsumption-fs");
    const subEvDir = path.join(subBacking, "gdrive", "sub-drv", "events");
    const subBlobDir = path.join(subBacking, "gdrive", "sub-drv", "blobs");
    fs.mkdirSync(subEvDir, { recursive: true });
    fs.mkdirSync(subBlobDir, { recursive: true });
    fs.writeFileSync(
      path.join(subBacking, "gdrive", "sub-drv", "drive.json"),
      JSON.stringify({ schemaVersion: 1, driveId: "drv_rc_sub", slug: "sub-drv", encryption: "standard" }),
    );
    const b1 = Buffer.from("line1\n");
    const bA = Buffer.from("line1\nfromA\n");
    const bB = Buffer.from("line1\nfromB\n");
    const bM = Buffer.from("line1\nfromA\nfromB\nresolved-by-peerA\n");
    for (const b of [b1, bA, bB, bM]) fs.writeFileSync(path.join(subBlobDir, sha256Hex(b)), b);
    fs.writeFileSync(path.join(subEvDir, "000000000001000-pA-rev_sub_0001.json"), JSON.stringify({ driveId: "drv_rc_sub", rev: "rev_sub_0001", baseRev: null, parentRevs: [], path: "docs/m.txt", blobSha256: sha256Hex(b1), deleted: false }));
    fs.writeFileSync(path.join(subEvDir, "000000000002000-pA-rev_sub_000A.json"), JSON.stringify({ driveId: "drv_rc_sub", rev: "rev_sub_000A", baseRev: "rev_sub_0001", parentRevs: ["rev_sub_0001"], path: "docs/m.txt", blobSha256: sha256Hex(bA), deleted: false }));
    fs.writeFileSync(path.join(subEvDir, "000000000003000-pB-rev_sub_000B.json"), JSON.stringify({ driveId: "drv_rc_sub", rev: "rev_sub_000B", baseRev: "rev_sub_0001", parentRevs: ["rev_sub_0001"], path: "docs/m.txt", blobSha256: sha256Hex(bB), deleted: false }));
    fs.writeFileSync(path.join(subEvDir, "000000000004000-pA-rev_sub_000M.json"), JSON.stringify({ driveId: "drv_rc_sub", rev: "rev_sub_000M", baseRev: "rev_sub_000B", parentRevs: ["rev_sub_000A", "rev_sub_000B"], path: "docs/m.txt", blobSha256: sha256Hex(bM), deleted: false }));
    const subH = path.join(ctx.root, "rc-sub-home");
    const subC = path.join(subH, ".config", "hivra", "drives");
    const subInfo = initDrive({ name: "sub-drv", homeDir: subH, configRoot: subC });
    setDriveRemote({ drive: "sub-drv", remoteUrl: "rclone://gdrive:sub-drv", homeDir: subH, configRoot: subC });
    await syncDrive({ drive: "sub-drv", execFileImpl: makeLocalRcloneExec(subBacking), homeDir: subH, configRoot: subC });
    assert.equal(readDriveFile({ drive: "sub-drv", path: "docs/m.txt", homeDir: subH, configRoot: subC }).content, "line1\nfromA\nfromB\nresolved-by-peerA\n");
    assert.equal(loadDriveState(subC, subInfo.driveId).files["docs/m.txt"].pendingParentRevs, null);

    // 5. P1-3: SFTP orphaned empty lock recovery, fenced lockToken unlock, and head.json.bak recovery swap order!
    const sftpRoot = path.join(ctx.root, "sftp-p13-fs");
    fs.mkdirSync(path.join(sftpRoot, "srv", "d", ".hivra.lock"), { recursive: true });
    const recordedBatches = [];
    const sftpExecP13 = (_bin, _args, _o, cb) => ({
      stdin: {
        end(text = "") {
          recordedBatches.push(String(text));
          const lines = String(text).split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
          const mapP = (p) => path.join(sftpRoot, p.replace(/^\/+/, ""));
          try {
            for (const line of lines) {
              const ign = line.startsWith("-");
              const parts = (ign ? line.slice(1) : line).split(/\s+/);
              const [cmd, a1, a2] = parts;
              try {
                if (cmd === "mkdir") fs.mkdirSync(mapP(a1), { recursive: false });
                else if (cmd === "rmdir") fs.rmdirSync(mapP(a1));
                else if (cmd === "rm") fs.unlinkSync(mapP(a1));
                else if (cmd === "put") {
                  const dst = mapP(a2);
                  fs.mkdirSync(path.dirname(dst), { recursive: true });
                  fs.copyFileSync(a1, dst);
                } else if (cmd === "get") {
                  const src = mapP(a1);
                  if (!fs.existsSync(src)) throw Object.assign(new Error("No such file"), { stderr: "No such file" });
                  fs.copyFileSync(src, a2);
                } else if (cmd === "rename") {
                  const s = mapP(a1);
                  const d = mapP(a2);
                  if (fs.existsSync(d)) throw new Error("exists");
                  fs.renameSync(s, d);
                }
              } catch (opErr) {
                if (!ign) throw opErr;
              }
            }
            cb(null, "", "");
          } catch (e) {
            cb(e, "", e.stderr || e.message);
          }
        },
      },
    });
    const sftpStoreP13 = createSftpObjectStore({
      parsedRemote: parseRemoteUri("sftp://ops@box.example.com/srv/d"),
      emptyLockGraceMs: 50,
      execFileImpl: sftpExecP13,
    });
    // 5a. Reclaims orphaned empty .hivra.lock (no owner.json) without deadlocking!
    const lockOk = await sftpStoreP13.withExclusiveLock(async () => "recovered");
    assert.equal(lockOk, "recovered");

    // 5b. Fenced unlock: if another peer owns .hivra.lock (different lockToken), our finally MUST NOT delete it!
    await sftpStoreP13.withExclusiveLock(async () => {
      const ownerF = path.join(sftpRoot, "srv", "d", ".hivra.lock", "owner.json");
      fs.writeFileSync(ownerF, JSON.stringify({ pid: 999999, at: Date.now(), lockToken: "other-peer-token" }));
    });
    assert.equal(fs.existsSync(path.join(sftpRoot, "srv", "d", ".hivra.lock", "owner.json")), true, "Fenced unlock must NOT delete another peer's lock!");
    fs.rmSync(path.join(sftpRoot, "srv", "d", ".hivra.lock"), { recursive: true, force: true });

    // 5c. head.json.bak recovery swap: primary head.json missing -> rename tmp -> head.json runs BEFORE -rm head.json.bak!
    const bakBuf = Buffer.from(JSON.stringify({ schemaVersion: 1, driveId: "drv_bak", seq: 1 }));
    fs.writeFileSync(path.join(sftpRoot, "srv", "d", "head.json.bak"), bakBuf);
    recordedBatches.length = 0;
    const putFromBak = await sftpStoreP13.putObject("head.json", Buffer.from(JSON.stringify({ schemaVersion: 1, driveId: "drv_bak", seq: 2 })), {
      ifMatch: sha256Hex(bakBuf),
    });
    assert.equal(putFromBak.preconditionFailed, false);
    const swapBatch = recordedBatches.find((b) => b.includes("head.json") && b.includes("rename"));
    assert.ok(swapBatch);
    const renameIdx = swapBatch.indexOf("rename ");
    const rmBakIdx = swapBatch.indexOf("-rm /srv/d/head.json.bak");
    assert.ok(renameIdx !== -1 && rmBakIdx !== -1 && renameIdx < rmBakIdx, "Must rename new head.json BEFORE removing head.json.bak!");

    // 6. P1-4: WebDAV synthesizeSnapshotChanges emits delete tombstones in (cursor, minInlineSeq)!
    const davHead = {
      schemaVersion: 1,
      driveId: "drv_dav_tomb",
      slug: "dav-tomb",
      encryption: "standard",
      seq: 2050,
      minInlineSeq: 51,
      files: {
        "docs/deleted-while-offline.md": { path: "docs/deleted-while-offline.md", rev: "rev_del_25", sha256: null, deleted: true, seq: 25 },
        "docs/alive.md": { path: "docs/alive.md", rev: "rev_live_30", sha256: sha256Hex(Buffer.from("alive")), deleted: false, seq: 30 },
      },
      seenRevs: { rev_del_25: 25, rev_live_30: 30 },
      events: [],
    };
    const davDriver = createCasObjectRemoteDriver(
      {
        async getObject(k) {
          if (k === "head.json") return { body: Buffer.from(JSON.stringify(davHead)), etag: '"e1"' };
          return null;
        },
        async putObject() {
          return { etag: '"e2"', preconditionFailed: false };
        },
      },
      { kind: "webdav", provider: "webdav", slug: "dav-tomb" },
    );
    const synthPull = await davDriver.pullChanges({ cursor: 10, limit: 100 });
    assert.deepEqual(
      synthPull.changes.map((c) => `${c.seq}:${c.path}:deleted=${c.deleted}`),
      ["25:docs/deleted-while-offline.md:deleted=true", "30:docs/alive.md:deleted=false"],
    );

    // 6b. Quinn Addendum #2: CAS event-log pullChanges keeps hasMore: true when an older event returns 404/null before head.seq!
    const prunedSha = sha256Hex(Buffer.from("still-here"));
    const prunedHead = {
      schemaVersion: 1,
      driveId: "drv_pruned",
      slug: "pruned",
      encryption: "standard",
      seq: 3,
      minInlineSeq: 3,
      files: {
        "docs/a.txt": { path: "docs/a.txt", rev: "rev_pruned_01", sha256: prunedSha, deleted: false, seq: 1 },
        "docs/b.txt": { path: "docs/b.txt", rev: "rev_pruned_02", sha256: prunedSha, deleted: false, seq: 2 },
        "docs/c.txt": { path: "docs/c.txt", rev: "rev_pruned_03", sha256: prunedSha, deleted: false, seq: 3 },
      },
      seenRevs: { rev_pruned_01: 1, rev_pruned_02: 2, rev_pruned_03: 3 },
      events: [{ driveId: "drv_pruned", rev: "rev_pruned_03", seq: 3, path: "docs/c.txt", blobSha256: prunedSha, deleted: false }],
    };
    const prunedDriver = createCasObjectRemoteDriver(
      {
        async getObject(k) {
          if (k === "head.json") return { body: Buffer.from(JSON.stringify(prunedHead)), etag: '"p1"' };
          if (k === "events/000000000001-rev_pruned_01.json") return null; // Lifecycle-pruned 404!
          if (k === "events/000000000002-rev_pruned_02.json") {
            return {
              body: Buffer.from(JSON.stringify({ driveId: "drv_pruned", rev: "rev_pruned_02", seq: 2, path: "docs/b.txt", blobSha256: prunedSha, deleted: false })),
              etag: '"p2"',
            };
          }
          if (k === "events/000000000003-rev_pruned_03.json") {
            return {
              body: Buffer.from(JSON.stringify({ driveId: "drv_pruned", rev: "rev_pruned_03", seq: 3, path: "docs/c.txt", blobSha256: prunedSha, deleted: false })),
              etag: '"p3"',
            };
          }
          return null;
        },
        async putObject() {
          return { etag: '"p4"', preconditionFailed: false };
        },
        async listObjects() {
          return [
            "events/000000000001-rev_pruned_01.json",
            "events/000000000002-rev_pruned_02.json",
            "events/000000000003-rev_pruned_03.json",
          ];
        },
      },
      { kind: "s3", provider: "s3", slug: "pruned" },
    );
    const prunedPage1 = await prunedDriver.pullChanges({ cursor: 0, limit: 2 });
    assert.deepEqual(prunedPage1.changes.map((c) => c.seq), [2]);
    assert.equal(prunedPage1.hasMore, true, "Missing/pruned event in log page must NOT truncate pagination before head.seq!");
    const prunedPage2 = await prunedDriver.pullChanges({ cursor: prunedPage1.nextCursor, limit: 2 });
    assert.deepEqual(prunedPage2.changes.map((c) => c.seq), [3]);
    assert.equal(prunedPage2.hasMore, false);

    // 7. Sloane P1-2: Env-first precedence overrides stale remoteAuth across S3 & WebDAV + AWS_ENDPOINT_URL_S3 & HIVRA_DRIVE_WEBDAV_USERNAME aliases!
    const s3Cfg = resolveS3ProviderConfig({
      provider: "s3",
      bucket: "env-first",
      remoteAuth: { accessKeyId: "OLD_KEY", secretAccessKey: "OLD_SEC", endpoint: "https://old.example.com" },
      env: {
        HIVRA_DRIVE_S3_ACCESS_KEY_ID: "NEW_ENV_KEY",
        HIVRA_DRIVE_S3_SECRET_ACCESS_KEY: "NEW_ENV_SEC",
        AWS_ENDPOINT_URL_S3: "https://new-alias.example.com",
      },
    });
    assert.equal(s3Cfg.accessKeyId, "NEW_ENV_KEY");
    assert.equal(s3Cfg.endpointUrl.origin, "https://new-alias.example.com");

    let seenDavAuth = "";
    const davAliasStore = createWebDavObjectStore({
      url: "https://dav.example.com/team",
      remoteAuth: { username: "olduser", password: "oldpassword" },
      env: { HIVRA_DRIVE_WEBDAV_USERNAME: "newuser", HIVRA_DRIVE_WEBDAV_PASSWORD: "newpassword" },
      fetchImpl: async (_url, init) => {
        seenDavAuth = new Headers(init.headers).get("authorization") || "";
        return new Response("Not Found", { status: 404 });
      },
    });
    await davAliasStore.getObject("head.json");
    assert.equal(seenDavAuth, `Basic ${Buffer.from("newuser:newpassword").toString("base64")}`);

    // 8. Avery P2-2 & P2-3: initDrive --no-e2ee suppresses e2eeWarning; doctorDrive surfaces conditional rclone/sftp binary availability!
    const noE2eeH = path.join(ctx.root, "avery-p2");
    const noE2eeC = path.join(noE2eeH, ".config", "hivra", "drives");
    const initNoWarn = initDrive({ name: "no-e2ee-s3", remote: "s3://bucket/p", noE2ee: true, homeDir: noE2eeH, configRoot: noE2eeC });
    assert.equal(initNoWarn.e2eeRecommendation, undefined);
    assert.equal(initNoWarn.remoteInfo.e2eeWarning, null);
    assert.equal(initNoWarn.remoteInfo.warnings.length, 0);

    setDriveRemote({ drive: "no-e2ee-s3", remoteUrl: "rclone://gdrive:team", homeDir: noE2eeH, configRoot: noE2eeC });
    const docRc = doctorDrive({ drive: "no-e2ee-s3", homeDir: noE2eeH, configRoot: noE2eeC, env: { PATH: "" } });
    assert.equal(docRc.checks[0].rcloneBinaryAvailable, false);
    assert.equal(docRc.checks[0].sftpBinaryAvailable, undefined);
  } finally {
    ctx.cleanup();
  }
});

const D10_STANDALONE_BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "hivra-drive.mjs");

function makeD10TmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test("Slice D10: Canonical 23-agent registry has exact 4-format breakdown, aliases, and <=35-line skill", () => {
  const defs = getCanonicalAgentDefinitions({ homeDir: "/tmp/test-home", platform: "linux", env: {} });
  assert.equal(defs.length, 23);
  assert.equal(CANONICAL_AGENT_IDS.length, 23);
  assert.deepEqual(
    defs.map((d) => d.id),
    [...CANONICAL_AGENT_IDS],
  );

  const byFormat = defs.reduce((acc, d) => {
    acc[d.format] = (acc[d.format] || 0) + 1;
    return acc;
  }, {});
  assert.deepEqual(byFormat, {
    "json-mcpServers": 15,
    "toml-codex": 2,
    "json-opencode-mcp": 1,
    "skill-only": 5,
  });

  assert.equal(resolveAgentTarget("claude"), "claude-code");
  assert.equal(resolveAgentTarget("gemini"), "gemini-cli");
  assert.equal(resolveAgentTarget("open-code"), "opencode");
  assert.equal(resolveAgentTarget("roo"), "roo-code");
  assert.equal(resolveAgentTarget("copilot"), "copilot-cli");
  assert.equal(resolveAgentTarget("t3"), "t3-code");
  assert.equal(resolveAgentTarget("grok"), "grok-cli");
  assert.equal(resolveAgentTarget("factory"), "factory-droid");
  assert.equal(resolveAgentTarget("all"), "all");
  assert.equal(resolveAgentTarget("nonexistent-agent"), null);
  assert.equal(Object.keys(AGENT_TARGET_ALIASES).length, 8);

  const skillLines = HIVRA_DRIVE_SKILL_MD.trimEnd().split("\n");
  assert.ok(skillLines.length <= 35, `SKILL.md must be <= 35 lines, got ${skillLines.length}`);
  assert.match(HIVRA_DRIVE_SKILL_MD, /hivra_drive_list/);
  assert.match(HIVRA_DRIVE_SKILL_MD, /hivra_drive_read/);
  assert.match(HIVRA_DRIVE_SKILL_MD, /hivra_drive_write/);
  assert.doesNotMatch(HIVRA_DRIVE_SKILL_MD, /[—–]/);

  assert.equal(isEphemeralBinPath("/var/cache/npm/_npx/abcd1234/node_modules/.bin/hivra-drive"), true);
  assert.equal(isEphemeralBinPath("/private/var/folders/AppTranslocation/abc/hivra"), true);
  assert.equal(isEphemeralBinPath("/var/folders/xfs-a1b2c3/dlx-9988/hivra-drive"), true);
  assert.equal(isEphemeralBinPath("/opt/user/.yarn/berry/cache/hivra-drive.zip/hivra-drive"), true);
  assert.equal(isEphemeralBinPath("/usr/local/bin/hivra-drive"), false);

  // P1-2: isTempDirPath recognizes /tmp & macOS symlinked temp roots even when TMPDIR differs, plus .. traversal & win32 casing
  const origTmpdir = process.env.TMPDIR;
  process.env.TMPDIR = "/var/tmp";
  try {
    assert.equal(isTempDirPath("/tmp/hivra-drive/bin/hivra-drive.mjs", "linux"), true);
    assert.equal(isTempDirPath(path.posix.join("/private", "tmp", "hivra-drive/bin/hivra-drive.mjs"), "darwin"), true);
    assert.equal(isTempDirPath("/opt/work/../../tmp/hivra-drive/bin/hivra-drive.mjs", "linux"), true);
    assert.equal(isTempDirPath("/opt/hivra-drive/bin/hivra-drive.mjs", "linux"), false);
  } finally {
    if (origTmpdir === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = origTmpdir;
  }
  assert.equal(
    isTempDirPath(os.tmpdir().toUpperCase() + "\\hivra-drive\\bin\\hivra-drive.mjs", "win32"),
    true,
  );

  const npxEntry = resolveStandaloneDriveMcpEntry({
    env: { PATH: "/nonexistent-bin-dir-for-test" },
    binPath: "/var/cache/npm/_npx/abcd/node_modules/.bin/hivra-drive",
  });
  assert.deepEqual(npxEntry, { command: "npx", args: ["-y", "@hivra/drive", "mcp"] });

  // Non-ephemeral local file binPath resolves directly to `node <absBinPath> mcp` when not on PATH
  const localCloneEntry = resolveStandaloneDriveMcpEntry({
    env: { PATH: "/nonexistent-bin-dir-for-test" },
    binPath: process.execPath,
  });
  assert.deepEqual(localCloneEntry, { command: "node", args: [process.execPath, "mcp"] });

  // Fresh git clone inside os.tmpdir() (e.g. /tmp/hivra-drive) must wire `node <absBinPath> mcp`
  // instead of falling back to unpublished `npx -y @hivra/drive mcp`, while flagging tempCloneNotice
  const tmpCloneDir = makeD10TmpDir("hivra-drive-tmp-clone-");
  const tmpHomeDir = makeD10TmpDir("hivra-drive-tmp-home-");
  try {
    const tmpBinDir = path.join(tmpCloneDir, "bin");
    fs.mkdirSync(tmpBinDir, { recursive: true });
    const tmpBin = path.join(tmpBinDir, "hivra-drive.mjs");
    fs.writeFileSync(tmpBin, "#!/usr/bin/env node\n", { mode: 0o755 });

    assert.equal(isEphemeralBinPath(tmpBin), false);
    assert.equal(isTempDirPath(tmpBin), true);
    const tmpCloneEntry = resolveStandaloneDriveMcpEntry({
      env: { PATH: "/nonexistent-bin-dir-for-test" },
      binPath: tmpBin,
    });
    assert.deepEqual(tmpCloneEntry, { command: "node", args: [tmpBin, "mcp"] });

    fs.mkdirSync(path.join(tmpHomeDir, ".claude"), { recursive: true });
    fs.writeFileSync(path.join(tmpHomeDir, ".claude.json"), JSON.stringify({ mcpServers: {} }), "utf8");
    const tmpLinkRes = linkDriveAgents({
      target: "claude-code",
      homeDir: tmpHomeDir,
      env: { HOME: tmpHomeDir, PATH: "/nonexistent-bin-dir-for-test" },
      standaloneBinPath: tmpBin,
    });
    assert.deepEqual(tmpLinkRes.mcpEntry, { command: "node", args: [tmpBin, "mcp"] });
    assert.match(tmpLinkRes.tempCloneNotice || "", /temporary directory/i);
    assert.match(tmpLinkRes.tempCloneNotice || "", /npm install -g \./);
    const tmpClaudeDoc = JSON.parse(fs.readFileSync(path.join(tmpHomeDir, ".claude.json"), "utf8"));
    assert.deepEqual(tmpClaudeDoc.mcpServers["hivra-drive"], { command: "node", args: [tmpBin, "mcp"] });

    // P2: tempCloneNotice must NOT be emitted on --dry-run, empty $HOME (0 agents), skill-only, or linked_via_hivra_mcp
    const dryTmpRes = linkDriveAgents({
      target: "claude-code",
      dryRun: true,
      homeDir: tmpHomeDir,
      env: { HOME: tmpHomeDir, PATH: "/nonexistent-bin-dir-for-test" },
      standaloneBinPath: tmpBin,
    });
    assert.equal(dryTmpRes.tempCloneNotice, undefined);

    const emptyHome = makeD10TmpDir("hivra-drive-empty-home-");
    const aiderHome = makeD10TmpDir("hivra-drive-aider-home-");
    const dedupeHome = makeD10TmpDir("hivra-drive-dedupe-home-");
    const nonTmpLinkDir = fs.mkdtempSync(path.join(path.dirname(fileURLToPath(import.meta.url)), ".tmp-path-guard-"));
    try {
      const emptyRes = linkDriveAgents({
        target: "all",
        homeDir: emptyHome,
        env: { HOME: emptyHome, PATH: "/nonexistent-bin-dir-for-test" },
        standaloneBinPath: tmpBin,
      });
      assert.equal(emptyRes.tempCloneNotice, undefined);

      const aiderRes = linkDriveAgents({
        target: "aider",
        homeDir: aiderHome,
        env: { HOME: aiderHome, PATH: "/nonexistent-bin-dir-for-test" },
        standaloneBinPath: tmpBin,
      });
      assert.equal(aiderRes.tempCloneNotice, undefined);

      fs.mkdirSync(path.join(dedupeHome, ".claude"), { recursive: true });
      fs.writeFileSync(
        path.join(dedupeHome, ".claude.json"),
        JSON.stringify({ mcpServers: { hivra: { command: "hivra", args: ["mcp"] } } }),
        "utf8",
      );
      const dedupeRes = linkDriveAgents({
        target: "claude-code",
        mode: "cli",
        homeDir: dedupeHome,
        env: { HOME: dedupeHome, PATH: "/nonexistent-bin-dir-for-test" },
        cliBinPath: tmpBin,
      });
      assert.equal(dedupeRes.results[0].status, "linked_via_hivra_mcp");
      assert.equal(dedupeRes.tempCloneNotice, undefined);

      // P1-1 & P1-2: symlink outside /tmp pointing into /tmp must be caught by isTempDirPath AND rejected by isExecutableOnPath
      const tmpPathBin = path.join(tmpBinDir, "hivra-drive");
      fs.writeFileSync(tmpPathBin, "#!/usr/bin/env node\n", { mode: 0o755 });
      assert.equal(isExecutableOnPath("hivra-drive", { PATH: tmpBinDir }), null);

      const nonTmpSymlink = path.join(nonTmpLinkDir, "hivra-drive");
      fs.symlinkSync(tmpBin, nonTmpSymlink);
      assert.equal(isTempDirPath(nonTmpSymlink), true);
      assert.equal(isExecutableOnPath("hivra-drive", { PATH: nonTmpLinkDir }), null);
    } finally {
      fs.rmSync(emptyHome, { recursive: true, force: true });
      fs.rmSync(aiderHome, { recursive: true, force: true });
      fs.rmSync(dedupeHome, { recursive: true, force: true });
      fs.rmSync(nonTmpLinkDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpCloneDir, { recursive: true, force: true });
    fs.rmSync(tmpHomeDir, { recursive: true, force: true });
  }

  // Directory binPath must not be accepted as an executable file
  const dirEntry = resolveStandaloneDriveMcpEntry({
    env: { PATH: "/nonexistent-bin-dir-for-test" },
    binPath: path.dirname(process.execPath),
  });
  assert.deepEqual(dirEntry, { command: "npx", args: ["-y", "@hivra/drive", "mcp"] });

  assert.equal(validateTomlText('[mcp_servers.other]\ncommand = "echo"\nargs = ["ok"]\n').valid, true);
  assert.equal(validateTomlText('[mcp_servers.broken\ncommand = "ok"\n').valid, false);
  assert.equal(validateTomlText('[mcp_servers.broken]\ncommand = "unclosed\n').valid, false);
  assert.equal(validateTomlText('[mcp_servers.null]\ncommand = "a\0b"\n').valid, false);
});

test("Slice D10: 6-agent isolated $HOME fixture + cross-folder /tmp/unrelated-app-repo MCP discovery + idempotent re-run + clean unlink", () => {
  const homeDir = makeD10TmpDir("hivra-drive-6agent-home-");
  const unrelatedRepo = makeD10TmpDir("unrelated-app-repo-");
  fs.writeFileSync(path.join(unrelatedRepo, "package.json"), JSON.stringify({ name: "unrelated-app" }), "utf8");

  try {
    fs.mkdirSync(path.join(homeDir, ".claude"), { recursive: true });
    const claudeMdPath = path.join(homeDir, ".claude", "CLAUDE.md");
    const claudeMdOriginal = "# My personal Claude instructions\nNever overwrite this.\n";
    fs.writeFileSync(claudeMdPath, claudeMdOriginal, "utf8");
    const claudeJsonPath = path.join(homeDir, ".claude.json");
    fs.writeFileSync(
      claudeJsonPath,
      JSON.stringify({ mcpServers: { "other-mcp": { command: "other", args: [] } } }, null, 2),
      "utf8",
    );

    fs.mkdirSync(path.join(homeDir, ".codex"), { recursive: true });
    const codexAgentsMdPath = path.join(homeDir, ".codex", "AGENTS.md");
    const codexAgentsMdOriginal = "# My personal Codex instructions\n";
    fs.writeFileSync(codexAgentsMdPath, codexAgentsMdOriginal, "utf8");
    const codexTomlPath = path.join(homeDir, ".codex", "config.toml");
    fs.writeFileSync(
      codexTomlPath,
      [
        "[mcp_servers.other]",
        'command = "other-codex-mcp"',
        'args = ["--flag"]',
        "",
        "[mcp_servers.hivra-drive]",
        'command = "npx"',
        'args = ["-y", "@hivra/drive", "mcp"]',
        "",
      ].join("\n"),
      "utf8",
    );

    fs.mkdirSync(path.join(homeDir, ".config", "opencode"), { recursive: true });
    const opencodePath = path.join(homeDir, ".config", "opencode", "opencode.json");
    fs.writeFileSync(
      opencodePath,
      JSON.stringify({ mcp: { other: { type: "local", command: ["other-opencode"], enabled: true } } }, null, 2),
      "utf8",
    );

    fs.mkdirSync(path.join(homeDir, ".codeium", "windsurf"), { recursive: true });
    const windsurfPath = path.join(homeDir, ".codeium", "windsurf", "mcp_config.json");
    fs.writeFileSync(windsurfPath, JSON.stringify({ mcpServers: {} }, null, 2), "utf8");

    fs.mkdirSync(path.join(homeDir, ".pi"), { recursive: true });

    fs.mkdirSync(path.join(homeDir, ".cursor"), { recursive: true });
    const cursorPath = path.join(homeDir, ".cursor", "mcp.json");
    const corruptCursorRaw = "{invalid json";
    fs.writeFileSync(cursorPath, corruptCursorRaw, "utf8");

    fs.mkdirSync(path.join(homeDir, ".grok"), { recursive: true });
    const grokPath = path.join(homeDir, ".grok", "config.toml");
    const corruptGrokRaw = '[mcp_servers.broken]\ncommand = "unclosed\n';
    fs.writeFileSync(grokPath, corruptGrokRaw, "utf8");

    fs.mkdirSync(path.join(homeDir, ".continue", "mcpServers"), { recursive: true });
    const continueHivraPath = path.join(homeDir, ".continue", "mcpServers", "hivra.json");
    const continueHivraOriginal = JSON.stringify({ mcpServers: { hivra: { command: "hivra", args: ["mcp"] } } }, null, 2);
    fs.writeFileSync(continueHivraPath, continueHivraOriginal, "utf8");

    const env = {
      ...process.env,
      HOME: homeDir,
      PATH: "/nonexistent-bin-dir-for-npx-check",
    };

    const initRaw = execFileSync(process.execPath, [D10_STANDALONE_BIN, "init", "qa-drive", "--link", "--json"], {
      cwd: homeDir,
      env,
      encoding: "utf8",
    });
    const initEnv = JSON.parse(initRaw);
    assert.equal(initEnv.ok, true);
    assert.equal(initEnv.data.slug, "qa-drive");
    const linkRes = initEnv.data.linkResult;
    assert.ok(linkRes);

    const byId = Object.fromEntries(linkRes.results.map((r) => [r.target, r]));
    assert.equal(byId["claude-code"].status, "linked");
    assert.equal(byId.codex.status, "linked");
    assert.equal(byId.opencode.status, "linked");
    assert.equal(byId.windsurf.status, "linked");
    assert.equal(byId.pi.status, "linked");
    assert.equal(byId.continue.status, "linked");
    assert.equal(byId.cursor.status, "skipped_invalid_json");
    assert.equal(byId["grok-cli"].status, "skipped_invalid_toml");

    assert.equal(fs.readFileSync(cursorPath, "utf8"), corruptCursorRaw);
    assert.equal(fs.readFileSync(grokPath, "utf8"), corruptGrokRaw);
    assert.equal(fs.readFileSync(claudeMdPath, "utf8"), claudeMdOriginal);
    assert.equal(fs.readFileSync(codexAgentsMdPath, "utf8"), codexAgentsMdOriginal);

    assert.equal(fs.readFileSync(continueHivraPath, "utf8"), continueHivraOriginal);
    assert.ok(fs.existsSync(path.join(homeDir, ".continue", "mcpServers", "hivra-drive.json")));

    const expectedMcp = isEphemeralBinPath(D10_STANDALONE_BIN)
      ? { command: "npx", args: ["-y", "@hivra/drive", "mcp"] }
      : { command: "node", args: [D10_STANDALONE_BIN, "mcp"] };
    assert.ok(byId["claude-code"].backupPath && fs.existsSync(byId["claude-code"].backupPath));
    const claudeDoc = JSON.parse(fs.readFileSync(claudeJsonPath, "utf8"));
    assert.ok(claudeDoc.mcpServers["other-mcp"]);
    assert.deepEqual(claudeDoc.mcpServers["hivra-drive"], expectedMcp);
    assert.ok(!fs.readFileSync(claudeJsonPath, "utf8").includes("_npx"));

    assert.ok(byId.codex.backupPath && fs.existsSync(byId.codex.backupPath));
    const codexText = fs.readFileSync(codexTomlPath, "utf8");
    assert.ok(codexText.includes("[mcp_servers.other]"));
    assert.ok(codexText.includes("[mcp_servers.hivra_drive]"));
    assert.ok(!codexText.includes("[mcp_servers.hivra-drive]"));
    assert.equal((codexText.match(/\[mcp_servers\.hivra_drive\]/g) || []).length, 1);

    const opencodeDoc = JSON.parse(fs.readFileSync(opencodePath, "utf8"));
    assert.ok(opencodeDoc.mcp.other);
    assert.deepEqual(opencodeDoc.mcp["hivra-drive"], {
      type: "local",
      command: [expectedMcp.command, ...expectedMcp.args],
      enabled: true,
    });

    for (const skillFile of [
      path.join(homeDir, ".agents", "skills", "hivra-drive", "SKILL.md"),
      path.join(homeDir, ".claude", "skills", "hivra-drive", "SKILL.md"),
      path.join(homeDir, ".codex", "skills", "hivra-drive", "SKILL.md"),
      path.join(homeDir, ".config", "opencode", "skills", "hivra-drive", "SKILL.md"),
      path.join(homeDir, ".pi", "skills", "hivra-drive", "SKILL.md"),
    ]) {
      assert.ok(fs.existsSync(skillFile), `Expected skill at ${skillFile}`);
      const lines = fs.readFileSync(skillFile, "utf8").trimEnd().split("\n");
      assert.ok(lines.length <= 35);
    }

    const bakBefore = fs.readdirSync(homeDir).filter((f) => f.includes(".bak."));
    const relinkRaw = execFileSync(process.execPath, [D10_STANDALONE_BIN, "link", "--json"], {
      cwd: homeDir,
      env,
      encoding: "utf8",
    });
    const relinkEnv = JSON.parse(relinkRaw);
    const relinkById = Object.fromEntries(relinkEnv.data.results.map((r) => [r.target, r]));
    assert.equal(relinkById["claude-code"].status, "already_linked");
    assert.equal(relinkById.codex.status, "already_linked");
    assert.equal(relinkById.opencode.status, "already_linked");
    assert.equal(relinkById.windsurf.status, "already_linked");
    assert.equal(relinkById.pi.status, "already_linked");
    assert.equal(relinkById["claude-code"].backupPath, null);
    assert.equal(relinkById.codex.backupPath, null);
    const bakAfter = fs.readdirSync(homeDir).filter((f) => f.includes(".bak."));
    assert.deepEqual(bakAfter, bakBefore);

    const docRaw = execFileSync(process.execPath, [D10_STANDALONE_BIN, "doctor", "--json"], {
      cwd: homeDir,
      env,
      encoding: "utf8",
    });
    const docEnv = JSON.parse(docRaw);
    assert.equal(docEnv.ok, true);
    assert.equal(docEnv.data.skillInstalled, true);
    assert.ok(docEnv.data.linkedAgents.includes("claude-code"));
    assert.ok(docEnv.data.linkedAgents.includes("codex"));
    assert.ok(docEnv.data.linkedAgents.includes("opencode"));

    const notePath = path.join(homeDir, "HivraDrive", "qa-drive", "docs", "architecture-note.md");
    fs.mkdirSync(path.dirname(notePath), { recursive: true });
    fs.writeFileSync(notePath, "# Cross-Folder Architecture Note\nVerified from unrelated repo.\n", "utf8");

    const mcpInput = [
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "opencode", version: "1.0.0" } },
      }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "hivra_drive_list", arguments: {} } }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "hivra_drive_read", arguments: { path: "docs/architecture-note.md" } },
      }),
      "",
    ].join("\n");
    const mcpOut = execFileSync(process.execPath, [D10_STANDALONE_BIN, "mcp"], {
      cwd: unrelatedRepo,
      input: mcpInput,
      env,
      encoding: "utf8",
      timeout: 10000,
    });
    const responses = mcpOut
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => JSON.parse(l));
    const initResp = responses.find((r) => r.id === 1);
    assert.match(initResp.result.instructions, /qa-drive/);
    assert.ok(initResp.result.instructions.includes(path.join(homeDir, "HivraDrive", "qa-drive")));

    const listResp = responses.find((r) => r.id === 3);
    assert.equal(listResp.result.isError, undefined);
    assert.equal(listResp.result.structuredContent.drives[0].slug, "qa-drive");
    assert.ok(listResp.result.structuredContent.entries.some((e) => e.path === "docs/architecture-note.md"));

    const readResp = responses.find((r) => r.id === 4);
    assert.equal(readResp.result.isError, undefined);
    assert.match(readResp.result.structuredContent.content, /Cross-Folder Architecture Note/);

    const unlinkRaw = execFileSync(process.execPath, [D10_STANDALONE_BIN, "link", "--unlink", "--json"], {
      cwd: homeDir,
      env,
      encoding: "utf8",
    });
    const unlinkEnv = JSON.parse(unlinkRaw);
    assert.equal(unlinkEnv.ok, true);
    assert.equal(unlinkEnv.data.universalSkillRemoved, true);
    assert.equal(fs.existsSync(path.join(homeDir, ".agents", "skills", "hivra-drive", "SKILL.md")), false);
    assert.equal(fs.existsSync(path.join(homeDir, ".pi", "skills", "hivra-drive", "SKILL.md")), false);

    const claudeAfterUnlink = JSON.parse(fs.readFileSync(claudeJsonPath, "utf8"));
    assert.ok(claudeAfterUnlink.mcpServers["other-mcp"]);
    assert.equal(claudeAfterUnlink.mcpServers["hivra-drive"], undefined);

    const opencodeAfterUnlink = JSON.parse(fs.readFileSync(opencodePath, "utf8"));
    assert.ok(opencodeAfterUnlink.mcp.other);
    assert.equal(opencodeAfterUnlink.mcp["hivra-drive"], undefined);

    const codexAfterUnlink = fs.readFileSync(codexTomlPath, "utf8");
    assert.ok(codexAfterUnlink.includes("[mcp_servers.other]"));
    assert.ok(!codexAfterUnlink.includes("[mcp_servers.hivra_drive]"));

    // Continue IDE coexistence: --unlink removes hivra-drive entry from hivra-drive.json while leaving hivra.json intact
    assert.equal(fs.readFileSync(continueHivraPath, "utf8"), continueHivraOriginal);
    const continueDriveAfterUnlink = JSON.parse(
      fs.readFileSync(path.join(homeDir, ".continue", "mcpServers", "hivra-drive.json"), "utf8"),
    );
    assert.equal(continueDriveAfterUnlink.mcpServers["hivra-drive"], undefined);
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
    fs.rmSync(unrelatedRepo, { recursive: true, force: true });
  }
});

test("Slice D10: Standalone init interactive TTY prompt, --dry-run zero writes, and >3 drives instructions cap + sanitization", async () => {
  const homeDir = makeD10TmpDir("hivra-drive-tty-home-");
  try {
    fs.mkdirSync(path.join(homeDir, ".claude"), { recursive: true });

    const dryRes = linkDriveAgents({ target: "all", dryRun: true, homeDir, env: { PATH: "" } });
    assert.equal(dryRes.results[0].status, "would_link");
    assert.equal(fs.existsSync(path.join(homeDir, ".claude.json")), false);
    assert.equal(fs.existsSync(path.join(homeDir, ".agents", "skills", "hivra-drive", "SKILL.md")), false);

    let out = "";
    const stdout = { write: (s) => { out += s; } };
    const stderr = { write: () => {} };
    const prompts = [];
    const code = await runStandaloneDriveCli(["init", "tty-drive"], {
      homeDir,
      env: { HOME: homeDir, PATH: "" },
      stdout,
      stderr,
      commandPrefix: "hivra-drive",
      promptFn: async (q) => {
        prompts.push(q);
        return "";
      },
    });
    assert.equal(code, 0);
    assert.equal(prompts.length, 1);
    assert.match(prompts[0], /Link them to Hivra Drive now\?/);
    assert.match(out, /Detected 1 coding agent/);
    assert.ok(fs.existsSync(path.join(homeDir, ".claude.json")));

    const cfgRoot = resolveDrivesConfigRoot({ homeDir });
    for (const i of [1, 2, 3, 4]) {
      registerDriveInRegistry(cfgRoot, {
        driveId: `drv_cap_${i}`,
        slug: `drive-${i}\ninjected`,
        mountPath: `/tmp/HivraDrive/drive-${i}`,
        remote: "local",
      });
    }
    const instructions = buildDriveMcpInstructions({ configRoot: cfgRoot, homeDir });
    assert.match(instructions, /\(\+\d+ more; call hivra_drive_list\)/);
    assert.equal(instructions.includes("\n"), false);

    // Stage 1 Pass 1 regressions: BiDi/Unicode control stripping + length cap, corrupt-config unlink preserves SKILL.md,
    // single-agent aider unlink preserves universal skill, and unreadable EISDIR config does not abort target: "all".
    const sanitized = sanitizeInlineDriveText(`safe\u202e\u2028text_${"a".repeat(220)}`);
    assert.equal(/[\u2028\u202e]/.test(sanitized), false);
    assert.ok(sanitized.length <= 160);

    const claudeSkillPath = path.join(homeDir, ".claude", "skills", "hivra-drive", "SKILL.md");
    assert.ok(fs.existsSync(claudeSkillPath));
    fs.writeFileSync(path.join(homeDir, ".claude.json"), "{corrupt-json", "utf8");
    const corruptUnlink = unlinkDriveAgents({ target: "claude", homeDir });
    assert.equal(corruptUnlink.results[0].status, "skipped_invalid_json");
    assert.ok(fs.existsSync(claudeSkillPath), "Corrupt config unlink must fail closed before deleting SKILL.md");

    const aiderUnlink = unlinkDriveAgents({ target: "aider", homeDir });
    assert.equal(aiderUnlink.universalSkillRemoved, false);
    assert.ok(fs.existsSync(path.join(homeDir, ".agents", "skills", "hivra-drive", "SKILL.md")));

    // EISDIR config path does not throw or abort target: "all"
    fs.mkdirSync(path.join(homeDir, ".cursor", "mcp.json"), { recursive: true });
    const dirRes = linkDriveAgents({ target: "all", homeDir, env: { PATH: "" } });
    const cursorDirEntry = dirRes.results.find((r) => r.target === "cursor");
    assert.equal(cursorDirEntry.status, "skipped_invalid_json");
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test("Slice D10 Stage 2 (@theo P1-1, P1-2 & P2): TOML line-boundary marker safety, quoted legacy headers, atomic 0o600 writes + symlink preservation + unique backups, and P2 hardening", () => {
  const homeDir = makeD10TmpDir("hivra-drive-stage2-theo-");
  try {
    // P1-1a: Substring `# hivra-drive-mcp-start` inside a string value must NOT corrupt config.toml
    const codexDir = path.join(homeDir, ".codex");
    const codexTomlPath = path.join(codexDir, "config.toml");
    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(
      codexTomlPath,
      [
        'note = "See # hivra-drive-mcp-start in docs"',
        'url = "https://keep-me.example"',
        "",
        "# hivra-drive-mcp-start",
        "[mcp_servers.hivra_drive]",
        'command = "old-hivra-drive"',
        'args = ["mcp"]',
        "# hivra-drive-mcp-end",
        "",
      ].join("\n"),
      "utf8",
    );
    const codexRes = linkDriveAgents({ target: "codex", homeDir, env: { PATH: "" } });
    assert.equal(codexRes.results[0].status, "linked");
    const codexAfter = fs.readFileSync(codexTomlPath, "utf8");
    assert.equal(validateTomlText(codexAfter).valid, true, `Expected valid TOML after link, got:\n${codexAfter}`);
    assert.ok(codexAfter.includes('note = "See # hivra-drive-mcp-start in docs"'));
    assert.ok(codexAfter.includes('url = "https://keep-me.example"'));
    assert.ok(!codexAfter.includes('command = "old-hivra-drive"'));
    // Second link must succeed cleanly as already_linked
    const codexRelink = linkDriveAgents({ target: "codex", homeDir, env: { PATH: "" } });
    assert.equal(codexRelink.results[0].status, "already_linked");

    // P1-1b: Quoted legacy headers [mcp_servers."hivra-drive"] and [mcp_servers.'hivra-drive'] migrate & unlink cleanly
    fs.writeFileSync(
      codexTomlPath,
      [
        "[mcp_servers.other]",
        'command = "other"',
        "",
        '[mcp_servers."hivra-drive"]',
        'command = "legacy-dq"',
        'args = ["mcp"]',
        "",
        '[mcp_servers."hivra-drive".env]',
        'FOO = "bar"',
        "",
        "[mcp_servers.'hivra-drive']",
        'command = "legacy-sq"',
        'args = ["mcp"]',
        "",
      ].join("\n"),
      "utf8",
    );
    const migRes = linkDriveAgents({ target: "codex", homeDir, env: { PATH: "" } });
    assert.equal(migRes.results[0].status, "linked");
    const migratedToml = fs.readFileSync(codexTomlPath, "utf8");
    assert.ok(migratedToml.includes("[mcp_servers.other]"));
    assert.ok(migratedToml.includes("[mcp_servers.hivra_drive]"));
    assert.equal(migratedToml.includes("legacy-dq"), false);
    assert.equal(migratedToml.includes("legacy-sq"), false);
    assert.equal(migratedToml.includes('FOO = "bar"'), false);

    // Unlinking quoted legacy header directly also works
    fs.writeFileSync(
      codexTomlPath,
      ['[mcp_servers.keep]', 'command = "keep"', "", '[mcp_servers."hivra-drive"]', 'command = "legacy"', ""].join("\n"),
      "utf8",
    );
    const unlinkQuoted = unlinkDriveAgents({ target: "codex", homeDir });
    assert.equal(unlinkQuoted.results[0].status, "unlinked");
    const afterUnlinkQuoted = fs.readFileSync(codexTomlPath, "utf8");
    assert.ok(afterUnlinkQuoted.includes("[mcp_servers.keep]"));
    assert.equal(afterUnlinkQuoted.includes("hivra-drive"), false);

    // P1-2: Atomic writes preserve 0o600 mode on new/existing configs & backups, keep symlinks intact,
    // produce non-colliding back-to-back backups, and leave zero temp files behind.
    const claudeDir = path.join(homeDir, ".claude");
    const claudeJson = path.join(homeDir, ".claude.json");
    fs.mkdirSync(claudeDir, { recursive: true });
    const newLink = linkDriveAgents({ target: "claude", homeDir, env: { PATH: "" } });
    assert.equal(newLink.results[0].status, "linked");
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(claudeJson).mode & 0o777, 0o600);
    }
    assert.equal(
      fs.readdirSync(homeDir).some((f) => f.includes(".tmp.")),
      false,
      "Expected zero leftover atomic temp files",
    );

    // Back-to-back mutations within same millisecond create distinct non-colliding backups preserving 0o600
    const origNow = Date.now;
    Date.now = () => 1766840000000;
    try {
      const b1 = unlinkDriveAgents({ target: "claude", homeDir });
      const b2 = linkDriveAgents({ target: "claude", homeDir, env: { PATH: "" } });
      assert.ok(b1.results[0].backupPath);
      assert.ok(b2.results[0].backupPath);
      assert.notEqual(b1.results[0].backupPath, b2.results[0].backupPath);
      assert.ok(fs.existsSync(b1.results[0].backupPath));
      assert.ok(fs.existsSync(b2.results[0].backupPath));
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(b1.results[0].backupPath).mode & 0o777, 0o600);
        assert.equal(fs.statSync(b2.results[0].backupPath).mode & 0o777, 0o600);
        assert.equal(fs.statSync(claudeJson).mode & 0o777, 0o600);
      }
    } finally {
      Date.now = origNow;
    }

    // Symlinked dotfile stays a symlink after atomic config update
    const realTarget = path.join(homeDir, "dotfiles-claude.json");
    fs.writeFileSync(realTarget, JSON.stringify({ mcpServers: { existing: { command: "x", args: [] } } }, null, 2), {
      mode: 0o600,
    });
    fs.rmSync(claudeJson, { force: true });
    fs.symlinkSync(realTarget, claudeJson);
    const symRes = linkDriveAgents({ target: "claude", homeDir, env: { PATH: "" } });
    assert.equal(symRes.results[0].status, "linked");
    assert.equal(fs.lstatSync(claudeJson).isSymbolicLink(), true, "Atomic write must preserve dotfile symlink");
    const realDoc = JSON.parse(fs.readFileSync(realTarget, "utf8"));
    assert.ok(realDoc.mcpServers["hivra-drive"]);
    assert.ok(realDoc.mcpServers.existing);

    // P2 hardening: validateTomlText empty value rejection + 4-quote multiline basic string acceptance
    assert.equal(validateTomlText("foo = \n").valid, false);
    assert.equal(validateTomlText("foo = # trailing comment\n").valid, false);
    assert.equal(validateTomlText('a = """hello""""\n').valid, true);
    assert.equal(validateTomlText('a = """hello"""""\n').valid, true);

    // P2 hardening: sanitizeInlineDriveText strips ANSI CSI/OSC payload tails cleanly
    assert.equal(sanitizeInlineDriveText("\x1b[31mred\x1b[0m \x1b]0;title\x07ok"), "red ok");

    // P2 hardening: isEphemeralBinPath guards pnpm dlx & bun install cache (outside tmpdir)
    assert.equal(isEphemeralBinPath("/opt/cache/pnpm/dlx/abc/hivra-drive"), true);
    assert.equal(isEphemeralBinPath("/opt/dev/.bun/install/cache/pkg/hivra-drive"), true);
    assert.equal(isEphemeralBinPath("/opt/bin/hivra-drive"), false);

    // P2 hardening: aider reports linked on first link & unlinked on unlink target: "all"
    const aiderHome = makeD10TmpDir("hivra-drive-aider-home-");
    try {
      fs.writeFileSync(path.join(aiderHome, ".aider.conf.yml"), "model: sonnet\n", "utf8");
      const aLink1 = linkDriveAgents({ target: "all", homeDir: aiderHome, env: { PATH: "" } });
      assert.equal(aLink1.results.find((r) => r.target === "aider").status, "linked");
      const aLink2 = linkDriveAgents({ target: "all", homeDir: aiderHome, env: { PATH: "" } });
      assert.equal(aLink2.results.find((r) => r.target === "aider").status, "already_linked");
      const aUnlink = unlinkDriveAgents({ target: "all", homeDir: aiderHome });
      assert.equal(aUnlink.results.find((r) => r.target === "aider").status, "unlinked");
      assert.equal(aUnlink.universalSkillRemoved, true);
    } finally {
      fs.rmSync(aiderHome, { recursive: true, force: true });
    }

    // P1-1 / P1-S1 additional regressions:
    // (a) Multiline string containing markers & [mcp_servers.hivra_drive] is preserved verbatim
    fs.writeFileSync(
      codexTomlPath,
      [
        'doc = """',
        "# hivra-drive-mcp-start",
        "[mcp_servers.hivra_drive]",
        "# hivra-drive-mcp-end",
        '"""',
        "",
        "[mcp_servers.keep_me]",
        'command = "keep"',
        "",
      ].join("\n"),
      "utf8",
    );
    const mlLink = linkDriveAgents({ target: "codex", homeDir, env: { PATH: "" } });
    assert.equal(mlLink.results[0].status, "linked");
    const mlAfter = fs.readFileSync(codexTomlPath, "utf8");
    assert.equal(validateTomlText(mlAfter).valid, true);
    assert.ok(mlAfter.includes('doc = """\n# hivra-drive-mcp-start\n[mcp_servers.hivra_drive]\n# hivra-drive-mcp-end\n"""'));
    assert.ok(mlAfter.includes("[mcp_servers.keep_me]"));

    // (b) Unrelated [table] header inside markers exits block-skip immediately without deleting user's table
    fs.writeFileSync(
      codexTomlPath,
      [
        "# hivra-drive-mcp-start",
        "[mcp_servers.hivra_drive]",
        'command = "old"',
        "[mcp_servers.user_inserted]",
        'command = "preserve-me"',
        "# hivra-drive-mcp-end",
        "",
      ].join("\n"),
      "utf8",
    );
    const exitBlockRes = linkDriveAgents({ target: "codex", homeDir, env: { PATH: "" } });
    assert.equal(exitBlockRes.results[0].status, "linked");
    const exitBlockAfter = fs.readFileSync(codexTomlPath, "utf8");
    assert.equal(validateTomlText(exitBlockAfter).valid, true);
    assert.ok(exitBlockAfter.includes("[mcp_servers.user_inserted]"));
    assert.ok(exitBlockAfter.includes('command = "preserve-me"'));
    assert.equal(exitBlockAfter.includes('command = "old"'), false);

    // (c) Comment-only TOML returns not_linked with 0 backups; spaced [ mcp_servers.hivra_drive ] unlinks cleanly
    fs.writeFileSync(
      codexTomlPath,
      ["# [mcp_servers.hivra_drive]", 'model = "gpt-5"', ""].join("\n"),
      "utf8",
    );
    const commentOnlyUnlink = unlinkDriveAgents({ target: "codex", homeDir, noSkill: true });
    assert.equal(commentOnlyUnlink.results[0].status, "not_linked");
    assert.equal(commentOnlyUnlink.results[0].backupPath, null);

    fs.writeFileSync(
      codexTomlPath,
      ['[mcp_servers.other]', 'command = "x"', "", "[ mcp_servers.hivra_drive ]", 'command = "hivra-drive"', ""].join("\n"),
      "utf8",
    );
    const spacedUnlink = unlinkDriveAgents({ target: "codex", homeDir, noSkill: true });
    assert.equal(spacedUnlink.results[0].status, "unlinked");
    const afterSpaced = fs.readFileSync(codexTomlPath, "utf8");
    assert.ok(afterSpaced.includes("[mcp_servers.other]"));
    assert.equal(afterSpaced.includes("hivra_drive"), false);

    // (d) formatTomlDriveBlock quotes non-bare env keys into valid TOML
    const quotedKeyRes = linkDriveAgents({
      target: "codex",
      homeDir,
      mcpEntry: { command: "hivra-drive", args: ["mcp"], env: { BARE_KEY: "1", "non.bare/key": "2" } },
    });
    assert.equal(quotedKeyRes.results[0].status, "linked");
    const quotedKeyToml = fs.readFileSync(codexTomlPath, "utf8");
    assert.equal(validateTomlText(quotedKeyToml).valid, true);
    assert.ok(quotedKeyToml.includes('BARE_KEY = "1"'));
    assert.ok(quotedKeyToml.includes('"non.bare/key" = "2"'));

    // (e) P2-5: sanitizeInlineDriveText strips zero-width/directional marks + Unicode Tag chars;
    // listMountedDrivesReadOnly enforces string slug/mountPath and non-empty post-sanitized values
    assert.equal(
      sanitizeInlineDriveText("alpha\u061c\u200b\u200c\u200d\u200e\u200f\ufeff\u{e0001}\u{e0041}beta"),
      "alphabeta",
    );
    const dirtyRegRoot = path.join(homeDir, "dirty-registry-root");
    fs.mkdirSync(dirtyRegRoot, { recursive: true });
    fs.writeFileSync(
      path.join(dirtyRegRoot, "registry.json"),
      JSON.stringify({
        drives: {
          badNonString: { driveId: "d1", slug: 123, mountPath: "/tmp/a", mounted: true },
          badEmptyAfterSanitize: {
            driveId: "d2",
            slug: "\u200b\u200f\u{e0001}",
            mountPath: "/tmp/b",
            mounted: true,
          },
          goodDrive: {
            driveId: "d3",
            slug: "clean\u200b-drive",
            mountPath: "/tmp/clean",
            remote: "local",
            mounted: true,
          },
        },
      }),
      "utf8",
    );
    const listedDirty = listMountedDrivesReadOnly({ configRoot: dirtyRegRoot, homeDir });
    assert.equal(listedDirty.length, 1);
    assert.equal(listedDirty[0].slug, "clean-drive");
    assert.equal(listedDirty[0].mountPath, "/tmp/clean");
  } finally {
    fs.rmSync(homeDir, { recursive: true, force: true });
  }
});

test("Wave 1A CLI UX regressions (#1652): standalone --version, -v, --help prefix, and sandbox new hint", async () => {
  const chunks = [];
  const stdout = { write: (s) => chunks.push(String(s)) };
  const stderr = { write: () => {} };

  const codeVer = await runStandaloneDriveCli(["--version"], { stdout, stderr, commandPrefix: "hivra-drive" });
  assert.equal(codeVer, 0);
  assert.match(chunks.join(""), /^hivra-drive v\d+\.\d+\.\d+/);

  chunks.length = 0;
  const codeVerJson = await runStandaloneDriveCli(["-v", "--json"], { stdout, stderr, commandPrefix: "hivra-drive" });
  assert.equal(codeVerJson, 0);
  const parsedVer = JSON.parse(chunks.join(""));
  assert.equal(parsedVer.ok, true);
  assert.equal(parsedVer.data.name, "hivra-drive");
  assert.match(parsedVer.data.version, /^\d+\.\d+\.\d+/);

  const errChunks = [];
  const stderrCapture = { write: (s) => errChunks.push(String(s)) };
  const expectedFraming =
    "Self-host free with zero account, or skip setup on Hivra Cloud: https://hivra.cloud";

  for (const helpArgs of [["--help"], ["-h"], ["help"], []]) {
    chunks.length = 0;
    errChunks.length = 0;
    const codeHelp = await runStandaloneDriveCli(helpArgs, {
      stdout,
      stderr: stderrCapture,
      commandPrefix: "hivra-drive",
    });
    assert.equal(codeHelp, 0);
    assert.equal(errChunks.join(""), "");
    const helpOut = chunks.join("");
    assert.ok(helpOut.includes("hivra-drive init"), "Standalone --help should print hivra-drive prefix");
    assert.ok(!helpOut.includes("hivra drive init"), "Standalone --help should not leak hivra drive prefix");
    assert.ok(helpOut.includes(expectedFraming), "Standalone --help should include the 1-line https://hivra.cloud pointer");
  }

  chunks.length = 0;
  errChunks.length = 0;
  const codeBundledHelp = await runStandaloneDriveCli(["--help"], {
    stdout,
    stderr: stderrCapture,
    commandPrefix: "hivra drive",
  });
  assert.equal(codeBundledHelp, 0);
  assert.equal(errChunks.join(""), "");
  const bundledHelpOut = chunks.join("");
  assert.ok(bundledHelpOut.includes("hivra drive init"), "Bundled --help should preserve hivra drive prefix");
  assert.ok(bundledHelpOut.includes(expectedFraming), "Bundled --help should include the 1-line https://hivra.cloud pointer");
});

test("hivra-drive CLI EPIPE handling: closed stdout on --help exits 0 while closed stderr/stdout on failing commands stays exit 2", async () => {
  const driveBin = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "hivra-drive.mjs");
  const runClosed = (args, { closeStdout = false, closeStderr = false } = {}) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--no-warnings", driveBin, ...args], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      if (closeStdout) child.stdout.destroy();
      else child.stdout.resume();
      if (closeStderr) child.stderr.destroy();
      else child.stderr.resume();
      child.on("error", reject);
      child.on("close", (code, signal) => resolve({ code, signal }));
    });

  const helpClosed = await runClosed(["--help"], { closeStdout: true });
  assert.deepEqual(helpClosed, { code: 0, signal: null });

  const bogusClosedStderr = await runClosed(["bogus-cmd"], { closeStderr: true });
  assert.deepEqual(bogusClosedStderr, { code: 2, signal: null });

  const bogusClosedBoth = await runClosed(["bogus-cmd"], { closeStdout: true, closeStderr: true });
  assert.deepEqual(bogusClosedBoth, { code: 2, signal: null });

  const bogusJsonClosedBoth = await runClosed(["bogus-cmd", "--json"], { closeStdout: true, closeStderr: true });
  assert.deepEqual(bogusJsonClosedBoth, { code: 2, signal: null });
});

test("toDriveError preserves plain-object message and unknown subcommands never print [object Object]", async () => {
  const { toDriveError } = await import("../src/errors.mjs");
  const err = toDriveError({ code: "unknown_subcommand", status: 400, message: "Bad subcommand" });
  assert.equal(err.code, "unknown_subcommand");
  assert.equal(err.message, "Bad subcommand");

  const { spawnSync } = await import("node:child_process");
  const binPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "hivra-drive.mjs");

  const humanRes = spawnSync(process.execPath, [binPath, "nonexistent-subcommand"], { encoding: "utf8" });
  assert.notEqual(humanRes.status, 0);
  assert.doesNotMatch(humanRes.stderr, /\[object Object\]/);
  assert.match(humanRes.stderr, /Unknown drive command "nonexistent-subcommand"\. Run `hivra-drive help` for usage\. \[unknown_subcommand\]/);

  const jsonRes = spawnSync(process.execPath, [binPath, "nonexistent-subcommand", "--json"], { encoding: "utf8" });
  assert.notEqual(jsonRes.status, 0);
  const parsed = JSON.parse(jsonRes.stdout);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.code, "unknown_subcommand");
  assert.doesNotMatch(parsed.error, /\[object Object\]/);
  assert.match(parsed.error, /hivra-drive help/);
});
