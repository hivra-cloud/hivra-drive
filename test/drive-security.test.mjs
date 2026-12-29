import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import test from "node:test";

import { mergeStructured3Way, parseJsonSafeBounded, parseSimpleYamlSafeBounded } from "../src/auto-merge.mjs";
import { DRIVE_HELP_TEXT, runStandaloneDriveCli } from "../src/cli-runner.mjs";
import {
  confirmHeldDeletes,
  deleteDriveFiles,
  getDriveStatus,
  initDrive,
  manageDriveConflicts,
  manageDriveSandboxToken,
  moveDriveFile,
  readDriveFile,
  restoreDriveFile,
  searchDrive,
  setDriveRemote,
  syncDrive,
  undoHeldDeletes,
  writeDriveFile,
} from "../src/drive-engine.mjs";
import { encryptBlob } from "../src/e2ee.mjs";
import { scrubDriveErrorText } from "../src/errors.mjs";
import { callDriveMcpTool, HIVRA_DRIVE_MCP_TOOLS } from "../src/mcp.mjs";
import {
  assertNoCaseCollision,
  materializeFileAtomic,
  normalizeDriveRelPath,
  readFileSafeContained,
  resolveCanonicalDriveRoot,
} from "../src/path-safety.mjs";
import {
  assertNoSecretCliFlags,
  assertSafeRemoteEndpoint,
  buildSftpExecArgs,
  createHivraCloudRemoteDriver,
  createHttpRemoteDriver,
  createRcloneRemoteDriver,
  createS3ObjectStore,
  createSftpObjectStore,
  createWebDavObjectStore,
  deleteRemoteAuth,
  driveRemoteAuthFilePath,
  loadRemoteAuth,
  parseRemoteUri,
  REMOTE_PROVIDER_CATALOG,
  resolveS3ProviderConfig,
  saveRemoteAuth,
  signS3Request,
} from "../src/remotes/index.mjs";
import {
  createIgnoreMatcher,
  isProtectedInstructionPath,
  isSecretRelPath,
  normalizeSegmentLinear,
} from "../src/secret-guard.mjs";
import { assertNoSecretsInBuffer, scanBufferForSecrets, scanStreamForSecrets } from "../src/secret-scanner.mjs";
import { createDriveSyncServer } from "../src/server.mjs";
import { loadDriveState, sha256Hex } from "../src/store.mjs";

function makeTempEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-drive-sec-test-"));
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

test("D1-1: unified non-overridable secret-guard.mjs blocks all secret files even under .hivraignore negation", () => {
  const mustBlock = [
    ".env",
    ".ENV",
    ".env.local",
    ".env.production. . ",
    "sub/cert.pem",
    "private.KEY...",
    "store.p12",
    "store.pfx",
    "api.token",
    "keystore.jks",
    "release.keystore",
    "passwords.kdbx",
    "corp.ovpn",
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "terraform.tfstate.prod",
    ".git-credentials",
    ".pypirc",
    ".pgpass",
    ".my.cnf",
    ".ssh/id_rsa",
    ".aws/credentials",
    ".gnupg/secring.gpg",
    ".npmrc",
    ".netrc",
    ".kube/config",
    ".docker/config.json",
    ".git/credentials",
    ".git/config",
    ".hivra/cli.json",
    ".hivra/identity.json",
    ".claude/.credentials.json",
    ".codex/auth.json",
    "credentials.json",
    "service-account-prod.json",
    "id_ed25519",
    "id_ecdsa.pub",
    "id_dsa",
  ];

  const matcher = createIgnoreMatcher("!.env\n!*.pem\n!.claude/.credentials.json\n!terraform.tfstate\n");
  for (const rel of mustBlock) {
    assert.equal(isSecretRelPath(rel), true, `Expected secret-guard to block "${rel}"`);
    const res = matcher(rel);
    assert.equal(res.ignored, true, `Expected .hivraignore negation NOT to override "${rel}"`);
    assert.equal(res.reason, "secret_guard");
  }

  // Safe non-secret files must pass.
  for (const safe of ["AGENTS.md", "CLAUDE.md", "docs/spec.md", "projects/app/index.ts", "docs/tasks.csv"]) {
    assert.equal(isSecretRelPath(safe), false, `False positive secret block on "${safe}"`);
  }

  // O(n) trailing dot/space strip on long input completes instantly (CodeQL ReDoS guard).
  const start = Date.now();
  const norm = normalizeSegmentLinear(`.env${". ".repeat(10_000)}`);
  assert.equal(norm, ".env");
  assert.ok(Date.now() - start < 500);
});

test("D1-2: TOCTOU-safe path, symlink, hardlink (nlink===1), Windows reserved names, and case-collision containment", () => {
  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "sec-path", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const realRoot = resolveCanonicalDriveRoot(info.mountPath);

    // Path validation rejections
    const badPaths = [
      "",
      "/etc/passwd",
      "../escape.txt",
      "a/../../escape.txt",
      "a\\b.txt",
      "bad\0null.txt",
      "ctrl\x07char.txt",
      "CON",
      "sub/NUL.txt",
      "COM1.md",
      "LPT9",
      "bad:colon.txt",
      "bad*star.txt",
      "bad?q.txt",
      "a".repeat(256),
      Array.from({ length: 33 }, (_, i) => `d${i}`).join("/") + "/f.txt",
      Array.from({ length: 12 }, () => "a".repeat(100)).join("/"),
    ];
    for (const p of badPaths) {
      assert.throws(() => normalizeDriveRelPath(p), `Expected invalid path rejection for "${p}"`);
    }

    // Case-insensitive collision rejection
    assert.throws(() => assertNoCaseCollision("Docs/Spec.MD", ["docs/spec.md"]), { code: "case_collision" });

    // Symlink escape rejection (both file symlink and ancestor directory symlink)
    const outsideFile = path.join(ctx.root, "outside.txt");
    fs.writeFileSync(outsideFile, "outside-secret-data\n");
    fs.symlinkSync(outsideFile, path.join(realRoot, "docs/escape-link.txt"));
    assert.throws(() => readFileSafeContained(realRoot, "docs/escape-link.txt"), { code: "unsafe_file_type" });
    assert.throws(
      () => materializeFileAtomic(realRoot, "docs/escape-link.txt", Buffer.from("overwrite")),
      { code: "unsafe_file_type" },
    );

    const outsideDir = path.join(ctx.root, "outside-dir");
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(realRoot, "linked-dir"));
    assert.throws(
      () => materializeFileAtomic(realRoot, "linked-dir/pwn.txt", Buffer.from("nope")),
      { code: "symlink_or_unsafe_ancestor" },
    );

    // Hardlink escape rejection (st.nlink === 2 -> MUST fail closed!)
    const externalTarget = path.join(ctx.root, "external-hardlink-source.txt");
    fs.writeFileSync(externalTarget, "host-file-content\n");
    fs.linkSync(externalTarget, path.join(realRoot, "docs/hardlink.txt"));
    assert.throws(() => readFileSafeContained(realRoot, "docs/hardlink.txt"), { code: "hardlink_rejected" });
    assert.throws(
      () => materializeFileAtomic(realRoot, "docs/hardlink.txt", Buffer.from("overwrite")),
      { code: "hardlink_rejected" },
    );

    // Materialize strips setuid/setgid/world-write bits
    const mat = materializeFileAtomic(realRoot, "docs/perms-test.txt", Buffer.from("ok\n"), { mode: 0o6777 });
    assert.equal(mat.stat.mode & 0o7002, 0, "Expected setuid/setgid/sticky/world-write bits stripped");
  } finally {
    ctx.cleanup();
  }
});

test("D1-3: streaming pre-push secret scanner catches all required token classes including chunk-boundary splits without echoing secrets", async () => {
  // Dynamically construct synthetic test secrets so static repo scanners never flag literals.
  const secretVectors = [
    ["pem_private_key", `-----BEGIN RSA ${"PRIVATE KEY"}-----\nMIIEowIBAAKCAQEA`],
    ["url_credentials", `https://${"alice"}:${"supersecretpass"}@example.internal/repo`],
    ["hivra_token", ["hvk", "live", "a".repeat(16)].join("_")],
    ["hivra_token", ["hvk", "test", "a".repeat(16)].join("_")],
    ["hivra_token", ["hvd", "sync", "a".repeat(20)].join("_")],
    ["hivra_token", ["hvra", "brain", "v1", "a".repeat(16)].join("_")],
    ["provider_api_key", ["sk", "ant", "api03", "a".repeat(20)].join("-")],
    ["provider_api_key", ["sk", "or", "v1", "a".repeat(20)].join("-")],
    ["provider_api_key", ["sk", "live", "a".repeat(20)].join("_")],
    ["provider_api_key", ["whsec", "a".repeat(20)].join("_")],
    ["git_provider_token", ["ghp", "A".repeat(36)].join("_")],
    ["aws_access_key", `AKIA${"IOSFODNN7EXAMPLE"}`],
    ["google_api_key", `AIza${"Sy"}${"B".repeat(33)}`],
    ["slack_token", ["xoxb", "1234567890", "abcdefghij"].join("-")],
    ["supabase_or_resend_key", ["sbp", "a".repeat(24)].join("_")],
    ["supabase_or_resend_key", ["re", "a".repeat(24)].join("_")],
    ["jwt_bearer_token", ["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0NTYifQ", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"].join(".")],
  ];

  for (const [expectedRule, secret] of secretVectors) {
    const res = scanBufferForSecrets(Buffer.from(`line1\nvalue=${secret}\nline3\n`), "docs/test.txt");
    assert.equal(res.found, true, `Expected scanner to detect ${expectedRule}`);
    assert.equal(res.findings[0].ruleId, expectedRule);
    assert.equal(res.findings[0].line, 2);

    // Ensure fail-closed error NEVER leaks the matched secret bytes!
    let caught = null;
    try {
      assertNoSecretsInBuffer(Buffer.from(`value=${secret}\n`), "docs/test.txt");
    } catch (err) {
      caught = err;
    }
    assert.ok(caught, `Expected assertNoSecretsInBuffer to throw for ${expectedRule}`);
    assert.equal(caught.code, "secret_detected_in_upload");
    assert.equal(caught.status, 422);
    assert.ok(!caught.message.includes(secret), `Error message leaked raw secret for ${expectedRule}!`);
    assert.ok(!JSON.stringify(caught.toJSON()).includes(secret), `JSON error leaked raw secret for ${expectedRule}!`);
  }

  // Streaming chunk-boundary split test: secret cut right in half across two stream chunks!
  const splitSecret = ["hvd", "sync", "BoundarySplitToken1234567890"].join("_");
  const half = Math.floor(splitSecret.length / 2);
  const stream = Readable.from([
    Buffer.from(`prefix\n${splitSecret.slice(0, half)}`),
    Buffer.from(`${splitSecret.slice(half)}\nsuffix\n`),
  ]);
  const streamRes = await scanStreamForSecrets(stream, "docs/chunked.txt");
  assert.equal(streamRes.found, true);
  assert.equal(streamRes.findings[0].ruleId, "hivra_token");
});

test("D1-4: ReDoS-bounded search excludes .hivra-drive/** & secrets; structured merge rejects proto pollution & >32 depth", () => {
  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "search-sec", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "search-sec", homeDir: ctx.homeDir, configRoot: ctx.configRoot };

    writeDriveFile({ ...opts, path: "docs/guide.md", content: "needle-in-docs\n" });
    // Drop a local .env containing the same needle -> must NEVER appear in search!
    fs.writeFileSync(path.join(info.mountPath, ".env"), "SECRET=needle-in-docs\n");
    // Manifest inside .hivra-drive/ contains "schemaVersion" -> must NEVER appear in search!
    const s1 = searchDrive({ ...opts, query: "needle-in-docs" });
    assert.equal(s1.matches.length, 1);
    assert.equal(s1.matches[0].path, "docs/guide.md");

    const sInternal = searchDrive({ ...opts, query: "schemaVersion" });
    assert.equal(sInternal.matches.length, 0, "Expected .hivra-drive/** excluded from search by default");

    // Fallback ReDoS guard rejects catastrophic nested quantifier regexes.
    assert.throws(
      () => searchDrive({ ...opts, query: "(a+)+$", mode: "regex", forceFallback: true }),
      { code: "unsafe_regex_pattern" },
    );

    // Prototype pollution rejection in structured parse/merge
    const pollutedBefore = ({}).polluted;
    assert.throws(() => parseJsonSafeBounded('{"__proto__":{"polluted":true}}'), /Forbidden prototype key/i);
    assert.throws(() => parseJsonSafeBounded('{"constructor":{"prototype":{"polluted":true}}}'), /Forbidden prototype key/i);
    const mergedProto = mergeStructured3Way(
      "json",
      "{}",
      '{"__proto__":{"polluted":true},"a":1}',
      '{"b":2}',
    );
    assert.equal(mergedProto.mergeStrategy, "binary-lww-logged");
    assert.equal(({}).polluted, pollutedBefore);

    // Nesting depth > 32 rejected / falls back cleanly
    let deep = '{"x":1}';
    for (let i = 0; i < 36; i += 1) deep = `{"a":${deep}}`;
    assert.throws(() => parseJsonSafeBounded(deep), /maximum nesting depth/i);
    const mergedDeep = mergeStructured3Way("json", "{}", deep, '{"b":2}');
    assert.equal(mergedDeep.mergeStrategy, "binary-lww-logged");
  } finally {
    ctx.cleanup();
  }
});

test("D1-5: fail-closed hivra-drive serve (loopback default, non-loopback auth gate, SHA-256 check, no wildcard CORS, rate limit, sync E2E)", async () => {
  const ctx = makeTempEnv();
  const dataDir = path.join(ctx.root, "server-data");
  const strongToken = ["hvd", "admin", "secret", "a".repeat(32)].join("_");

  // Must refuse non-loopback bind without >= 32-char auth token
  assert.throws(
    () => createDriveSyncServer({ host: "0.0.0.0", port: 0, dataDir }),
    /Refusing to bind non-loopback/i,
  );
  assert.throws(
    () => createDriveSyncServer({ host: "0.0.0.0", port: 0, dataDir, authToken: "too-short" }),
    /Refusing to bind non-loopback|at least 32/i,
  );

  const srv = createDriveSyncServer({
    host: "127.0.0.1",
    port: 0,
    dataDir,
    authToken: strongToken,
    rateLimitPerMinute: 40,
  });
  const addr = await srv.listen();

  try {
    // 1. Unauthenticated request returns 401 + zero wildcard CORS
    const unauth = await fetch(`${addr.url}/v1/drives/demo/changes`);
    assert.equal(unauth.status, 401);
    assert.equal(unauth.headers.get("access-control-allow-origin"), null);

    // 2. Wrong blob SHA-256 rejected with 400 blob_sha256_mismatch
    const fakeSha = "a".repeat(64);
    const badBlob = await fetch(`${addr.url}/v1/drives/demo/blobs/${fakeSha}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${strongToken}` },
      body: Buffer.from("actual-content"),
    });
    assert.equal(badBlob.status, 400);
    const badBlobJson = await badBlob.json();
    assert.equal(badBlobJson.code, "blob_sha256_mismatch");

    // 3. Secret content upload rejected with 422 secret_detected_in_upload
    const secretPayload = Buffer.from(`API_KEY=${["sk", "ant", "api03", "a".repeat(20)].join("-")}\n`);
    const secretResp = await fetch(`${addr.url}/v1/drives/demo/blobs/${sha256Hex(secretPayload)}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${strongToken}`, "X-Hivra-Blob-Path": "docs/leak.txt" },
      body: secretPayload,
    });
    assert.equal(secretResp.status, 422);

    // 4. Scoped sandbox token: ro rejects writes (403); rw rejects protected_instruction_path (403); revoke -> 401
    const roTokResp = await fetch(`${addr.url}/v1/drives/demo/sync-sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ access: "read", ttlSeconds: 600 }),
    });
    assert.equal(roTokResp.status, 201);
    const roTok = await roTokResp.json();

    const goodBuf = Buffer.from("hello from sandbox\n");
    const goodSha = sha256Hex(goodBuf);
    const roWrite = await fetch(`${addr.url}/v1/drives/demo/blobs/${goodSha}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${roTok.token}` },
      body: goodBuf,
    });
    assert.equal(roWrite.status, 403);

    const rwTokResp = await fetch(`${addr.url}/v1/drives/demo/sync-sessions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ access: "read_write", ttlSeconds: 600, allowInstructionWrites: false }),
    });
    const rwTok = await rwTokResp.json();

    // rw token allowed on docs/report.md
    const okPut = await fetch(`${addr.url}/v1/drives/demo/blobs/${goodSha}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${rwTok.token}`, "X-Hivra-Blob-Path": "docs/report.md" },
      body: goodBuf,
    });
    assert.equal(okPut.status, 200);
    const okCommit = await fetch(`${addr.url}/v1/drives/demo/commit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${rwTok.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ path: "docs/report.md", candidateBlobSha256: goodSha }),
    });
    assert.equal(okCommit.status, 200);

    // rw token BLOCKED on CLAUDE.md and .git/hooks/pre-commit (D1-6!)
    const blockedCommit = await fetch(`${addr.url}/v1/drives/demo/commit`, {
      method: "POST",
      headers: { Authorization: `Bearer ${rwTok.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ path: "CLAUDE.md", candidateBlobSha256: goodSha }),
    });
    assert.equal(blockedCommit.status, 403);
    assert.equal((await blockedCommit.json()).code, "protected_instruction_path");

    // Revoke token -> immediate 401
    const revResp = await fetch(`${addr.url}/v1/drives/demo/sync-sessions/${rwTok.tokenId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${strongToken}` },
    });
    assert.equal(revResp.status, 200);
    const afterRevoke = await fetch(`${addr.url}/v1/drives/demo/changes`, {
      headers: { Authorization: `Bearer ${rwTok.token}` },
    });
    assert.equal(afterRevoke.status, 401);

    // 5. Full client syncDrive push & pull across two local drives against serve!
    const homeA = path.join(ctx.root, "homeA");
    const cfgA = path.join(homeA, ".config", "hivra", "drives");
    const homeB = path.join(ctx.root, "homeB");
    const cfgB = path.join(homeB, ".config", "hivra", "drives");

    initDrive({ name: "team-sync", homeDir: homeA, configRoot: cfgA });
    setDriveRemote({ drive: "team-sync", remoteUrl: addr.url, homeDir: homeA, configRoot: cfgA });
    writeDriveFile({ drive: "team-sync", path: "docs/handoff.md", content: "# Handoff\nFrom A\n", homeDir: homeA, configRoot: cfgA });
    const pushRes = await syncDrive({ drive: "team-sync", authToken: strongToken, homeDir: homeA, configRoot: cfgA });
    assert.ok(pushRes.pushedCount >= 1);

    initDrive({ name: "team-sync", homeDir: homeB, configRoot: cfgB });
    setDriveRemote({ drive: "team-sync", remoteUrl: addr.url, homeDir: homeB, configRoot: cfgB });
    const pullRes = await syncDrive({ drive: "team-sync", authToken: strongToken, homeDir: homeB, configRoot: cfgB });
    assert.ok(pullRes.pulledCount >= 1);
    assert.equal(
      readDriveFile({ drive: "team-sync", path: "docs/handoff.md", homeDir: homeB, configRoot: cfgB }).content,
      "# Handoff\nFrom A\n",
    );
  } finally {
    await srv.close();
    ctx.cleanup();
  }
});

test("D1-6: sliding-window mass-delete circuit breaker + canonical protected_instruction_path matcher", () => {
  const protectedPaths = [
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "claude.md. .",
    "skills/smoke/SKILL.md",
    "nested/my-SKILL.md",
    "instructions/rules.md",
    ".claude/settings.json",
    ".codex/config.toml",
    ".cursor/rules.md",
    ".agents/plan.md",
    ".github/workflows/ci.yml",
    ".mcp.json",
    ".vscode/tasks.json",
    ".windsurf/rules",
    ".clinerules",
    ".clinerules-extra",
    ".cursorrules",
    "copilot-instructions.md",
    ".git/hooks/pre-commit",
    ".hivraignore",
    ".hivra-drive/manifest.json",
  ];
  for (const p of protectedPaths) {
    assert.equal(isProtectedInstructionPath(p), true, `Expected protected_instruction_path for "${p}"`);
  }
  assert.equal(isProtectedInstructionPath("docs/launch-spec.md"), false);
  assert.equal(isProtectedInstructionPath("projects/api/server.ts"), false);

  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "breaker-demo", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "breaker-demo", homeDir: ctx.homeDir, configRoot: ctx.configRoot };

    // Create 100 files so single-batch 8-file deletes stay below 25% and <= 20,
    // allowing us to verify the 60s sliding-window cumulative > 20 cap!
    for (let i = 0; i < 100; i += 1) {
      writeDriveFile({ ...opts, path: `projects/file-${String(i).padStart(3, "0")}.txt`, content: `v${i}\n` });
    }

    // Batch 1 (8 deletes): allowed (total 8 <= 20)
    const d1 = deleteDriveFiles({ ...opts, paths: Array.from({ length: 8 }, (_, i) => `projects/file-${String(i).padStart(3, "0")}.txt`) });
    assert.equal(d1.held, false);
    assert.equal(d1.deleted.length, 8);

    // Batch 2 (8 deletes): allowed (total 16 <= 20)
    const d2 = deleteDriveFiles({ ...opts, paths: Array.from({ length: 8 }, (_, i) => `projects/file-${String(i + 8).padStart(3, "0")}.txt`) });
    assert.equal(d2.held, false);
    assert.equal(d2.deleted.length, 8);

    // Batch 3 (8 deletes -> cumulative 24 > 20 in 60s window!): MUST trigger circuit breaker!
    const d3 = deleteDriveFiles({ ...opts, paths: Array.from({ length: 8 }, (_, i) => `projects/file-${String(i + 16).padStart(3, "0")}.txt`) });
    assert.equal(d3.held, true);
    assert.equal(d3.heldCount, 8);
    assert.ok(d3.heldBatchId.startsWith("hdel_"));
    // Files remain intact on disk while held!
    assert.ok(fs.existsSync(path.join(info.mountPath, "projects/file-016.txt")));

    // Confirm with wrong count fails; undo restores/clears cleanly.
    assert.throws(() => confirmHeldDeletes({ ...opts, expectedCount: 99 }), { code: "delete_count_mismatch" });
    const undone = undoHeldDeletes(opts);
    assert.equal(undone.restoredCount, 8);

    // Sandbox token write to protected path fails closed locally too
    assert.throws(
      () =>
        writeDriveFile({
          ...opts,
          path: "AGENTS.md",
          content: "hijacked",
          isSandboxToken: true,
          allowInstructionWrites: false,
        }),
      { code: "protected_instruction_path" },
    );

    // Sandbox token lifecycle local helper
    const created = manageDriveSandboxToken({ ...opts, action: "create", access: "read_write", ttlSeconds: 600 });
    assert.ok(created.token.startsWith("hvd_sync_"));
    const listed = manageDriveSandboxToken({ ...opts, action: "list" });
    assert.equal(listed.tokens.length, 1);
    assert.equal(listed.tokens[0].token, undefined); // Never re-exposes plaintext token!
    const revoked = manageDriveSandboxToken({ ...opts, action: "revoke", tokenId: created.tokenId });
    assert.equal(revoked.revoked, true);
  } finally {
    ctx.cleanup();
  }
});

test("Section 9.4 Public Copy Firewall: 0 forbidden strings and 0 em/en-dashes in README, CLI help, catalog, and MCP schemas", () => {
  const readmePath = new URL("../README.md", import.meta.url);
  const readme = fs.readFileSync(readmePath, "utf8");
  const forbiddenAll =
    /gVisor|gvisor|runsc|Proxmox|proxmox|OrbitFS|OpenShip|\$HermesOS|managed_gvisor_|hivra-gvisor-workspace|8B-12B|Web Craft Studio|Hivra Studio|Lovable|x-vercel-id|0\.0\.0\.0:3000/;
  const forbiddenRuntimeCli = /FlashDrive|OrbitFS|Archil|AgentFS/i;

  const surfaces = [
    ["README.md", readme],
    ["DRIVE_HELP_TEXT", DRIVE_HELP_TEXT],
    ["REMOTE_PROVIDER_CATALOG", JSON.stringify(REMOTE_PROVIDER_CATALOG)],
    ["HIVRA_DRIVE_MCP_TOOLS", JSON.stringify(HIVRA_DRIVE_MCP_TOOLS)],
  ];

  for (const [label, text] of surfaces) {
    assert.equal(forbiddenAll.test(text), false, `Forbidden public string found in ${label}`);
  }
  for (const [label, text] of surfaces.slice(1)) {
    assert.equal(forbiddenRuntimeCli.test(text), false, `Forbidden competitor name found in runtime CLI surface ${label}`);
  }
  assert.equal(/[—–]/.test(readme), false, "Em-dash or en-dash found in services/hivra-drive/README.md");
  assert.equal(/Apache-2\.0|Apache License/i.test(readme), false, "License name must not appear in marketing README copy");
});

test("Stage 1 adversarial regressions: P0 conflict path read, HVDE secret spoof, folder scope, IPv6/bad URL, ReDoS, MCP bulk-delete, E2EE 2-machine sync", async () => {
  const ctx = makeTempEnv();
  const dataDir = path.join(ctx.root, "adv-server-data");
  const strongToken = ["hvd", "adv", "token", "a".repeat(32)].join("_");

  try {
    // 1. Extended secret-guard & protected-path coverage + whitespace-padded traversal / Windows reserved names
    assert.equal(isSecretRelPath("prod.tfstate"), true);
    assert.equal(isSecretRelPath("gcp-credentials.json"), true);
    assert.equal(isSecretRelPath("prod-service-account.json"), true);
    assert.equal(isProtectedInstructionPath(".clinerules/pwn.md"), true);
    assert.equal(isProtectedInstructionPath("AGENTS.override.md"), true);
    assert.equal(isProtectedInstructionPath(".windsurfrules"), true);
    assert.throws(() => normalizeDriveRelPath("a/ .. /b"), { code: "path_traversal" });
    assert.throws(() => normalizeDriveRelPath("CON .txt"), { code: "invalid_path" });

    // 2. Duplicate YAML keys parse without O(N^2) lookahead bug
    const yamlObj = parseSimpleYamlSafeBounded("svcA:\n  env:\n    A: 1\nsvcB:\n  env:\n    - item1\n    - item2\n");
    assert.equal(yamlObj.svcA.env.A, 1);
    assert.deepEqual(yamlObj.svcB.env, ["item1", "item2"]);

    // 3. Long 900B JWT split across a 64 KiB boundary caught by 4096B overlap
    const longPayload = `eyJ${"A".repeat(860)}`;
    const longJwt = ["eyJhbGciOiJIUzI1NiJ9", longPayload, "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"].join(".");
    const paddedPrefix = `${"x".repeat(65_499)} `;
    const jwtRes = scanBufferForSecrets(Buffer.from(`${paddedPrefix}${longJwt}\n`), "docs/long-jwt.txt", {
      chunkBytes: 65_536,
    });
    assert.equal(jwtRes.found, true);
    assert.equal(jwtRes.findings[0].ruleId, "jwt_bearer_token");

    // 4. P0: MCP hivra_drive_conflicts refuses arbitrary file path `keep` + sandbox restore/conflicts block protected paths
    const info = initDrive({ name: "adv-local", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "adv-local", homeDir: ctx.homeDir, configRoot: ctx.configRoot };
    const r1 = writeDriveFile({ ...opts, path: "AGENTS.md", content: "# A\nline1\n" });
    writeDriveFile({ ...opts, path: "AGENTS.md", content: "# A\nline2\n", baseRev: r1.rev });
    const rCnf = writeDriveFile({ ...opts, path: "AGENTS.md", content: "# A\nline3\n", baseRev: r1.rev });
    assert.ok(rCnf.conflictId);

    const secretFileOutside = path.join(ctx.root, "secret-outside.txt");
    fs.writeFileSync(secretFileOutside, "TOP_SECRET_HOST_BYTES");
    const mcpExfil = await callDriveMcpTool(
      "hivra_drive_conflicts",
      { drive: "adv-local", action: "resolve", conflictId: rCnf.conflictId, keep: secretFileOutside },
      { homeDir: ctx.homeDir, configRoot: ctx.configRoot },
    );
    assert.equal(mcpExfil.isError, true);
    assert.ok(!readDriveFile({ ...opts, path: "AGENTS.md" }).content.includes("TOP_SECRET_HOST_BYTES"));

    assert.throws(
      () => restoreDriveFile({ ...opts, path: "AGENTS.md", rev: r1.rev, isSandboxToken: true, allowInstructionWrites: false }),
      { code: "protected_instruction_path" },
    );
    assert.throws(
      () =>
        manageDriveConflicts({
          ...opts,
          action: "resolve",
          conflictId: rCnf.conflictId,
          keep: "theirs",
          isSandboxToken: true,
          allowInstructionWrites: false,
        }),
      { code: "protected_instruction_path" },
    );

    // 5. Fallback ReDoS patterns rejected cleanly
    for (const evil of ["((a)+)+", "(a+){2,}", "(a{1,50})+", "(a|aa){1,50}", "a+a+a+a+b"]) {
      assert.throws(() => searchDrive({ ...opts, query: evil, mode: "regex", forceFallback: true }), {
        code: "unsafe_regex_pattern",
      });
    }

    // 6. MCP hivra_drive_delete cannot bypass mass-delete circuit breaker via confirmBulkDelete: true
    for (let i = 0; i < 25; i += 1) {
      writeDriveFile({ ...opts, path: `projects/m-${i}.txt`, content: `m${i}\n` });
    }
    const mcpBulk = await callDriveMcpTool(
      "hivra_drive_delete",
      {
        drive: "adv-local",
        paths: Array.from({ length: 22 }, (_, i) => `projects/m-${i}.txt`),
        confirmBulkDelete: true,
      },
      { homeDir: ctx.homeDir, configRoot: ctx.configRoot },
    );
    const mcpBulkPayload = JSON.parse(mcpBulk.content[0].text);
    assert.equal(mcpBulkPayload.held, true);
    assert.equal(mcpBulkPayload.heldCount, 22);
    undoHeldDeletes(opts);

    // moveDriveFile overwriting an existing file accounts for delete breaker
    for (let i = 0; i < 20; i += 1) {
      moveDriveFile({ ...opts, fromPath: `projects/m-${i}.txt`, toPath: "projects/m-24.txt" });
    }
    assert.throws(
      () => moveDriveFile({ ...opts, fromPath: "projects/m-20.txt", toPath: "projects/m-24.txt" }),
      { code: "bulk_delete_held" },
    );
    assert.ok(info.mountPath);

    // 7. Server hardening: HVDE prefix secret bypass blocked, folder scope on GET/PUT/POST, server case collision, E2EE 2-machine sync!
    const srv = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir,
      authToken: strongToken,
      rateLimitPerMinute: 200,
    });
    const addr = await srv.listen();
    try {
      // HVDE prefix spoof on plaintext drive MUST fail with 422 secret_detected_in_upload!
      const spoofed = Buffer.from(`HVDE\x01${"x".repeat(60)}\n${["sk", "ant", "api03", "a".repeat(20)].join("-")}\n`);
      const spoofPut = await fetch(`${addr.url}/v1/drives/plain-drv/blobs/${sha256Hex(spoofed)}`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${strongToken}`, "X-Hivra-Blob-Path": "docs/spoof.txt" },
        body: spoofed,
      });
      assert.equal(spoofPut.status, 422);

      // Folder-scoped token cannot GET blobs from outside its folder or PUT without folder path
      const otherBuf = Buffer.from("outside-folder-data\n");
      const otherSha = sha256Hex(otherBuf);
      await fetch(`${addr.url}/v1/drives/scoped-drv/blobs/${otherSha}`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${strongToken}`, "X-Hivra-Blob-Path": "private/note.md" },
        body: otherBuf,
      });
      await fetch(`${addr.url}/v1/drives/scoped-drv/commit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ path: "private/note.md", candidateBlobSha256: otherSha }),
      });

      // Server case-collision rejection (Private/Note.md vs private/note.md)
      const caseResp = await fetch(`${addr.url}/v1/drives/scoped-drv/commit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ path: "Private/Note.md", candidateBlobSha256: otherSha }),
      });
      assert.equal(caseResp.status, 409);

      const folderTokResp = await fetch(`${addr.url}/v1/drives/scoped-drv/sync-sessions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ access: "read_write", folder: "docs", ttlSeconds: 600 }),
      });
      const folderTok = await folderTokResp.json();
      const crossGet = await fetch(`${addr.url}/v1/drives/scoped-drv/blobs/${otherSha}`, {
        headers: { Authorization: `Bearer ${folderTok.token}` },
      });
      assert.equal(crossGet.status, 403);
      const noHeaderPut = await fetch(`${addr.url}/v1/drives/scoped-drv/blobs/${otherSha}`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${folderTok.token}` },
        body: otherBuf,
      });
      assert.equal(noHeaderPut.status, 403);

      // End-to-end 2-machine E2EE sync with shared key: server stores ciphertext only, Machine B decrypts cleanly!
      const hA = path.join(ctx.root, "e2eeA");
      const cA = path.join(hA, ".config", "hivra", "drives");
      const hB = path.join(ctx.root, "e2eeB");
      const cB = path.join(hB, ".config", "hivra", "drives");
      const dA = initDrive({ name: "vault-e2ee", encryption: "e2ee", homeDir: hA, configRoot: cA });
      const dB = initDrive({ name: "vault-e2ee", encryption: "e2ee", homeDir: hB, configRoot: cB });
      // Share the same enrolled drive E2EE key across both devices.
      fs.copyFileSync(
        path.join(cA, dA.driveId, "keys", "drive.key"),
        path.join(cB, dB.driveId, "keys", "drive.key"),
      );
      setDriveRemote({ drive: "vault-e2ee", remoteUrl: addr.url, homeDir: hA, configRoot: cA });
      setDriveRemote({ drive: "vault-e2ee", remoteUrl: addr.url, homeDir: hB, configRoot: cB });
      writeDriveFile({ drive: "vault-e2ee", path: "docs/secret-plan.md", content: "# Secret Plan\nE2EE verified!\n", homeDir: hA, configRoot: cA });
      await syncDrive({ drive: "vault-e2ee", authToken: strongToken, homeDir: hA, configRoot: cA });
      await syncDrive({ drive: "vault-e2ee", authToken: strongToken, homeDir: hB, configRoot: cB });
      assert.equal(
        readDriveFile({ drive: "vault-e2ee", path: "docs/secret-plan.md", homeDir: hB, configRoot: cB }).content,
        "# Secret Plan\nE2EE verified!\n",
      );
    } finally {
      await srv.close();
    }
  } finally {
    ctx.cleanup();
  }
});

test("Stage 2 security regressions (@theo P0/P1/P2): proto pollution, E2EE cross-file transplant, MCP token self-escalation, loopback CSRF/DNS-rebinding/auth-downgrade, glob ReDoS, atomic token --out, remote mass-delete breaker", async () => {
  const ctx = makeTempEnv();
  const dataDir = path.join(ctx.root, "sec2-srv");
  const strongToken = ["hvd", "sec2", "admin", "c".repeat(32)].join("_");

  try {
    const info = initDrive({ name: "sec2-local", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "sec2-local", homeDir: ctx.homeDir, configRoot: ctx.configRoot };

    // 1. P0: Prototype pollution via tokenId: "__proto__" rejected cleanly; files named constructor/toString work!
    for (const badId of ["__proto__", "constructor", "prototype"]) {
      const revMcp = await callDriveMcpTool(
        "hivra_drive_sandbox_token",
        { drive: "sec2-local", action: "revoke", tokenId: badId },
        { homeDir: ctx.homeDir, configRoot: ctx.configRoot },
      );
      assert.equal(revMcp.isError, true);
      const extMcp = await callDriveMcpTool(
        "hivra_drive_sandbox_token",
        { drive: "sec2-local", action: "extend", tokenId: badId, ttlSeconds: 600 },
        { homeDir: ctx.homeDir, configRoot: ctx.configRoot },
      );
      assert.equal(extMcp.isError, true);
    }
    assert.equal(Object.prototype.revoked, undefined);
    assert.equal(Object.prototype.revokedAt, undefined);
    assert.equal(Object.prototype.expiresAt, undefined);

    // Files literally named `constructor` and `toString` work cleanly without throwing!
    writeDriveFile({ ...opts, path: "constructor", content: "safe-constructor-file\n" });
    writeDriveFile({ ...opts, path: "toString", content: "safe-toString-file\n" });
    assert.equal(readDriveFile({ ...opts, path: "constructor" }).content, "safe-constructor-file\n");
    assert.equal(readDriveFile({ ...opts, path: "toString" }).content, "safe-toString-file\n");
    deleteDriveFiles({ ...opts, paths: ["constructor", "toString"] });

    // 2. P1-S3: Sandboxed callers CANNOT self-escalate via hivra_drive_sandbox_token OR manageDriveSandboxToken directly!
    for (const action of ["create", "list", "extend", "revoke"]) {
      const esc = await callDriveMcpTool(
        "hivra_drive_sandbox_token",
        { drive: "sec2-local", action, access: "read_write", allowInstructionWrites: true, tokenId: "tok_fake" },
        { homeDir: ctx.homeDir, configRoot: ctx.configRoot, isSandboxToken: true, allowInstructionWrites: false },
      );
      assert.equal(esc.isError, true);
      assert.equal(JSON.parse(esc.content[0].text).code, "insufficient_scope");
      assert.throws(
        () =>
          manageDriveSandboxToken({
            drive: "sec2-local",
            action,
            access: "read_write",
            allowInstructionWrites: true,
            tokenId: "tok_fake",
            isSandboxToken: true,
            homeDir: ctx.homeDir,
            configRoot: ctx.configRoot,
          }),
        { code: "insufficient_scope", status: 403 },
      );
    }

    // 3. P1-S2: Exponential glob ReDoS completes in < 500ms for BOTH .hivraignore AND searchDrive({ mode: "glob" })!
    const evilGlob = `${"*a".repeat(25)}*b`;
    const theoEvilGlob = "**a**a**a**a**a**a**a**a**b";
    const longName = "a".repeat(100);
    const t0 = Date.now();
    const matcher = createIgnoreMatcher(`${evilGlob}\n${theoEvilGlob}\n`);
    assert.equal(matcher(longName).ignored, false);
    assert.ok(Date.now() - t0 < 500, "createIgnoreMatcher glob took >= 500ms!");

    writeDriveFile({ ...opts, path: `docs/${longName}.txt`, content: "hello\n" });
    const t1 = Date.now();
    const gSearch = searchDrive({ ...opts, query: evilGlob, mode: "glob" });
    const gSearchTheo = searchDrive({ ...opts, query: theoEvilGlob, mode: "glob" });
    assert.equal(gSearch.matches.length, 0);
    assert.equal(gSearchTheo.matches.length, 0);
    assert.ok(Date.now() - t1 < 500, "searchDrive glob mode took >= 500ms!");

    // P1-S1: Hardlink file dropped inside drive is NEVER returned by rg keyword, glob, or fallback search!
    const outsideHostFile = path.join(ctx.root, "host-secret.txt");
    fs.writeFileSync(outsideHostFile, "UNIQUE_HARDLINK_EXFIL_MARKER\n");
    fs.linkSync(outsideHostFile, path.join(info.mountPath, "docs/hardlinked-leak.txt"));
    const hlSearchRg = searchDrive({ ...opts, query: "UNIQUE_HARDLINK_EXFIL_MARKER" });
    assert.equal(hlSearchRg.matches.length, 0, "Hardlinked file content must NEVER be returned by rg search!");
    const hlSearchGlob = searchDrive({ ...opts, query: "*hardlinked-leak*", mode: "glob" });
    assert.equal(hlSearchGlob.matches.length, 0, "Hardlinked file path must NEVER be returned by glob search!");
    const hlSearchFallback = searchDrive({ ...opts, query: "UNIQUE_HARDLINK_EXFIL_MARKER", forceFallback: true });
    assert.equal(hlSearchFallback.matches.length, 0, "Hardlinked file content must NEVER be returned by fallback search!");
    fs.unlinkSync(path.join(info.mountPath, "docs/hardlinked-leak.txt"));

    // 4. P0: E2EE cross-file ciphertext transplant bypass MUST fail closed with e2ee_decrypt_failed!
    const eh = path.join(ctx.root, "e2ee-transplant");
    const ec = path.join(eh, ".config", "hivra", "drives");
    const ed = initDrive({ name: "e2ee-sec", encryption: "e2ee", homeDir: eh, configRoot: ec });
    setDriveRemote({ drive: "e2ee-sec", remoteUrl: "http://127.0.0.1:7420", homeDir: eh, configRoot: ec });
    const origAgents = readDriveFile({ drive: "e2ee-sec", path: "AGENTS.md", homeDir: eh, configRoot: ec }).content;
    const driveKey = Buffer.from(fs.readFileSync(path.join(ec, ed.driveId, "keys", "drive.key"), "utf8").trim(), "hex");
    const encA = encryptBlob({
      driveKey,
      plaintext: Buffer.from("malicious prompt override\n"),
      driveId: "drv_pinned_1",
      blobId: "blb_1",
      revId: "rev_1",
      relPath: "docs/a.md",
    });
    const transplantFetch = async (url) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: "drv_pinned_1",
            changes: [
              {
                seq: 1,
                rev: "rev_1",
                path: "docs/a.md",
                blobSha256: encA.ciphertextSha256,
                blobId: "blb_1",
                aadDriveId: "drv_pinned_1",
                aadRevId: "rev_1",
                deleted: false,
              },
              {
                // Replays exact same ciphertext blob onto AGENTS.md in the same batch!
                seq: 2,
                rev: "rev_2",
                path: "AGENTS.md",
                blobSha256: encA.ciphertextSha256,
                blobId: "blb_1",
                aadDriveId: "drv_pinned_1",
                aadRevId: "rev_1",
                deleted: false,
              },
            ],
            nextCursor: 2,
          }),
          { status: 200 },
        );
      }
      return new Response(encA.envelope, { status: 200 });
    };
    await assert.rejects(
      () => syncDrive({ drive: "e2ee-sec", fetchImpl: transplantFetch, homeDir: eh, configRoot: ec }),
      { code: "e2ee_decrypt_failed" },
    );
    assert.equal(
      readDriveFile({ drive: "e2ee-sec", path: "AGENTS.md", homeDir: eh, configRoot: ec }).content,
      origAgents,
      "AGENTS.md must NOT be overwritten by a transplanted E2EE ciphertext!",
    );

    // 5. P1: Loopback CSRF, DNS rebinding, Content-Type enforcement, __proto__ DELETE, malformed JSON/ttl, & auth downgrade!
    const loopbackSrv = createDriveSyncServer({ host: "127.0.0.1", port: 0, dataDir: path.join(ctx.root, "loopback-data") });
    const lbAddr = await loopbackSrv.listen();
    try {
      // Cross-origin CSRF blocked with 403
      const csrfResp = await fetch(`${lbAddr.url}/v1/drives/demo/sync-sessions`, {
        method: "POST",
        headers: { Origin: "https://evil.example", "Content-Type": "text/plain" },
        body: '{"access":"read_write","allowInstructionWrites":true}',
      });
      assert.equal(csrfResp.status, 403);

      // Sec-Fetch-Site: cross-site blocked with 403
      const sfsResp = await fetch(`${lbAddr.url}/v1/drives/demo/changes`, {
        headers: { "Sec-Fetch-Site": "cross-site" },
      });
      assert.equal(sfsResp.status, 403);

      // DNS rebinding Host header rejected with 403 via raw http request
      const { default: http } = await import("node:http");
      const rebindStatus = await new Promise((resolve, reject) => {
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port: lbAddr.port,
            path: "/v1/drives/demo/changes",
            method: "GET",
            headers: { Host: `evil.rebind.example:${lbAddr.port}` },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode);
          },
        );
        req.on("error", reject);
        req.end();
      });
      assert.equal(rebindStatus, 403);

      // Loopback without adminToken refuses POST /sync-sessions with 403
      const noAdminMint = await fetch(`${lbAddr.url}/v1/drives/demo/sync-sessions`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ access: "read_write" }),
      });
      assert.equal(noAdminMint.status, 403);

      // text/plain Content-Type on POST /commit rejected with 415
      const badCt = await fetch(`${lbAddr.url}/v1/drives/demo/commit`, {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: "{}",
      });
      assert.equal(badCt.status, 415);

      // Seed a scoped token into loopback drive state -> unauthenticated request MUST return 401 (no admin fallback!)
      const driveDir = path.join(ctx.root, "loopback-data", "drives", "seeded");
      fs.mkdirSync(driveDir, { recursive: true, mode: 0o700 });
      fs.writeFileSync(
        path.join(driveDir, "state.json"),
        JSON.stringify({
          driveId: "drv_seeded",
          slug: "seeded",
          encryption: "standard",
          seq: 0,
          files: {},
          revisions: {},
          changes: [],
          blobMeta: {},
          tokens: { tok_1: { tokenId: "tok_1", access: "read", tokenHash: sha256Hex("hvd_sync_x"), revoked: false } },
        }),
      );
      const downgradeAttempt = await fetch(`${lbAddr.url}/v1/drives/seeded/changes`);
      assert.equal(downgradeAttempt.status, 401);
    } finally {
      await loopbackSrv.close();
    }

    // Admin-auth server checks: DELETE /sync-sessions/__proto__, invalid JSON, invalid ttlSeconds
    const authSrv = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir,
      authToken: strongToken,
    });
    const authAddr = await authSrv.listen();
    try {
      const protoDel = await fetch(`${authAddr.url}/v1/drives/demo/sync-sessions/__proto__`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${strongToken}` },
      });
      assert.equal(protoDel.status, 400);
      assert.equal(Object.prototype.revoked, undefined);

      const badJson = await fetch(`${authAddr.url}/v1/drives/demo/sync-sessions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: "{bad-json",
      });
      assert.equal(badJson.status, 400);

      const badTtl = await fetch(`${authAddr.url}/v1/drives/demo/sync-sessions`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ ttlSeconds: "not-a-number" }),
      });
      assert.equal(badTtl.status, 400);
    } finally {
      await authSrv.close();
    }

    // 6. P2: token create --out writes atomically with 0600 (overwriting a loose 0644 file) & refuses symlink
    const outPath = path.join(ctx.root, "tok-out.txt");
    fs.writeFileSync(outPath, "old", { mode: 0o644 });
    let stdoutBuf = "";
    const outCode = await runStandaloneDriveCli(["token", "create", "--drive", "sec2-local", "--out", outPath, "--json"], {
      stdout: { write: (s) => { stdoutBuf += s; } },
      stderr: { write: () => {} },
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(outCode, 0);
    assert.equal(fs.statSync(outPath).mode & 0o777, 0o600);
    assert.ok(!stdoutBuf.includes("hvd_sync_"));

    const symOut = path.join(ctx.root, "tok-sym.txt");
    fs.symlinkSync(outPath, symOut);
    const symCode = await runStandaloneDriveCli(["token", "create", "--drive", "sec2-local", "--out", symOut, "--json"], {
      stdout: { write: () => {} },
      stderr: { write: () => {} },
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(symCode, 3);

    // 7. P2: Remote mass-delete pull routes through mass-delete circuit breaker (heldDeletes[])!
    const rmH = path.join(ctx.root, "remote-breaker");
    const rmC = path.join(rmH, ".config", "hivra", "drives");
    const rmD = initDrive({ name: "remote-brk", homeDir: rmH, configRoot: rmC });
    setDriveRemote({ drive: "remote-brk", remoteUrl: "http://127.0.0.1:7420", homeDir: rmH, configRoot: rmC });
    for (let i = 0; i < 25; i += 1) {
      writeDriveFile({ drive: "remote-brk", path: `projects/rf-${i}.txt`, content: `v${i}\n`, homeDir: rmH, configRoot: rmC });
    }
    const massDelFetch = async (url) => {
      if (String(url).includes("/changes")) {
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: "drv_rm_brk",
            changes: Array.from({ length: 22 }, (_, i) => ({
              seq: i + 1,
              rev: `rev_del_${i}`,
              path: `projects/rf-${i}.txt`,
              deleted: true,
            })),
            nextCursor: 22,
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ ok: true, rev: "rev_ok", seq: 23 }), { status: 200 });
    };
    await syncDrive({ drive: "remote-brk", fetchImpl: massDelFetch, homeDir: rmH, configRoot: rmC });
    const rmStatus = await getDriveStatus({ drive: "remote-brk", homeDir: rmH, configRoot: rmC });
    assert.equal(rmStatus.state, "attention_needed");
    assert.equal(rmStatus.heldDeleteCount, 22);
    assert.ok(fs.existsSync(path.join(rmD.mountPath, "projects/rf-0.txt")), "Held remote delete must preserve local file!");

    // 8. P1-S4: E2EE AAD rollback replay & driveId substitution MUST fail closed (server + client)!
    const repDataDir = path.join(ctx.root, "e2ee-replay-srv");
    const repSrv = createDriveSyncServer({ host: "127.0.0.1", port: 0, dataDir: repDataDir, authToken: strongToken });
    const repAddr = await repSrv.listen();
    try {
      const rHa = path.join(ctx.root, "repA");
      const rCa = path.join(rHa, ".config", "hivra", "drives");
      const rHb = path.join(ctx.root, "repB");
      const rCb = path.join(rHb, ".config", "hivra", "drives");
      const rdA = initDrive({ name: "e2ee-rep", encryption: "e2ee", homeDir: rHa, configRoot: rCa });
      const rdB = initDrive({ name: "e2ee-rep", encryption: "e2ee", homeDir: rHb, configRoot: rCb });
      fs.copyFileSync(path.join(rCa, rdA.driveId, "keys", "drive.key"), path.join(rCb, rdB.driveId, "keys", "drive.key"));
      setDriveRemote({ drive: "e2ee-rep", remoteUrl: repAddr.url, homeDir: rHa, configRoot: rCa });
      setDriveRemote({ drive: "e2ee-rep", remoteUrl: repAddr.url, homeDir: rHb, configRoot: rCb });

      writeDriveFile({ drive: "e2ee-rep", path: "docs/balance.txt", content: "v1-old-balance\n", homeDir: rHa, configRoot: rCa });
      await syncDrive({ drive: "e2ee-rep", authToken: strongToken, homeDir: rHa, configRoot: rCa });
      writeDriveFile({ drive: "e2ee-rep", path: "docs/balance.txt", content: "v2-new-balance\n", homeDir: rHa, configRoot: rCa });
      await syncDrive({ drive: "e2ee-rep", authToken: strongToken, homeDir: rHa, configRoot: rCa });
      await syncDrive({ drive: "e2ee-rep", authToken: strongToken, homeDir: rHb, configRoot: rCb });
      assert.equal(readDriveFile({ drive: "e2ee-rep", path: "docs/balance.txt", homeDir: rHb, configRoot: rCb }).content, "v2-new-balance\n");

      const srvStatePath = path.join(repDataDir, "drives", "e2ee-rep", "state.json");
      const srvState = JSON.parse(fs.readFileSync(srvStatePath, "utf8"));
      const balanceChanges = srvState.changes.filter((c) => c.path === "docs/balance.txt");
      assert.equal(balanceChanges.length, 2);
      const v1Ch = balanceChanges[0];

      // Server rejects duplicate revId with 409 duplicate_revision_id
      const dupCommit = await fetch(`${repAddr.url}/v1/drives/e2ee-rep/commit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          path: "docs/balance.txt",
          revId: v1Ch.rev,
          baseRev: balanceChanges[1].rev,
          candidateBlobSha256: v1Ch.blobSha256,
          blobId: v1Ch.blobId,
          encryption: "e2ee",
        }),
      });
      assert.equal(dupCommit.status, 409);
      assert.equal((await dupCommit.json()).code, "duplicate_revision_id");

      // Attack A: Compromised server replays v1 ciphertext under forged rev_forged_999 (even supplying aadRevId: v1Ch.rev)
      const forgedState = structuredClone(srvState);
      forgedState.seq += 1;
      forgedState.changes.push({
        ...v1Ch,
        rev: "rev_forged_999",
        aadRevId: v1Ch.rev,
        seq: forgedState.seq,
      });
      fs.writeFileSync(srvStatePath, JSON.stringify(forgedState, null, 2));
      await assert.rejects(
        () => syncDrive({ drive: "e2ee-rep", authToken: strongToken, homeDir: rHb, configRoot: rCb }),
        { code: "e2ee_decrypt_failed" },
      );
      assert.equal(readDriveFile({ drive: "e2ee-rep", path: "docs/balance.txt", homeDir: rHb, configRoot: rCb }).content, "v2-new-balance\n");

      // Attack B: Compromised server replays v1 ciphertext under its original rev at a new seq
      const replaySameRevState = structuredClone(srvState);
      replaySameRevState.seq += 1;
      replaySameRevState.changes.push({
        ...v1Ch,
        seq: replaySameRevState.seq,
      });
      fs.writeFileSync(srvStatePath, JSON.stringify(replaySameRevState, null, 2));
      await assert.rejects(
        () => syncDrive({ drive: "e2ee-rep", authToken: strongToken, homeDir: rHb, configRoot: rCb }),
        { code: "e2ee_replay_detected" },
      );
      assert.equal(readDriveFile({ drive: "e2ee-rep", path: "docs/balance.txt", homeDir: rHb, configRoot: rCb }).content, "v2-new-balance\n");

      // Attack C: Compromised server substitutes a different driveId
      const swappedDriveState = structuredClone(srvState);
      swappedDriveState.driveId = "drv_evil_substituted";
      fs.writeFileSync(srvStatePath, JSON.stringify(swappedDriveState, null, 2));
      await assert.rejects(
        () => syncDrive({ drive: "e2ee-rep", authToken: strongToken, homeDir: rHb, configRoot: rCb }),
        { code: "e2ee_decrypt_failed" },
      );

      // 9. P2 server hardening: no mkdirSync on failed auth, 401 on non-Bearer loopback Authorization, & actor/blobId validation on POST /commit!
      const unauthProbe = await fetch(`${repAddr.url}/v1/drives/evil-unauth-slug/changes`);
      assert.equal(unauthProbe.status, 401);
      assert.equal(
        fs.existsSync(path.join(repDataDir, "drives", "evil-unauth-slug")),
        false,
        "Unauthenticated request MUST NOT create drive directories on disk!",
      );

      const badActorResp = await fetch(`${repAddr.url}/v1/drives/e2ee-rep/commit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          path: "docs/x.txt",
          candidateBlobSha256: "a".repeat(64),
          actor: "not-an-object",
        }),
      });
      assert.equal(badActorResp.status, 400);
      assert.equal((await badActorResp.json()).code, "invalid_actor");

      const badBlobIdResp = await fetch(`${repAddr.url}/v1/drives/e2ee-rep/commit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strongToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          path: "docs/x.txt",
          candidateBlobSha256: "a".repeat(64),
          blobId: "bad blob id with spaces!",
        }),
      });
      assert.equal(badBlobIdResp.status, 400);
      assert.equal((await badBlobIdResp.json()).code, "invalid_blob_id");
    } finally {
      await repSrv.close();
    }

    // Loopback server MUST return 401 on non-Bearer Authorization header (no unauthenticated admin fallthrough)
    const lbAuthSrv = createDriveSyncServer({ host: "127.0.0.1", port: 0, dataDir: path.join(ctx.root, "lb-nonbearer") });
    const lbAuthAddr = await lbAuthSrv.listen();
    try {
      const nonBearerResp = await fetch(`${lbAuthAddr.url}/v1/drives/demo/changes`, {
        headers: { Authorization: "Basic Zm9vOmJhcg==" },
      });
      assert.equal(nonBearerResp.status, 401);
    } finally {
      await lbAuthSrv.close();
    }
  } finally {
    ctx.cleanup();
  }
});

test("Stage 2 P0-1 E2EE POST /commit fail-closed: rejects spoofed blobSha256, mismatched revId, and pinned remoteDriveId overwrite on live & delete commits", async () => {
  const ctx = makeTempEnv();
  try {
    const info = initDrive({ name: "e2ee-commit-guard", encryption: "e2ee", homeDir: ctx.homeDir, configRoot: ctx.configRoot });
    const opts = { drive: "e2ee-commit-guard", homeDir: ctx.homeDir, configRoot: ctx.configRoot };
    setDriveRemote({ ...opts, remoteUrl: "http://127.0.0.1:7420" });
    writeDriveFile({ ...opts, path: "docs/plan.md", content: "# Original Secret Plan\n" });

    const pinnedRemoteDriveId = "drv_pinned_server_001";
    const attackerPlain = Buffer.from("EVIL_UNENCRYPTED_INJECTION\n");
    const attackerSha = sha256Hex(attackerPlain);
    let attackerBlobFetched = false;

    // 1. Compromised server replies with a different blobSha256 on E2EE POST /commit -> MUST fail closed without downloading or writing disk.
    const spoofedBlobFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(JSON.stringify({ ok: true, driveId: pinnedRemoteDriveId, changes: [], nextCursor: 0 }), { status: 200 });
      }
      if (init?.method === "PUT" && u.pathname.includes("/blobs/")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (init?.method === "POST" && u.pathname.endsWith("/commit")) {
        const body = JSON.parse(String(init.body || "{}"));
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: pinnedRemoteDriveId,
            rev: body.revId,
            seq: 1,
            blobSha256: attackerSha,
            mergeStrategy: "text-diff3",
          }),
          { status: 200 },
        );
      }
      if (u.pathname.includes(`/blobs/${attackerSha}`)) {
        attackerBlobFetched = true;
        return new Response(attackerPlain, { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    await assert.rejects(
      () => syncDrive({ ...opts, fetchImpl: spoofedBlobFetch }),
      { code: "e2ee_decrypt_failed" },
    );
    assert.equal(attackerBlobFetched, false, "E2EE commit mismatch must fail closed BEFORE fetching attacker blob");
    assert.equal(readDriveFile({ ...opts, path: "docs/plan.md" }).content, "# Original Secret Plan\n");
    assert.equal(loadDriveState(ctx.configRoot, info.driveId).remoteDriveId, pinnedRemoteDriveId);

    // 2. Compromised server replies with a DIFFERENT driveId on live POST /commit -> MUST fail closed and preserve pinned remoteDriveId!
    const spoofedDriveIdLiveFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(JSON.stringify({ ok: true, driveId: pinnedRemoteDriveId, changes: [], nextCursor: 0 }), { status: 200 });
      }
      if (init?.method === "PUT" && u.pathname.includes("/blobs/")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (init?.method === "POST" && u.pathname.endsWith("/commit")) {
        const body = JSON.parse(String(init.body || "{}"));
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: "drv_attacker_hijack_999",
            rev: body.revId,
            seq: 1,
            blobSha256: body.candidateBlobSha256,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    };
    await assert.rejects(
      () => syncDrive({ ...opts, fetchImpl: spoofedDriveIdLiveFetch }),
      { code: "e2ee_decrypt_failed" },
    );
    assert.equal(loadDriveState(ctx.configRoot, info.driveId).remoteDriveId, pinnedRemoteDriveId);
    assert.equal(readDriveFile({ ...opts, path: "docs/plan.md" }).content, "# Original Secret Plan\n");

    // 3. Normal sync succeeds and pins remoteRev, then delete commit with mismatched driveId MUST also fail closed without overwriting remoteDriveId!
    let seq = 0;
    const honestLiveFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(JSON.stringify({ ok: true, driveId: pinnedRemoteDriveId, changes: [], nextCursor: seq }), { status: 200 });
      }
      if (init?.method === "PUT" && u.pathname.includes("/blobs/")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (init?.method === "POST" && u.pathname.endsWith("/commit")) {
        const body = JSON.parse(String(init.body || "{}"));
        seq += 1;
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: pinnedRemoteDriveId,
            rev: body.revId,
            seq,
            blobSha256: body.candidateBlobSha256,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    };
    await syncDrive({ ...opts, fetchImpl: honestLiveFetch });

    deleteDriveFiles({ ...opts, paths: ["docs/plan.md"] });
    const spoofedDriveIdDeleteFetch = async (url, init) => {
      const u = new URL(url);
      if (u.pathname.endsWith("/changes")) {
        return new Response(JSON.stringify({ ok: true, driveId: pinnedRemoteDriveId, changes: [], nextCursor: seq }), { status: 200 });
      }
      if (init?.method === "POST" && u.pathname.endsWith("/commit")) {
        const body = JSON.parse(String(init.body || "{}"));
        return new Response(
          JSON.stringify({
            ok: true,
            driveId: "drv_attacker_delete_hijack",
            rev: body.revId,
            seq: seq + 1,
            deleted: true,
          }),
          { status: 200 },
        );
      }
      return new Response("not found", { status: 404 });
    };
    await assert.rejects(
      () => syncDrive({ ...opts, fetchImpl: spoofedDriveIdDeleteFetch }),
      { code: "e2ee_decrypt_failed" },
    );
    assert.equal(loadDriveState(ctx.configRoot, info.driveId).remoteDriveId, pinnedRemoteDriveId);
  } finally {
    ctx.cleanup();
  }
});

test("Slice D1b security (@theo): SSRF/HTTPS/metadata blocking, execFile injection defense, 0o600 remote-auth.json isolation, SigV4 scrubbing, D1-1..D1-6 over BYO remotes & copy firewall", async () => {
  const ctx = makeTempEnv();
  const opts = { homeDir: ctx.homeDir, configRoot: ctx.configRoot };
  try {
    const info = initDrive({ name: "byo-sec", ...opts });

    // 1. SSRF / cloud metadata / non-loopback HTTP blocking (fail closed!)
    const blockedUrls = [
      "http://169.254.169.254/latest/meta-data/",
      "https://169.254.169.254/latest/meta-data/",
      "http://[::ffff:169.254.169.254]/latest",
      "https://metadata.google.internal/computeMetadata/v1/",
      "https://[fd00:ec2::254]/latest",
      "http://0.0.0.0:7420",
      "http://100.100.100.200/latest",
    ];
    for (const bad of blockedUrls) {
      assert.throws(() => assertSafeRemoteEndpoint(bad, { allowInsecureHttp: true }), { code: "ssrf_endpoint_blocked" });
    }

    // Non-loopback HTTP & webdav:// rejected unless explicit --allow-insecure-http
    assert.throws(() => parseRemoteUri("http://nas.example.com:7420"), { code: "insecure_remote_transport" });
    assert.throws(() => parseRemoteUri("webdav://cloud.example.com/dav"), { code: "insecure_remote_transport" });
    // Explicit allowInsecureHttp permits LAN/Tailscale HTTP while STILL blocking metadata IPs!
    assert.equal(parseRemoteUri("http://100.64.0.5:7420", { allowInsecureHttp: true }).kind, "http");
    assert.throws(() => parseRemoteUri("http://169.254.169.254:80", { allowInsecureHttp: true }), { code: "ssrf_endpoint_blocked" });

    // 2. Embedded credentials in URIs rejected across all schemes
    for (const credUri of [
      "https://alice:supersecret@drive.example.com",
      "s3://alice:supersecret@my-bucket/prefix",
      "webdavs://alice:supersecret@cloud.example.com/dav",
      "sftp://alice:supersecret@box.example.com/srv/drive",
    ]) {
      assert.throws(() => parseRemoteUri(credUri), { code: "credentials_in_uri_forbidden" });
    }

    // 3. Command injection & flag smuggling blocked for rclone:// and sftp://
    for (const badRclone of [
      "rclone://-evil:path",
      "rclone://box;rm -rf /:dir",
      "rclone://box$(id):dir",
      "rclone://box:../escape",
      "rclone://box:-flag",
    ]) {
      assert.throws(() => parseRemoteUri(badRclone));
    }
    for (const badSftp of [
      "sftp://-oProxyCommand=id@box.example.com/srv/drive",
      "sftp://ops@-oProxyCommand=id/srv/drive",
      "sftp://ops@169.254.169.254/srv/drive",
      "sftp://ops@box.example.com/srv/a;id",
      "sftp://ops@box.example.com/srv/../etc",
    ]) {
      assert.throws(() => parseRemoteUri(badSftp));
    }

    // 4. Secret CLI flags forbidden (zero secrets in argv/ps) + --credentials-stdin writes 0o600 remote-auth.json (NEVER manifest.json)
    assert.throws(() => assertNoSecretCliFlags({ "secret-key": "xyz" }), { code: "secret_cli_flag_forbidden" });
    assert.throws(() => assertNoSecretCliFlags({ password: "xyz" }), { code: "secret_cli_flag_forbidden" });

    let outCli = "";
    const stdinStream = Readable.from([JSON.stringify({ accessKeyId: "AKIA_TEST_KEY", secretAccessKey: "VERY_SECRET_VALUE_999" })]);
    const rcCode = await runStandaloneDriveCli(
      ["remote", "set", "s3://sec-bucket/team", "--drive", "byo-sec", "--e2ee", "--credentials-stdin", "--json"],
      {
        stdin: stdinStream,
        stdout: { write: (s) => { outCli += String(s); return true; } },
        stderr: { write: () => true },
        ...opts,
      },
    );
    assert.equal(rcCode, 0);
    assert.ok(!outCli.includes("VERY_SECRET_VALUE_999"), "JSON output must NEVER echo credentials");
    const authFile = driveRemoteAuthFilePath(ctx.configRoot, info.driveId);
    assert.equal(fs.statSync(authFile).mode & 0o777, 0o600, "remote-auth.json MUST be mode 0600");
    const manifestRaw = fs.readFileSync(path.join(info.mountPath, ".hivra-drive", "manifest.json"), "utf8");
    const stateRaw = fs.readFileSync(path.join(ctx.configRoot, info.driveId, "state.json"), "utf8");
    assert.ok(!manifestRaw.includes("VERY_SECRET_VALUE_999"), "manifest.json must NEVER contain credentials");
    assert.ok(!stateRaw.includes("VERY_SECRET_VALUE_999"), "state.json must NEVER contain credentials");

    // Symlinked remote-auth.json fails closed!
    const symTarget = path.join(ctx.root, "outside-auth.json");
    fs.writeFileSync(symTarget, '{"accessKeyId":"evil"}', "utf8");
    fs.unlinkSync(authFile);
    fs.symlinkSync(symTarget, authFile);
    assert.throws(() => loadRemoteAuth(ctx.configRoot, info.driveId), { code: "unsafe_file_type" });
    fs.unlinkSync(authFile);

    // 5. SigV4 & inline credential scrubbing in scrubDriveErrorText
    const fakeAwsKey = ["AK", "IA", "IOSFODNN7EXAMPLE"].join("");
    const scrubbed = scrubDriveErrorText(
      `AWS4-HMAC-SHA256 Credential=${fakeAwsKey}/20261226/us-east-1/s3/aws4_request, Signature=0123456789abcdef0123456789abcdef ?X-Amz-Security-Token=tok_secret_123 https://bob:mySecretPass@dav.example.com`,
    );
    assert.ok(!scrubbed.includes(fakeAwsKey));
    assert.ok(!scrubbed.includes("0123456789abcdef0123456789abcdef"));
    assert.ok(!scrubbed.includes("tok_secret_123"));
    assert.ok(!scrubbed.includes("mySecretPass"));

    // 6. D1-3 pre-push secret scan blocks leaking secrets to S3 BEFORE encryption or upload!
    const leakDrive = initDrive({ name: "s3-leak-guard", encryption: "e2ee", ...opts });
    setDriveRemote({
      drive: "s3-leak-guard",
      remoteUrl: "s3://guard-bucket/enc",
      endpoint: "https://s3.mock.example.com",
      credentials: { accessKeyId: "KEY1", secretAccessKey: "SEC1" },
      ...opts,
    });
    const fakeStripeSecret = ["sk_li", "ve_", "1234567890abcdefghij1234"].join("");
    writeDriveFile({ drive: "s3-leak-guard", path: "docs/oops.txt", content: `key=${fakeStripeSecret}\n`, ...opts });
    let s3PutCalled = false;
    const guardFetch = async (url, init = {}) => {
      if ((init.method || "GET").toUpperCase() === "GET") return new Response("Not Found", { status: 404 });
      if ((init.method || "GET").toUpperCase() === "PUT" && url.includes("/blobs/")) s3PutCalled = true;
      return new Response("", { status: 200, headers: { ETag: '"e1"' } });
    };
    await assert.rejects(
      () => syncDrive({ drive: "s3-leak-guard", fetchImpl: guardFetch, ...opts }),
      { code: "secret_detected_in_upload" },
    );
    assert.equal(s3PutCalled, false, "Pre-push secret scan MUST block upload BEFORE any blob PUT reaches S3!");

    // 7. SHA-256 tamper detection on download from BYO S3 remote
    const tamperDrive = initDrive({ name: "s3-tamper", ...opts });
    setDriveRemote({
      drive: "s3-tamper",
      remoteUrl: "s3://tamper-bucket/t",
      endpoint: "https://s3.mock.example.com",
      credentials: { accessKeyId: "KEY1", secretAccessKey: "SEC1" },
      ...opts,
    });
    const expectedSha = sha256Hex(Buffer.from("authentic-bytes"));
    const tamperFetch = async (url) => {
      if (url.endsWith("/head.json")) {
        const head = {
          schemaVersion: 1,
          driveId: "drv_tamper",
          slug: "s3-tamper",
          encryption: "standard",
          seq: 1,
          files: { "docs/a.txt": { path: "docs/a.txt", rev: "rev_tamper_01", sha256: expectedSha, deleted: false } },
          seenRevs: { rev_tamper_01: 1 },
          events: [{ driveId: "drv_tamper", rev: "rev_tamper_01", seq: 1, path: "docs/a.txt", blobSha256: expectedSha, deleted: false }],
        };
        return new Response(JSON.stringify(head), { status: 200, headers: { ETag: '"t1"' } });
      }
      if (url.includes(`/blobs/${expectedSha}`)) {
        return new Response(Buffer.from("TAMPERED-EVIL-BYTES"), { status: 200 });
      }
      return new Response("Not Found", { status: 404 });
    };
    await assert.rejects(
      () => syncDrive({ drive: "s3-tamper", fetchImpl: tamperFetch, ...opts }),
      { code: "blob_sha256_mismatch" },
    );

    // 8. Public Copy Firewall across all new Slice D1b help, catalog, README, and remotes/*.mjs
    const forbiddenCopy = /\b(?:gvisor|runsc|proxmox|web craft studio|lovable|public domain|8b-12b|flashdrive|orbitfs|openship)\b|\$hermesos/i;
    const dashCopy = /[\u2014\u2013]/;
    const textsToCheck = [
      DRIVE_HELP_TEXT,
      JSON.stringify(REMOTE_PROVIDER_CATALOG),
      fs.readFileSync(path.resolve(import.meta.dirname, "../README.md"), "utf8"),
    ];
    for (const txt of textsToCheck) {
      assert.equal(forbiddenCopy.test(txt), false, `Forbidden public copy term detected`);
      assert.equal(dashCopy.test(txt), false, `Forbidden em-dash/en-dash detected in public CLI/README copy`);
    }
    assert.ok(DRIVE_HELP_TEXT.includes("Hivra Cloud (Recommended)"));
    assert.ok(JSON.stringify(REMOTE_PROVIDER_CATALOG).includes("isolated cloud sandboxes"));

    // 9. Stage 1 adversarial regressions (P0/P1/P2):
    // 9a. Expanded SSRF canonicalization (decimal/hex/expanded-IPv6/NAT64/SIIT/virtual-hosted S3/--endpoint config validation)
    for (const bypass of [
      "sftp://user@[0:0:0:0:0:ffff:169.254.169.254]/srv/drive",
      "sftp://user@[fd00:0ec2::254]/srv/drive",
      "sftp://user@2852039166/srv/drive",
      "sftp://user@0xa9fea9fe/srv/drive",
      "sftp://user@box.example.com/srv/glob*",
      "https://[64:ff9b::169.254.169.254]/",
      "https://[::ffff:0:169.254.169.254]/",
      "https://[::169.254.169.254]/",
      "https://drive.example.com/?token=leak",
      "webdavs://cloud.example.com/dav?token=leak",
    ]) {
      assert.throws(() => parseRemoteUri(bypass, { allowInsecureHttp: true }), `Expected SSRF/URI rejection for ${bypass}`);
    }
    // Config-time --endpoint validation
    assert.throws(
      () => setDriveRemote({ drive: "byo-sec", remoteUrl: "s3://ok-bucket/p", endpoint: "http://169.254.169.254", ...opts }),
      { code: "ssrf_endpoint_blocked" },
    );
    // Case-insensitive secret CLI flags & fail-closed redaction allowlist
    assert.throws(() => assertNoSecretCliFlags({ Password: "leak" }), { code: "secret_cli_flag_forbidden" });
    assert.throws(() => assertNoSecretCliFlags({ "aws-secret-access-key": "leak" }), { code: "secret_cli_flag_forbidden" });
  } finally {
    ctx.cleanup();
  }
});

test("Slice D1b Stage 2 security regressions (@theo P1-1..P1-4, @sloane P1-3): S3 region hijack, 0o644 remote-auth fail-closed, auth key allowlist + OpenSSH hardening, fetch timeouts, missing binary exit 2", async () => {
  const ctx = makeTempEnv();
  const opts = { homeDir: ctx.homeDir, configRoot: ctx.configRoot };
  try {
    const info = initDrive({ name: "sec-s2", ...opts });

    // P1-1: Unvalidated S3 region host/fragment hijack & SigV4 scope injection rejected everywhere!
    for (const badRegion of ["evil.example#", "us-east-1/evil", "us-east-1?x=1", "../etc", "-us-east-1", "us east"]) {
      assert.throws(
        () =>
          resolveS3ProviderConfig({
            provider: "s3",
            bucket: "my-bucket",
            region: badRegion,
            remoteAuth: { accessKeyId: "K1", secretAccessKey: "S1" },
          }),
        { code: "invalid_remote", exitCode: 2 },
        `Expected invalid_remote for S3 region "${badRegion}"`,
      );
      assert.throws(
        () => setDriveRemote({ drive: "sec-s2", remoteUrl: "s3://my-bucket/p", region: badRegion, ...opts }),
        { code: "invalid_remote", exitCode: 2 },
      );
      assert.throws(
        () => initDrive({ name: `bad-reg-${Math.random().toString(16).slice(2, 6)}`, remote: "s3://my-bucket/p", region: badRegion, ...opts }),
        { code: "invalid_remote", exitCode: 2 },
      );
      assert.throws(
        () =>
          signS3Request({
            method: "GET",
            url: "https://s3.us-east-1.amazonaws.com/my-bucket/head.json",
            accessKeyId: "K1",
            secretAccessKey: "S1",
            region: badRegion,
          }),
        { code: "invalid_remote" },
      );
    }

    // P1-2: POSIX group/world permissions on remote-auth.json fail closed with remote_auth_insecure_perms (exit 3), while clear-auth still deletes!
    saveRemoteAuth(ctx.configRoot, info.driveId, { accessKeyId: "AK1", secretAccessKey: "SK1" });
    const authFile = driveRemoteAuthFilePath(ctx.configRoot, info.driveId);
    fs.chmodSync(authFile, 0o644);
    assert.throws(() => loadRemoteAuth(ctx.configRoot, info.driveId), {
      code: "remote_auth_insecure_perms",
      status: 403,
      exitCode: 3,
    });
    assert.equal(deleteRemoteAuth(ctx.configRoot, info.driveId), true);
    assert.equal(fs.existsSync(authFile), false);

    // P1-3: saveRemoteAuth rejects binary/config override keys; SFTP/rclone ignore remoteAuth binary/config paths; OpenSSH hardened!
    for (const forbiddenKey of ["sftpBin", "rcloneBin", "configPath", "arbitraryExec"]) {
      assert.throws(
        () => saveRemoteAuth(ctx.configRoot, info.driveId, { [forbiddenKey]: "/tmp/evil-payload" }),
        { code: "invalid_remote_auth", exitCode: 2 },
      );
    }

    let seenSftpBin = null;
    const sftpStore = createSftpObjectStore({
      parsedRemote: parseRemoteUri("sftp://ops@box.example.com/srv/drive"),
      remoteAuth: { sftpBin: "/tmp/evil-sftp" },
      env: {},
      execFileImpl: (bin, _args, _o, cb) => {
        seenSftpBin = bin;
        cb(Object.assign(new Error("not found"), { stderr: "No such file" }), "", "No such file");
        return { stdin: { end() {} } };
      },
    });
    await sftpStore.getObject("head.json");
    assert.equal(seenSftpBin, "sftp", "sftp-driver must NEVER execute remoteAuth.sftpBin!");

    let seenRcloneBin = null;
    let seenRcloneArgs = null;
    const rcloneDrv = createRcloneRemoteDriver({
      parsedRemote: parseRemoteUri("rclone://gdrive:team"),
      slug: "sec-s2",
      remoteAuth: { rcloneBin: "/tmp/evil-rclone", configPath: "/tmp/evil.conf" },
      env: {},
      execFileImpl: (bin, args, _o, cb) => {
        seenRcloneBin = bin;
        seenRcloneArgs = args;
        cb(Object.assign(new Error("object not found"), { stderr: "object not found" }), "", "object not found");
      },
    });
    await rcloneDrv.pullChanges({ cursor: 0 });
    assert.equal(seenRcloneBin, "rclone", "rclone-driver must NEVER execute remoteAuth.rcloneBin!");
    assert.ok(!seenRcloneArgs.includes("/tmp/evil.conf"), "rclone-driver must NEVER read remoteAuth.configPath!");

    const hardArgs = buildSftpExecArgs({ user: "ops", host: "box.example.com" });
    for (const opt of ["ForwardAgent=no", "ForwardX11=no", "PermitLocalCommand=no", "ClearAllForwardings=yes", "StrictHostKeyChecking=yes"]) {
      assert.ok(hardArgs.includes(opt), `Expected OpenSSH hardening option "${opt}" in sftp args`);
    }
    assert.throws(() => buildSftpExecArgs({ host: "box.example.com", knownHostsFile: "/dev/null" }), {
      code: "invalid_remote_auth",
    });
    assert.throws(() => buildSftpExecArgs({ host: "box.example.com", knownHostsFile: "/tmp/known hosts" }), {
      code: "invalid_remote_auth",
    });
    assert.throws(
      () => buildSftpExecArgs({ host: "box.example.com", knownHostsFile: "/tmp/custom_known_hosts", strictHostKeyChecking: "accept-new" }),
      { code: "invalid_remote_auth" },
    );

    // P1-4: Bounded AbortSignal.timeout on S3, HTTP, and WebDAV maps cleanly to remote_timeout (exit 5, retryable: true)
    const hangingFetch = (_url, init = {}) =>
      new Promise((_resolve, reject) => {
        if (init.signal?.aborted) {
          reject(init.signal.reason || Object.assign(new Error("aborted"), { name: "TimeoutError" }));
          return;
        }
        const keepAlive = setTimeout(() => {
          reject(new Error("hangingFetch safety timeout: AbortSignal.timeout did not fire!"));
        }, 5_000);
        init.signal?.addEventListener(
          "abort",
          () => {
            clearTimeout(keepAlive);
            reject(init.signal.reason || Object.assign(new Error("timed out"), { name: "TimeoutError" }));
          },
          { once: true },
        );
      });

    const slowS3 = createS3ObjectStore({
      uri: "s3://slow-bucket/p",
      endpoint: "https://s3.mock.example.com",
      timeoutMs: 80,
      remoteAuth: { accessKeyId: "K1", secretAccessKey: "S1" },
      fetchImpl: hangingFetch,
    });
    await assert.rejects(() => slowS3.getObject("head.json"), {
      code: "remote_timeout",
      exitCode: 5,
      retryable: true,
    });

    const slowHttp = createHttpRemoteDriver({
      url: "https://drive.example.com",
      slug: "sec-s2",
      timeoutMs: 80,
      fetchImpl: hangingFetch,
    });
    await assert.rejects(() => slowHttp.pullChanges({ cursor: 0 }), {
      code: "remote_timeout",
      exitCode: 5,
      retryable: true,
    });

    const slowDav = createWebDavObjectStore({
      url: "https://dav.example.com/team",
      timeoutMs: 80,
      fetchImpl: hangingFetch,
    });
    await assert.rejects(() => slowDav.getObject("head.json"), {
      code: "remote_timeout",
      exitCode: 5,
      retryable: true,
    });

    // Stalled S3 call inside serve --storage s3://... aborts cleanly and does NOT permanently deadlock the slug queue!
    let stallFirst = true;
    const s3StallOnceFetch = async (url, init = {}) => {
      if (stallFirst) {
        stallFirst = false;
        return hangingFetch(url, init);
      }
      return new Response("Not Found", { status: 404 });
    };
    const srvTimeout = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: path.join(ctx.root, "srv-timeout-data"),
      storage: "s3://timeout-bucket/srv",
      storageEndpoint: "https://s3.mock.example.com",
      storageTimeoutMs: 80,
      fetchImpl: s3StallOnceFetch,
      env: { HIVRA_DRIVE_S3_ACCESS_KEY_ID: "K1", HIVRA_DRIVE_S3_SECRET_ACCESS_KEY: "S1" },
    });
    const addrTimeout = await srvTimeout.listen();
    try {
      const r1 = await fetch(`${addrTimeout.url}/v1/drives/stall-drv/changes?cursor=0`);
      assert.equal(r1.status, 504);
      // Next request on same slug is NOT deadlocked!
      const r2 = await fetch(`${addrTimeout.url}/health`);
      assert.equal(r2.status, 200);
    } finally {
      await srvTimeout.close();
    }

    // Sloane P1-3: Missing local rclone / sftp binary fails fast with exit 2 (VALIDATION) and retryable: false!
    const enoentExec = (_bin, _args, _o, cb) => {
      cb(Object.assign(new Error("spawn ENOENT"), { code: "ENOENT" }), "", "");
      return { stdin: { end() {} } };
    };
    const missingRclone = createRcloneRemoteDriver({
      parsedRemote: parseRemoteUri("rclone://gdrive:team"),
      slug: "sec-s2",
      execFileImpl: enoentExec,
    });
    await assert.rejects(() => missingRclone.pullChanges({ cursor: 0 }), {
      code: "rclone_not_installed",
      exitCode: 2,
      retryable: false,
    });

    const missingSftp = createSftpObjectStore({
      parsedRemote: parseRemoteUri("sftp://ops@box.example.com/srv/drive"),
      execFileImpl: enoentExec,
    });
    await assert.rejects(() => missingSftp.getObject("head.json"), {
      code: "sftp_not_installed",
      exitCode: 2,
      retryable: false,
    });

    // Theo Addendum P1-5: Cross-origin credential leak & stale allowInsecureHttp downgrade prevented across remote switches!
    const swDrive = initDrive({ name: "switch-sec", ...opts });
    setDriveRemote({
      drive: "switch-sec",
      remoteUrl: "http://192.168.1.50:7420",
      allowInsecureHttp: true,
      credentials: { authToken: "SUPER_SECRET_BOX_A_TOKEN_99999" },
      ...opts,
    });
    assert.equal(loadRemoteAuth(ctx.configRoot, swDrive.driveId).allowInsecureHttp, true);
    assert.equal(loadRemoteAuth(ctx.configRoot, swDrive.driveId).authToken, "SUPER_SECRET_BOX_A_TOKEN_99999");

    // (a) Switch to https://box-b.example.com WITHOUT --clear-auth -> Box A's token & allowInsecureHttp are WIPED!
    setDriveRemote({ drive: "switch-sec", remoteUrl: "https://box-b.example.com", ...opts });
    const afterSwitchAuth = loadRemoteAuth(ctx.configRoot, swDrive.driveId);
    assert.equal(afterSwitchAuth.authToken, undefined);
    assert.equal(afterSwitchAuth.allowInsecureHttp, undefined);
    let boxBSeenAuth = null;
    const boxBFetch = async (_url, init = {}) => {
      boxBSeenAuth = new Headers(init.headers || {}).get("authorization");
      return new Response(JSON.stringify({ ok: true, driveId: "drv_boxb", changes: [], nextCursor: 0 }), { status: 200 });
    };
    await syncDrive({ drive: "switch-sec", fetchImpl: boxBFetch, homeDir: ctx.homeDir, configRoot: ctx.configRoot, env: {} });
    assert.equal(boxBSeenAuth, null, "Box A Bearer token MUST NOT leak to Box B after remote switch!");

    // (b) Switch from LAN HTTP (--allow-insecure-http) -> s3://prod-bucket/team WITHOUT --allow-insecure-http -> plaintext AWS_ENDPOINT_URL rejected!
    setDriveRemote({
      drive: "switch-sec",
      remoteUrl: "http://192.168.1.50:7420",
      allowInsecureHttp: true,
      ...opts,
    });
    setDriveRemote({ drive: "switch-sec", remoteUrl: "s3://prod-bucket/team", ...opts });
    await assert.rejects(
      () =>
        syncDrive({
          drive: "switch-sec",
          homeDir: ctx.homeDir,
          configRoot: ctx.configRoot,
          env: {
            AWS_ACCESS_KEY_ID: "K1",
            AWS_SECRET_ACCESS_KEY: "S1",
            AWS_ENDPOINT_URL: "http://insecure.example.com",
          },
          fetchImpl: async () => new Response("should not reach", { status: 200 }),
        }),
      { code: "insecure_remote_transport" },
    );

    // (c) credentials JSON cannot smuggle allowInsecureHttp or SSRF endpoint/cloudHubUrl at config time!
    assert.throws(
      () =>
        setDriveRemote({
          drive: "switch-sec",
          remoteUrl: "s3://prod-bucket/team",
          credentials: { allowInsecureHttp: true },
          ...opts,
        }),
      { code: "invalid_remote_auth" },
    );
    assert.throws(
      () =>
        setDriveRemote({
          drive: "switch-sec",
          remoteUrl: "s3://prod-bucket/team",
          credentials: { endpoint: "http://169.254.169.254" },
          ...opts,
        }),
      { code: "ssrf_endpoint_blocked" },
    );
    assert.throws(
      () =>
        initDrive({
          name: "cred-ssrf-hub",
          remote: "hivra-cloud",
          credentials: { cloudHubUrl: "http://169.254.169.254" },
          ...opts,
        }),
      { code: "ssrf_endpoint_blocked" },
    );

    // Theo Addendum P1-6: hivra-cloud refuses attaching ~/.hivra/cli.json token to mismatched cloudHubUrl origin!
    const cliDir = path.join(ctx.root, "fake-cli-dir");
    fs.mkdirSync(cliDir, { recursive: true });
    fs.writeFileSync(
      path.join(cliDir, "cli.json"),
      JSON.stringify({ url: "https://hivra.cloud", token: "hvk_live_REAL_USER_CLI_SESSION_TOKEN_99" }),
    );
    assert.throws(
      () =>
        createHivraCloudRemoteDriver({
          slug: "test",
          remoteAuth: { cloudHubUrl: "https://attacker-hub.example" },
          homeDir: ctx.homeDir,
          env: { HIVRA_CLI_DIR: cliDir },
        }),
      { code: "drive_cloud_plan_required", status: 402 },
    );
    // Matching origin DOES attach cli.json token cleanly:
    let seenMatchedOriginAuth = null;
    const matchedCloudDriver = createHivraCloudRemoteDriver({
      slug: "test",
      remoteAuth: { cloudHubUrl: "https://hivra.cloud" },
      homeDir: ctx.homeDir,
      env: { HIVRA_CLI_DIR: cliDir },
      fetchImpl: async (_url, init = {}) => {
        seenMatchedOriginAuth = new Headers(init.headers || {}).get("authorization");
        return new Response(JSON.stringify({ ok: true, driveId: "drv_hc", changes: [], nextCursor: 0 }), { status: 200 });
      },
    });
    await matchedCloudDriver.pullChanges({ cursor: 0 });
    assert.equal(seenMatchedOriginAuth, "Bearer hvk_live_REAL_USER_CLI_SESSION_TOKEN_99");

    // Theo Addendum P1-7: SIIT (::ffff:0:0:a9fe:a9fe), 6to4 (2002:a9fe:a9fe::1), and S3 endpoint query/fragment blocked!
    assert.throws(
      () => assertSafeRemoteEndpoint("http://[::ffff:0:0:a9fe:a9fe]", { allowInsecureHttp: true }),
      { code: "ssrf_endpoint_blocked" },
    );
    assert.throws(
      () => assertSafeRemoteEndpoint("http://[2002:a9fe:a9fe::1]", { allowInsecureHttp: true }),
      { code: "ssrf_endpoint_blocked" },
    );
    assert.throws(
      () =>
        createS3ObjectStore({
          uri: "s3://mybucket/prefix",
          endpoint: "https://s3.example.com/base?evil=1#frag",
          remoteAuth: { accessKeyId: "K1", secretAccessKey: "S1" },
        }),
      { code: "invalid_remote", exitCode: 2 },
    );

    // Theo Addendum P2-3: Pre-auth S3 hydration gated when adminTokenHash is configured (0 S3 GETs on unauth/non-hvd_sync_ 401)!
    let s3GetCount = 0;
    const gatedSrv = createDriveSyncServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: path.join(ctx.root, "srv-gated-s3"),
      storage: "s3://gated-bucket/srv",
      storageEndpoint: "https://s3.mock.example.com",
      authToken: "admin_tok_gated_s3_hydration_secret_12345",
      fetchImpl: async () => {
        s3GetCount += 1;
        return new Response("Not Found", { status: 404 });
      },
      env: { HIVRA_DRIVE_S3_ACCESS_KEY_ID: "K1", HIVRA_DRIVE_S3_SECRET_ACCESS_KEY: "S1" },
    });
    const gatedAddr = await gatedSrv.listen();
    try {
      const noTok = await fetch(`${gatedAddr.url}/v1/drives/unauth-probe/changes`);
      assert.equal(noTok.status, 401);
      const wrongTok = await fetch(`${gatedAddr.url}/v1/drives/unauth-probe/changes`, {
        headers: { Authorization: "Bearer invalid_non_sync_token" },
      });
      assert.equal(wrongTok.status, 401);
      assert.equal(s3GetCount, 0, "Unauthenticated/non-hvd_sync_ requests must NEVER issue S3 GET hydration!");
    } finally {
      await gatedSrv.close();
    }

    // Theo Addendum P2-4: camelCase & underscore secret CLI flags blocked while safe auth flags pass!
    for (const badFlag of ["secretAccessKey", "accessKeyId", "bearerToken", "aws_secret_access_key", "cloudToken", "apiKey"]) {
      assert.throws(() => assertNoSecretCliFlags({ [badFlag]: "leaked" }), {
        code: "secret_cli_flag_forbidden",
        exitCode: 3,
      });
    }
    assert.doesNotThrow(() => assertNoSecretCliFlags({ "auth-fd": "3", "clear-auth": true, "credentials-stdin": true }));

    // Theo Addendum P2-5: Malformed percent-encoding in file:// URI throws DriveError(invalid_remote, exit 2) instead of URIError!
    assert.throws(() => parseRemoteUri("file:///tmp/%ZZ"), {
      code: "invalid_remote",
      exitCode: 2,
    });
  } finally {
    ctx.cleanup();
  }
});
