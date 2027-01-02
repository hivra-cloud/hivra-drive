import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { initDrive, readDriveFile, setDriveRemote, syncDrive, writeDriveFile } from "../src/drive-engine.mjs";
import { createDriveSyncServer } from "../src/server.mjs";
import { driveKeyFilePath } from "../src/store.mjs";

function makeTempDir(prefix = "hivra-drive-srv-sec-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sendRawTcpRequest(port, rawHttp) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: "127.0.0.1", port }, () => {
      socket.write(rawHttp);
    });
    const chunks = [];
    socket.on("data", (c) => chunks.push(c));
    socket.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    socket.on("error", reject);
  });
}

test("Loopback serve requires non-empty valid loopback Host header (blocks HTTP/1.0 missing-Host bypass)", async () => {
  const root = makeTempDir();
  const dataDir = path.join(root, "srv-data");
  const srv = createDriveSyncServer({
    host: "127.0.0.1",
    port: 0,
    dataDir,
    allowUnauthenticatedLoopback: true,
  });
  const addr = await srv.listen();
  try {
    // Raw HTTP/1.0 request with NO Host header must be rejected with 403 invalid_host!
    const rawResp = await sendRawTcpRequest(
      addr.port,
      "GET /v1/drives/phantom/changes HTTP/1.0\r\n\r\n",
    );
    assert.match(rawResp, /^HTTP\/1\.1 403\b/);
    assert.match(rawResp, /"code":"invalid_host"/);
    assert.equal(
      fs.existsSync(path.join(dataDir, "drives", "phantom")),
      false,
      "HTTP/1.0 missing-Host probe must never create a drive directory on disk",
    );

    // Malformed Host header with invalid port or userinfo must also be rejected with 403
    const badHostResp = await sendRawTcpRequest(
      addr.port,
      "GET /v1/drives/phantom/changes HTTP/1.1\r\nHost: 127.0.0.1@evil.example\r\nConnection: close\r\n\r\n",
    );
    assert.match(badHostResp, /^HTTP\/1\.1 403\b/);
    assert.match(badHostResp, /"code":"invalid_host"/);
  } finally {
    await srv.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("Loopback serve auto-generates 0600 bearer token by default and GET /changes never creates drives on disk", async () => {
  const root = makeTempDir();
  const dataDir = path.join(root, "srv-data");
  const srv = createDriveSyncServer({ host: "127.0.0.1", port: 0, dataDir });
  const addr = await srv.listen();
  try {
    assert.equal(srv.authRequired, true);
    assert.ok(srv.loopbackTokenFile && fs.existsSync(srv.loopbackTokenFile));
    assert.ok(typeof srv.authToken === "string" && srv.authToken.length >= 32);
    if (process.platform !== "win32") {
      assert.equal(fs.statSync(srv.loopbackTokenFile).mode & 0o777, 0o600);
    }

    // Unauthenticated GET /changes returns 401 and creates nothing on disk
    const unauth = await fetch(`${addr.url}/v1/drives/no-such-drive/changes`);
    assert.equal(unauth.status, 401);
    assert.equal(fs.existsSync(path.join(dataDir, "drives", "no-such-drive")), false);

    // Authenticated GET /changes for a nonexistent drive returns 404 and still creates nothing on disk
    const authedMissing = await fetch(`${addr.url}/v1/drives/no-such-drive/changes`, {
      headers: { Authorization: `Bearer ${srv.authToken}` },
    });
    assert.equal(authedMissing.status, 404);
    assert.equal(fs.existsSync(path.join(dataDir, "drives", "no-such-drive")), false);

    // Restarting on the same dataDir reuses the persisted 0600 loopback token
    const firstToken = srv.authToken;
    await srv.close();
    const srv2 = createDriveSyncServer({ host: "127.0.0.1", port: 0, dataDir });
    try {
      assert.equal(srv2.authToken, firstToken);
      assert.equal(srv2.loopbackTokenGenerated, false);
    } finally {
      await srv2.close();
    }

    // POST /init requires admin auth and application/json Content-Type
    const srv3 = createDriveSyncServer({ host: "127.0.0.1", port: 0, dataDir });
    const addr3 = await srv3.listen();
    try {
      const badCtInit = await fetch(`${addr3.url}/v1/drives/ct-test/init`, {
        method: "POST",
        headers: { Authorization: `Bearer ${srv3.authToken}`, "Content-Type": "text/plain" },
        body: "{}",
      });
      assert.equal(badCtInit.status, 415);
    } finally {
      await srv3.close();
    }
  } finally {
    await srv.close().catch(() => {});
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("Authenticated POST /v1/drives/:slug/init pins canonical driveId for 2-machine E2EE sync without GET /changes creation", async () => {
  const root = makeTempDir();
  const dataDir = path.join(root, "srv-e2ee");
  const srv = createDriveSyncServer({ host: "127.0.0.1", port: 0, dataDir });
  const addr = await srv.listen();
  try {
    const hA = path.join(root, "home-a");
    const cA = path.join(hA, ".config", "hivra", "drives");
    const hB = path.join(root, "home-b");
    const cB = path.join(hB, ".config", "hivra", "drives");

    initDrive({ name: "e2ee-init-test", encryption: "e2ee", homeDir: hA, configRoot: cA });
    setDriveRemote({ drive: "e2ee-init-test", remoteUrl: addr.url, homeDir: hA, configRoot: cA });
    writeDriveFile({ drive: "e2ee-init-test", path: "docs/secret.md", content: "# E2EE Ready\n", homeDir: hA, configRoot: cA });

    const pushRes = await syncDrive({ drive: "e2ee-init-test", authToken: srv.authToken, homeDir: hA, configRoot: cA });
    assert.ok(pushRes.pushedCount >= 1);

    // Share the E2EE key with Machine B and verify Machine B decrypts cleanly using the server's pinned driveId
    initDrive({ name: "e2ee-init-test", encryption: "e2ee", homeDir: hB, configRoot: cB });
    const regA = JSON.parse(fs.readFileSync(path.join(cA, "registry.json"), "utf8"));
    const regB = JSON.parse(fs.readFileSync(path.join(cB, "registry.json"), "utf8"));
    const idA = Object.keys(regA.drives)[0];
    const idB = Object.keys(regB.drives)[0];
    fs.copyFileSync(driveKeyFilePath(cA, idA), driveKeyFilePath(cB, idB));
    setDriveRemote({ drive: "e2ee-init-test", remoteUrl: addr.url, homeDir: hB, configRoot: cB });

    const pullRes = await syncDrive({ drive: "e2ee-init-test", authToken: srv.authToken, homeDir: hB, configRoot: cB });
    assert.ok(pullRes.pulledCount >= 1);
    const readB = readDriveFile({ drive: "e2ee-init-test", path: "docs/secret.md", homeDir: hB, configRoot: cB });
    assert.equal(readB.content, "# E2EE Ready\n");
  } finally {
    await srv.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});
