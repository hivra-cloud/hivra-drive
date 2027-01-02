import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { getDriveDaemonStatus, installDriveDaemon, stopDriveDaemon } from "../src/daemon.mjs";
import { initDrive, readDriveFile, setDriveRemote, startDriveWatcher, syncDrive } from "../src/drive-engine.mjs";
import { createDriveSyncServer } from "../src/server.mjs";

function makeTempEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "hivra-drive-watch-"));
  const homeDir = path.join(root, "home");
  const configRoot = path.join(homeDir, ".config", "hivra", "drives");
  fs.mkdirSync(homeDir, { recursive: true });
  return { root, homeDir, configRoot, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

test("startDriveWatcher wires debounced remote syncDrive, supports --no-remote-sync, and backs off on errors", async () => {
  const ctx = makeTempEnv();
  const srv = createDriveSyncServer({
    host: "127.0.0.1",
    port: 0,
    dataDir: path.join(ctx.root, "watch-srv"),
  });
  const addr = await srv.listen();
  try {
    const hA = path.join(ctx.root, "home-a");
    const cA = path.join(hA, ".config", "hivra", "drives");
    const hB = path.join(ctx.root, "home-b");
    const cB = path.join(hB, ".config", "hivra", "drives");
    const authEnv = { ...process.env, HIVRA_DRIVE_AUTH_TOKEN: srv.authToken };

    const drvA = initDrive({ name: "live-watch", homeDir: hA, configRoot: cA, env: authEnv });
    setDriveRemote({ drive: "live-watch", remoteUrl: addr.url, homeDir: hA, configRoot: cA, env: authEnv });

    initDrive({ name: "live-watch", homeDir: hB, configRoot: cB, env: authEnv });
    setDriveRemote({ drive: "live-watch", remoteUrl: addr.url, homeDir: hB, configRoot: cB, env: authEnv });

    const remoteSyncEvents = [];
    const watcher = startDriveWatcher({
      drive: "live-watch",
      debounceMs: 30,
      remoteSync: true,
      remoteSyncDebounceMs: 60,
      remotePollIntervalMs: 60_000,
      reconcileIntervalMs: 60_000,
      onSync: (ev) => {
        if (ev?.kind === "remote_sync") remoteSyncEvents.push(ev);
      },
      homeDir: hA,
      configRoot: cA,
      env: authEnv,
    });
    try {
      fs.writeFileSync(path.join(drvA.mountPath, "docs", "watched.md"), "# Auto Synced\nFrom watcher.\n");
      watcher.trigger();

      const deadline = Date.now() + 5_000;
      while (remoteSyncEvents.length === 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 30));
      }
      assert.ok(remoteSyncEvents.length >= 1, "Expected watch to trigger debounced remote syncDrive()");

      await syncDrive({ drive: "live-watch", homeDir: hB, configRoot: cB, env: authEnv });
      const readB = readDriveFile({ drive: "live-watch", path: "docs/watched.md", homeDir: hB, configRoot: cB });
      assert.match(readB.content, /Auto Synced/);
    } finally {
      watcher.close();
    }

    // Backoff on failing remote fetch increments consecutiveFailures and sets nextAllowedRemoteSyncMs
    const errors = [];
    const failingWatcher = startDriveWatcher({
      drive: "live-watch",
      remoteSync: true,
      remoteSyncDebounceMs: 500,
      remotePollIntervalMs: 60_000,
      reconcileIntervalMs: 60_000,
      fetchImpl: async () => {
        throw new Error("simulated offline");
      },
      onError: (err) => errors.push(err),
      homeDir: hA,
      configRoot: cA,
      env: authEnv,
    });
    try {
      await failingWatcher.triggerRemoteSync();
      assert.equal(failingWatcher.getBackoffState().consecutiveFailures, 1);
      assert.ok(failingWatcher.getBackoffState().nextAllowedRemoteSyncMs > Date.now());
      assert.equal(errors.length, 1);
    } finally {
      failingWatcher.close();
    }

    // --no-remote-sync disables remote sync completely
    let remoteHit = 0;
    const localOnlyWatcher = startDriveWatcher({
      drive: "live-watch",
      remoteSync: false,
      fetchImpl: async () => {
        remoteHit += 1;
        return new Response("ok");
      },
      homeDir: hA,
      configRoot: cA,
      env: authEnv,
    });
    try {
      const res = await localOnlyWatcher.triggerRemoteSync();
      assert.equal(res, null);
      assert.equal(remoteHit, 0);
    } finally {
      localOnlyWatcher.close();
    }
  } finally {
    await srv.close();
    ctx.cleanup();
  }
});

test("daemon install/status/stop generates launchd plist (macOS) and systemd --user unit (Linux)", () => {
  const ctx = makeTempEnv();
  try {
    initDrive({ name: "daemon-ws", homeDir: ctx.homeDir, configRoot: ctx.configRoot });

    // Linux systemd --user
    const linuxCalls = [];
    const linuxExec = (cmd, args) => {
      linuxCalls.push([cmd, ...args]);
      if (args.includes("is-active")) return "active\n";
      return "";
    };
    const linInstall = installDriveDaemon({
      drive: "daemon-ws",
      platform: "linux",
      execFileImpl: linuxExec,
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(linInstall.manager, "systemd-user");
    assert.equal(linInstall.installed, true);
    assert.equal(linInstall.started, true);
    const unitText = fs.readFileSync(linInstall.serviceFile, "utf8");
    assert.match(unitText, /ExecStart=.*watch daemon-ws/);

    const linStatus = getDriveDaemonStatus({
      drive: "daemon-ws",
      platform: "linux",
      execFileImpl: linuxExec,
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(linStatus.running, true);

    const linStop = stopDriveDaemon({
      drive: "daemon-ws",
      remove: true,
      platform: "linux",
      execFileImpl: linuxExec,
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(linStop.stopped, true);
    assert.equal(linStop.removed, true);
    assert.equal(fs.existsSync(linInstall.serviceFile), false);
    assert.ok(linuxCalls.some((c) => c[0] === "systemctl" && c.includes("enable")));

    // macOS launchd
    const macCalls = [];
    const macExec = (cmd, args) => {
      macCalls.push([cmd, ...args]);
      if (args[0] === "list") return `"PID" = 12345;\ncloud.hivra.drive.daemon-ws\n`;
      return "";
    };
    const macInstall = installDriveDaemon({
      drive: "daemon-ws",
      remoteSync: false,
      platform: "darwin",
      execFileImpl: macExec,
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(macInstall.manager, "launchd");
    const plistText = fs.readFileSync(macInstall.serviceFile, "utf8");
    assert.match(plistText, /<string>--no-remote-sync<\/string>/);
    const macStatus = getDriveDaemonStatus({
      drive: "daemon-ws",
      platform: "darwin",
      execFileImpl: macExec,
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(macStatus.running, true);
    assert.ok(macCalls.some((c) => c[0] === "launchctl" && c[1] === "load"));

    // Unsupported platform fails with clear validation error
    assert.throws(
      () => installDriveDaemon({ drive: "daemon-ws", platform: "win32", homeDir: ctx.homeDir, configRoot: ctx.configRoot }),
      { code: "unsupported_platform", exitCode: 2 },
    );

    // Control-char/newline injection in env or binPath rejected cleanly; launchctl without PID reports running: false
    assert.throws(
      () =>
        installDriveDaemon({
          drive: "daemon-ws",
          platform: "linux",
          binPath: "/tmp/evil\nExecStartPre=/bin/sh",
          homeDir: ctx.homeDir,
          configRoot: ctx.configRoot,
        }),
      { code: "invalid_daemon_config" },
    );
    const stoppedMac = getDriveDaemonStatus({
      drive: "daemon-ws",
      platform: "darwin",
      execFileImpl: () => `"Label" = "cloud.hivra.drive.daemon-ws";\n`,
      homeDir: ctx.homeDir,
      configRoot: ctx.configRoot,
    });
    assert.equal(stoppedMac.running, false);
    assert.equal(stoppedMac.detail, "loaded");
  } finally {
    ctx.cleanup();
  }
});
