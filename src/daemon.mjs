/**
 * Background user-service daemon manager for `hivra-drive watch`.
 *
 * Supports:
 * - macOS `launchd` (`~/Library/LaunchAgents/cloud.hivra.drive.<slug>.plist`)
 * - Linux `systemd --user` (`~/.config/systemd/user/hivra-drive-<slug>.service`)
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { isExecutableOnPath } from "./agent-registry.mjs";
import { DriveError, DRIVE_EXIT_CODES } from "./errors.mjs";
import { writeStateFileAtomic } from "./path-safety.mjs";
import {
  resolveDriveRecord,
  resolveDrivesConfigRoot,
  sanitizeDriveSlug,
} from "./store.mjs";

const DEFAULT_BIN_PATH = fileURLToPath(new URL("../bin/hivra-drive.mjs", import.meta.url));
// Reject ASCII control chars (0x00..0x1f and 0x7f) which break XML 1.0 or inject systemd unit directives.
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;

function assertNoControlChars(value, label) {
  const s = String(value ?? "");
  if (CONTROL_CHAR_RE.test(s)) {
    throw new DriveError({
      code: "invalid_daemon_config",
      status: 400,
      exitCode: DRIVE_EXIT_CODES.VALIDATION,
      message: `${label} must not contain control characters or newlines.`,
    });
  }
  return s;
}

function xmlEscape(str) {
  return assertNoControlChars(str, "Launchd plist value")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function systemdQuote(arg) {
  const s = assertNoControlChars(arg, "Systemd unit value").replaceAll("%", "%%");
  if (/^[A-Za-z0-9_./:@=-]+$/.test(s)) return s;
  return `"${s.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

function assertNotSymlinkPath(targetPath, { expectDirectory = false, label = "Daemon path" } = {}) {
  let st;
  try {
    st = fs.lstatSync(targetPath);
  } catch (err) {
    if (err?.code === "ENOENT") return false;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new DriveError({
      code: "unsafe_file_type",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `${label} "${targetPath}" must not be a symlink.`,
    });
  }
  if (expectDirectory) {
    if (!st.isDirectory()) {
      throw new DriveError({
        code: "unsafe_file_type",
        status: 403,
        exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
        message: `${label} "${targetPath}" must be a regular directory.`,
      });
    }
  } else if (!st.isFile() || st.nlink !== 1) {
    throw new DriveError({
      code: "unsafe_file_type",
      status: 403,
      exitCode: DRIVE_EXIT_CODES.AUTH_OR_FORBIDDEN,
      message: `${label} "${targetPath}" must be a regular non-hardlinked file.`,
    });
  }
  return true;
}

export function resolveDaemonCommand({
  slug,
  remoteSync = true,
  binPath = null,
  nodePath = process.execPath,
  env = process.env,
  platform = process.platform,
} = {}) {
  const safeSlug = sanitizeDriveSlug(slug);
  const watchArgs = ["watch", safeSlug, ...(remoteSync ? [] : ["--no-remote-sync"])];
  const onPath = isExecutableOnPath("hivra-drive", env, platform);
  if (onPath) {
    return [assertNoControlChars(onPath, "Executable path"), ...watchArgs];
  }
  const resolvedBin = path.resolve(binPath || DEFAULT_BIN_PATH);
  return [
    assertNoControlChars(nodePath, "Node executable path"),
    assertNoControlChars(resolvedBin, "CLI script path"),
    ...watchArgs,
  ];
}

export function getDaemonDescriptor({ slug, platform = process.platform, homeDir = os.homedir(), configRoot } = {}) {
  const safeSlug = sanitizeDriveSlug(slug);
  const safeHome = assertNoControlChars(homeDir, "Home directory");
  const logDir = configRoot
    ? path.join(assertNoControlChars(configRoot, "Config root"), "logs")
    : path.join(safeHome, ".config", "hivra", "drives", "logs");
  if (platform === "darwin") {
    const label = `cloud.hivra.drive.${safeSlug}`;
    const serviceFile = path.join(safeHome, "Library", "LaunchAgents", `${label}.plist`);
    return {
      manager: "launchd",
      label,
      serviceFile,
      logFile: path.join(logDir, `${safeSlug}-watch.log`),
    };
  }
  if (platform === "linux") {
    const unitName = `hivra-drive-${safeSlug}.service`;
    const serviceFile = path.join(safeHome, ".config", "systemd", "user", unitName);
    return {
      manager: "systemd-user",
      label: unitName,
      serviceFile,
      logFile: path.join(logDir, `${safeSlug}-watch.log`),
    };
  }
  throw new DriveError({
    code: "unsupported_platform",
    status: 400,
    exitCode: DRIVE_EXIT_CODES.VALIDATION,
    message: `Background daemon management is supported on macOS (launchd) and Linux (systemd --user). On ${platform}, run \`hivra-drive watch ${safeSlug}\` under your process supervisor.`,
  });
}

export function renderLaunchdPlist({ label, argv, logFile, env = {} }) {
  const argsXml = argv.map((a) => `      <string>${xmlEscape(a)}</string>`).join("\n");
  const envEntries = [];
  if (env?.PATH) envEntries.push(["PATH", assertNoControlChars(env.PATH, "PATH")]);
  if (env?.HOME) envEntries.push(["HOME", assertNoControlChars(env.HOME, "HOME")]);
  if (env?.HIVRA_DRIVE_CONFIG_DIR) {
    envEntries.push(["HIVRA_DRIVE_CONFIG_DIR", assertNoControlChars(env.HIVRA_DRIVE_CONFIG_DIR, "HIVRA_DRIVE_CONFIG_DIR")]);
  }
  const envXml =
    envEntries.length > 0
      ? [
          "    <key>EnvironmentVariables</key>",
          "    <dict>",
          ...envEntries.map(([k, v]) => `      <key>${xmlEscape(k)}</key>\n      <string>${xmlEscape(v)}</string>`),
          "    </dict>",
        ].join("\n")
      : "";
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    "  <dict>",
    "    <key>Label</key>",
    `    <string>${xmlEscape(label)}</string>`,
    "    <key>ProgramArguments</key>",
    "    <array>",
    argsXml,
    "    </array>",
    ...(envXml ? [envXml] : []),
    "    <key>RunAtLoad</key>",
    "    <true/>",
    "    <key>KeepAlive</key>",
    "    <true/>",
    "    <key>StandardOutPath</key>",
    `    <string>${xmlEscape(logFile)}</string>`,
    "    <key>StandardErrorPath</key>",
    `    <string>${xmlEscape(logFile)}</string>`,
    "  </dict>",
    "</plist>",
    "",
  ].join("\n");
}

export function renderSystemdUnit({ slug, argv, env = {} }) {
  const safeSlug = sanitizeDriveSlug(slug);
  const execStart = argv.map(systemdQuote).join(" ");
  const envLines = [];
  if (env?.PATH) {
    envLines.push(`Environment=${systemdQuote(`PATH=${env.PATH}`)}`);
  }
  if (env?.HIVRA_DRIVE_CONFIG_DIR) {
    envLines.push(`Environment=${systemdQuote(`HIVRA_DRIVE_CONFIG_DIR=${env.HIVRA_DRIVE_CONFIG_DIR}`)}`);
  }
  return [
    "[Unit]",
    `Description=Hivra Drive Watch & Sync (${safeSlug})`,
    "After=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    ...envLines,
    `ExecStart=${execStart}`,
    "Restart=on-failure",
    "RestartSec=5",
    "",
    "[Install]",
    "WantedBy=default.target",
    "",
  ].join("\n");
}

function runServiceCmd(execFileImpl, cmd, args) {
  const runner = execFileImpl || execFileSync;
  return runner(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 10_000 });
}

export function installDriveDaemon({
  drive = null,
  remoteSync = true,
  dryRun = false,
  binPath = null,
  nodePath = process.execPath,
  platform = process.platform,
  execFileImpl = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const desc = getDaemonDescriptor({ slug: rec.slug, platform, homeDir, configRoot: cfgRoot });
  const argv = resolveDaemonCommand({ slug: rec.slug, remoteSync, binPath, nodePath, env, platform });
  const serviceEnv = {
    ...env,
    ...(configRoot ? { HIVRA_DRIVE_CONFIG_DIR: cfgRoot } : {}),
  };
  const content =
    desc.manager === "launchd"
      ? renderLaunchdPlist({ label: desc.label, argv, logFile: desc.logFile, env: serviceEnv })
      : renderSystemdUnit({ slug: rec.slug, argv, env: serviceEnv });

  let started = false;
  let activationError = null;
  if (!dryRun) {
    const serviceDir = path.dirname(desc.serviceFile);
    const logDir = path.dirname(desc.logFile);
    assertNotSymlinkPath(serviceDir, { expectDirectory: true, label: "Service directory" });
    assertNotSymlinkPath(logDir, { expectDirectory: true, label: "Log directory" });
    fs.mkdirSync(serviceDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
    assertNotSymlinkPath(desc.serviceFile, { expectDirectory: false, label: "Service file" });
    assertNotSymlinkPath(desc.logFile, { expectDirectory: false, label: "Log file" });
    writeStateFileAtomic(desc.serviceFile, content, { mode: 0o600 });
    try {
      if (desc.manager === "launchd") {
        try {
          runServiceCmd(execFileImpl, "launchctl", ["unload", desc.serviceFile]);
        } catch {
          // Ignore unload errors when service was not loaded yet.
        }
        runServiceCmd(execFileImpl, "launchctl", ["load", "-w", desc.serviceFile]);
      } else {
        runServiceCmd(execFileImpl, "systemctl", ["--user", "daemon-reload"]);
        runServiceCmd(execFileImpl, "systemctl", ["--user", "enable", "--now", desc.label]);
      }
      started = true;
    } catch (err) {
      activationError = err instanceof Error ? err.message : String(err);
    }
  }

  return {
    slug: rec.slug,
    driveId: rec.driveId,
    manager: desc.manager,
    label: desc.label,
    serviceFile: desc.serviceFile,
    logFile: desc.logFile,
    command: argv,
    remoteSync: Boolean(remoteSync),
    dryRun: Boolean(dryRun),
    installed: !dryRun,
    started,
    ...(activationError ? { activationError } : {}),
    ...(dryRun ? { preview: content } : {}),
  };
}

export function getDriveDaemonStatus({
  drive = null,
  platform = process.platform,
  execFileImpl = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const desc = getDaemonDescriptor({ slug: rec.slug, platform, homeDir, configRoot: cfgRoot });
  const installed = assertNotSymlinkPath(desc.serviceFile, { expectDirectory: false, label: "Service file" });
  let running = false;
  let detail = installed ? "installed" : "not_installed";

  if (installed) {
    try {
      if (desc.manager === "launchd") {
        const out = String(runServiceCmd(execFileImpl, "launchctl", ["list", desc.label]) || "");
        running = /"PID"\s*=\s*\d+/.test(out) || /^\d+\s+/.test(out.trim());
        detail = running ? "running" : "loaded";
      } else {
        const out = String(runServiceCmd(execFileImpl, "systemctl", ["--user", "is-active", desc.label]) || "").trim();
        running = out === "active";
        detail = out || "inactive";
      }
    } catch (err) {
      running = false;
      detail = String(err?.stdout || err?.message || "inactive").trim().slice(0, 120);
    }
  }

  return {
    slug: rec.slug,
    driveId: rec.driveId,
    manager: desc.manager,
    label: desc.label,
    serviceFile: desc.serviceFile,
    installed,
    running,
    detail,
  };
}

export function stopDriveDaemon({
  drive = null,
  remove = false,
  platform = process.platform,
  execFileImpl = null,
  configRoot,
  homeDir = os.homedir(),
  env = process.env,
  cwd = process.cwd(),
} = {}) {
  const cfgRoot = resolveDrivesConfigRoot({ configRoot, homeDir, env });
  const rec = resolveDriveRecord(cfgRoot, drive, { cwd });
  const desc = getDaemonDescriptor({ slug: rec.slug, platform, homeDir, configRoot: cfgRoot });
  const existed = assertNotSymlinkPath(desc.serviceFile, { expectDirectory: false, label: "Service file" });

  let stopped = false;
  let warning = null;
  try {
    if (desc.manager === "launchd") {
      if (existed) {
        runServiceCmd(execFileImpl, "launchctl", ["unload", "-w", desc.serviceFile]);
      }
      stopped = true;
    } else {
      runServiceCmd(execFileImpl, "systemctl", ["--user", "disable", "--now", desc.label]);
      stopped = true;
    }
  } catch (err) {
    warning = err instanceof Error ? err.message : String(err);
  }

  let removed = false;
  if (remove && existed) {
    try {
      fs.unlinkSync(desc.serviceFile);
      removed = true;
    } catch (err) {
      if (err?.code !== "ENOENT") throw err;
    }
  }

  return {
    slug: rec.slug,
    driveId: rec.driveId,
    manager: desc.manager,
    label: desc.label,
    serviceFile: desc.serviceFile,
    existed,
    stopped,
    removed,
    ...(warning ? { warning } : {}),
  };
}
