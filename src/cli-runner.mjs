/**
 * Shared Drive CLI command runner used by both standalone `hivra-drive`
 * and `hivra drive` inside `@hivra/cli`.
 */

import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import {
  detectCanonicalAgents,
  inspectDriveAgentLinks,
  linkDriveAgents,
  unlinkDriveAgents,
} from "./agent-registry.mjs";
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
import { startDriveMcpStdio } from "./mcp.mjs";
import { writeStateFileAtomic } from "./path-safety.mjs";
import {
  assertNoSecretCliFlags,
  REMOTE_PROVIDER_CATALOG,
} from "./remotes/index.mjs";
import { createDriveSyncServer, DEFAULT_SERVE_HOST, DEFAULT_SERVE_PORT } from "./server.mjs";

export const DRIVE_HELP_TEXT = [
  "hivra drive - Shared native POSIX drive for humans and AI agents",
  "",
  "Usage:",
  "  hivra drive init [name] [--path <dir>] [--remote <uri|hivra-cloud|local>] [--link|--no-link] [--connect] [--e2ee|--no-e2ee] [--auth-fd <fd>|--credentials-stdin] [--json]",
  "  hivra drive connect [slug] [remoteUri] [--drive <slug>] [--list] [--provider <hivra-cloud|s3|own-box|cloud-drive|local>] [--endpoint <url>] [--region <region>] [--path-style] [--allow-insecure-http] [--e2ee|--no-e2ee] [--auth-fd <fd>|--credentials-stdin] [--json]",
  "  hivra drive mount <slug|id> [localPath] [--json]",
  "  hivra drive unmount <slug|id> [--json]",
  "  hivra drive remote set <hivra-cloud|s3://...|r2://...|gcs://...|b2://...|minio://...|tigris://...|spaces://...|https://...|sftp://...|file://...|webdavs://...|rclone://...|local> [--drive <slug>] [--endpoint <url>] [--region <region>] [--path-style] [--allow-insecure-http] [--e2ee|--no-e2ee] [--clear-auth] [--auth-fd <fd>|--credentials-stdin] [--json]",
  "  hivra drive remote show [--drive <slug>] [--json]",
  "  hivra drive remote clear-auth [--drive <slug>] [--json]",
  "  hivra drive link [target|all] [--drive <slug>] [--dry-run] [--unlink] [--no-skill] [--dedicated-mcp] [--json]",
  "  hivra drive status [slug] [--drive <slug>] [--wait <sec>] [--min-rev <rev>] [--require-synced] [--json]",
  "  hivra drive sync [slug] [--drive <slug>] [--json]",
  "  hivra drive list [subpath] [--drive <slug>] [--json]",
  "  hivra drive read <path> [--drive <slug>] [--start-line <n>] [--line-count <n>] [--json]",
  "  hivra drive write <path> <content> [--drive <slug>] [--base-rev <rev>] [--actor <agent>] [--json]",
  "  hivra drive move <fromPath> <toPath> [--drive <slug>] [--json]",
  "  hivra drive delete <path...> [--drive <slug>] [--confirm-bulk-delete] [--json]",
  "  hivra drive search <query> [--drive <slug>] [--regex] [--glob <pattern>] [--max <n>] [--json]",
  "  hivra drive history <path> [--drive <slug>] [--limit <n>] [--json]",
  "  hivra drive diff <path> <revA> [revB] [--drive <slug>] [--json]",
  "  hivra drive restore <path> [rev] [--drive <slug>] [--from-trash] [--json]",
  "  hivra drive conflicts [--drive <slug>] [--resolve <id> --keep <ours|theirs|path>] [--json]",
  "  hivra drive confirm-deletes <slug> --count <N> [--json]",
  "  hivra drive undo-deletes <slug> [--json]",
  "  hivra drive token create|ls|extend|revoke [--drive <slug>] [--folder <subpath>] [--access read|read_write] [--ttl <300..43200>] [--allow-instruction-writes] [--out <file>|--print] [--json]",
  "  hivra drive serve [--host 127.0.0.1] [--port 7420] [--data-dir <dir>] [--storage <s3://...|r2://...>] [--storage-endpoint <url>] [--storage-region <region>] [--storage-path-style] [--allow-insecure-http] [--auth-token-env <VAR> | --auth-token-fd <fd>]",
  "  hivra drive watch [slug] [--drive <slug>]",
  "  hivra drive mcp",
  "  hivra drive doctor [--drive <slug>] [--json]",
  "",
  "Remote Priority (Hivra Cloud First, Zero Lock-In):",
  "  1. Hivra Cloud (Recommended) : hivra login && hivra drive remote set hivra-cloud",
  "  2. S3-Compatible Bucket      : s3://, r2://, gcs://, b2://, minio://, tigris://, spaces://",
  "  3. Your Own Box / Server/NAS : https:// (hivra-drive serve), sftp://, file://",
  "  4. Cloud Drive (70+ apps)    : webdavs://, webdav://, rclone://<remote>:<path>",
  "  5. Local Only                : local ($0 forever, no remote)",
  "",
  "Exit codes:",
  "  0 success | 2 validation/usage | 3 auth/scope/protected-path | 4 conflict/held-deletes | 5 remote unreachable",
  "",
  "Self-host free with zero account, or skip setup on Hivra Cloud: https://hivra.cloud",
].join("\n");

const BOOL_FLAGS = new Set([
  "json",
  "help",
  "version",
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

function formatDriveHelpText(commandPrefix) {
  const cliLabel = commandPrefix === "hivra-drive" ? "hivra-drive" : "hivra drive";
  if (cliLabel === "hivra drive") return DRIVE_HELP_TEXT;
  return DRIVE_HELP_TEXT.replaceAll("hivra drive", cliLabel);
}

export function parseDriveArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === "-h") {
      flags.help = true;
      continue;
    }
    if (tok === "-v") {
      flags.version = true;
      continue;
    }
    if (tok.startsWith("--")) {
      const body = tok.slice(2);
      const eqIdx = body.indexOf("=");
      if (eqIdx !== -1) {
        flags[body.slice(0, eqIdx)] = body.slice(eqIdx + 1);
      } else if (BOOL_FLAGS.has(body)) {
        flags[body] = true;
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith("--")) {
        flags[body] = argv[i + 1];
        i += 1;
      } else {
        flags[body] = true;
      }
    } else {
      positionals.push(tok);
    }
  }
  return { positionals, flags };
}

function writeEnvelope(stdout, command, data, { json, humanLines = [], scrubFn = scrubDriveErrorText }) {
  if (json) {
    stdout.write(`${scrubFn(JSON.stringify({ ok: true, command, data }))}\n`);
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
    commandPrefix = "drive",
    standaloneBinPath = null,
    linkHandler = null,
    scrubFn = scrubDriveErrorText,
  } = {},
) {
  const { positionals, flags } = parseDriveArgs(argv);
  const sub = positionals[0] || "help";
  const json = Boolean(flags.json);
  const cliLabel = commandPrefix === "hivra-drive" ? "hivra-drive" : "hivra drive";
  const ctx = { configRoot, homeDir, env, cwd };

  if (flags.version || sub === "version" || sub === "--version") {
    const version = readDrivePackageVersion();
    writeEnvelope(stdout, `${commandPrefix}.version`, { name: cliLabel, version }, {
      json,
      scrubFn,
      humanLines: [`${cliLabel} v${version}`],
    });
    return DRIVE_EXIT_CODES.OK;
  }

  if (flags.help || sub === "help" || sub === "--help") {
    stdout.write(`${formatDriveHelpText(commandPrefix)}\n`);
    return DRIVE_EXIT_CODES.OK;
  }

  try {
    assertNoSecretCliFlags(flags);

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
        const name = positionals[1] || "my-workspace";
        const credentials =
          flags["auth-fd"] !== undefined
            ? readCredentialsFromFd(flags["auth-fd"])
            : flags["credentials-stdin"]
              ? await readCredentialsFromStdin(stdin)
              : null;
        const data = initDrive({
          name,
          mountPath: typeof flags.path === "string" ? flags.path : null,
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
        // Sloane P2-2: In interactive TTY mode (or when promptFn is supplied), `init --connect` without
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
        const defaultLinkCmd = commandPrefix === "hivra-drive" ? "hivra-drive link" : "hivra drive link";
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
              `Run \`${commandPrefix === "hivra-drive" ? "hivra-drive" : "hivra drive"} link <agent>\` anytime after installing an agent.`,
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
              "Usage: hivra drive remote set|show|clear-auth <hivra-cloud|s3://...|r2://...|sftp://...|file://...|webdavs://...|rclone://...|local> [--drive <slug>]",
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
        writeEnvelope(stdout, `${commandPrefix}.status`, data, {
          json,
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
        return data.state === "attention_needed" ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
      }

      case "sync": {
        const drive = typeof flags.drive === "string" ? flags.drive : positionals[1] || null;
        const data = await syncDrive({ drive, fetchImpl, execFileImpl, ...ctx });
        writeEnvelope(stdout, `${commandPrefix}.sync`, data, {
          json,
          scrubFn,
          humanLines: [
            `Synced "${data.slug}" (${data.state}) - reconciled ${data.reconciledCount}, pushed ${data.pushedCount}, pulled ${data.pulledCount}`,
          ],
        });
        return data.state === "attention_needed" ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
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
          actorAgent: typeof flags.actor === "string" ? flags.actor : "cli",
          ...ctx,
        });
        writeEnvelope(stdout, `${commandPrefix}.write`, data, {
          json,
          scrubFn,
          humanLines: [`Wrote ${data.path} (${data.rev.slice(0, 11)}, ${data.mergeStrategy})`],
        });
        return data.conflictId ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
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
        writeEnvelope(stdout, `${commandPrefix}.delete`, data, {
          json,
          scrubFn,
          humanLines: data.held
            ? [
                `Mass-delete breaker held ${data.heldCount} deletes (${data.heldBatchId}). Run \`hivra drive confirm-deletes\` or \`hivra drive undo-deletes\`.`,
              ]
            : [`Moved ${data.deleted.length} file(s) to 30-day soft trash.`],
        });
        return data.held ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
      }

      case "search": {
        const query = positionals[1];
        const drive = typeof flags.drive === "string" ? flags.drive : null;
        const mode = flags.regex ? "regex" : typeof flags.mode === "string" ? flags.mode : "keyword";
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
        writeEnvelope(stdout, `${commandPrefix}.conflicts`, data, {
          json,
          scrubFn,
          humanLines: resolveId
            ? [`Resolved conflict ${data.conflictId} on ${data.path} (kept ${data.keep}) -> ${data.newRev.slice(0, 11)}`]
            : data.conflicts.length === 0
              ? ["No conflicts logged."]
              : data.conflicts.map((c) => `${c.id}  [${c.status}]  ${c.path}  (${c.mergeStrategy})`),
        });
        return !resolveId && data.unresolvedCount > 0 ? DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION : DRIVE_EXIT_CODES.OK;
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
          fetchImpl,
          authTokenEnv: typeof flags["auth-token-env"] === "string" ? flags["auth-token-env"] : null,
          authTokenFd: flags["auth-token-fd"] !== undefined ? Number(flags["auth-token-fd"]) : null,
          env,
        });
        const info = await srv.listen();
        stdout.write(
          `Hivra Drive sync server listening on ${info.url} (auth: ${srv.authRequired ? "required" : "loopback-only"}, storage: ${srv.storageMode})\n`,
        );
        await new Promise((resolve) => {
          const stop = () => void srv.close().finally(resolve);
          process.once("SIGINT", stop);
          process.once("SIGTERM", stop);
        });
        return DRIVE_EXIT_CODES.OK;
      }

      case "watch": {
        const drive = typeof flags.drive === "string" ? flags.drive : positionals[1] || null;
        const watcher = startDriveWatcher({ drive, ...ctx });
        stdout.write(`Watching Hivra Drive "${watcher.slug}" at ${watcher.mountPath}\n`);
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
        writeEnvelope(stdout, `${commandPrefix}.doctor`, data, {
          json,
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
        return data.allHealthy ? DRIVE_EXIT_CODES.OK : DRIVE_EXIT_CODES.CONFLICT_OR_ATTENTION;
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
