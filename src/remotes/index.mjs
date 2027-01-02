/**
 * Pluggable RemoteStorageDriver Factory & Public Exports.
 */

import os from "node:os";

import { DriveError, DRIVE_EXIT_CODES } from "../errors.mjs";
import { createFileRemoteDriver } from "./file-driver.mjs";
import { createHivraCloudRemoteDriver, createHttpRemoteDriver } from "./http-driver.mjs";
import { createRcloneRemoteDriver } from "./rclone-driver.mjs";
import { parseRemoteUri } from "./remote-driver.mjs";
import { createS3RemoteDriver } from "./s3-driver.mjs";
import { createSftpRemoteDriver } from "./sftp-driver.mjs";
import { createWebDavRemoteDriver } from "./webdav-driver.mjs";

export * from "./file-driver.mjs";
export * from "./http-driver.mjs";
export * from "./object-cas-core.mjs";
export * from "./rclone-driver.mjs";
export * from "./remote-driver.mjs";
export * from "./s3-driver.mjs";
export * from "./sftp-driver.mjs";
export * from "./webdav-driver.mjs";

export function createRemoteDriver({
  remoteUri,
  slug,
  driveId = null,
  mountPath = null,
  authToken = null,
  remoteAuth = {},
  allowInsecureHttp = false,
  timeoutMs = null,
  fetchImpl = globalThis.fetch,
  lookupImpl = undefined,
  execFileImpl = undefined,
  homeDir = os.homedir(),
  env = process.env,
} = {}) {
  const effectiveInsecure = Boolean(allowInsecureHttp || remoteAuth?.allowInsecureHttp);
  const parsed = parseRemoteUri(remoteUri, { allowInsecureHttp: effectiveInsecure });

  switch (parsed.kind) {
    case "local":
      return null;
    case "hivra-cloud":
      return createHivraCloudRemoteDriver({
        slug,
        authToken,
        remoteAuth,
        timeoutMs,
        homeDir,
        env,
        fetchImpl,
        lookupImpl,
      });
    case "http":
      return createHttpRemoteDriver({
        url: parsed.url,
        slug,
        authToken:
          authToken ||
          env?.HIVRA_DRIVE_AUTH_TOKEN ||
          env?.HIVRA_DRIVE_SYNC_TOKEN ||
          remoteAuth?.authToken ||
          null,
        allowInsecureHttp: effectiveInsecure,
        timeoutMs,
        fetchImpl,
        lookupImpl,
        env,
      });
    case "s3":
      return createS3RemoteDriver({
        parsedRemote: parsed,
        slug,
        remoteAuth,
        timeoutMs,
        fetchImpl,
        lookupImpl,
        env,
      });
    case "file":
      return createFileRemoteDriver({
        parsedRemote: parsed,
        slug,
        mountPath,
      });
    case "sftp":
      return createSftpRemoteDriver({
        parsedRemote: parsed,
        slug,
        remoteAuth,
        ...(execFileImpl ? { execFileImpl } : {}),
        env,
      });
    case "webdav":
      return createWebDavRemoteDriver({
        parsedRemote: parsed,
        slug,
        remoteAuth,
        timeoutMs,
        fetchImpl,
        lookupImpl,
        env,
      });
    case "rclone":
      return createRcloneRemoteDriver({
        parsedRemote: parsed,
        slug,
        writerId: driveId,
        remoteAuth,
        ...(execFileImpl ? { execFileImpl } : {}),
        env,
      });
    default:
      throw new DriveError({
        code: "invalid_remote",
        status: 400,
        exitCode: DRIVE_EXIT_CODES.VALIDATION,
        message: `Unsupported remote kind "${parsed.kind}".`,
      });
  }
}
