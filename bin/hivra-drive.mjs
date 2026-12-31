#!/usr/bin/env node
import { fileURLToPath } from "node:url";

import { runStandaloneDriveCli } from "../src/cli-runner.mjs";

process.stdout.on("error", (err) => {
  if (err?.code === "EPIPE") {
    if (process.exitCode == null) process.exitCode = 0;
    return;
  }
  throw err;
});
process.stderr.on("error", (err) => {
  if (err?.code === "EPIPE") return;
  throw err;
});

runStandaloneDriveCli(process.argv.slice(2), {
  commandPrefix: "hivra-drive",
  standaloneBinPath: fileURLToPath(import.meta.url),
}).then((code) => {
  if (typeof code === "number" && code !== 0) {
    process.exitCode = code;
  }
});
