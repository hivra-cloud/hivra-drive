#!/usr/bin/env node
import { fileURLToPath } from "node:url";

import { runStandaloneDriveCli } from "../src/cli-runner.mjs";

runStandaloneDriveCli(process.argv.slice(2), {
  commandPrefix: "hivra-drive",
  standaloneBinPath: fileURLToPath(import.meta.url),
}).then((code) => {
  if (typeof code === "number" && code !== 0) {
    process.exitCode = code;
  }
});
