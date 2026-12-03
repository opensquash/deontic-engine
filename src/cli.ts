#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { runCli } from "./adapters/cli.js";

export { runCli } from "./adapters/cli.js";

function isExecutedDirectly(): boolean {
  if ((import.meta as { main?: boolean }).main === true) {
    return true;
  }
  const invoked = process.argv[1];
  if (!invoked) return false;
  try {
    return realpathSync(invoked) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  void runCli(process.argv.slice(2)).then((code) => {
    process.exit(code);
  });
}
