import { spawn } from "node:child_process";
import { resolve } from "node:path";

import { certificatePaths } from "../src/infrastructure/certificates.js";

const projectRoot = resolve(import.meta.dirname, "..");
const paths = certificatePaths(projectRoot);

await new Promise<void>((resolvePromise, reject) => {
  const child = spawn("mkcert", ["-install"], {
    env: { ...process.env, CAROOT: paths.caDirectory },
    stdio: "inherit",
  });
  child.once("error", reject);
  child.once("exit", (code, signal) => {
    if (code === 0) resolvePromise();
    else
      reject(
        new Error(
          `mkcert trust installation failed (${signal === null ? `exit ${String(code)}` : signal}).`,
        ),
      );
  });
});
