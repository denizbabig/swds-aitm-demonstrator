import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmod, mkdir, rename, stat, unlink } from "node:fs/promises";
import { resolve } from "node:path";

import {
  certificatePaths,
  verifyCertificateBundle,
} from "../src/infrastructure/certificates.js";
import { LAB_HOSTNAMES } from "../src/infrastructure/network-config.js";

const projectRoot = resolve(import.meta.dirname, "..");
const paths = certificatePaths(projectRoot);
const existing = await Promise.all([
  exists(paths.rootCertificate),
  exists(paths.rootKey),
  exists(paths.leafCertificate),
  exists(paths.leafKey),
]);

if (existing.every(Boolean)) {
  await verifyCertificateBundle(paths);
  process.stdout.write("Existing lab certificate bundle is valid.\n");
  process.exit(0);
}

const rootPairExists = existing[0] && existing[1];
const rootPairMissing = !existing[0] && !existing[1];
const leafPairMissing = !existing[2] && !existing[3];
if ((!rootPairExists && !rootPairMissing) || !leafPairMissing) {
  throw new Error(
    "The certificate directory contains an incomplete bundle; inspect it before retrying.",
  );
}

await mkdir(paths.caDirectory, { recursive: true, mode: 0o700 });
await chmod(paths.directory, 0o700);
await chmod(paths.caDirectory, 0o700);

const suffix = randomBytes(8).toString("hex");
const temporaryCertificate = resolve(paths.directory, `.leaf-${suffix}.pem`);
const temporaryKey = resolve(paths.directory, `.leaf-key-${suffix}.pem`);
try {
  await runMkcert(
    [
      "-cert-file",
      temporaryCertificate,
      "-key-file",
      temporaryKey,
      ...LAB_HOSTNAMES,
    ],
    paths.caDirectory,
  );
  await chmod(paths.rootKey, 0o600);
  await chmod(temporaryKey, 0o600);
  await chmod(temporaryCertificate, 0o644);
  await rename(temporaryCertificate, paths.leafCertificate);
  await rename(temporaryKey, paths.leafKey);
  await verifyCertificateBundle(paths);
  process.stdout.write("Lab certificate bundle created and verified.\n");
} catch (error) {
  await Promise.all([
    unlink(temporaryCertificate).catch(() => undefined),
    unlink(temporaryKey).catch(() => undefined),
  ]);
  throw error;
}

async function runMkcert(args: string[], caRoot: string): Promise<void> {
  await new Promise<void>((resolvePromise, reject) => {
    const child = spawn("mkcert", args, {
      env: { ...process.env, CAROOT: caRoot },
      stdio: "inherit",
    });
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      if (code === 0) resolvePromise();
      else
        reject(
          new Error(
            `mkcert failed (${signal === null ? `exit ${String(code)}` : signal}).`,
          ),
        );
    });
  });
}

async function exists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") {
      return false;
    }
    throw error;
  }
}
