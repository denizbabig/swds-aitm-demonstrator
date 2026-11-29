import { randomBytes } from "node:crypto";
import {
  chmod,
  mkdir,
  readFile,
  rename,
  unlink,
  writeFile,
} from "node:fs/promises";
import { resolve } from "node:path";

import { createPhishingQrSvg } from "../src/infrastructure/static-assets.js";

const projectRoot = resolve(import.meta.dirname, "..");
const targetDirectory = resolve(projectRoot, "src/browser/static");
const target = resolve(targetDirectory, "swds-login-qr.svg");
const expected = await createPhishingQrSvg();
const writeRequested = process.argv.slice(2).includes("--write");

if (!writeRequested) {
  const actual = await readFile(target, "utf8");
  if (actual !== expected) {
    throw new Error(
      "The versioned phishing QR code is stale. Run npm run lab:qr:write.",
    );
  }
  process.stdout.write("Versioned phishing QR code is current.\n");
  process.exit(0);
}

await mkdir(targetDirectory, { recursive: true });
const temporary = `${target}.${randomBytes(8).toString("hex")}.tmp`;
try {
  await writeFile(temporary, expected, { encoding: "utf8", flag: "wx" });
  await rename(temporary, target);
  await chmod(target, 0o644);
  process.stdout.write("Versioned phishing QR code updated.\n");
} catch (error) {
  await unlink(temporary).catch(() => undefined);
  throw error;
}
