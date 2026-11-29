import { cp, mkdir } from "node:fs/promises";
import { resolve } from "node:path";

const projectRoot = resolve(import.meta.dirname, "..");
const outputDirectory = resolve(projectRoot, "dist/browser");
await mkdir(outputDirectory, { recursive: true });
await cp(
  resolve(projectRoot, "src/browser/static/swds-login-qr.svg"),
  resolve(outputDirectory, "swds-login-qr.svg"),
);
