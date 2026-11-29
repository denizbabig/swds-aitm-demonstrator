import { randomBytes } from "node:crypto";
import {
  chmod,
  mkdir,
  readFile,
  rename,
  unlink,
  writeFile,
} from "node:fs/promises";
import { networkInterfaces } from "node:os";
import { resolve } from "node:path";

import {
  createCaddyfile,
  createDnsmasqConfig,
  createLabNetworkConfig,
} from "../src/infrastructure/network-config.js";

const projectRoot = resolve(import.meta.dirname, "..");
const networkDirectory = resolve(projectRoot, "var/network");
const ip = readIpArgument(process.argv.slice(2));
const config = createLabNetworkConfig(ip, networkInterfaces());
const caddyTemplate = await readFile(
  resolve(projectRoot, "infra/Caddyfile.template"),
  "utf8",
);

await mkdir(networkDirectory, { recursive: true, mode: 0o700 });
await chmod(networkDirectory, 0o700);
await Promise.all([
  writeAtomic(
    resolve(networkDirectory, "lab.json"),
    `${JSON.stringify(config, null, 2)}\n`,
  ),
  writeAtomic(
    resolve(networkDirectory, "dnsmasq.conf"),
    createDnsmasqConfig(config),
  ),
  writeAtomic(
    resolve(networkDirectory, "Caddyfile"),
    createCaddyfile(caddyTemplate, config, projectRoot),
  ),
]);

process.stdout.write(`Lab network configured for ${config.ip}.\n`);

function readIpArgument(args: string[]): string {
  if (args.length !== 2 || args[0] !== "--ip" || args[1] === undefined) {
    throw new Error("Usage: npm run lab:configure -- --ip <private IPv4>");
  }
  return args[1];
}

async function writeAtomic(path: string, content: string): Promise<void> {
  const temporaryPath = `${path}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    await writeFile(temporaryPath, content, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600,
    });
    await rename(temporaryPath, path);
    await chmod(path, 0o600);
  } catch (error) {
    await unlink(temporaryPath).catch(() => undefined);
    throw error;
  }
}
