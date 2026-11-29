import { execFile } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { readFile, stat } from "node:fs/promises";
import { request as httpsRequest } from "node:https";
import { connect } from "node:net";
import { networkInterfaces, type NetworkInterfaceInfo } from "node:os";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { promisify } from "node:util";

import { controlReadinessResponseSchema } from "../shared/control-contracts.js";
import { LAB_ACCOUNT_EMAIL } from "../swds/config.js";
import { LabRepository } from "../swds/persistence/repository.js";
import { createTotp } from "../swds/totp.js";
import { certificatePaths, verifyCertificateBundle } from "./certificates.js";
import {
  createCaddyfile,
  createDnsmasqConfig,
  createLabNetworkConfig,
  labNetworkConfigSchema,
  type LabNetworkConfig,
} from "./network-config.js";

const execFileAsync = promisify(execFile);
const LOOPBACK_PORTS = [4100, 4101, 4200, 4300, 4301] as const;

export type DoctorCheck = {
  name: string;
  inspect: () => Promise<string>;
};

export type DoctorResult = {
  name: string;
  ok: boolean;
  detail: string;
};

export async function runDoctorChecks(
  checks: readonly DoctorCheck[],
): Promise<DoctorResult[]> {
  const results: DoctorResult[] = [];
  for (const check of checks) {
    try {
      results.push({
        name: check.name,
        ok: true,
        detail: await check.inspect(),
      });
    } catch (error) {
      results.push({
        name: check.name,
        ok: false,
        detail: errorMessage(error),
      });
    }
  }
  return results;
}

export async function createLabDoctorChecks(
  projectRoot: string,
): Promise<DoctorCheck[]> {
  const networkDirectory = resolve(projectRoot, "var/network");
  const networkConfig = labNetworkConfigSchema.parse(
    JSON.parse(await readFile(resolve(networkDirectory, "lab.json"), "utf8")),
  );
  const paths = certificatePaths(projectRoot);

  return [
    {
      name: "Node.js",
      inspect: () => {
        assertSupportedNodeVersion(process.versions.node);
        return Promise.resolve(process.versions.node);
      },
    },
    {
      name: "Betriebswerkzeuge",
      inspect: async () => {
        const [caddy, mkcert, dnsmasq] = await Promise.all([
          commandVersion("caddy", ["version"]),
          commandVersion("mkcert", ["-version"]),
          commandVersion("dnsmasq", ["--version"]),
        ]);
        return `Caddy ${caddy}; mkcert ${mkcert}; dnsmasq ${dnsmasq}`;
      },
    },
    {
      name: "Netzkonfiguration",
      inspect: async () => {
        await verifyGeneratedNetworkFiles(projectRoot, networkConfig);
        await execFileAsync("caddy", [
          "validate",
          "--config",
          resolve(networkDirectory, "Caddyfile"),
          "--adapter",
          "caddyfile",
        ]);
        await execFileAsync("dnsmasq", [
          "--test",
          "-C",
          resolve(networkDirectory, "dnsmasq.conf"),
        ]);
        return networkConfig.ip;
      },
    },
    {
      name: "Zertifikatskette",
      inspect: async () => {
        await verifyCertificateBundle(paths);
        const leaf = new X509Certificate(
          await readFile(paths.leafCertificate, "utf8"),
        );
        return `gültig bis ${leaf.validTo}`;
      },
    },
    {
      name: "Datenbank und Faktoren",
      inspect: () => inspectDatabase(projectRoot),
    },
    {
      name: "Listener-Grenzen",
      inspect: () => inspectListenerBoundaries(networkConfig.ip),
    },
    {
      name: "Lokales DNS",
      inspect: () => inspectDns(networkConfig),
    },
    {
      name: "HTTPS-Health",
      inspect: () => inspectHealth(networkConfig.ip, paths.rootCertificate),
    },
    {
      name: "SWDS-Bereitschaft",
      inspect: inspectReadiness,
    },
    {
      name: "Privates Hotspot-Netz",
      inspect: () =>
        Promise.resolve(
          inspectActiveLabAddress(networkConfig.ip, networkInterfaces()),
        ),
    },
  ];
}

export function assertSupportedNodeVersion(version: string): void {
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(version);
  if (match === null) throw new Error("Node.js reported an invalid version.");
  const major = Number(match[1]);
  const minor = Number(match[2]);
  if (major !== 26 || minor < 10) {
    throw new Error("Node.js 26.10 or newer within major 26 is required.");
  }
}

async function verifyGeneratedNetworkFiles(
  projectRoot: string,
  config: LabNetworkConfig,
): Promise<void> {
  const [template, caddyfile, dnsmasq] = await Promise.all([
    readFile(resolve(projectRoot, "infra/Caddyfile.template"), "utf8"),
    readFile(resolve(projectRoot, "var/network/Caddyfile"), "utf8"),
    readFile(resolve(projectRoot, "var/network/dnsmasq.conf"), "utf8"),
  ]);
  if (caddyfile !== createCaddyfile(template, config, projectRoot)) {
    throw new Error("The generated Caddyfile does not match the lab config.");
  }
  if (dnsmasq !== createDnsmasqConfig(config)) {
    throw new Error(
      "The generated dnsmasq config does not match the lab config.",
    );
  }
}

async function inspectDatabase(projectRoot: string): Promise<string> {
  const setupPath = resolve(projectRoot, "var/setup/lab-setup.json");
  const setupStats = await stat(setupPath);
  if ((setupStats.mode & 0o077) !== 0) {
    throw new Error("The local setup file is accessible to another account.");
  }

  const database = new DatabaseSync(
    resolve(projectRoot, "var/swds-lab.sqlite"),
    {
      readOnly: true,
    },
  );
  try {
    const repository = new LabRepository(database);
    const account = repository.getAccount();
    if (account === null) throw new Error("The seeded lab account is missing.");
    if (account.email !== LAB_ACCOUNT_EMAIL) {
      throw new Error("The seeded lab account has the wrong identity.");
    }
    if (repository.getCredential() === null) {
      throw new Error("No passkey is registered for the lab account.");
    }
    const totp = createTotp(account.totpSecret, account.email);
    const timestamp = Date.now();
    const token = totp.generate({ timestamp });
    if (totp.validate({ token, timestamp, window: 0 }) !== 0) {
      throw new Error("The local TOTP calculation failed.");
    }
    return "Seed, TOTP und Passkey vorhanden";
  } finally {
    database.close();
  }
}

async function inspectListenerBoundaries(labIp: string): Promise<string> {
  for (const port of LOOPBACK_PORTS) {
    if (!(await canConnect("127.0.0.1", port))) {
      throw new Error(`Required loopback listener ${String(port)} is closed.`);
    }
    if (await canConnect(labIp, port)) {
      throw new Error(`Backend port ${String(port)} is exposed on the lab IP.`);
    }
  }
  if (!(await canConnect(labIp, 443))) {
    throw new Error("Caddy is not reachable on the lab IP at port 443.");
  }
  if (!(await canConnect(labIp, 53))) {
    throw new Error("dnsmasq is not reachable on the lab IP at TCP port 53.");
  }
  return "Backends nur auf Loopback; 53 und 443 am Labornetz";
}

async function inspectDns(config: LabNetworkConfig): Promise<string> {
  const resolver = new Resolver();
  resolver.setServers([config.ip]);
  for (const hostname of config.hostnames) {
    const addresses = await resolver.resolve4(hostname);
    if (addresses.length !== 1 || addresses[0] !== config.ip) {
      throw new Error(
        `${hostname} does not resolve exclusively to the lab IP.`,
      );
    }
  }
  for (const forbidden of ["unexpected.swds.test", "example.com"]) {
    try {
      await resolver.resolve4(forbidden);
      throw new Error(`dnsmasq unexpectedly resolved ${forbidden}.`);
    } catch (error) {
      if (isMissingDnsRecord(error)) continue;
      throw error;
    }
  }
  return "genau swds.test und swds-login.test";
}

export function isMissingDnsRecord(error: unknown): boolean {
  if (!(error instanceof Error) || !("code" in error)) return false;
  return (
    error.code === "ENODATA" ||
    error.code === "ENOTFOUND" ||
    error.code === "EREFUSED"
  );
}

async function inspectHealth(
  labIp: string,
  rootCertificatePath: string,
): Promise<string> {
  const ca = await readFile(rootCertificatePath, "utf8");
  const swds = await requestJson(labIp, "swds.test", "/health", ca);
  const relay = await requestJson(labIp, "swds-login.test", "/health", ca);
  if (
    JSON.stringify(swds) !== JSON.stringify({ status: "ok", service: "swds" })
  ) {
    throw new Error("The SWDS health response is invalid.");
  }
  if (
    JSON.stringify(relay) !== JSON.stringify({ status: "ok", service: "relay" })
  ) {
    throw new Error("The relay health response is invalid.");
  }
  return "beide Origins antworten über TLS";
}

async function inspectReadiness(): Promise<string> {
  const response = await fetch("http://127.0.0.1:4101/internal/lab/readiness");
  if (!response.ok) {
    throw new Error(
      `The SWDS readiness endpoint returned ${String(response.status)}.`,
    );
  }
  const readiness = controlReadinessResponseSchema.parse(await response.json());
  if (!readiness.ready || !readiness.passkeyRegistered) {
    throw new Error("SWDS is not ready with a registered passkey.");
  }
  return `${readiness.mode}, Generation ${String(readiness.authGeneration)}`;
}

export function inspectActiveLabAddress(
  labIp: string,
  interfaces: NodeJS.Dict<NetworkInterfaceInfo[]>,
): string {
  createLabNetworkConfig(labIp, interfaces);
  return `${labIp} ist privat und dem Mac aktuell zugewiesen`;
}

async function commandVersion(
  command: string,
  args: string[],
): Promise<string> {
  const result = await execFileAsync(command, args);
  const line = result.stdout.trim().split("\n")[0];
  if (!line) throw new Error(`${command} did not report a version.`);
  return line;
}

function canConnect(
  host: string,
  port: number,
  timeoutMs = 800,
): Promise<boolean> {
  return new Promise((resolvePromise) => {
    const socket = connect({ host, port });
    const finish = (result: boolean): void => {
      socket.destroy();
      resolvePromise(result);
    };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

function requestJson(
  ip: string,
  servername: string,
  path: string,
  ca: string,
): Promise<unknown> {
  return new Promise((resolvePromise, reject) => {
    const request = httpsRequest(
      {
        host: ip,
        port: 443,
        servername,
        path,
        method: "GET",
        headers: { Host: servername },
        ca,
        timeout: 1_500,
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.on("end", () => {
          if (response.statusCode !== 200) {
            reject(
              new Error(
                `${servername} health returned ${String(response.statusCode)}.`,
              ),
            );
            return;
          }
          try {
            resolvePromise(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch {
            reject(new Error(`${servername} health returned invalid JSON.`));
          }
        });
      },
    );
    request.once("timeout", () => request.destroy(new Error("HTTPS timeout.")));
    request.once("error", reject);
    request.end();
  });
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unknown error";
}
