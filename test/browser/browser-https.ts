import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import type { Server } from "node:https";
import { join } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export async function createLaboratoryCertificate(
  directory: string,
): Promise<{ key: Buffer; cert: Buffer }> {
  const configPath = join(directory, "openssl.cnf");
  const keyPath = join(directory, "key.pem");
  const certPath = join(directory, "cert.pem");
  await writeFile(
    configPath,
    `[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = extensions\n[dn]\nCN = swds.test\n[extensions]\nsubjectAltName = DNS:swds.test,DNS:swds-login.test\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\n`,
    { mode: 0o600 },
  );
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-sha256",
    "-nodes",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-config",
    configPath,
  ]);
  return {
    key: await readFile(keyPath),
    cert: await readFile(certPath),
  };
}

export function listenHttps(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => reject(error);
    server.once("error", onError);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", onError);
      resolve();
    });
  });
}

export function closeHttps(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}
