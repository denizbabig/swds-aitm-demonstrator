import {
  createPrivateKey,
  createPublicKey,
  X509Certificate,
} from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";

import { LAB_HOSTNAMES } from "./network-config.js";

export type CertificatePaths = ReturnType<typeof certificatePaths>;

export function certificatePaths(projectRoot: string) {
  const directory = resolve(projectRoot, "var/certs");
  return {
    directory,
    caDirectory: resolve(directory, "ca"),
    rootCertificate: resolve(directory, "ca/rootCA.pem"),
    rootKey: resolve(directory, "ca/rootCA-key.pem"),
    leafCertificate: resolve(directory, "swds-lab.pem"),
    leafKey: resolve(directory, "swds-lab-key.pem"),
  } as const;
}

export async function verifyCertificateBundle(
  paths: CertificatePaths,
  now = new Date(),
): Promise<void> {
  const [rootPem, leafPem, leafKeyPem, rootKeyStats, leafKeyStats] =
    await Promise.all([
      readFile(paths.rootCertificate, "utf8"),
      readFile(paths.leafCertificate, "utf8"),
      readFile(paths.leafKey, "utf8"),
      stat(paths.rootKey),
      stat(paths.leafKey),
    ]);
  assertPrivateFile(rootKeyStats.mode, "Root CA key");
  assertPrivateFile(leafKeyStats.mode, "Leaf key");

  const root = new X509Certificate(rootPem);
  const leaf = new X509Certificate(leafPem);
  if (!leaf.checkIssued(root) || !leaf.verify(root.publicKey)) {
    throw new Error("The leaf certificate is not signed by the lab root CA.");
  }
  for (const hostname of LAB_HOSTNAMES) {
    if (leaf.checkHost(hostname) !== hostname) {
      throw new Error(`The leaf certificate does not cover ${hostname}.`);
    }
  }

  const timestamp = now.getTime();
  if (
    timestamp < Date.parse(leaf.validFrom) ||
    timestamp > Date.parse(leaf.validTo)
  ) {
    throw new Error("The lab leaf certificate is not currently valid.");
  }
  if (
    timestamp < Date.parse(root.validFrom) ||
    timestamp > Date.parse(root.validTo)
  ) {
    throw new Error("The lab root certificate is not currently valid.");
  }

  const privateKey = createPrivateKey(leafKeyPem);
  const derivedPublicKey = createPublicKey(privateKey).export({
    type: "spki",
    format: "der",
  });
  const certificatePublicKey = leaf.publicKey.export({
    type: "spki",
    format: "der",
  });
  if (!derivedPublicKey.equals(certificatePublicKey)) {
    throw new Error("The leaf private key does not match the certificate.");
  }
}

function assertPrivateFile(mode: number, label: string): void {
  if ((mode & 0o077) !== 0) {
    throw new Error(`${label} is readable or writable by another account.`);
  }
}
