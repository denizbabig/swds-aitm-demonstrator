import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { promisify } from "node:util";

import {
  certificatePaths,
  verifyCertificateBundle,
} from "../../src/infrastructure/certificates.js";

const execFileAsync = promisify(execFile);

void describe("lab certificate verification", () => {
  void it("accepts only a matching, private leaf key and both fixed SANs", async () => {
    const root = await mkdtemp(join(tmpdir(), "swds-cert-test-"));
    const paths = certificatePaths(root);
    try {
      await createTestBundle(paths);
      await verifyCertificateBundle(paths);

      await chmod(paths.leafKey, 0o644);
      await assert.rejects(
        verifyCertificateBundle(paths),
        /Leaf key is readable or writable by another account/,
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

async function createTestBundle(
  paths: ReturnType<typeof certificatePaths>,
): Promise<void> {
  const { mkdir } = await import("node:fs/promises");
  await mkdir(paths.caDirectory, { recursive: true });
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    paths.rootKey,
    "-out",
    paths.rootCertificate,
    "-subj",
    "/CN=SWDS Test Root",
    "-days",
    "2",
    "-addext",
    "basicConstraints=critical,CA:TRUE",
    "-addext",
    "keyUsage=critical,keyCertSign,cRLSign",
  ]);
  const requestPath = join(paths.directory, "leaf.csr");
  const extensionsPath = join(paths.directory, "leaf.ext");
  await execFileAsync("openssl", [
    "req",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    paths.leafKey,
    "-out",
    requestPath,
    "-subj",
    "/CN=swds.test",
  ]);
  await writeFile(
    extensionsPath,
    "subjectAltName=DNS:swds.test,DNS:swds-login.test\nextendedKeyUsage=serverAuth\n",
  );
  await execFileAsync("openssl", [
    "x509",
    "-req",
    "-in",
    requestPath,
    "-CA",
    paths.rootCertificate,
    "-CAkey",
    paths.rootKey,
    "-CAcreateserial",
    "-out",
    paths.leafCertificate,
    "-days",
    "2",
    "-extfile",
    extensionsPath,
  ]);
  await chmod(paths.rootKey, 0o600);
  await chmod(paths.leafKey, 0o600);
}
