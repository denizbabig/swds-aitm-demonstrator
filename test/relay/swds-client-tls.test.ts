import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";

import { SwdsClient } from "../../src/relay/swds-client.js";
import { LAB_ACCOUNT_EMAIL } from "../../src/swds/config.js";
import {
  currentTotp,
  createAuthFixture,
  TEST_PASSWORD,
} from "../swds/auth-fixture.js";
import {
  closeHttps,
  createLaboratoryCertificate,
  listenHttps,
} from "../browser/browser-https.js";

void it(
  "uses a separately validated TLS connection to the fixed SWDS origin",
  { timeout: 30_000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), "swds-client-tls-"));
    const wrongDirectory = await mkdtemp(
      join(tmpdir(), "swds-client-wrong-ca-"),
    );
    const fixture = createAuthFixture();
    const certificate = await createLaboratoryCertificate(directory);
    const wrongCertificate = await createLaboratoryCertificate(wrongDirectory);
    let seenHost: string | undefined;
    const server = createServer(certificate, (request, response) => {
      seenHost = request.headers.host;
      fixture.app(request, response);
    });
    await listenHttps(server);
    const address = server.address();
    assert.ok(address !== null && typeof address !== "string");

    try {
      const client = new SwdsClient({
        kind: "lab-https",
        ca: certificate.cert,
        connectPort: address.port,
      });
      const password = await client.startPassword(
        LAB_ACCOUNT_EMAIL,
        TEST_PASSWORD,
      );
      assert.equal(password.factor, "totp");
      const { sessionCookie } = await client.completeTotp(
        password.flowId,
        currentTotp(fixture),
      );
      const plan = await client.readDemoPlan(sessionCookie);
      assert.equal(plan.id, "SWDS-DEMO-4711");
      const download = await client.downloadDemoPlan(sessionCookie);
      assert.equal(download.fileName, "SWDS-DEMO-4711.svg");
      assert.match(new TextDecoder().decode(download.body), /S-14 620 mm/);
      const changed = await client.applyDemoPlanChange(sessionCookie);
      assert.equal(changed.changed, true);
      assert.equal(seenHost, "swds.test");

      const untrusted = new SwdsClient({
        kind: "lab-https",
        ca: wrongCertificate.cert,
        connectPort: address.port,
      });
      await assert.rejects(
        untrusted.startPassword(LAB_ACCOUNT_EMAIL, TEST_PASSWORD),
        /certificate|self-signed|unable to verify/i,
      );
    } finally {
      await closeHttps(server);
      fixture.close();
      await Promise.all([
        rm(directory, { recursive: true, force: true }),
        rm(wrongDirectory, { recursive: true, force: true }),
      ]);
    }
  },
);
