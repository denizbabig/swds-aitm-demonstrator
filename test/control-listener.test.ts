import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
} from "../src/swds/config.js";
import { startAuthServer } from "../src/swds/auth-server.js";
import { openDatabase } from "../src/swds/persistence/database.js";
import { LabRepository } from "../src/swds/persistence/repository.js";

void describe("SWDS loopback control listener", () => {
  void it("keeps strict reset and readiness operations off both public listeners", async () => {
    const directory = await mkdtemp(join(tmpdir(), "swds-control-test-"));
    const databasePath = join(directory, "lab.sqlite");
    const database = openDatabase(databasePath);
    new LabRepository(database).insertAccount({
      email: LAB_ACCOUNT_EMAIL,
      displayName: LAB_ACCOUNT_DISPLAY_NAME,
      passwordHash: "unused-test-hash",
      totpSecret: "JBSWY3DPEHPK3PXP",
      createdAt: "2026-10-26T12:00:00.000Z",
    });
    database.close();

    const servers = await startAuthServer({
      databasePath,
      port: 0,
      setupPort: 0,
      controlPort: 0,
    });
    try {
      assert.equal(servers.address.address, "127.0.0.1");
      assert.equal(servers.setupAddress.address, "127.0.0.1");
      assert.equal(servers.controlAddress.address, "127.0.0.1");

      const authBase = baseUrl(servers.address.port);
      const setupBase = baseUrl(servers.setupAddress.port);
      const controlBase = baseUrl(servers.controlAddress.port);
      assert.equal(
        (await fetch(new URL("/internal/lab/readiness", authBase))).status,
        404,
      );
      assert.equal(
        (await fetch(new URL("/internal/lab/readiness", setupBase))).status,
        404,
      );

      const initial = await fetch(
        new URL("/internal/lab/readiness", controlBase),
      );
      assert.equal(initial.status, 200);
      assert.deepEqual(await initial.json(), {
        ready: true,
        mode: "totp",
        authGeneration: 1,
        passkeyRegistered: false,
      });

      const operationId = randomUUID();
      const first = await reset(controlBase, {
        operationId,
        mode: "webauthn",
      });
      const repeated = await reset(controlBase, {
        operationId,
        mode: "webauthn",
      });
      assert.equal(first.status, 200);
      assert.equal(repeated.status, 200);
      assert.deepEqual(await repeated.json(), await first.json());

      const readiness = await fetch(
        new URL("/internal/lab/readiness", controlBase),
      );
      assert.deepEqual(await readiness.json(), {
        ready: false,
        mode: "webauthn",
        authGeneration: 2,
        passkeyRegistered: false,
      });

      const changedRetry = await reset(controlBase, {
        operationId,
        mode: "totp",
      });
      assert.equal(changedRetry.status, 400);
      assert.deepEqual(await changedRetry.json(), { error: "invalid_request" });

      const extraField = await fetch(
        new URL("/internal/lab/reset", controlBase),
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            operationId: randomUUID(),
            mode: "totp",
            host: "example.com",
          }),
        },
      );
      assert.equal(extraField.status, 400);

      const browserRequest = await fetch(
        new URL("/internal/lab/readiness", controlBase),
        { headers: { Origin: "https://swds-login.test" } },
      );
      assert.equal(browserRequest.status, 400);
    } finally {
      await servers.close();
      await rm(directory, { recursive: true, force: true });
    }
  });
});

function baseUrl(port: number): URL {
  return new URL(`http://127.0.0.1:${port}/`);
}

function reset(
  base: URL,
  body: { operationId: string; mode: "totp" | "webauthn" },
): Promise<Response> {
  return fetch(new URL("/internal/lab/reset", base), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
