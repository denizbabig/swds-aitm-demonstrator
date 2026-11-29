import assert from "node:assert/strict";
import { createServer } from "node:http";
import { describe, it } from "node:test";
import request from "supertest";

import { startRelayServers } from "../../src/relay/relay-server.js";
import { SwdsControlClient } from "../../src/relay/swds-control-client.js";
import { SwdsClient } from "../../src/relay/swds-client.js";
import { createRunId } from "../../src/shared/ids.js";
import {
  DASHBOARD_ORIGIN,
  LAB_ACCOUNT_EMAIL,
  PHISHING_ORIGIN,
} from "../../src/swds/config.js";
import { TEST_PASSWORD } from "../swds/auth-fixture.js";
import {
  closeServer,
  createRelayFixture,
  requireAddress,
} from "./relay-fixture.js";

void describe("relay target boundary", () => {
  void it("rejects target fields before any foreign server is touched", async () => {
    let foreignRequests = 0;
    const foreignServer = createServer((_request, response) => {
      foreignRequests += 1;
      response.statusCode = 204;
      response.end();
    });
    await new Promise<void>((resolve) =>
      foreignServer.listen(0, "127.0.0.1", resolve),
    );
    const foreignUrl = `http://127.0.0.1:${requireAddress(foreignServer).port}`;
    const fixture = await createRelayFixture();
    try {
      const base = {
        runId: fixture.relayService.runContext.runId,
        username: LAB_ACCOUNT_EMAIL,
        password: TEST_PASSWORD,
      };
      for (const extra of [
        { target: foreignUrl },
        { host: `127.0.0.1:${requireAddress(foreignServer).port}` },
        { path: "/capture" },
        { redirect: foreignUrl },
      ]) {
        const response = await request(fixture.publicApp)
          .post("/lab/relay/start")
          .set("Origin", PHISHING_ORIGIN)
          .send({ ...base, ...extra });
        assert.equal(response.status, 400);
        assert.deepEqual(response.body, { error: "invalid_request" });
      }
      assert.equal(foreignRequests, 0);
      assert.equal(fixture.eventJournal.snapshot().length, 0);
    } finally {
      await fixture.close();
      await closeServer(foreignServer);
    }
  });

  void it("accepts only the phishing origin and bounded body size", async () => {
    const fixture = await createRelayFixture();
    try {
      const body = {
        runId: fixture.relayService.runContext.runId,
        username: LAB_ACCOUNT_EMAIL,
        password: TEST_PASSWORD,
      };
      const foreign = await request(fixture.publicApp)
        .post("/lab/relay/start")
        .set("Origin", "https://example.test")
        .send(body);
      assert.equal(foreign.status, 400);

      const oversized = await request(fixture.publicApp)
        .post("/lab/relay/start")
        .set("Origin", PHISHING_ORIGIN)
        .set("Content-Type", "application/json")
        .send(JSON.stringify({ ...body, password: "x".repeat(17_000) }));
      assert.equal(oversized.status, 413);
      assert.equal(fixture.eventJournal.snapshot().length, 0);

      const staleRun = await request(fixture.publicApp)
        .post("/lab/relay/start")
        .set("Origin", PHISHING_ORIGIN)
        .send({ ...body, runId: createRunId() });
      assert.equal(staleRun.status, 410);
      assert.deepEqual(staleRun.body, { error: "stale_run" });
      assert.equal(fixture.eventJournal.snapshot().length, 0);
    } finally {
      await fixture.close();
    }
  });

  void it("separates public and dashboard routes and binds both servers to loopback", async () => {
    const fixture = await createRelayFixture();
    try {
      assert.equal(
        (await request(fixture.publicApp).get("/lab/events")).status,
        404,
      );

      const dashboard = await request(fixture.dashboardApp).get("/");
      assert.equal(dashboard.status, 200);
      assert.match(
        dashboard.text,
        /href="\/assets\/styles\/relay-dashboard\.css"/,
      );
      assert.match(dashboard.text, /src="\/assets\/relay-dashboard\.js"/);
      assert.equal(
        (
          await request(fixture.publicApp)
            .post("/lab/session/read-plan")
            .send({})
        ).status,
        404,
      );
      assert.equal(
        (
          await request(fixture.publicApp)
            .post("/lab/session/download-plan")
            .send({})
        ).status,
        404,
      );
      assert.equal(
        (
          await request(fixture.publicApp)
            .post("/lab/session/change-plan")
            .send({})
        ).status,
        404,
      );
      assert.equal(
        (await request(fixture.dashboardApp).post("/lab/relay/start").send({}))
          .status,
        404,
      );

      for (const path of [
        "/lab/session/download-plan",
        "/lab/session/change-plan",
      ]) {
        const foreignOrigin = await request(fixture.dashboardApp)
          .post(path)
          .set("Origin", "https://example.test")
          .send({
            runId: fixture.relayService.runContext.runId,
            attemptId: "attempt_AAAAAAAAAAAAAAAAAAAAAAAA",
          });
        assert.equal(foreignOrigin.status, 400);
        const freeTarget = await request(fixture.dashboardApp)
          .post(path)
          .set("Origin", DASHBOARD_ORIGIN)
          .send({
            runId: fixture.relayService.runContext.runId,
            attemptId: "attempt_AAAAAAAAAAAAAAAAAAAAAAAA",
            target: "https://example.test",
          });
        assert.equal(freeTarget.status, 400);
      }
    } finally {
      await fixture.close();
    }

    const servers = await startRelayServers({
      publicPort: 0,
      dashboardPort: 0,
      swdsPort: 9,
    });
    try {
      assert.equal(servers.publicAddress.address, "127.0.0.1");
      assert.equal(servers.dashboardAddress.address, "127.0.0.1");
    } finally {
      await servers.close();
    }
  });

  void it("refuses a non-loopback SWDS client base", () => {
    assert.throws(
      () =>
        new SwdsClient({
          kind: "test-loopback-http",
          baseUrl: new URL("https://example.com/"),
        }),
      /test client base URL must be a loopback HTTP root/,
    );
    assert.throws(
      () => new SwdsControlClient(new URL("https://example.com/")),
      /loopback HTTP root/,
    );
  });
});
