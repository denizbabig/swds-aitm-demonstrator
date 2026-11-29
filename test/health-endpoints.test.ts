import assert from "node:assert/strict";
import { describe, it } from "node:test";
import request from "supertest";

import { createRelayFixture } from "./relay/relay-fixture.js";
import { createAuthFixture } from "./swds/auth-fixture.js";

void describe("public health endpoints", () => {
  void it("reports only the service identity and exposes no control route", async () => {
    const swds = createAuthFixture();
    const relay = await createRelayFixture();
    try {
      const swdsHealth = await request(swds.app).get("/health");
      assert.equal(swdsHealth.status, 200);
      assert.deepEqual(swdsHealth.body, { status: "ok", service: "swds" });

      const relayHealth = await request(relay.publicApp).get("/health");
      assert.equal(relayHealth.status, 200);
      assert.deepEqual(relayHealth.body, { status: "ok", service: "relay" });

      assert.equal(
        (await request(swds.app).get("/internal/lab/readiness")).status,
        404,
      );
      assert.equal(
        (await request(relay.publicApp).get("/lab/events")).status,
        404,
      );
    } finally {
      swds.close();
      await relay.close();
    }
  });
});
