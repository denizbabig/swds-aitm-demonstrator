import assert from "node:assert/strict";
import { describe, it } from "node:test";
import request from "supertest";

import { SWDS_ORIGIN } from "../../src/swds/config.js";
import {
  beginPasswordLogin,
  createAuthFixture,
  currentTotp,
  readFlowId,
  readSessionCookie,
} from "./auth-fixture.js";

void describe("SWDS session authorization", () => {
  void it("uses one generic error for absent, malformed and unknown cookies", async () => {
    const fixture = createAuthFixture();
    try {
      for (const cookie of [
        undefined,
        "swds_session=not-a-session",
        "swds_session=session_AAAAAAAAAAAAAAAAAAAAAAAA",
      ]) {
        let pending = request(fixture.app).get("/api/plans/demo");
        if (cookie !== undefined) pending = pending.set("Cookie", cookie);
        const response = await pending;
        assert.equal(response.status, 401);
        assert.deepEqual(response.body, { error: "session_required" });
      }
    } finally {
      fixture.close();
    }
  });

  void it("rejects an otherwise valid cookie after the auth generation advances", async () => {
    const fixture = createAuthFixture();
    try {
      const flowId = readFlowId(await beginPasswordLogin(fixture));
      const login = await request(fixture.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId, code: currentTotp(fixture) });
      assert.equal(login.status, 200);
      const cookie = readSessionCookie(login);

      fixture.repository.incrementAuthGeneration(
        fixture.clock.now().toISOString(),
      );
      const response = await request(fixture.app)
        .get("/api/plans/demo")
        .set("Cookie", cookie);
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: "session_required" });
    } finally {
      fixture.close();
    }
  });

  void it("rejects an otherwise valid cookie after its server lifetime", async () => {
    const fixture = createAuthFixture({ sessionTtlMs: 1_000 });
    try {
      const flowId = readFlowId(await beginPasswordLogin(fixture));
      const login = await request(fixture.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId, code: currentTotp(fixture) });
      const cookie = readSessionCookie(login);
      fixture.clock.advance(1_001);

      const response = await request(fixture.app)
        .get("/api/plans/demo")
        .set("Cookie", cookie);
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: "session_required" });
    } finally {
      fixture.close();
    }
  });
});
