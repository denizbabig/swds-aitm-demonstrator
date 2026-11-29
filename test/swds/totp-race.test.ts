import assert from "node:assert/strict";
import { describe, it } from "node:test";
import request from "supertest";

import { LAB_ACCOUNT_EMAIL, SWDS_ORIGIN } from "../../src/swds/config.js";
import {
  beginPasswordLogin,
  createAuthFixture,
  currentTotp,
  readFlowId,
} from "./auth-fixture.js";

void describe("TOTP replay race", () => {
  void it("issues at most one session for two concurrent uses of one code", async () => {
    const fixture = createAuthFixture();
    try {
      const firstFlow = readFlowId(await beginPasswordLogin(fixture));
      const secondFlow = readFlowId(await beginPasswordLogin(fixture));
      const code = currentTotp(fixture);

      const responses = await Promise.all(
        [firstFlow, secondFlow].map((flowId) =>
          request(fixture.app)
            .post("/api/auth/totp")
            .set("Origin", SWDS_ORIGIN)
            .send({ flowId, code }),
        ),
      );

      assert.deepEqual(
        responses.map((response) => response.status).sort(),
        [200, 401],
      );
      assert.equal(
        responses.filter((response) => response.headers["set-cookie"]).length,
        1,
      );
      assert.equal(fixture.successfulTotpAdvances.count, 1);
      const expectedStep = Math.floor(fixture.clock.now().getTime() / 30_000);
      assert.equal(
        fixture.repository.getAccount()?.lastAcceptedTotpStep,
        expectedStep,
      );
      assert.equal(fixture.repository.getAccount()?.email, LAB_ACCOUNT_EMAIL);
    } finally {
      fixture.close();
    }
  });
});
