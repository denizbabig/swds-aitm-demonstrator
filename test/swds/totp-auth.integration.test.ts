import assert from "node:assert/strict";
import { describe, it } from "node:test";
import request from "supertest";

import { SWDS_ORIGIN } from "../../src/swds/config.js";
import {
  createDemoPlanState,
  snapshotDemoPlan,
} from "../../src/swds/demo-plan.js";
import {
  beginPasswordLogin,
  createAuthFixture,
  currentTotp,
  readFactor,
  readFlowId,
  readSetCookies,
  readSessionCookie,
  TEST_PASSWORD,
} from "./auth-fixture.js";

void describe("SWDS TOTP authentication", () => {
  void it("serves the real login shell with its built asset paths", async () => {
    const fixture = createAuthFixture();
    try {
      const response = await request(fixture.app).get("/");
      assert.equal(response.status, 200);
      assert.match(response.text, /SWDS Werftportal/);
      assert.match(response.text, /href="\/assets\/styles\/swds-login\.css"/);
      assert.match(response.text, /src="\/assets\/swds-login\.js"/);
      assert.equal(response.headers["cache-control"], "no-store");
    } finally {
      fixture.close();
    }
  });

  void it("creates a strict session cookie and serves only the fictional plan", async () => {
    const fixture = createAuthFixture();
    try {
      const passwordResponse = await beginPasswordLogin(fixture);
      assert.equal(passwordResponse.status, 200);
      assert.equal(readFactor(passwordResponse), "totp");

      const totpResponse = await request(fixture.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({
          flowId: readFlowId(passwordResponse),
          code: currentTotp(fixture),
        });
      assert.equal(totpResponse.status, 200);
      const setCookie = readSetCookies(totpResponse);
      assert.match(setCookie[0] ?? "", /^swds_session=session_[^;]+;/);
      assert.match(setCookie[0] ?? "", /HttpOnly/);
      assert.match(setCookie[0] ?? "", /Secure/);
      assert.match(setCookie[0] ?? "", /SameSite=Strict/);
      assert.match(setCookie[0] ?? "", /Path=\//);

      const planResponse = await request(fixture.app)
        .get("/api/plans/demo")
        .set("Cookie", readSessionCookie(totpResponse));
      assert.equal(planResponse.status, 200);
      assert.deepEqual(
        planResponse.body,
        snapshotDemoPlan(createDemoPlanState()),
      );
    } finally {
      fixture.close();
    }
  });

  void it("uses generic failures for wrong, expired and replayed TOTP codes", async () => {
    const fixture = createAuthFixture();
    try {
      const firstFlow = readFlowId(await beginPasswordLogin(fixture));
      const validCode = currentTotp(fixture);
      const wrongCode = `${validCode[0] === "0" ? "1" : "0"}${validCode.slice(1)}`;
      const wrong = await request(fixture.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId: firstFlow, code: wrongCode });
      assert.equal(wrong.status, 401);
      assert.deepEqual(wrong.body, { error: "invalid_or_expired_totp" });

      const expiredFlow = readFlowId(await beginPasswordLogin(fixture));
      const expired = await request(fixture.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({
          flowId: expiredFlow,
          code: currentTotp(fixture, -60_000),
        });
      assert.equal(expired.status, 401);
      assert.deepEqual(expired.body, { error: "invalid_or_expired_totp" });

      const accepted = await request(fixture.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId: firstFlow, code: validCode });
      assert.equal(accepted.status, 200);

      const replayFlow = readFlowId(await beginPasswordLogin(fixture));
      const replay = await request(fixture.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId: replayFlow, code: validCode });
      assert.equal(replay.status, 401);
      assert.deepEqual(replay.body, { error: "invalid_or_expired_totp" });
    } finally {
      fixture.close();
    }
  });

  void it("rejects expired flows and a TOTP request bound to WebAuthn mode", async () => {
    const expiring = createAuthFixture({ flowTtlMs: 1_000 });
    try {
      const flowId = readFlowId(await beginPasswordLogin(expiring));
      expiring.clock.advance(1_001);
      const response = await request(expiring.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId, code: currentTotp(expiring) });
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: "invalid_or_expired_totp" });
    } finally {
      expiring.close();
    }

    const oldGeneration = createAuthFixture();
    try {
      const flowId = readFlowId(await beginPasswordLogin(oldGeneration));
      oldGeneration.repository.incrementAuthGeneration(
        oldGeneration.clock.now().toISOString(),
      );
      const response = await request(oldGeneration.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId, code: currentTotp(oldGeneration) });
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: "invalid_or_expired_totp" });
    } finally {
      oldGeneration.close();
    }

    const webauthn = createAuthFixture({ mode: "webauthn" });
    try {
      const passwordResponse = await beginPasswordLogin(webauthn);
      assert.equal(readFactor(passwordResponse), "webauthn");
      const response = await request(webauthn.app)
        .post("/api/auth/totp")
        .set("Origin", SWDS_ORIGIN)
        .send({
          flowId: readFlowId(passwordResponse),
          code: currentTotp(webauthn),
        });
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: "invalid_or_expired_totp" });
    } finally {
      webauthn.close();
    }
  });

  void it("enforces the exact origin, strict fields and generic credentials error", async () => {
    const fixture = createAuthFixture();
    try {
      const wrongPassword = await request(fixture.app)
        .post("/api/auth/password")
        .set("Origin", SWDS_ORIGIN)
        .send({
          username: "unknown@swds.test",
          password: TEST_PASSWORD,
        });
      assert.equal(wrongPassword.status, 401);
      assert.deepEqual(wrongPassword.body, { error: "invalid_credentials" });

      const foreignOrigin = await request(fixture.app)
        .post("/api/auth/password")
        .set("Origin", "https://swds-login.test")
        .send({
          username: "m.mueller@swds.test",
          password: TEST_PASSWORD,
        });
      assert.equal(foreignOrigin.status, 400);

      const freeTarget = await request(fixture.app)
        .post("/api/auth/password")
        .set("Origin", SWDS_ORIGIN)
        .send({
          username: "m.mueller@swds.test",
          password: TEST_PASSWORD,
          target: "https://example.com",
        });
      assert.equal(freeTarget.status, 400);

      const oversized = await request(fixture.app)
        .post("/api/auth/password")
        .set("Origin", SWDS_ORIGIN)
        .set("Content-Type", "application/json")
        .send(
          JSON.stringify({
            username: "m.mueller@swds.test",
            password: "x".repeat(17_000),
          }),
        );
      assert.equal(oversized.status, 413);
      assert.deepEqual(oversized.body, { error: "invalid_request" });
    } finally {
      fixture.close();
    }
  });

  void it("fails closed without exposing a database error", async () => {
    const reported: unknown[] = [];
    const fixture = createAuthFixture({
      reportError: (error) => reported.push(error),
    });
    fixture.close();

    const response = await request(fixture.app)
      .post("/api/auth/password")
      .set("Origin", SWDS_ORIGIN)
      .send({ username: "m.mueller@swds.test", password: TEST_PASSWORD });
    assert.equal(response.status, 500);
    assert.deepEqual(response.body, { error: "internal_error" });
    assert.equal(response.text.includes("database is not open"), false);
    assert.equal(response.headers["set-cookie"], undefined);
    assert.equal(reported.length, 1);
  });

  void it("rejects a session after its server-side lifetime ends", async () => {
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
