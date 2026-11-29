import assert from "node:assert/strict";
import { describe, it } from "node:test";
import request from "supertest";
import { z } from "zod";

import { attemptIdSchema } from "../../src/shared/ids.js";
import {
  DASHBOARD_ORIGIN,
  LAB_ACCOUNT_EMAIL,
  PHISHING_ORIGIN,
} from "../../src/swds/config.js";
import { TEST_PASSWORD } from "../swds/auth-fixture.js";
import { createRelayFixture } from "./relay-fixture.js";

const startResponseSchema = z
  .object({
    attemptId: attemptIdSchema,
    factor: z.literal("webauthn"),
    options: z
      .object({
        challenge: z.string().min(1),
        rpId: z.literal("swds.test"),
        userVerification: z.literal("required"),
        allowCredentials: z.array(z.object({ id: z.string() }).passthrough()),
      })
      .passthrough(),
  })
  .strict();

void describe("bounded WebAuthn relay", () => {
  void it("relays genuine options and records only the browser block", async () => {
    const fixture = await createRelayFixture({ mode: "webauthn" });
    try {
      const context = fixture.relayService.runContext;
      const page = await request(fixture.publicApp).get("/");
      assert.equal(page.status, 200);
      assert.match(page.text, /id="webauthn-form"/);

      const started = await request(fixture.publicApp)
        .post("/lab/relay/start")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          username: LAB_ACCOUNT_EMAIL,
          password: TEST_PASSWORD,
        });
      assert.equal(started.status, 200);
      const start = startResponseSchema.parse(started.body);
      assert.equal(start.options.rpId, "swds.test");
      assert.equal(start.options.userVerification, "required");
      assert.equal(start.options.allowCredentials.length, 1);

      const overclaimed = await request(fixture.publicApp)
        .post("/lab/relay/webauthn-blocked")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          attemptId: start.attemptId,
          event: "webauthn_blocked_by_browser",
          error: "SecurityError",
        });
      assert.equal(overclaimed.status, 400);

      const blocked = await request(fixture.publicApp)
        .post("/lab/relay/webauthn-blocked")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          attemptId: start.attemptId,
          event: "webauthn_blocked_by_browser",
        });
      assert.equal(blocked.status, 200);
      assert.deepEqual(blocked.body, { recorded: true });

      const repeated = await request(fixture.publicApp)
        .post("/lab/relay/webauthn-blocked")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          attemptId: start.attemptId,
          event: "webauthn_blocked_by_browser",
        });
      assert.equal(repeated.status, 409);
      assert.deepEqual(repeated.body, { error: "invalid_state" });

      const plan = await request(fixture.dashboardApp)
        .post("/lab/session/read-plan")
        .set("Origin", DASHBOARD_ORIGIN)
        .send({ runId: context.runId, attemptId: start.attemptId });
      assert.equal(plan.status, 401);
      assert.deepEqual(plan.body, { error: "session_required" });

      assert.deepEqual(
        fixture.eventJournal.snapshot().map((event) => event.state),
        [
          "started",
          "password_accepted",
          "factor_requested",
          "blocked_by_browser",
        ],
      );
      const observableEvents = JSON.stringify(fixture.eventJournal.snapshot());
      assert.equal(observableEvents.includes(start.options.challenge), false);
      assert.equal(observableEvents.includes("credential-id"), false);

      const dashboard = await request(fixture.dashboardApp).get("/");
      assert.equal(dashboard.status, 200);
      assert.match(dashboard.text, /WebAuthn verpflichtend/);
      assert.match(dashboard.text, /Browser blockiert fremde RP-ID/);

      const relatedOrigins = await request(fixture.swds.app).get(
        "/.well-known/webauthn",
      );
      assert.equal(relatedOrigins.status, 404);
      assert.deepEqual(relatedOrigins.body, { error: "not_found" });
      assert.equal("origins" in (relatedOrigins.body as object), false);
    } finally {
      await fixture.close();
    }
  });

  void it("rejects WebAuthn browser events in a TOTP run", async () => {
    const fixture = await createRelayFixture();
    try {
      const context = fixture.relayService.runContext;
      const started = await request(fixture.publicApp)
        .post("/lab/relay/start")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          username: LAB_ACCOUNT_EMAIL,
          password: TEST_PASSWORD,
        });
      const attemptId = z
        .object({ attemptId: attemptIdSchema })
        .passthrough()
        .parse(started.body).attemptId;

      const blocked = await request(fixture.publicApp)
        .post("/lab/relay/webauthn-blocked")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          attemptId,
          event: "webauthn_blocked_by_browser",
        });
      assert.equal(blocked.status, 409);
      assert.deepEqual(blocked.body, { error: "invalid_state" });
      assert.equal(
        fixture.eventJournal.snapshot().at(-1)?.state,
        "factor_requested",
      );
    } finally {
      await fixture.close();
    }
  });
});
