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
import type { DemoPlan } from "../../src/swds/demo-plan.js";
import { currentTotp, TEST_PASSWORD } from "../swds/auth-fixture.js";
import { createRelayFixture } from "./relay-fixture.js";

const startResponseSchema = z
  .object({ attemptId: attemptIdSchema, factor: z.literal("totp") })
  .strict();

const planResponseSchema = z
  .object({
    id: z.literal("SWDS-DEMO-4711"),
    project: z.literal("Projekt Morgenstern (fiktiv)"),
  })
  .passthrough();

void describe("bounded TOTP relay", () => {
  void it("relays both factors and reads the protected fictional plan", async () => {
    const fixture = await createRelayFixture();
    try {
      const context = fixture.relayService.runContext;
      const page = await request(fixture.publicApp).get("/");
      assert.equal(page.status, 200);
      assert.match(page.text, new RegExp(context.runId));
      assert.match(page.text, /href="\/assets\/styles\/phishing-login\.css"/);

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

      const relayed = await request(fixture.publicApp)
        .post("/lab/relay/totp")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          attemptId: start.attemptId,
          code: currentTotp(fixture.swds),
        });
      assert.equal(relayed.status, 200);
      assert.deepEqual(relayed.body, { relayed: true });

      for (const path of [
        "/lab/session/download-plan",
        "/lab/session/change-plan",
      ]) {
        const premature = await request(fixture.dashboardApp)
          .post(path)
          .set("Origin", DASHBOARD_ORIGIN)
          .send({ runId: context.runId, attemptId: start.attemptId });
        assert.equal(premature.status, 409);
        assert.deepEqual(premature.body, { error: "invalid_state" });
      }

      const plan = await request(fixture.dashboardApp)
        .post("/lab/session/read-plan")
        .set("Origin", DASHBOARD_ORIGIN)
        .send({ runId: context.runId, attemptId: start.attemptId });
      assert.equal(plan.status, 200);
      const planBody = planResponseSchema.parse(plan.body);
      assert.equal(planBody.id, "SWDS-DEMO-4711");
      assert.equal(planBody.project, "Projekt Morgenstern (fiktiv)");

      const repeatedPlan = await request(fixture.dashboardApp)
        .post("/lab/session/read-plan")
        .set("Origin", DASHBOARD_ORIGIN)
        .send({ runId: context.runId, attemptId: start.attemptId });
      assert.equal(repeatedPlan.status, 200);
      assert.deepEqual(repeatedPlan.body, plan.body);

      const download = await request(fixture.dashboardApp)
        .post("/lab/session/download-plan")
        .set("Origin", DASHBOARD_ORIGIN)
        .send({ runId: context.runId, attemptId: start.attemptId });
      assert.equal(download.status, 200);
      assert.equal(
        download.headers["content-disposition"],
        'attachment; filename="SWDS-DEMO-4711.svg"',
      );
      assert.match(
        Buffer.from(download.body as Uint8Array).toString("utf8"),
        /S-14 620 mm/,
      );

      const changed = await request(fixture.dashboardApp)
        .post("/lab/session/change-plan")
        .set("Origin", DASHBOARD_ORIGIN)
        .send({ runId: context.runId, attemptId: start.attemptId });
      assert.equal(changed.status, 200);
      const changedBody = changed.body as unknown as DemoPlan;
      assert.equal(changedBody.changed, true);
      assert.equal(
        changedBody.sections.find((section) => section.code === "S-14")?.value,
        "820 mm",
      );

      const changedDownload = await request(fixture.dashboardApp)
        .post("/lab/session/download-plan")
        .set("Origin", DASHBOARD_ORIGIN)
        .send({ runId: context.runId, attemptId: start.attemptId });
      assert.equal(
        changedDownload.headers["content-disposition"],
        'attachment; filename="SWDS-DEMO-4711-geaendert.svg"',
      );
      assert.match(
        Buffer.from(changedDownload.body as Uint8Array).toString("utf8"),
        /S-14 820 mm/,
      );

      assert.deepEqual(
        fixture.eventJournal.snapshot().map((event) => event.state),
        [
          "started",
          "password_accepted",
          "factor_requested",
          "factor_accepted",
          "session_received",
          "resource_retrieved",
        ],
      );
    } finally {
      await fixture.close();
    }
  });

  void it("fails closed for bad credentials, bad codes and duplicate messages", async () => {
    const badPassword = await createRelayFixture();
    try {
      const response = await request(badPassword.publicApp)
        .post("/lab/relay/start")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: badPassword.relayService.runContext.runId,
          username: LAB_ACCOUNT_EMAIL,
          password: "definitely-wrong",
        });
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: "invalid_credentials" });
      assert.deepEqual(
        badPassword.eventJournal.snapshot().map((event) => event.state),
        ["started", "failed"],
      );
    } finally {
      await badPassword.close();
    }

    const badCode = await createRelayFixture();
    try {
      const context = badCode.relayService.runContext;
      const started = await request(badCode.publicApp)
        .post("/lab/relay/start")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          username: LAB_ACCOUNT_EMAIL,
          password: TEST_PASSWORD,
        });
      const attemptId = startResponseSchema.parse(started.body).attemptId;
      const response = await request(badCode.publicApp)
        .post("/lab/relay/totp")
        .set("Origin", PHISHING_ORIGIN)
        .send({ runId: context.runId, attemptId, code: "000000" });
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: "invalid_or_expired_totp" });

      const duplicate = await request(badCode.publicApp)
        .post("/lab/relay/totp")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          attemptId,
          code: currentTotp(badCode.swds),
        });
      assert.equal(duplicate.status, 409);
      assert.deepEqual(duplicate.body, { error: "invalid_state" });
    } finally {
      await badCode.close();
    }
  });

  void it("turns a SWDS outage into a generic failure without a session", async () => {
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
      const attemptId = startResponseSchema.parse(started.body).attemptId;
      await fixture.closeSwds();

      const response = await request(fixture.publicApp)
        .post("/lab/relay/totp")
        .set("Origin", PHISHING_ORIGIN)
        .send({
          runId: context.runId,
          attemptId,
          code: currentTotp(fixture.swds),
        });
      assert.equal(response.status, 500);
      assert.deepEqual(response.body, { error: "internal_error" });
      assert.equal(response.headers["set-cookie"], undefined);
      assert.equal(fixture.reportedErrors.length, 1);

      const plan = await request(fixture.dashboardApp)
        .post("/lab/session/read-plan")
        .set("Origin", DASHBOARD_ORIGIN)
        .send({ runId: context.runId, attemptId });
      assert.equal(plan.status, 409);
      assert.deepEqual(plan.body, { error: "invalid_state" });
    } finally {
      await fixture.close();
    }
  });

  void it("reserves a parallel TOTP submission before contacting SWDS", async () => {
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
      const attemptId = startResponseSchema.parse(started.body).attemptId;
      const body = {
        runId: context.runId,
        attemptId,
        code: currentTotp(fixture.swds),
      };

      const responses = await Promise.all(
        [0, 1].map(() =>
          request(fixture.publicApp)
            .post("/lab/relay/totp")
            .set("Origin", PHISHING_ORIGIN)
            .send(body),
        ),
      );
      assert.deepEqual(
        responses.map((response) => response.status).sort(),
        [200, 409],
      );
      assert.equal(
        fixture.eventJournal
          .snapshot()
          .filter((event) => event.state === "session_received").length,
        1,
      );
    } finally {
      await fixture.close();
    }
  });
});
