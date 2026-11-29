import assert from "node:assert/strict";
import { describe, it } from "node:test";
import request from "supertest";

import { FixedClock } from "../../src/shared/clock.js";
import {
  createFlowId,
  createRunId,
  createSessionId,
} from "../../src/shared/ids.js";
import { EventJournal } from "../../src/relay/event-journal.js";
import { createRelayApps } from "../../src/relay/relay-app.js";
import { RelayService } from "../../src/relay/relay-service.js";
import type { SwdsClientPort } from "../../src/relay/swds-client.js";
import { DASHBOARD_ORIGIN, PHISHING_ORIGIN } from "../../src/swds/config.js";
import {
  createDemoPlanState,
  snapshotDemoPlan,
} from "../../src/swds/demo-plan.js";
import { unreachableControlClient } from "./control-fixture.js";

const USERNAME = "m.mueller@swds.test";
const PASSWORD = "sensitive-lab-password";
const CODE = "654321";
const SECRET = "SENSITIVE-TOTP-SECRET";
const RAW_ERROR = "raw upstream detail with private data";

void describe("relay event capture", () => {
  void it("surfaces captured credentials in the event stream but keeps internal values and victim responses clean", async () => {
    const flowId = createFlowId();
    const sessionCookie = `swds_session=${createSessionId()}`;
    const runId = createRunId();
    const events = new EventJournal(runId);
    const client: SwdsClientPort = {
      startPassword: () =>
        Promise.resolve({
          flowId,
          factor: "totp",
          expiresAt: "2026-10-25T12:02:00.000Z",
        }),
      completeTotp: () => Promise.resolve({ sessionCookie }),
      createWebAuthnOptions: () => Promise.reject(new Error("not reached")),
      readDemoPlan: () =>
        Promise.resolve(snapshotDemoPlan(createDemoPlanState())),
      applyDemoPlanChange: () => Promise.reject(new Error("not reached")),
      downloadDemoPlan: () => Promise.reject(new Error("not reached")),
      assertDemoPlanRequiresSession: () =>
        Promise.reject(new Error("not reached")),
    };
    const service = new RelayService(client, unreachableControlClient, events, {
      runId,
      mode: "totp",
      clock: new FixedClock(new Date("2026-10-25T12:00:00.000Z")),
    });
    const apps = createRelayApps({
      relayService: service,
      eventJournal: events,
    });

    const start = await request(apps.publicApp)
      .post("/lab/relay/start")
      .set("Origin", PHISHING_ORIGIN)
      .send({ runId, username: USERNAME, password: PASSWORD });
    assert.equal(start.status, 200);
    const attemptId = (start.body as { attemptId: string }).attemptId;

    const totp = await request(apps.publicApp)
      .post("/lab/relay/totp")
      .set("Origin", PHISHING_ORIGIN)
      .send({ runId, attemptId, code: CODE });
    assert.equal(totp.status, 200);
    const plan = await request(apps.dashboardApp)
      .post("/lab/session/read-plan")
      .set("Origin", DASHBOARD_ORIGIN)
      .send({ runId, attemptId });
    assert.equal(plan.status, 200);

    const eventsJson = JSON.stringify(events.snapshot());
    const responsesJson = JSON.stringify({
      start: start.body as unknown,
      totp: totp.body as unknown,
      plan: plan.body as unknown,
    });

    // Der Mitschnitt zeigt die vom Relay abgegriffenen Werte.
    for (const captured of [USERNAME, PASSWORD, CODE, sessionCookie]) {
      assert.equal(eventsJson.includes(captured), true, `event: ${captured}`);
    }
    assert.match(eventsJson, /sessionFingerprint/);

    // Interne Werte bleiben auch jetzt aus dem Ereignis: Flow-ID und TOTP-Geheimnis.
    for (const hidden of [flowId, SECRET]) {
      assert.equal(
        eventsJson.includes(hidden),
        false,
        `event hidden: ${hidden}`,
      );
    }

    // Die HTTP-Antworten an das Opfer bleiben minimal.
    for (const secret of [
      USERNAME,
      PASSWORD,
      CODE,
      SECRET,
      flowId,
      sessionCookie,
    ]) {
      assert.equal(
        responsesJson.includes(secret),
        false,
        `response leak: ${secret}`,
      );
    }
  });

  void it("does not reflect raw upstream failures", async () => {
    const runId = createRunId();
    const events = new EventJournal(runId);
    const client: SwdsClientPort = {
      startPassword: () => Promise.reject(new Error(RAW_ERROR)),
      completeTotp: () => Promise.reject(new Error("not reached")),
      createWebAuthnOptions: () => Promise.reject(new Error("not reached")),
      readDemoPlan: () => Promise.reject(new Error("not reached")),
      applyDemoPlanChange: () => Promise.reject(new Error("not reached")),
      downloadDemoPlan: () => Promise.reject(new Error("not reached")),
      assertDemoPlanRequiresSession: () =>
        Promise.reject(new Error("not reached")),
    };
    const service = new RelayService(client, unreachableControlClient, events, {
      runId,
      mode: "totp",
    });
    const reported: unknown[] = [];
    const apps = createRelayApps({
      relayService: service,
      eventJournal: events,
      reportError: (error) => reported.push(error),
    });

    const response = await request(apps.publicApp)
      .post("/lab/relay/start")
      .set("Origin", PHISHING_ORIGIN)
      .send({ runId, username: USERNAME, password: PASSWORD });
    assert.equal(response.status, 500);
    assert.deepEqual(response.body, { error: "internal_error" });
    assert.equal(response.text.includes(RAW_ERROR), false);
    assert.equal(JSON.stringify(events.snapshot()).includes(RAW_ERROR), false);
    assert.equal(reported.length, 1);
  });
});
