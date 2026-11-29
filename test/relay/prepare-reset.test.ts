import assert from "node:assert/strict";
import { describe, it } from "node:test";
import request from "supertest";

import type { AuthMode } from "../../src/shared/contracts.js";
import { createFlowId, createRunId } from "../../src/shared/ids.js";
import { EventJournal } from "../../src/relay/event-journal.js";
import { createRelayApps } from "../../src/relay/relay-app.js";
import { RelayService } from "../../src/relay/relay-service.js";
import type { SwdsControlClientPort } from "../../src/relay/swds-control-client.js";
import type { SwdsClientPort } from "../../src/relay/swds-client.js";
import { DASHBOARD_ORIGIN, PHISHING_ORIGIN } from "../../src/swds/config.js";

void describe("relay prepare and reset boundary", () => {
  void it("prepares exactly one new run and rejects every message from the old run", async () => {
    const oldRunId = createRunId();
    const journal = new EventJournal(oldRunId);
    const control = trackedControl();
    const service = new RelayService(
      unreachableSwdsClient(),
      control.client,
      journal,
      { runId: oldRunId, mode: "totp" },
    );
    const apps = createRelayApps({
      relayService: service,
      eventJournal: journal,
    });

    const publicBoundary = await request(apps.publicApp)
      .post("/lab/prepare")
      .send({ mode: "webauthn" });
    assert.equal(publicBoundary.status, 404);

    const prepared = await request(apps.dashboardApp)
      .post("/lab/prepare")
      .set("Origin", DASHBOARD_ORIGIN)
      .send({ mode: "webauthn" });
    assert.equal(prepared.status, 200);
    assert.equal(control.calls.length, 1);
    assert.equal(service.runContext.mode, "webauthn");
    assert.equal(service.runContext.ready, true);
    assert.notEqual(service.runContext.runId, oldRunId);
    assert.equal(journal.runId, service.runContext.runId);

    const invalidExtraField = await request(apps.dashboardApp)
      .post("/lab/prepare")
      .set("Origin", DASHBOARD_ORIGIN)
      .send({ mode: "totp", runId: service.runContext.runId });
    assert.equal(invalidExtraField.status, 400);
    assert.equal(control.calls.length, 1);

    const stale = await request(apps.publicApp)
      .post("/lab/relay/start")
      .set("Origin", PHISHING_ORIGIN)
      .send({
        runId: oldRunId,
        username: "m.mueller@swds.test",
        password: "laboratory-password",
      });
    assert.equal(stale.status, 410);
    assert.deepEqual(stale.body, { error: "stale_run" });
  });

  void it("makes repeated reset a no-op until another run is prepared", async () => {
    const runId = createRunId();
    const journal = new EventJournal(runId);
    const control = trackedControl();
    const service = new RelayService(
      unreachableSwdsClient(),
      control.client,
      journal,
      { runId, mode: "totp", ready: false },
    );
    const apps = createRelayApps({
      relayService: service,
      eventJournal: journal,
    });

    const first = await request(apps.dashboardApp)
      .post("/lab/reset")
      .set("Origin", DASHBOARD_ORIGIN)
      .send({});
    const repeated = await request(apps.dashboardApp)
      .post("/lab/reset")
      .set("Origin", DASHBOARD_ORIGIN)
      .send({});
    assert.equal(first.status, 200);
    assert.deepEqual(first.body, { reset: true });
    assert.equal(repeated.status, 200);
    assert.deepEqual(repeated.body, { reset: true });
    assert.equal(control.calls.length, 1);
    assert.equal(service.runContext.ready, false);
    assert.deepEqual(journal.snapshot(), []);
    await assert.rejects(
      service.start(runId, "m.mueller@swds.test", "password"),
      hasCode("reset_in_progress"),
    );

    const extraField = await request(apps.dashboardApp)
      .post("/lab/reset")
      .set("Origin", DASHBOARD_ORIGIN)
      .send({ mode: "totp" });
    assert.equal(extraField.status, 400);
  });

  void it("aborts an outstanding upstream request before publishing the new run", async () => {
    const runId = createRunId();
    const journal = new EventJournal(runId);
    const entered = deferred<void>();
    let aborted = false;
    const swds = unreachableSwdsClient({
      startPassword: (_username, _password, signal) => {
        entered.resolve();
        return new Promise((_resolve, reject) => {
          signal?.addEventListener(
            "abort",
            () => {
              aborted = true;
              reject(new DOMException("Aborted", "AbortError"));
            },
            { once: true },
          );
        });
      },
    });
    const service = new RelayService(swds, trackedControl().client, journal, {
      runId,
      mode: "totp",
    });

    const oldRequest = service.start(runId, "m.mueller@swds.test", "password");
    await entered.promise;
    const prepared = await service.prepare("webauthn");
    assert.equal(prepared.mode, "webauthn");
    assert.equal(aborted, true);
    await assert.rejects(oldRequest, hasCode("stale_run"));
    assert.deepEqual(journal.snapshot(), []);
  });

  void it("discards a successful response that arrives after the run changed", async () => {
    const runId = createRunId();
    const journal = new EventJournal(runId);
    const entered = deferred<void>();
    const release = deferred<void>();
    const swds = unreachableSwdsClient({
      startPassword: async () => {
        entered.resolve();
        await release.promise;
        return {
          flowId: createFlowId(),
          factor: "totp",
          expiresAt: "2026-10-26T12:02:00.000Z",
        };
      },
    });
    const service = new RelayService(swds, trackedControl().client, journal, {
      runId,
      mode: "totp",
    });

    const oldRequest = service.start(runId, "m.mueller@swds.test", "password");
    await entered.promise;
    const prepared = await service.prepare("webauthn");
    release.resolve();

    await assert.rejects(oldRequest, hasCode("stale_run"));
    assert.notEqual(prepared.runId, runId);
    assert.deepEqual(journal.snapshot(), []);
  });

  void it("keeps the relay locked after a failed readiness check and permits a clean retry", async () => {
    const runId = createRunId();
    const journal = new EventJournal(runId);
    let authGeneration = 1;
    let readinessChecks = 0;
    const control: SwdsControlClientPort = {
      resetAuthentication: (input) => {
        authGeneration += 1;
        return Promise.resolve({
          reset: true,
          operationId: input.operationId,
          mode: input.mode,
          authGeneration,
        });
      },
      readiness: () => {
        readinessChecks += 1;
        return Promise.resolve({
          ready: readinessChecks > 1,
          mode: "webauthn",
          authGeneration,
          passkeyRegistered: readinessChecks > 1,
        });
      },
    };
    const service = new RelayService(
      unreachableSwdsClient(),
      control,
      journal,
      { runId, mode: "totp", ready: false },
    );

    await assert.rejects(
      service.prepare("webauthn"),
      /not ready for the selected authentication mode/,
    );
    assert.equal(service.runContext.ready, false);
    assert.equal(service.runContext.runId, runId);
    assert.deepEqual(journal.snapshot(), []);

    const prepared = await service.prepare("webauthn");
    assert.equal(prepared.mode, "webauthn");
    assert.notEqual(prepared.runId, runId);
    assert.equal(service.runContext.ready, true);
    assert.equal(readinessChecks, 2);
  });
});

function trackedControl(): {
  client: SwdsControlClientPort;
  calls: { operationId: string; mode: AuthMode }[];
} {
  const calls: { operationId: string; mode: AuthMode }[] = [];
  let mode: AuthMode = "totp";
  let authGeneration = 1;
  return {
    calls,
    client: {
      resetAuthentication: (input) => {
        calls.push(input);
        mode = input.mode;
        authGeneration += 1;
        return Promise.resolve({
          reset: true,
          operationId: input.operationId,
          mode: input.mode,
          authGeneration,
        });
      },
      readiness: () =>
        Promise.resolve({
          ready: true,
          mode,
          authGeneration,
          passkeyRegistered: true,
        }),
    },
  };
}

function unreachableSwdsClient(
  overrides: Partial<SwdsClientPort> = {},
): SwdsClientPort {
  return {
    startPassword: () => Promise.reject(new Error("not reached")),
    completeTotp: () => Promise.reject(new Error("not reached")),
    createWebAuthnOptions: () => Promise.reject(new Error("not reached")),
    readDemoPlan: () => Promise.reject(new Error("not reached")),
    applyDemoPlanChange: () => Promise.reject(new Error("not reached")),
    downloadDemoPlan: () => Promise.reject(new Error("not reached")),
    assertDemoPlanRequiresSession: () =>
      Promise.reject(new Error("not reached")),
    ...overrides,
  };
}

function deferred<T>(): {
  promise: Promise<T>;
  resolve: (value?: T | PromiseLike<T>) => void;
} {
  let resolve!: (value?: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((promiseResolve) => {
    resolve = promiseResolve as (value?: T | PromiseLike<T>) => void;
  });
  return { promise, resolve };
}

function hasCode(code: string): (error: unknown) => boolean {
  return (error) =>
    error instanceof Error && "code" in error && error.code === code;
}
