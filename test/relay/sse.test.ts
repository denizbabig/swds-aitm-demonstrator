import assert from "node:assert/strict";
import { get } from "node:http";
import { describe, it } from "node:test";

import { FixedClock } from "../../src/shared/clock.js";
import type { PublicEvent } from "../../src/shared/contracts.js";
import {
  createAttemptId,
  createRunId,
  type RunId,
} from "../../src/shared/ids.js";
import { EventJournal } from "../../src/relay/event-journal.js";
import { createRelayApps } from "../../src/relay/relay-app.js";
import { RelayService } from "../../src/relay/relay-service.js";
import type { SwdsClientPort } from "../../src/relay/swds-client.js";
import { closeServer, listen, requireAddress } from "./relay-fixture.js";
import { unreachableControlClient } from "./control-fixture.js";

void describe("dashboard SSE", () => {
  void it("keeps the journal authoritative when one subscriber fails", () => {
    const runId = createRunId();
    const attemptId = createAttemptId();
    const journal = new EventJournal(runId);
    let closed = false;
    journal.connect({
      send: () => {
        throw new Error("broken display connection");
      },
      close: () => {
        closed = true;
      },
    });

    journal.publish(event(runId, attemptId, "started"));
    assert.equal(closed, true);
    assert.deepEqual(
      journal.snapshot().map((entry) => entry.state),
      ["started"],
    );
  });

  void it("replays events in order and closes old streams on run separation", async () => {
    const firstRun = createRunId();
    const attemptId = createAttemptId();
    const journal = new EventJournal(firstRun);
    journal.publish(event(firstRun, attemptId, "started"));
    journal.publish(event(firstRun, attemptId, "password_accepted"));

    const client: SwdsClientPort = {
      startPassword: () => Promise.reject(new Error("not reached")),
      completeTotp: () => Promise.reject(new Error("not reached")),
      createWebAuthnOptions: () => Promise.reject(new Error("not reached")),
      readDemoPlan: () => Promise.reject(new Error("not reached")),
      applyDemoPlanChange: () => Promise.reject(new Error("not reached")),
      downloadDemoPlan: () => Promise.reject(new Error("not reached")),
      assertDemoPlanRequiresSession: () =>
        Promise.reject(new Error("not reached")),
    };
    const service = new RelayService(
      client,
      unreachableControlClient,
      journal,
      {
        runId: firstRun,
        mode: "totp",
      },
    );
    const apps = createRelayApps({
      relayService: service,
      eventJournal: journal,
    });
    const server = await listen(apps.dashboardApp);
    try {
      const url = `http://127.0.0.1:${requireAddress(server).port}/lab/events`;
      const first = await readSnapshot(url, 2);
      assert.match(first.contentType, /^text\/event-stream/);
      assert.deepEqual(statesFromSse(first.body), [
        "started",
        "password_accepted",
      ]);

      const secondRun = createRunId();
      const second = await readSnapshot(url, 2, () =>
        journal.beginRun(secondRun),
      );
      assert.deepEqual(statesFromSse(second.body), [
        "started",
        "password_accepted",
      ]);
      assert.equal(second.endedByServer, true);
      assert.deepEqual(journal.snapshot(), []);
      assert.throws(
        () => journal.publish(event(firstRun, attemptId, "factor_requested")),
        /inactive run/,
      );

      const secondAttempt = createAttemptId();
      journal.publish(event(secondRun, secondAttempt, "started"));
      assert.deepEqual(
        journal.snapshot().map((entry) => entry.runId),
        [secondRun],
      );
    } finally {
      await closeServer(server);
    }
  });
});

function event(
  runId: RunId,
  attemptId: ReturnType<typeof createAttemptId>,
  state: PublicEvent["state"],
): PublicEvent {
  return {
    runId,
    attemptId,
    state,
    occurredAt: new FixedClock(new Date("2026-10-25T12:00:00.000Z"))
      .now()
      .toISOString(),
    display: { result: "pending" },
  };
}

function readSnapshot(
  url: string,
  expectedEvents: number,
  afterSnapshot?: () => void,
): Promise<{ body: string; contentType: string; endedByServer: boolean }> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error("Timed out while reading the SSE snapshot."));
    }, 2_000);
    const request = get(url, (response) => {
      let body = "";
      const contentType = response.headers["content-type"] ?? "";
      response.setEncoding("utf8");
      response.on("data", (chunk: string) => {
        body += chunk;
        if (statesFromSse(body).length < expectedEvents || settled) return;
        if (afterSnapshot === undefined) {
          settled = true;
          clearTimeout(timeout);
          request.destroy();
          resolve({ body, contentType, endedByServer: false });
          return;
        }
        afterSnapshot();
      });
      response.on("end", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        resolve({ body, contentType, endedByServer: true });
      });
    });
    request.on("error", (error) => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        reject(error);
      }
    });
  });
}

function statesFromSse(body: string): string[] {
  return body
    .split("\n")
    .filter((line) => line.startsWith("data: "))
    .map((line) => {
      const parsed = JSON.parse(line.slice("data: ".length)) as {
        state: string;
      };
      return parsed.state;
    });
}
