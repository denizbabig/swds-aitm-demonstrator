import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { LAB_ACCOUNT_EMAIL } from "../../src/swds/config.js";
import {
  createAuthFixture,
  currentTotp,
  TEST_PASSWORD,
} from "./auth-fixture.js";

void describe("SWDS protected read against reset", () => {
  void it("finishes an older read before confirming reset and rejects every later read", async () => {
    const entered = deferred<void>();
    const release = deferred<void>();
    const fixture = createAuthFixture({
      beforePlanReturn: async () => {
        entered.resolve();
        await release.promise;
      },
    });
    try {
      const flow = await fixture.authCoordinator.startPassword(
        LAB_ACCOUNT_EMAIL,
        TEST_PASSWORD,
      );
      const session = await fixture.authCoordinator.completeTotp(
        flow.flowId,
        currentTotp(fixture),
      );

      const order: string[] = [];
      const reading = fixture.authCoordinator
        .readDemoPlan(session.sessionId)
        .then((plan) => {
          order.push("read");
          return plan;
        });
      await entered.promise;
      const resetting = fixture.authCoordinator
        .resetAuthentication("834a6b13-5400-4474-9d04-e4e0b41f6129", "totp")
        .then((result) => {
          order.push("reset");
          return result;
        });
      await nextTurn();
      assert.deepEqual(order, []);

      release.resolve();
      assert.equal((await reading).id, "SWDS-DEMO-4711");
      assert.equal((await resetting).authGeneration, 2);
      assert.deepEqual(order, ["read", "reset"]);
      await assert.rejects(
        fixture.authCoordinator.readDemoPlan(session.sessionId),
        hasCode("session_required"),
      );
    } finally {
      fixture.close();
    }
  });
});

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

function nextTurn(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}
