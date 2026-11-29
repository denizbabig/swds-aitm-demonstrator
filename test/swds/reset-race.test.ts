import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { LAB_ACCOUNT_EMAIL } from "../../src/swds/config.js";
import {
  createAuthFixture,
  currentTotp,
  TEST_PASSWORD,
} from "./auth-fixture.js";

void describe("SWDS authentication reset race", () => {
  void it("removes a session when issuance wins the exclusive boundary", async () => {
    const entered = deferred<void>();
    const release = deferred<void>();
    const fixture = createAuthFixture({
      beforeSessionIssue: async () => {
        entered.resolve();
        await release.promise;
      },
    });
    try {
      const flow = await fixture.authCoordinator.startPassword(
        LAB_ACCOUNT_EMAIL,
        TEST_PASSWORD,
      );
      const issuing = fixture.authCoordinator.completeTotp(
        flow.flowId,
        currentTotp(fixture),
      );
      await entered.promise;

      let resetCompleted = false;
      const resetting = fixture.authCoordinator
        .resetAuthentication("88041a02-97f9-49c9-a297-e80a80e65d1d", "totp")
        .then((result) => {
          resetCompleted = true;
          return result;
        });
      await nextTurn();
      assert.equal(resetCompleted, false);

      release.resolve();
      const session = await issuing;
      const reset = await resetting;
      assert.equal(reset.authGeneration, 2);
      await assert.rejects(
        fixture.authCoordinator.readDemoPlan(session.sessionId),
        hasCode("session_required"),
      );
      assert.notEqual(
        fixture.repository.getAccount()?.lastAcceptedTotpStep,
        null,
      );
    } finally {
      fixture.close();
    }
  });

  void it("invalidates an old flow when reset wins the exclusive boundary", async () => {
    const entered = deferred<void>();
    const release = deferred<void>();
    const fixture = createAuthFixture({
      beforeResetCommit: async () => {
        entered.resolve();
        await release.promise;
      },
    });
    try {
      const flow = await fixture.authCoordinator.startPassword(
        LAB_ACCOUNT_EMAIL,
        TEST_PASSWORD,
      );
      const resetting = fixture.authCoordinator.resetAuthentication(
        "bdd15fd8-c2aa-46d7-a316-9d8ff65b7adb",
        "totp",
      );
      await entered.promise;
      const issuing = fixture.authCoordinator.completeTotp(
        flow.flowId,
        currentTotp(fixture),
      );

      release.resolve();
      assert.equal((await resetting).authGeneration, 2);
      await assert.rejects(issuing, hasCode("invalid_or_expired_totp"));
      assert.equal(fixture.repository.getAccount()?.lastAcceptedTotpStep, null);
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
