import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { LAB_ACCOUNT_EMAIL } from "../../src/swds/config.js";
import {
  createAuthFixture,
  currentTotp,
  TEST_PASSWORD,
  type AuthFixture,
} from "./auth-fixture.js";

void describe("SWDS plan change against reset", () => {
  void it("resets a change that commits before the presentation reset", async () => {
    const entered = deferred<void>();
    const release = deferred<void>();
    const fixture = createAuthFixture({
      beforePlanChangeCommit: async () => {
        entered.resolve();
        await release.promise;
      },
    });
    try {
      const sessionId = await authenticate(fixture);
      const changing = fixture.authCoordinator.applyDemoPlanChange(sessionId);
      await entered.promise;
      const resetting = fixture.authCoordinator.resetAuthentication(
        "e70e34f7-ce90-4a2b-9573-95b7c186d6d7",
        "totp",
      );
      release.resolve();
      assert.equal((await changing).changed, true);
      await resetting;

      fixture.clock.advance(30_000);
      const nextSession = await authenticate(fixture);
      assert.equal(
        (await fixture.authCoordinator.readDemoPlan(nextSession)).changed,
        false,
      );
    } finally {
      fixture.close();
    }
  });

  void it("rejects a queued change when reset invalidates its session first", async () => {
    const entered = deferred<void>();
    const release = deferred<void>();
    const fixture = createAuthFixture({
      beforeResetCommit: async () => {
        entered.resolve();
        await release.promise;
      },
    });
    try {
      const sessionId = await authenticate(fixture);
      const resetting = fixture.authCoordinator.resetAuthentication(
        "e323765e-cfbd-4dd4-ae2c-29689c759e07",
        "totp",
      );
      await entered.promise;
      const changing = fixture.authCoordinator.applyDemoPlanChange(sessionId);
      release.resolve();
      await resetting;
      await assert.rejects(changing, hasCode("session_required"));

      fixture.clock.advance(30_000);
      const nextSession = await authenticate(fixture);
      assert.equal(
        (await fixture.authCoordinator.readDemoPlan(nextSession)).changed,
        false,
      );
    } finally {
      fixture.close();
    }
  });
});

async function authenticate(fixture: AuthFixture): Promise<string> {
  const flow = await fixture.authCoordinator.startPassword(
    LAB_ACCOUNT_EMAIL,
    TEST_PASSWORD,
  );
  const session = await fixture.authCoordinator.completeTotp(
    flow.flowId,
    currentTotp(fixture),
  );
  return session.sessionId;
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
