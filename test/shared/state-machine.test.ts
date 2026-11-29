import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { DomainError } from "../../src/shared/errors.js";
import { createRunId } from "../../src/shared/ids.js";
import { AttemptStateMachine } from "../../src/shared/state-machine.js";

void describe("attempt state machine", () => {
  void it("allows the complete TOTP evidence chain", () => {
    const runId = createRunId();
    const machine = new AttemptStateMachine(runId);

    for (const state of [
      "password_accepted",
      "factor_requested",
      "factor_accepted",
      "session_received",
      "resource_retrieved",
    ] as const) {
      assert.equal(machine.transition(runId, state), state);
    }
  });

  void it("allows the WebAuthn browser block only after factor options exist", () => {
    const runId = createRunId();
    const machine = new AttemptStateMachine(runId);

    machine.transition(runId, "password_accepted");
    machine.transition(runId, "factor_requested");
    assert.equal(
      machine.transition(runId, "blocked_by_browser"),
      "blocked_by_browser",
    );
  });

  void it("rejects jumps, duplicate transitions and terminal-state changes", () => {
    const runId = createRunId();
    const machine = new AttemptStateMachine(runId);

    assertDomainError(
      () => machine.transition(runId, "session_received"),
      "invalid_state",
    );
    machine.transition(runId, "password_accepted");
    assertDomainError(
      () => machine.transition(runId, "password_accepted"),
      "invalid_state",
    );
    machine.transition(runId, "failed");
    assertDomainError(
      () => machine.transition(runId, "factor_requested"),
      "invalid_state",
    );
  });

  void it("rejects messages from stale runs before mutating state", () => {
    const runId = createRunId();
    const machine = new AttemptStateMachine(runId);

    assertDomainError(
      () => machine.transition(createRunId(), "password_accepted"),
      "stale_run",
    );
    assert.equal(machine.state, "started");
  });
});

function assertDomainError(
  operation: () => unknown,
  expectedCode: DomainError["code"],
): void {
  assert.throws(operation, (error: unknown) => {
    assert.ok(error instanceof DomainError);
    assert.equal(error.code, expectedCode);
    return true;
  });
}
