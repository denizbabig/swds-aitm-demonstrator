import { DomainError } from "./errors.js";
import type { RunId } from "./ids.js";

export const attemptStates = [
  "started",
  "password_accepted",
  "factor_requested",
  "factor_accepted",
  "session_received",
  "resource_retrieved",
  "blocked_by_browser",
  "failed",
] as const;

export type AttemptState = (typeof attemptStates)[number];

const allowedTransitions = {
  started: ["password_accepted", "failed"],
  password_accepted: ["factor_requested", "failed"],
  factor_requested: ["factor_accepted", "blocked_by_browser", "failed"],
  factor_accepted: ["session_received", "failed"],
  session_received: ["resource_retrieved", "failed"],
  resource_retrieved: [],
  blocked_by_browser: [],
  failed: [],
} as const satisfies Record<AttemptState, readonly AttemptState[]>;

export class AttemptStateMachine {
  #state: AttemptState = "started";

  constructor(readonly runId: RunId) {}

  get state(): AttemptState {
    return this.#state;
  }

  transition(runId: RunId, next: AttemptState): AttemptState {
    if (runId !== this.runId) {
      throw new DomainError(
        "stale_run",
        "The message belongs to an inactive run.",
      );
    }

    const allowed = allowedTransitions[this.#state] as readonly AttemptState[];
    if (!allowed.includes(next)) {
      throw new DomainError(
        "invalid_state",
        `Transition from ${this.#state} to ${next} is not allowed.`,
      );
    }

    this.#state = next;
    return this.#state;
  }
}
