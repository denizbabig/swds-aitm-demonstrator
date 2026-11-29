import { createHash, randomUUID } from "node:crypto";
import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";

import type { Clock } from "../shared/clock.js";
import { systemClock } from "../shared/clock.js";
import type { AuthMode, PublicEvent } from "../shared/contracts.js";
import { DomainError } from "../shared/errors.js";
import {
  createAttemptId,
  createRunId,
  type AttemptId,
  type FlowId,
  type RunId,
} from "../shared/ids.js";
import { ReadWriteLock } from "../shared/rw-lock.js";
import {
  AttemptStateMachine,
  type AttemptState,
} from "../shared/state-machine.js";
import type { DemoPlan } from "../swds/demo-plan.js";
import type { EventJournal } from "./event-journal.js";
import type { SwdsControlClientPort } from "./swds-control-client.js";
import type { SwdsClientPort } from "./swds-client.js";

type Attempt = {
  id: AttemptId;
  machine: AttemptStateMachine;
  operation: "totp" | "read-plan" | "download-plan" | "change-plan" | null;
  flowId?: FlowId;
  webauthnOptionsIssued?: boolean;
  sessionCookie?: string;
  plan?: DemoPlan;
};

export class RelayService {
  readonly #lock = new ReadWriteLock();
  readonly #attempts = new Map<AttemptId, Attempt>();
  readonly #clock: Clock;
  #runId: RunId;
  #mode: AuthMode;
  #ready: boolean;
  #resetConfirmed = false;
  #runAbort = new AbortController();

  constructor(
    private readonly swdsClient: SwdsClientPort,
    private readonly swdsControlClient: SwdsControlClientPort,
    readonly events: EventJournal,
    options: {
      clock?: Clock;
      runId?: RunId;
      mode?: AuthMode;
      ready?: boolean;
    } = {},
  ) {
    this.#clock = options.clock ?? systemClock;
    this.#runId = options.runId ?? createRunId();
    this.#mode = options.mode ?? "totp";
    this.#ready = options.ready ?? true;
    if (this.events.runId !== this.#runId) this.events.beginRun(this.#runId);
  }

  get runContext(): { runId: RunId; mode: AuthMode; ready: boolean } {
    return { runId: this.#runId, mode: this.#mode, ready: this.#ready };
  }

  prepare(
    mode: AuthMode,
  ): Promise<{ prepared: true; runId: RunId; mode: AuthMode }> {
    return this.#lock.withWrite(async () => {
      await this.#resetUpstream(mode);
      this.#mode = mode;
      this.#runId = createRunId();
      this.#runAbort = new AbortController();
      this.#ready = true;
      this.#resetConfirmed = false;
      this.events.beginRun(this.#runId);
      return { prepared: true, runId: this.#runId, mode: this.#mode };
    });
  }

  reset(): Promise<{ reset: true }> {
    return this.#lock.withWrite(async () => {
      if (this.#resetConfirmed) return { reset: true as const };
      await this.#resetUpstream(this.#mode);
      this.events.endRun();
      this.#resetConfirmed = true;
      return { reset: true as const };
    });
  }

  async start(
    runId: RunId,
    username: string,
    password: string,
  ): Promise<
    | { attemptId: AttemptId; factor: "totp" }
    | {
        attemptId: AttemptId;
        factor: "webauthn";
        options: PublicKeyCredentialRequestOptionsJSON;
      }
  > {
    const reservation = await this.#lock.withWrite(() => {
      this.#assertActiveRun(runId);
      const id = createAttemptId();
      const created: Attempt = {
        id,
        machine: new AttemptStateMachine(this.#runId),
        operation: null,
      };
      this.#attempts.set(id, created);
      this.#publish(created, "started", {
        maskedIdentity: maskIdentity(username),
        identity: username,
        password,
        result: "pending",
      });
      return { attempt: created, signal: this.#runAbort.signal };
    });
    const { attempt, signal } = reservation;

    try {
      const result = await this.swdsClient.startPassword(
        username,
        password,
        signal,
      );
      await this.#lock.withWrite(() => {
        this.#assertActiveRun(runId);
        if (result.factor !== this.#mode) {
          this.#fail(attempt);
          throw new Error("SWDS returned a factor outside the active mode.");
        }
        attempt.flowId = result.flowId;
        this.#transition(attempt, "password_accepted", {
          result: "accepted",
        });
      });

      if (result.factor === "webauthn") {
        const options = await this.swdsClient.createWebAuthnOptions(
          result.flowId,
          signal,
        );
        return await this.#lock.withWrite(() => {
          const current = this.#requireAttempt(runId, attempt.id);
          if (
            current.machine.state !== "password_accepted" ||
            current.flowId !== result.flowId
          ) {
            throw invalidState();
          }
          current.webauthnOptionsIssued = true;
          this.#transition(current, "factor_requested", {
            result: "pending",
          });
          return {
            attemptId: current.id,
            factor: "webauthn" as const,
            options,
          };
        });
      }

      return await this.#lock.withWrite(() => {
        const current = this.#requireAttempt(runId, attempt.id);
        if (
          current.machine.state !== "password_accepted" ||
          current.flowId !== result.flowId
        ) {
          throw invalidState();
        }
        this.#transition(current, "factor_requested", { result: "pending" });
        return { attemptId: current.id, factor: "totp" as const };
      });
    } catch (error) {
      await this.#markFailed(runId, attempt);
      if (signal.aborted || runId !== this.#runId) throw staleRun();
      throw error;
    }
  }

  markWebAuthnBlocked(
    runId: RunId,
    attemptId: AttemptId,
  ): Promise<{ recorded: true }> {
    return this.#lock.withWrite(() => {
      const attempt = this.#requireAttempt(runId, attemptId);
      if (
        this.#mode !== "webauthn" ||
        attempt.machine.state !== "factor_requested" ||
        attempt.operation !== null ||
        attempt.flowId === undefined ||
        attempt.webauthnOptionsIssued !== true
      ) {
        throw invalidState();
      }
      delete attempt.flowId;
      delete attempt.webauthnOptionsIssued;
      this.#transition(attempt, "blocked_by_browser", { result: "blocked" });
      return { recorded: true as const };
    });
  }

  async completeTotp(
    runId: RunId,
    attemptId: AttemptId,
    code: string,
  ): Promise<{ relayed: true }> {
    const reservation = await this.#lock.withWrite(() => {
      const attempt = this.#requireAttempt(runId, attemptId);
      if (
        this.#mode !== "totp" ||
        attempt.machine.state !== "factor_requested" ||
        attempt.operation !== null ||
        attempt.flowId === undefined
      ) {
        throw invalidState();
      }
      attempt.operation = "totp";
      return { flowId: attempt.flowId, signal: this.#runAbort.signal };
    });

    try {
      const result = await this.swdsClient.completeTotp(
        reservation.flowId,
        code,
        reservation.signal,
      );
      return await this.#lock.withWrite(() => {
        const attempt = this.#requireAttempt(runId, attemptId);
        if (
          attempt.machine.state !== "factor_requested" ||
          attempt.operation !== "totp"
        ) {
          throw invalidState();
        }
        this.#transition(attempt, "factor_accepted", {
          totpCode: code,
          result: "accepted",
        });
        attempt.sessionCookie = result.sessionCookie;
        delete attempt.flowId;
        attempt.operation = null;
        this.#transition(attempt, "session_received", {
          sessionFingerprint: fingerprint(result.sessionCookie),
          sessionCookie: result.sessionCookie,
          result: "accepted",
        });
        return { relayed: true as const };
      });
    } catch (error) {
      await this.#markFailedById(runId, attemptId, "totp");
      if (reservation.signal.aborted || runId !== this.#runId) {
        throw staleRun();
      }
      throw error;
    }
  }

  async readPlan(runId: RunId, attemptId: AttemptId): Promise<DemoPlan> {
    const reservation = await this.#lock.withWrite(() => {
      const attempt = this.#requireAttempt(runId, attemptId);
      if (
        this.#mode === "webauthn" &&
        attempt.machine.state === "blocked_by_browser"
      ) {
        return { blocked: true, signal: this.#runAbort.signal } as const;
      }
      if (attempt.machine.state === "resource_retrieved" && attempt.plan) {
        return { cached: attempt.plan } as const;
      }
      if (
        attempt.machine.state !== "session_received" ||
        attempt.operation !== null ||
        attempt.sessionCookie === undefined
      ) {
        throw invalidState();
      }
      attempt.operation = "read-plan";
      return {
        sessionCookie: attempt.sessionCookie,
        signal: this.#runAbort.signal,
      } as const;
    });
    if ("cached" in reservation) return reservation.cached;

    try {
      if ("blocked" in reservation) {
        return await this.swdsClient.assertDemoPlanRequiresSession(
          reservation.signal,
        );
      }
      const plan = await this.swdsClient.readDemoPlan(
        reservation.sessionCookie,
        reservation.signal,
      );
      return await this.#lock.withWrite(() => {
        const attempt = this.#requireAttempt(runId, attemptId);
        if (
          attempt.machine.state !== "session_received" ||
          attempt.operation !== "read-plan"
        ) {
          throw invalidState();
        }
        attempt.plan = plan;
        attempt.operation = null;
        this.#transition(attempt, "resource_retrieved", {
          result: "accepted",
        });
        return plan;
      });
    } catch (error) {
      await this.#markFailedById(runId, attemptId, "read-plan");
      if (reservation.signal.aborted || runId !== this.#runId) {
        throw staleRun();
      }
      throw error;
    }
  }

  async downloadPlan(
    runId: RunId,
    attemptId: AttemptId,
  ): Promise<{
    fileName: string;
    contentType: "image/svg+xml; charset=utf-8";
    body: Uint8Array;
  }> {
    const reservation = await this.#reserveImpactOperation(
      runId,
      attemptId,
      "download-plan",
    );
    try {
      const download = await this.swdsClient.downloadDemoPlan(
        reservation.sessionCookie,
        reservation.signal,
      );
      await this.#completeImpactOperation(runId, attemptId, "download-plan");
      return download;
    } catch (error) {
      await this.#releaseImpactOperation(runId, attemptId, "download-plan");
      if (reservation.signal.aborted || runId !== this.#runId) {
        throw staleRun();
      }
      throw error;
    }
  }

  async changePlan(runId: RunId, attemptId: AttemptId): Promise<DemoPlan> {
    const reservation = await this.#reserveImpactOperation(
      runId,
      attemptId,
      "change-plan",
    );
    try {
      const plan = await this.swdsClient.applyDemoPlanChange(
        reservation.sessionCookie,
        reservation.signal,
      );
      await this.#lock.withWrite(() => {
        const attempt = this.#requireAttempt(runId, attemptId);
        if (
          attempt.machine.state !== "resource_retrieved" ||
          attempt.operation !== "change-plan"
        ) {
          throw invalidState();
        }
        attempt.plan = plan;
        attempt.operation = null;
      });
      return plan;
    } catch (error) {
      await this.#releaseImpactOperation(runId, attemptId, "change-plan");
      if (reservation.signal.aborted || runId !== this.#runId) {
        throw staleRun();
      }
      throw error;
    }
  }

  #reserveImpactOperation(
    runId: RunId,
    attemptId: AttemptId,
    operation: "download-plan" | "change-plan",
  ): Promise<{ sessionCookie: string; signal: AbortSignal }> {
    return this.#lock.withWrite(() => {
      const attempt = this.#requireAttempt(runId, attemptId);
      if (
        attempt.machine.state !== "resource_retrieved" ||
        attempt.operation !== null ||
        attempt.sessionCookie === undefined
      ) {
        throw invalidState();
      }
      attempt.operation = operation;
      return {
        sessionCookie: attempt.sessionCookie,
        signal: this.#runAbort.signal,
      };
    });
  }

  #completeImpactOperation(
    runId: RunId,
    attemptId: AttemptId,
    operation: "download-plan",
  ): Promise<void> {
    return this.#lock.withWrite(() => {
      const attempt = this.#requireAttempt(runId, attemptId);
      if (
        attempt.machine.state !== "resource_retrieved" ||
        attempt.operation !== operation
      ) {
        throw invalidState();
      }
      attempt.operation = null;
    });
  }

  #releaseImpactOperation(
    runId: RunId,
    attemptId: AttemptId,
    operation: "download-plan" | "change-plan",
  ): Promise<void> {
    return this.#lock.withWrite(() => {
      if (runId !== this.#runId) return;
      const attempt = this.#attempts.get(attemptId);
      if (attempt?.operation === operation) attempt.operation = null;
    });
  }

  async #markFailed(runId: RunId, attempt: Attempt): Promise<void> {
    await this.#lock.withWrite(() => {
      if (runId !== this.#runId || !this.#ready) return;
      if (isTerminal(attempt.machine.state)) return;
      this.#fail(attempt);
    });
  }

  async #markFailedById(
    runId: RunId,
    attemptId: AttemptId,
    operation: Attempt["operation"],
  ): Promise<void> {
    await this.#lock.withWrite(() => {
      if (runId !== this.#runId) return;
      const attempt = this.#attempts.get(attemptId);
      if (
        attempt === undefined ||
        isTerminal(attempt.machine.state) ||
        attempt.operation !== operation
      ) {
        return;
      }
      this.#fail(attempt);
    });
  }

  #fail(attempt: Attempt): void {
    attempt.operation = null;
    delete attempt.flowId;
    delete attempt.webauthnOptionsIssued;
    delete attempt.sessionCookie;
    this.#transition(attempt, "failed", { result: "failed" });
  }

  #requireAttempt(runId: RunId, attemptId: AttemptId): Attempt {
    this.#assertActiveRun(runId);
    const attempt = this.#attempts.get(attemptId);
    if (attempt === undefined) throw invalidState();
    return attempt;
  }

  #assertActiveRun(runId: RunId): void {
    if (runId !== this.#runId) throw staleRun();
    if (!this.#ready) {
      throw new DomainError(
        "reset_in_progress",
        "The relay requires a prepared run.",
      );
    }
  }

  async #resetUpstream(mode: AuthMode): Promise<void> {
    this.#resetConfirmed = false;
    this.#ready = false;
    this.#runAbort.abort();
    this.#attempts.clear();
    const reset = await this.swdsControlClient.resetAuthentication({
      operationId: randomUUID(),
      mode,
    });
    const readiness = await this.swdsControlClient.readiness();
    if (
      !readiness.ready ||
      readiness.mode !== mode ||
      readiness.authGeneration !== reset.authGeneration
    ) {
      throw new Error(
        "SWDS is not ready for the selected authentication mode.",
      );
    }
  }

  #transition(
    attempt: Attempt,
    state: AttemptState,
    display: PublicEvent["display"],
  ): void {
    attempt.machine.transition(this.#runId, state);
    this.#publish(attempt, state, display);
  }

  #publish(
    attempt: Attempt,
    state: AttemptState,
    display: PublicEvent["display"],
  ): void {
    this.events.publish({
      runId: this.#runId,
      attemptId: attempt.id,
      state,
      occurredAt: this.#clock.now().toISOString(),
      display,
    });
  }
}

function maskIdentity(username: string): string {
  const separator = username.indexOf("@");
  if (separator <= 0) return "••••";
  const local = username.slice(0, separator);
  const domain = username.slice(separator + 1);
  return `${local.slice(0, 1)}${"•".repeat(Math.min(8, local.length - 1))}@${domain}`;
}

function fingerprint(sessionCookie: string): string {
  return createHash("sha256")
    .update(sessionCookie, "utf8")
    .digest("hex")
    .slice(0, 12);
}

function invalidState(): DomainError {
  return new DomainError(
    "invalid_state",
    "The relay message is not valid in the current state.",
  );
}

function staleRun(): DomainError {
  return new DomainError("stale_run", "The run is no longer active.");
}

function isTerminal(state: AttemptState): boolean {
  return ["resource_retrieved", "blocked_by_browser", "failed"].includes(state);
}
