import { createHash, timingSafeEqual } from "node:crypto";
import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type VerifiedAuthenticationResponse,
} from "@simplewebauthn/server";

import type { Clock } from "../shared/clock.js";
import { systemClock } from "../shared/clock.js";
import {
  controlResetRequestSchema,
  type ControlReadinessResponse,
  type ControlResetResponse,
} from "../shared/control-contracts.js";
import type { AuthMode } from "../shared/contracts.js";
import { DomainError } from "../shared/errors.js";
import {
  createFlowId,
  createSessionId,
  sessionIdSchema,
  type FlowId,
} from "../shared/ids.js";
import { ReadWriteLock } from "../shared/rw-lock.js";
import {
  AUTH_FLOW_TTL_MS,
  SESSION_TTL_MS,
  SWDS_ORIGIN,
  SWDS_RP_ID,
  TOTP_PERIOD_SECONDS,
} from "./config.js";
import { verifyPassword } from "./password.js";
import type { LabRepository } from "./persistence/repository.js";
import { createTotp } from "./totp.js";
import {
  applyFixedDemoPlanChange,
  createDemoPlanState,
  createDemoPlanSvg,
  snapshotDemoPlan,
  type DemoPlan,
} from "./demo-plan.js";

type AuthenticationRepository = Pick<
  LabRepository,
  | "advanceTotpStep"
  | "getAccount"
  | "getCredential"
  | "incrementAuthGeneration"
  | "updateCredentialCounter"
>;

type FlowBase = {
  authGeneration: number;
  expiresAtMs: number;
};

type LoginFlow = FlowBase &
  (
    | { mode: "totp" }
    | {
        mode: "webauthn";
        challenge: string | null;
      }
  );

export type WebAuthnFunctions = {
  generateOptions: typeof generateAuthenticationOptions;
  verifyResponse: typeof verifyAuthenticationResponse;
};

type IssuedSession = {
  sessionId: string;
  expiresAt: string;
};

type SessionRecord = {
  authGeneration: number;
  expiresAtMs: number;
};

export type { DemoPlan } from "./demo-plan.js";

export type AuthCoordinatorOptions = {
  clock?: Clock;
  mode?: AuthMode;
  flowTtlMs?: number;
  sessionTtlMs?: number;
  webauthnFunctions?: WebAuthnFunctions;
  webauthnExpectedOrigin?: string;
  beforePlanReturn?: () => Promise<void>;
  beforePlanChangeCommit?: () => Promise<void>;
  beforeResetCommit?: () => Promise<void>;
  beforeSessionIssue?: () => Promise<void>;
};

export class AuthCoordinator {
  readonly #clock: Clock;
  #mode: AuthMode;
  readonly #flowTtlMs: number;
  readonly #sessionTtlMs: number;
  readonly #webauthnFunctions: WebAuthnFunctions;
  readonly #webauthnExpectedOrigin: string;
  readonly #beforePlanReturn: () => Promise<void>;
  readonly #beforePlanChangeCommit: () => Promise<void>;
  readonly #beforeResetCommit: () => Promise<void>;
  readonly #beforeSessionIssue: () => Promise<void>;
  readonly #lock = new ReadWriteLock();
  readonly #flows = new Map<FlowId, LoginFlow>();
  readonly #sessions = new Map<string, SessionRecord>();
  readonly #completedResets = new Map<string, ControlResetResponse>();
  #demoPlan = createDemoPlanState();

  constructor(
    private readonly repository: AuthenticationRepository,
    options: AuthCoordinatorOptions = {},
  ) {
    this.#clock = options.clock ?? systemClock;
    this.#mode = options.mode ?? "totp";
    this.#flowTtlMs = options.flowTtlMs ?? AUTH_FLOW_TTL_MS;
    this.#sessionTtlMs = options.sessionTtlMs ?? SESSION_TTL_MS;
    this.#webauthnFunctions = options.webauthnFunctions ?? {
      generateOptions: generateAuthenticationOptions,
      verifyResponse: verifyAuthenticationResponse,
    };
    this.#webauthnExpectedOrigin =
      options.webauthnExpectedOrigin ?? SWDS_ORIGIN;
    this.#beforePlanReturn =
      options.beforePlanReturn ?? (() => Promise.resolve());
    this.#beforePlanChangeCommit =
      options.beforePlanChangeCommit ?? (() => Promise.resolve());
    this.#beforeResetCommit =
      options.beforeResetCommit ?? (() => Promise.resolve());
    this.#beforeSessionIssue =
      options.beforeSessionIssue ?? (() => Promise.resolve());
  }

  resetAuthentication(
    operationId: string,
    mode: AuthMode,
  ): Promise<ControlResetResponse> {
    return this.#lock.withWrite(async () => {
      const parsed = controlResetRequestSchema.safeParse({ operationId, mode });
      if (!parsed.success) {
        throw new DomainError(
          "invalid_request",
          "The reset operation is invalid.",
        );
      }
      const completed = this.#completedResets.get(parsed.data.operationId);
      if (completed !== undefined) {
        if (completed.mode !== parsed.data.mode) {
          throw new DomainError(
            "invalid_request",
            "The reset operation cannot change its mode.",
          );
        }
        return completed;
      }

      const account = this.repository.getAccount();
      if (account === null) {
        throw new Error("The SWDS lab account is missing.");
      }
      await this.#beforeResetCommit();
      const authGeneration = this.repository.incrementAuthGeneration(
        this.#clock.now().toISOString(),
      );
      this.#flows.clear();
      this.#sessions.clear();
      this.#demoPlan = createDemoPlanState();
      this.#mode = parsed.data.mode;

      const result: ControlResetResponse = {
        reset: true,
        operationId: parsed.data.operationId,
        mode: parsed.data.mode,
        authGeneration,
      };
      this.#completedResets.set(parsed.data.operationId, result);
      if (this.#completedResets.size > 32) {
        const oldest = this.#completedResets.keys().next().value;
        if (oldest !== undefined) this.#completedResets.delete(oldest);
      }
      return result;
    });
  }

  readiness(): Promise<ControlReadinessResponse> {
    return this.#lock.withRead(() => {
      const account = this.repository.getAccount();
      if (account === null) {
        throw new Error("The SWDS lab account is missing.");
      }
      const passkeyRegistered = this.repository.getCredential() !== null;
      return {
        ready: this.#mode === "totp" || passkeyRegistered,
        mode: this.#mode,
        authGeneration: account.authGeneration,
        passkeyRegistered,
      };
    });
  }

  startPassword(
    username: string,
    password: string,
  ): Promise<{ flowId: FlowId; factor: AuthMode; expiresAt: string }> {
    return this.#lock.withWrite(async () => {
      const now = this.#clock.now();
      this.#pruneExpired(now.getTime());
      const account = this.repository.getAccount();
      if (account === null) {
        throw new Error("The SWDS lab account is missing.");
      }

      const passwordMatches = await verifyPassword(
        password,
        account.passwordHash,
      );
      if (!sameIdentity(username, account.email) || !passwordMatches) {
        throw new DomainError(
          "invalid_credentials",
          "The supplied credentials are invalid.",
        );
      }

      const flowId = createFlowId();
      const expiresAtMs = now.getTime() + this.#flowTtlMs;
      const flow: LoginFlow = {
        authGeneration: account.authGeneration,
        expiresAtMs,
        ...(this.#mode === "totp"
          ? { mode: "totp" }
          : { mode: "webauthn", challenge: null }),
      };
      this.#flows.set(flowId, flow);
      return {
        flowId,
        factor: this.#mode,
        expiresAt: new Date(expiresAtMs).toISOString(),
      };
    });
  }

  completeTotp(
    flowId: FlowId,
    code: string,
  ): Promise<{ sessionId: string; expiresAt: string }> {
    return this.#lock.withWrite(async () => {
      const now = this.#clock.now();
      const nowMs = now.getTime();
      this.#pruneExpired(nowMs);
      const flow = this.#flows.get(flowId);
      const account = this.repository.getAccount();
      if (
        flow === undefined ||
        account === null ||
        flow.mode !== "totp" ||
        flow.expiresAtMs <= nowMs ||
        flow.authGeneration !== account.authGeneration
      ) {
        this.#flows.delete(flowId);
        throw invalidTotp();
      }

      const delta = createTotp(account.totpSecret, account.email).validate({
        token: code,
        timestamp: nowMs,
        window: 1,
      });
      if (delta === null) throw invalidTotp();

      const acceptedStep =
        Math.floor(nowMs / (TOTP_PERIOD_SECONDS * 1000)) + delta;
      if (!this.repository.advanceTotpStep(acceptedStep, now.toISOString())) {
        throw invalidTotp();
      }

      this.#flows.delete(flowId);
      await this.#beforeSessionIssue();
      return this.#issueSession(account.authGeneration, nowMs);
    });
  }

  createWebAuthnOptions(
    flowId: FlowId,
  ): Promise<PublicKeyCredentialRequestOptionsJSON> {
    return this.#lock.withWrite(async () => {
      const nowMs = this.#clock.now().getTime();
      this.#pruneExpired(nowMs);
      const flow = this.#flows.get(flowId);
      const account = this.repository.getAccount();
      const credential = this.repository.getCredential();
      if (
        flow === undefined ||
        flow.mode !== "webauthn" ||
        flow.challenge !== null ||
        flow.expiresAtMs <= nowMs ||
        account === null ||
        credential === null ||
        flow.authGeneration !== account.authGeneration
      ) {
        this.#flows.delete(flowId);
        throw invalidWebAuthn();
      }

      const options = await this.#webauthnFunctions.generateOptions({
        rpID: SWDS_RP_ID,
        allowCredentials: [
          {
            id: credential.credentialId,
            transports: credential.transports,
          },
        ],
        timeout: Math.max(1, flow.expiresAtMs - nowMs),
        userVerification: "required",
      });
      flow.challenge = options.challenge;
      return options;
    });
  }

  completeWebAuthn(
    flowId: FlowId,
    response: AuthenticationResponseJSON,
  ): Promise<IssuedSession> {
    return this.#lock.withWrite(async () => {
      const now = this.#clock.now();
      const nowMs = now.getTime();
      this.#pruneExpired(nowMs);
      const flow = this.#flows.get(flowId);
      const account = this.repository.getAccount();
      const credential = this.repository.getCredential();
      if (
        flow === undefined ||
        flow.mode !== "webauthn" ||
        flow.challenge === null ||
        flow.expiresAtMs <= nowMs ||
        account === null ||
        credential === null ||
        flow.authGeneration !== account.authGeneration ||
        response.id !== credential.credentialId
      ) {
        this.#flows.delete(flowId);
        throw invalidWebAuthn();
      }

      this.#flows.delete(flowId);
      let verification: VerifiedAuthenticationResponse;
      try {
        verification = await this.#webauthnFunctions.verifyResponse({
          response,
          expectedChallenge: flow.challenge,
          expectedOrigin: this.#webauthnExpectedOrigin,
          expectedRPID: SWDS_RP_ID,
          credential: {
            id: credential.credentialId,
            publicKey: new Uint8Array(credential.publicKey),
            counter: credential.counter,
            transports: credential.transports,
          },
          requireUserVerification: true,
        });
      } catch {
        throw invalidWebAuthn();
      }

      const info = verification.authenticationInfo;
      if (
        !verification.verified ||
        !info.userVerified ||
        info.credentialID !== credential.credentialId ||
        info.origin !== this.#webauthnExpectedOrigin ||
        info.rpID !== SWDS_RP_ID ||
        ((credential.counter > 0 || info.newCounter > 0) &&
          info.newCounter <= credential.counter)
      ) {
        throw invalidWebAuthn();
      }

      const currentAccount = this.repository.getAccount();
      if (
        currentAccount === null ||
        currentAccount.authGeneration !== flow.authGeneration ||
        !this.repository.updateCredentialCounter(
          credential.credentialId,
          credential.counter,
          info.newCounter,
        )
      ) {
        throw invalidWebAuthn();
      }

      await this.#beforeSessionIssue();
      return this.#issueSession(account.authGeneration, nowMs);
    });
  }

  readDemoPlan(sessionId: unknown): Promise<DemoPlan> {
    return this.#lock.withRead(async () => {
      this.#requireSession(sessionId);
      await this.#beforePlanReturn();
      this.#requireSession(sessionId);
      return snapshotDemoPlan(this.#demoPlan);
    });
  }

  downloadDemoPlan(sessionId: unknown): Promise<{
    fileName: string;
    contentType: "image/svg+xml; charset=utf-8";
    body: string;
  }> {
    return this.#lock.withRead(() => {
      this.#requireSession(sessionId);
      const plan = snapshotDemoPlan(this.#demoPlan);
      return {
        fileName: `${plan.id}${plan.changed ? "-geaendert" : ""}.svg`,
        contentType: "image/svg+xml; charset=utf-8" as const,
        body: createDemoPlanSvg(plan),
      };
    });
  }

  applyDemoPlanChange(sessionId: unknown): Promise<DemoPlan> {
    return this.#lock.withWrite(async () => {
      this.#requireSession(sessionId);
      await this.#beforePlanChangeCommit();
      this.#requireSession(sessionId);
      applyFixedDemoPlanChange(this.#demoPlan, this.#clock.now().toISOString());
      return snapshotDemoPlan(this.#demoPlan);
    });
  }

  #requireSession(sessionId: unknown): void {
    const parsedSession = sessionIdSchema.safeParse(sessionId);
    if (!parsedSession.success) throw sessionRequired();
    const session = this.#sessions.get(sessionDigest(parsedSession.data));
    const account = this.repository.getAccount();
    if (
      session === undefined ||
      account === null ||
      session.expiresAtMs <= this.#clock.now().getTime() ||
      session.authGeneration !== account.authGeneration
    ) {
      throw sessionRequired();
    }
  }

  #pruneExpired(nowMs: number): void {
    for (const [flowId, flow] of this.#flows) {
      if (flow.expiresAtMs <= nowMs) this.#flows.delete(flowId);
    }
    for (const [digest, session] of this.#sessions) {
      if (session.expiresAtMs <= nowMs) this.#sessions.delete(digest);
    }
  }

  #issueSession(authGeneration: number, nowMs: number): IssuedSession {
    const sessionId = createSessionId();
    const expiresAtMs = nowMs + this.#sessionTtlMs;
    this.#sessions.set(sessionDigest(sessionId), {
      authGeneration,
      expiresAtMs,
    });
    return { sessionId, expiresAt: new Date(expiresAtMs).toISOString() };
  }
}

function sameIdentity(candidate: string, expected: string): boolean {
  const candidateHash = createHash("sha256")
    .update(candidate.trim().toLowerCase(), "utf8")
    .digest();
  const expectedHash = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(candidateHash, expectedHash);
}

function sessionDigest(sessionId: string): string {
  return createHash("sha256").update(sessionId, "utf8").digest("hex");
}

function invalidTotp(): DomainError {
  return new DomainError(
    "invalid_or_expired_totp",
    "The TOTP proof is invalid or expired.",
  );
}

function invalidWebAuthn(): DomainError {
  return new DomainError(
    "invalid_or_expired_webauthn",
    "The WebAuthn proof is invalid or expired.",
  );
}

function sessionRequired(): DomainError {
  return new DomainError(
    "session_required",
    "A valid SWDS session is required.",
  );
}
