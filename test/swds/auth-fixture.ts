import { scryptSync } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import type express from "express";
import type request from "supertest";
import { z } from "zod";

import { FixedClock } from "../../src/shared/clock.js";
import type { AuthMode } from "../../src/shared/contracts.js";
import { AuthCoordinator } from "../../src/swds/auth-coordinator.js";
import type { WebAuthnFunctions } from "../../src/swds/auth-coordinator.js";
import { createAuthApp } from "../../src/swds/auth-app.js";
import {
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
  SWDS_ORIGIN,
} from "../../src/swds/config.js";
import { applyMigrations } from "../../src/swds/persistence/database.js";
import { LabRepository } from "../../src/swds/persistence/repository.js";
import { createTotp } from "../../src/swds/totp.js";

export const TEST_PASSWORD = "SWDS-Laborpasswort-2026!";
export const TEST_TOTP_SECRET = "JBSWY3DPEHPK3PXP";
export const TEST_NOW = new Date("2026-10-25T12:00:00.000Z");

export type AuthFixture = {
  app: express.Express;
  authCoordinator: AuthCoordinator;
  clock: FixedClock;
  repository: LabRepository;
  successfulTotpAdvances: { count: number };
  close: () => void;
};

export function createAuthFixture(options?: {
  mode?: AuthMode;
  flowTtlMs?: number;
  sessionTtlMs?: number;
  reportError?: (error: unknown) => void;
  webauthnFunctions?: WebAuthnFunctions;
  credentialCounter?: number;
  webauthnExpectedOrigin?: string;
  beforePlanReturn?: () => Promise<void>;
  beforePlanChangeCommit?: () => Promise<void>;
  beforeResetCommit?: () => Promise<void>;
  beforeSessionIssue?: () => Promise<void>;
}): AuthFixture {
  const database = new DatabaseSync(":memory:");
  applyMigrations(database);
  const repository = new LabRepository(database);
  repository.insertAccount({
    email: LAB_ACCOUNT_EMAIL,
    displayName: LAB_ACCOUNT_DISPLAY_NAME,
    passwordHash: TEST_PASSWORD_HASH,
    totpSecret: TEST_TOTP_SECRET,
    createdAt: TEST_NOW.toISOString(),
  });
  if (options?.mode === "webauthn") {
    repository.insertCredential({
      credentialId: "credential-id",
      publicKey: new Uint8Array([1, 2, 3, 4]),
      counter: options.credentialCounter ?? 0,
      deviceType: "multiDevice",
      backedUp: true,
      transports: ["internal"],
      createdAt: TEST_NOW.toISOString(),
    });
  }
  const successfulTotpAdvances = { count: 0 };
  const trackedRepository = {
    getAccount: () => repository.getAccount(),
    getCredential: () => repository.getCredential(),
    incrementAuthGeneration: (updatedAt: string) =>
      repository.incrementAuthGeneration(updatedAt),
    updateCredentialCounter: (
      credentialId: string,
      expectedCounter: number,
      nextCounter: number,
    ) =>
      repository.updateCredentialCounter(
        credentialId,
        expectedCounter,
        nextCounter,
      ),
    advanceTotpStep: (step: number, updatedAt: string) => {
      const advanced = repository.advanceTotpStep(step, updatedAt);
      if (advanced) successfulTotpAdvances.count += 1;
      return advanced;
    },
  };
  const clock = new FixedClock(TEST_NOW);
  const authCoordinator = new AuthCoordinator(trackedRepository, {
    clock,
    ...(options?.mode === undefined ? {} : { mode: options.mode }),
    ...(options?.flowTtlMs === undefined
      ? {}
      : { flowTtlMs: options.flowTtlMs }),
    ...(options?.sessionTtlMs === undefined
      ? {}
      : { sessionTtlMs: options.sessionTtlMs }),
    ...(options?.webauthnFunctions === undefined
      ? {}
      : { webauthnFunctions: options.webauthnFunctions }),
    ...(options?.webauthnExpectedOrigin === undefined
      ? {}
      : { webauthnExpectedOrigin: options.webauthnExpectedOrigin }),
    ...(options?.beforePlanReturn === undefined
      ? {}
      : { beforePlanReturn: options.beforePlanReturn }),
    ...(options?.beforePlanChangeCommit === undefined
      ? {}
      : { beforePlanChangeCommit: options.beforePlanChangeCommit }),
    ...(options?.beforeResetCommit === undefined
      ? {}
      : { beforeResetCommit: options.beforeResetCommit }),
    ...(options?.beforeSessionIssue === undefined
      ? {}
      : { beforeSessionIssue: options.beforeSessionIssue }),
  });
  const app = createAuthApp({
    authCoordinator,
    ...(options?.reportError === undefined
      ? {}
      : { reportError: options.reportError }),
  });
  return {
    app,
    authCoordinator,
    clock,
    repository,
    successfulTotpAdvances,
    close: () => database.close(),
  };
}

export function currentTotp(fixture: AuthFixture, offsetMs = 0): string {
  return createTotp(TEST_TOTP_SECRET, LAB_ACCOUNT_EMAIL).generate({
    timestamp: fixture.clock.now().getTime() + offsetMs,
  });
}

export function readFlowId(response: request.Response): string {
  const body: unknown = response.body;
  return z.object({ flowId: z.string() }).passthrough().parse(body).flowId;
}

export function readFactor(response: request.Response): "totp" | "webauthn" {
  const body: unknown = response.body;
  return z
    .object({ factor: z.enum(["totp", "webauthn"]) })
    .passthrough()
    .parse(body).factor;
}

export function readSetCookies(response: request.Response): string[] {
  const headers: unknown = response.headers;
  return z
    .object({ "set-cookie": z.array(z.string()) })
    .passthrough()
    .parse(headers)["set-cookie"];
}

export function readSessionCookie(response: request.Response): string {
  const firstCookie = readSetCookies(response)[0];
  if (firstCookie === undefined) {
    throw new Error("The response did not set the SWDS session cookie.");
  }
  const cookie = firstCookie.split(";", 1)[0];
  if (cookie === undefined) throw new Error("The session cookie is malformed.");
  return cookie;
}

export async function beginPasswordLogin(
  fixture: AuthFixture,
): Promise<request.Response> {
  const { default: requestClient } = await import("supertest");
  return requestClient(fixture.app)
    .post("/api/auth/password")
    .set("Origin", SWDS_ORIGIN)
    .send({ username: LAB_ACCOUNT_EMAIL, password: TEST_PASSWORD });
}

const TEST_PASSWORD_HASH = createLegacyPasswordHash(TEST_PASSWORD);

function createLegacyPasswordHash(password: string): string {
  const salt = Buffer.alloc(16, 11);
  const hash = scryptSync(password, salt, 64, {
    N: 16_384,
    r: 8,
    p: 1,
    maxmem: 32 * 1024 * 1024,
  });
  return [
    "scrypt-v1",
    "N=16384",
    "r=8",
    "p=1",
    salt.toString("base64url"),
    hash.toString("base64url"),
  ].join("$");
}
