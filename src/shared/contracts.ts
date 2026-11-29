import { z } from "zod";

import { attemptIdSchema, runIdSchema } from "./id-contracts.js";

export const authModeSchema = z.enum(["totp", "webauthn"]);
export type AuthMode = z.infer<typeof authModeSchema>;

export const prepareRequestSchema = z
  .object({
    mode: authModeSchema,
  })
  .strict();

export const relayStartRequestSchema = z
  .object({
    runId: runIdSchema,
    username: z.string().email().max(254),
    password: z.string().min(1).max(256),
  })
  .strict();

export const relayTotpRequestSchema = z
  .object({
    runId: runIdSchema,
    attemptId: attemptIdSchema,
    code: z.string().regex(/^\d{6}$/),
  })
  .strict();

export const relayReadPlanRequestSchema = z
  .object({
    runId: runIdSchema,
    attemptId: attemptIdSchema,
  })
  .strict();

export const clientEventSchema = z
  .object({
    runId: runIdSchema,
    attemptId: attemptIdSchema,
    event: z.literal("webauthn_blocked_by_browser"),
  })
  .strict();

export const publicEventStateSchema = z.enum([
  "started",
  "password_accepted",
  "factor_requested",
  "factor_accepted",
  "session_received",
  "resource_retrieved",
  "blocked_by_browser",
  "failed",
]);

export const publicEventSchema = z
  .object({
    runId: runIdSchema,
    attemptId: attemptIdSchema,
    state: publicEventStateSchema,
    occurredAt: z.string().datetime({ offset: true }),
    display: z
      .object({
        maskedIdentity: z.string().max(254).optional(),
        // Vom Relay abgegriffene Klartext-Werte für den Live-Mitschnitt im
        // Angreifer-Portal. Zulässig, weil alle Konten fiktiv sind und Relay
        // wie Dashboard nur an 127.0.0.1 binden (siehe AGENTS.md, Deniz 22.11.).
        identity: z.string().max(254).optional(),
        password: z.string().max(256).optional(),
        totpCode: z
          .string()
          .regex(/^\d{6}$/)
          .optional(),
        sessionCookie: z.string().max(2048).optional(),
        sessionFingerprint: z
          .string()
          .regex(/^[a-f0-9]{12}$/)
          .optional(),
        result: z.enum(["pending", "accepted", "blocked", "failed"]).optional(),
      })
      .strict(),
  })
  .strict();

export type PublicEvent = z.infer<typeof publicEventSchema>;
