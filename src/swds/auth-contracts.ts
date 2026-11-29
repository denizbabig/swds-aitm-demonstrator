import { z } from "zod";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";

import { flowIdSchema } from "../shared/ids.js";

export const passwordLoginRequestSchema = z
  .object({
    username: z.string().trim().toLowerCase().email().max(254),
    password: z.string().min(1).max(256),
  })
  .strict();

export const totpLoginRequestSchema = z
  .object({
    flowId: flowIdSchema,
    code: z.string().regex(/^\d{6}$/),
  })
  .strict();

const base64UrlSchema = z
  .string()
  .min(1)
  .max(16_384)
  .regex(/^[A-Za-z0-9_-]+$/);

export const webauthnOptionsRequestSchema = z
  .object({ flowId: flowIdSchema })
  .strict();

const authenticationResponseSchema = z
  .object({
    id: base64UrlSchema,
    rawId: base64UrlSchema,
    response: z
      .object({
        clientDataJSON: base64UrlSchema,
        authenticatorData: base64UrlSchema,
        signature: base64UrlSchema,
        userHandle: base64UrlSchema.optional(),
      })
      .strict(),
    authenticatorAttachment: z.enum(["cross-platform", "platform"]).optional(),
    clientExtensionResults: z.object({}).strict(),
    type: z.literal("public-key"),
  })
  .strict()
  .transform((value) => value as AuthenticationResponseJSON);

export const webauthnVerifyRequestSchema = z
  .object({
    flowId: flowIdSchema,
    response: authenticationResponseSchema,
  })
  .strict();
