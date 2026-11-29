import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import { z } from "zod";

export const enrollmentTokenSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/);

const transportSchema = z.enum([
  "ble",
  "cable",
  "hybrid",
  "internal",
  "nfc",
  "smart-card",
  "usb",
]);

const registrationResponseShape = z
  .object({
    id: z.string().min(1).max(2048),
    rawId: z.string().min(1).max(2048),
    response: z
      .object({
        clientDataJSON: z.string().min(1).max(8192),
        attestationObject: z.string().min(1).max(49_152),
        authenticatorData: z.string().min(1).max(8192).optional(),
        transports: z.array(transportSchema).max(8).optional(),
        publicKeyAlgorithm: z.number().int().optional(),
        publicKey: z.string().min(1).max(8192).optional(),
      })
      .strict(),
    authenticatorAttachment: z.enum(["cross-platform", "platform"]).optional(),
    clientExtensionResults: z
      .object({
        credProps: z
          .object({
            rk: z.boolean().optional(),
          })
          .strict()
          .optional(),
      })
      .strict(),
    type: z.literal("public-key"),
  })
  .strict();

export const registrationResponseSchema = registrationResponseShape.transform(
  (value) => value as RegistrationResponseJSON,
);

export const registrationOptionsRequestSchema = z
  .object({
    token: enrollmentTokenSchema,
  })
  .strict();

export const registrationVerifyRequestSchema = z
  .object({
    token: enrollmentTokenSchema,
    response: registrationResponseSchema,
  })
  .strict();

export const openEnrollmentRequestSchema = z.object({}).strict();
