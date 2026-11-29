import { z } from "zod";

import { authModeSchema } from "./contracts.js";

export const resetOperationIdSchema = z.uuid();

export const controlResetRequestSchema = z
  .object({
    operationId: resetOperationIdSchema,
    mode: authModeSchema,
  })
  .strict();

export const controlResetResponseSchema = z
  .object({
    reset: z.literal(true),
    operationId: resetOperationIdSchema,
    mode: authModeSchema,
    authGeneration: z.number().int().positive(),
  })
  .strict();

export const controlReadinessResponseSchema = z
  .object({
    ready: z.boolean(),
    mode: authModeSchema,
    authGeneration: z.number().int().positive(),
    passkeyRegistered: z.boolean(),
  })
  .strict();

export type ControlResetRequest = z.infer<typeof controlResetRequestSchema>;
export type ControlResetResponse = z.infer<typeof controlResetResponseSchema>;
export type ControlReadinessResponse = z.infer<
  typeof controlReadinessResponseSchema
>;
