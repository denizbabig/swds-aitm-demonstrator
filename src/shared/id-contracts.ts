import { z } from "zod";

const randomPart = "[A-Za-z0-9_-]{24}";

export const runIdSchema = z
  .string()
  .regex(new RegExp(`^run_${randomPart}$`))
  .brand<"RunId">();
export const attemptIdSchema = z
  .string()
  .regex(new RegExp(`^attempt_${randomPart}$`))
  .brand<"AttemptId">();
export const flowIdSchema = z
  .string()
  .regex(new RegExp(`^flow_${randomPart}$`))
  .brand<"FlowId">();
export const sessionIdSchema = z
  .string()
  .regex(new RegExp(`^session_${randomPart}$`))
  .brand<"SessionId">();

export type RunId = z.infer<typeof runIdSchema>;
export type AttemptId = z.infer<typeof attemptIdSchema>;
export type FlowId = z.infer<typeof flowIdSchema>;
export type SessionId = z.infer<typeof sessionIdSchema>;
