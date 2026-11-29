import { randomBytes } from "node:crypto";

import {
  attemptIdSchema,
  flowIdSchema,
  runIdSchema,
  sessionIdSchema,
  type AttemptId,
  type FlowId,
  type RunId,
  type SessionId,
} from "./id-contracts.js";

export * from "./id-contracts.js";

function createId(prefix: "run" | "attempt" | "flow" | "session"): string {
  return `${prefix}_${randomBytes(18).toString("base64url")}`;
}

export function createRunId(): RunId {
  return runIdSchema.parse(createId("run"));
}

export function createAttemptId(): AttemptId {
  return attemptIdSchema.parse(createId("attempt"));
}

export function createFlowId(): FlowId {
  return flowIdSchema.parse(createId("flow"));
}

export function createSessionId(): SessionId {
  return sessionIdSchema.parse(createId("session"));
}
