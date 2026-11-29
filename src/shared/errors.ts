export const errorCodes = [
  "invalid_request",
  "invalid_state",
  "reset_in_progress",
  "stale_run",
  "invalid_enrollment",
  "enrollment_expired",
  "passkey_already_registered",
  "invalid_registration",
  "invalid_credentials",
  "invalid_or_expired_totp",
  "invalid_or_expired_webauthn",
  "session_required",
  "rate_limited",
  "not_found",
  "internal_error",
] as const;

export type ErrorCode = (typeof errorCodes)[number];

export function statusForErrorCode(code: ErrorCode): number {
  const statuses: Record<ErrorCode, number> = {
    invalid_request: 400,
    invalid_state: 409,
    reset_in_progress: 409,
    stale_run: 410,
    invalid_enrollment: 400,
    enrollment_expired: 410,
    passkey_already_registered: 409,
    invalid_registration: 401,
    invalid_credentials: 401,
    invalid_or_expired_totp: 401,
    invalid_or_expired_webauthn: 401,
    session_required: 401,
    rate_limited: 429,
    not_found: 404,
    internal_error: 500,
  };
  return statuses[code];
}

export class DomainError extends Error {
  constructor(
    readonly code: ErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "DomainError";
  }
}
