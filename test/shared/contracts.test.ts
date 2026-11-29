import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  clientEventSchema,
  prepareRequestSchema,
  publicEventSchema,
  relayStartRequestSchema,
  relayTotpRequestSchema,
} from "../../src/shared/contracts.js";
import { createAttemptId, createRunId } from "../../src/shared/ids.js";

void describe("shared request contracts", () => {
  const runId = createRunId();
  const attemptId = createAttemptId();

  void it("accepts only the two laboratory modes", () => {
    assert.deepEqual(prepareRequestSchema.parse({ mode: "totp" }), {
      mode: "totp",
    });
    assert.deepEqual(prepareRequestSchema.parse({ mode: "webauthn" }), {
      mode: "webauthn",
    });
    assert.equal(
      prepareRequestSchema.safeParse({ mode: "sms" }).success,
      false,
    );
  });

  void it("rejects free targets, paths, redirects and unknown fields", () => {
    const base = {
      runId,
      username: "m.mueller@swds.test",
      password: "labor-passwort",
    };

    for (const extra of [
      { target: "https://example.com" },
      { host: "example.com" },
      { path: "/admin" },
      { redirect: "https://example.com" },
    ]) {
      assert.equal(
        relayStartRequestSchema.safeParse({ ...base, ...extra }).success,
        false,
      );
    }
  });

  void it("applies small field limits before values enter the relay", () => {
    assert.equal(
      relayStartRequestSchema.safeParse({
        runId,
        username: `${"a".repeat(245)}@swds.test`,
        password: "x",
      }).success,
      false,
    );
    assert.equal(
      relayStartRequestSchema.safeParse({
        runId,
        username: "m.mueller@swds.test",
        password: "x".repeat(257),
      }).success,
      false,
    );
  });

  void it("accepts only six decimal TOTP digits", () => {
    const request = { runId, attemptId, code: "123456" };
    assert.equal(relayTotpRequestSchema.safeParse(request).success, true);

    for (const code of ["12345", "1234567", "12345a", " 123456"] as const) {
      assert.equal(
        relayTotpRequestSchema.safeParse({ ...request, code }).success,
        false,
      );
    }
  });

  void it("accepts only the documented browser event", () => {
    assert.equal(
      clientEventSchema.safeParse({
        runId,
        attemptId,
        event: "webauthn_blocked_by_browser",
      }).success,
      true,
    );
    assert.equal(
      clientEventSchema.safeParse({
        runId,
        attemptId,
        event: "assertion_received",
      }).success,
      false,
    );
  });

  void it("carries the captured relay values but still rejects unknown or malformed fields", () => {
    const base = {
      runId,
      attemptId,
      state: "session_received",
      occurredAt: "2026-10-25T12:00:00.000+00:00",
    };

    // Die abgegriffenen Klartext-Werte sind jetzt Teil des Ereignisses.
    assert.equal(
      publicEventSchema.safeParse({
        ...base,
        display: {
          result: "accepted",
          identity: "m.mueller@swds.test",
          password: "labor-passwort",
          totpCode: "123456",
          sessionCookie: "swds_session=abc123",
          sessionFingerprint: "a1b2c3d4e5f6",
        },
      }).success,
      true,
    );

    // Unbekannte Felder und frei wählbare Log-Texte bleiben verboten (strict).
    for (const unknown of [
      { code: "123456" },
      { cookie: "swds_session=secret" },
      { message: "raw upstream error" },
    ]) {
      assert.equal(
        publicEventSchema.safeParse({
          ...base,
          display: { result: "accepted", ...unknown },
        }).success,
        false,
      );
    }

    // Fehlgeformte Werte werden weiter abgewiesen.
    for (const malformed of [
      { totpCode: "12345" },
      { totpCode: "abcdef" },
      { password: "x".repeat(257) },
      { identity: "x".repeat(255) },
    ]) {
      assert.equal(
        publicEventSchema.safeParse({
          ...base,
          display: { result: "accepted", ...malformed },
        }).success,
        false,
      );
    }
  });
});
