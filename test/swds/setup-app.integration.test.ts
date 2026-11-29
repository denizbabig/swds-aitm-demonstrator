import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import request from "supertest";
import { z } from "zod";

import { FixedClock } from "../../src/shared/clock.js";
import { AuthCoordinator } from "../../src/swds/auth-coordinator.js";
import {
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
  SWDS_ORIGIN,
  SWDS_RP_ID,
} from "../../src/swds/config.js";
import { PasskeyRegistrationService } from "../../src/swds/passkey-registration.js";
import { applyMigrations } from "../../src/swds/persistence/database.js";
import { LabRepository } from "../../src/swds/persistence/repository.js";
import { createSetupApps } from "../../src/swds/setup-app.js";

void describe("passkey setup HTTP boundary", () => {
  void it("keeps the control operation out of the public app", async () => {
    const fixture = createFixture();
    try {
      const publicResponse = await request(fixture.publicApp)
        .post("/internal/lab/passkey-enrollment")
        .send({});
      assert.equal(publicResponse.status, 404);

      const controlResponse = await request(fixture.controlApp)
        .post("/internal/lab/passkey-enrollment")
        .send({});
      assert.equal(controlResponse.status, 201);
      assert.equal(
        new URL(parseEnrollment(controlResponse.body).setupUrl).origin,
        SWDS_ORIGIN,
      );
    } finally {
      fixture.close();
    }
  });

  void it("rejects browser-originated and non-JSON control requests", async () => {
    const fixture = createFixture();
    try {
      const browserRequest = await request(fixture.controlApp)
        .post("/internal/lab/passkey-enrollment")
        .set("Origin", "https://attacker.example")
        .send({});
      assert.equal(browserRequest.status, 400);

      const formRequest = await request(fixture.controlApp)
        .post("/internal/lab/passkey-enrollment")
        .type("form")
        .send({});
      assert.equal(formRequest.status, 400);
    } finally {
      fixture.close();
    }
  });

  void it("requires the exact SWDS origin and strict request fields", async () => {
    const fixture = createFixture();
    try {
      const enrollment = await request(fixture.controlApp)
        .post("/internal/lab/passkey-enrollment")
        .send({});
      const token = requiredToken(parseEnrollment(enrollment.body).setupUrl);

      const missingOrigin = await request(fixture.publicApp)
        .post("/api/lab/passkey/registration/options")
        .send({ token });
      assert.equal(missingOrigin.status, 400);
      assert.deepEqual(missingOrigin.body, { error: "invalid_request" });

      const foreignOrigin = await request(fixture.publicApp)
        .post("/api/lab/passkey/registration/options")
        .set("Origin", "https://swds-login.test")
        .send({ token });
      assert.equal(foreignOrigin.status, 400);

      const extraField = await request(fixture.publicApp)
        .post("/api/lab/passkey/registration/options")
        .set("Origin", SWDS_ORIGIN)
        .send({ token, rpID: "example.com" });
      assert.equal(extraField.status, 400);

      const accepted = await request(fixture.publicApp)
        .post("/api/lab/passkey/registration/options")
        .set("Origin", SWDS_ORIGIN)
        .send({ token });
      assert.equal(accepted.status, 200);
      assert.equal(parseRegistrationOptions(accepted.body).rp.id, SWDS_RP_ID);
    } finally {
      fixture.close();
    }
  });

  void it("rejects oversized JSON before it reaches the registration service", async () => {
    const fixture = createFixture();
    try {
      const response = await request(fixture.publicApp)
        .post("/api/lab/passkey/registration/options")
        .set("Origin", SWDS_ORIGIN)
        .set("Content-Type", "application/json")
        .send(JSON.stringify({ token: "A".repeat(70_000) }));
      assert.equal(response.status, 413);
      assert.deepEqual(response.body, { error: "invalid_request" });
    } finally {
      fixture.close();
    }
  });

  void it("rate-limits repeated setup requests by connection identity", async () => {
    const fixture = createFixture();
    try {
      const enrollment = await request(fixture.controlApp)
        .post("/internal/lab/passkey-enrollment")
        .send({});
      const token = requiredToken(parseEnrollment(enrollment.body).setupUrl);

      let response: request.Response | undefined;
      for (let attempt = 0; attempt < 21; attempt += 1) {
        response = await request(fixture.publicApp)
          .post("/api/lab/passkey/registration/options")
          .set("Origin", SWDS_ORIGIN)
          .send({ token });
      }

      assert.equal(response?.status, 429);
      assert.deepEqual(response?.body, { error: "rate_limited" });
    } finally {
      fixture.close();
    }
  });

  void it("does not reflect the enrollment token and sends restrictive browser headers", async () => {
    const fixture = createFixture();
    try {
      const response = await request(fixture.publicApp).get(
        "/lab/passkey/setup?token=do-not-reflect-this-token",
      );
      assert.equal(response.status, 200);
      assert.equal(response.text.includes("do-not-reflect-this-token"), false);
      assert.equal(response.headers["referrer-policy"], "no-referrer");
      assert.match(
        response.headers["content-security-policy"] as string,
        /default-src 'none'/,
      );
      assert.equal(response.headers["x-powered-by"], undefined);
      assert.match(
        response.text,
        /href="\/assets\/styles\/passkey-enrollment\.css"/,
      );
    } finally {
      fixture.close();
    }
  });

  void it("returns only a generic error when the verifier dependency fails", async () => {
    const reported: unknown[] = [];
    const fixture = createFixture({
      reportError: (error) => reported.push(error),
      failGeneration: true,
    });
    try {
      const enrollment = await request(fixture.controlApp)
        .post("/internal/lab/passkey-enrollment")
        .send({});
      const response = await request(fixture.publicApp)
        .post("/api/lab/passkey/registration/options")
        .set("Origin", SWDS_ORIGIN)
        .send({
          token: requiredToken(parseEnrollment(enrollment.body).setupUrl),
        });

      assert.equal(response.status, 500);
      assert.deepEqual(response.body, { error: "internal_error" });
      assert.equal(
        response.text.includes("sensitive dependency detail"),
        false,
      );
      assert.equal(reported.length, 1);
    } finally {
      fixture.close();
    }
  });
});

function createFixture(options?: {
  reportError?: (error: unknown) => void;
  failGeneration?: boolean;
}) {
  const database = new DatabaseSync(":memory:");
  applyMigrations(database);
  const repository = new LabRepository(database);
  repository.insertAccount({
    email: LAB_ACCOUNT_EMAIL,
    displayName: LAB_ACCOUNT_DISPLAY_NAME,
    passwordHash: "test-hash",
    totpSecret: "JBSWY3DPEHPK3PXP",
    createdAt: "2026-10-25T12:00:00.000Z",
  });
  const service = new PasskeyRegistrationService(
    repository,
    new FixedClock(new Date("2026-10-25T12:00:00.000Z")),
    {
      generateOptions: async (generationOptions) => {
        if (options?.failGeneration)
          throw new Error("sensitive dependency detail");
        const { generateRegistrationOptions } =
          await import("@simplewebauthn/server");
        return generateRegistrationOptions(generationOptions);
      },
      verifyResponse: () => Promise.resolve({ verified: false }),
    },
  );
  const apps = createSetupApps({
    authCoordinator: new AuthCoordinator(repository),
    registrationService: service,
    ...(options?.reportError === undefined
      ? {}
      : { reportError: options.reportError }),
  });
  return { ...apps, close: () => database.close() };
}

function requiredToken(url: string): string {
  const token = new URL(url).searchParams.get("token");
  assert.ok(token);
  return token;
}

function parseEnrollment(body: unknown): {
  setupUrl: string;
  expiresAt: string;
} {
  return z
    .object({ setupUrl: z.string().url(), expiresAt: z.string().datetime() })
    .strict()
    .parse(body);
}

function parseRegistrationOptions(body: unknown): { rp: { id: string } } {
  return z
    .object({ rp: z.object({ id: z.string() }).passthrough() })
    .passthrough()
    .parse(body);
}
