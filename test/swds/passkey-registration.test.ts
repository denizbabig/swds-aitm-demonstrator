import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import type {
  RegistrationResponseJSON,
  VerifiedRegistrationResponse,
  VerifyRegistrationResponseOpts,
} from "@simplewebauthn/server";
import { COSEALG } from "@simplewebauthn/server/helpers";

import { FixedClock } from "../../src/shared/clock.js";
import { DomainError } from "../../src/shared/errors.js";
import {
  ENROLLMENT_TTL_MS,
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
  SWDS_ORIGIN,
  SWDS_RP_ID,
} from "../../src/swds/config.js";
import { PasskeyRegistrationService } from "../../src/swds/passkey-registration.js";
import { applyMigrations } from "../../src/swds/persistence/database.js";
import { LabRepository } from "../../src/swds/persistence/repository.js";

void describe("passkey registration", () => {
  void it("binds one credential to the issued challenge, exact origin and RP ID", async () => {
    const fixture = createFixture();
    try {
      const window = await fixture.service.openEnrollment();
      const token = new URL(window.setupUrl).searchParams.get("token");
      assert.ok(token);
      assert.equal(new URL(window.setupUrl).origin, SWDS_ORIGIN);

      const options = await fixture.service.createOptions(token);
      assert.equal(options.rp.id, SWDS_RP_ID);
      assert.equal(options.user.name, LAB_ACCOUNT_EMAIL);
      assert.deepEqual(
        options.pubKeyCredParams.map((parameter) => parameter.alg),
        [COSEALG.ES256],
      );
      assert.equal(options.authenticatorSelection?.residentKey, "required");
      assert.equal(
        options.authenticatorSelection?.userVerification,
        "required",
      );

      await fixture.service.verify(token, registrationResponse);
      assert.equal(
        fixture.capturedVerification?.expectedChallenge,
        options.challenge,
      );
      assert.equal(fixture.capturedVerification?.expectedOrigin, SWDS_ORIGIN);
      assert.equal(fixture.capturedVerification?.expectedRPID, SWDS_RP_ID);
      assert.equal(fixture.capturedVerification?.requireUserVerification, true);
      assert.deepEqual(fixture.capturedVerification?.supportedAlgorithmIDs, [
        COSEALG.ES256,
      ]);

      const credential = fixture.repository.getCredential();
      assert.ok(credential);
      assert.equal(credential.credentialId, "credential-id");
      assert.deepEqual([...credential.publicKey], [1, 2, 3, 4]);
      assert.deepEqual(credential.transports, ["internal"]);
      await assertDomainError(
        fixture.service.verify(token, registrationResponse),
        "invalid_enrollment",
      );
    } finally {
      fixture.close();
    }
  });

  void it("rejects expired, unknown, premature and repeatedly-used enrollment tokens", async () => {
    const fixture = createFixture();
    try {
      const first = await fixture.service.openEnrollment();
      const firstToken = requiredToken(first.setupUrl);
      await assertDomainError(
        fixture.service.verify(firstToken, registrationResponse),
        "invalid_enrollment",
      );
      await fixture.service.createOptions(firstToken);
      await assertDomainError(
        fixture.service.createOptions(firstToken),
        "invalid_enrollment",
      );

      const second = await fixture.service.openEnrollment();
      const secondToken = requiredToken(second.setupUrl);
      fixture.clock.advance(ENROLLMENT_TTL_MS);
      await assertDomainError(
        fixture.service.createOptions(secondToken),
        "enrollment_expired",
      );
      await assertDomainError(
        fixture.service.createOptions("A".repeat(43)),
        "invalid_enrollment",
      );
    } finally {
      fixture.close();
    }
  });

  void it("fails closed when the WebAuthn verifier rejects the response", async () => {
    const fixture = createFixture({ verified: false });
    try {
      const token = requiredToken(
        (await fixture.service.openEnrollment()).setupUrl,
      );
      await fixture.service.createOptions(token);
      await assertDomainError(
        fixture.service.verify(token, registrationResponse),
        "invalid_registration",
      );
      assert.equal(fixture.repository.getCredential(), null);
    } finally {
      fixture.close();
    }
  });

  void it("serializes parallel verification so exactly one call consumes the token", async () => {
    const gate = deferred<void>();
    const fixture = createFixture({ gate: gate.promise });
    try {
      const token = requiredToken(
        (await fixture.service.openEnrollment()).setupUrl,
      );
      await fixture.service.createOptions(token);

      const first = fixture.service.verify(token, registrationResponse);
      const second = fixture.service.verify(token, registrationResponse);
      gate.resolve();
      const results = await Promise.allSettled([first, second]);

      assert.equal(
        results.filter((result) => result.status === "fulfilled").length,
        1,
      );
      const rejected = results.find((result) => result.status === "rejected");
      assert.ok(rejected?.status === "rejected");
      assert.ok(rejected.reason instanceof DomainError);
      assert.equal(rejected.reason.code, "invalid_enrollment");
      assert.ok(fixture.repository.getCredential());
    } finally {
      fixture.close();
    }
  });

  void it("refuses to open another enrollment after a credential exists", async () => {
    const fixture = createFixture();
    try {
      const token = requiredToken(
        (await fixture.service.openEnrollment()).setupUrl,
      );
      await fixture.service.createOptions(token);
      await fixture.service.verify(token, registrationResponse);
      await assertDomainError(
        fixture.service.openEnrollment(),
        "passkey_already_registered",
      );
    } finally {
      fixture.close();
    }
  });
});

function createFixture(verificationOptions?: {
  verified?: boolean;
  gate?: Promise<void>;
}): {
  service: PasskeyRegistrationService;
  repository: LabRepository;
  clock: FixedClock;
  capturedVerification: VerifyRegistrationResponseOpts | null;
  close: () => void;
} {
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
  const clock = new FixedClock(new Date("2026-10-25T12:00:00.000Z"));
  const fixture = {
    service: undefined as unknown as PasskeyRegistrationService,
    repository,
    clock,
    capturedVerification: null as VerifyRegistrationResponseOpts | null,
    close: () => database.close(),
  };
  fixture.service = new PasskeyRegistrationService(repository, clock, {
    generateOptions: async (options) => {
      const { generateRegistrationOptions } =
        await import("@simplewebauthn/server");
      return generateRegistrationOptions(options);
    },
    verifyResponse: async (options) => {
      fixture.capturedVerification = options;
      await verificationOptions?.gate;
      return verificationOptions?.verified === false
        ? ({ verified: false } satisfies VerifiedRegistrationResponse)
        : successfulVerification;
    },
  });
  return fixture;
}

async function assertDomainError(
  operation: Promise<unknown>,
  expectedCode: DomainError["code"],
): Promise<void> {
  await assert.rejects(operation, (error: unknown) => {
    assert.ok(error instanceof DomainError);
    assert.equal(error.code, expectedCode);
    return true;
  });
}

function requiredToken(url: string): string {
  const token = new URL(url).searchParams.get("token");
  assert.ok(token);
  return token;
}

function deferred<T>(): {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
} {
  let resolve!: (value: T | PromiseLike<T>) => void;
  const promise = new Promise<T>((promiseResolve) => {
    resolve = promiseResolve;
  });
  return { promise, resolve };
}

const registrationResponse: RegistrationResponseJSON = {
  id: "credential-id",
  rawId: "credential-id",
  response: {
    clientDataJSON: "client-data",
    attestationObject: "attestation",
    transports: ["internal"],
  },
  clientExtensionResults: { credProps: { rk: true } },
  type: "public-key",
};

const successfulVerification: VerifiedRegistrationResponse = {
  verified: true,
  registrationInfo: {
    fmt: "none",
    aaguid: "00000000-0000-0000-0000-000000000000",
    credential: {
      id: "credential-id",
      publicKey: new Uint8Array([1, 2, 3, 4]),
      counter: 0,
      transports: ["internal"],
    },
    credentialType: "public-key",
    attestationObject: new Uint8Array(),
    userVerified: true,
    credentialDeviceType: "multiDevice",
    credentialBackedUp: true,
    origin: SWDS_ORIGIN,
    rpID: SWDS_RP_ID,
  },
};
