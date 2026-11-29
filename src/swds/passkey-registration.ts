import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  type PublicKeyCredentialCreationOptionsJSON,
  type RegistrationResponseJSON,
  type VerifiedRegistrationResponse,
} from "@simplewebauthn/server";
import { COSEALG } from "@simplewebauthn/server/helpers";

import type { Clock } from "../shared/clock.js";
import { systemClock } from "../shared/clock.js";
import { DomainError } from "../shared/errors.js";
import { ReadWriteLock } from "../shared/rw-lock.js";
import {
  ENROLLMENT_TTL_MS,
  SWDS_ORIGIN,
  SWDS_RP_ID,
  SWDS_RP_NAME,
} from "./config.js";
import type { LabRepository } from "./persistence/repository.js";

type EnrollmentState = {
  tokenDigest: Buffer;
  expiresAt: number;
  challenge: string | null;
};

type RegistrationFunctions = {
  generateOptions: typeof generateRegistrationOptions;
  verifyResponse: typeof verifyRegistrationResponse;
};

const SUPPORTED_ALGORITHMS = [COSEALG.ES256];

export type EnrollmentWindow = {
  setupUrl: string;
  expiresAt: string;
};

export class PasskeyRegistrationService {
  #activeEnrollment: EnrollmentState | null = null;
  readonly #lock = new ReadWriteLock();

  constructor(
    private readonly repository: LabRepository,
    private readonly clock: Clock = systemClock,
    private readonly functions: RegistrationFunctions = {
      generateOptions: generateRegistrationOptions,
      verifyResponse: verifyRegistrationResponse,
    },
    private readonly expectedOrigin: string = SWDS_ORIGIN,
  ) {}

  async openEnrollment(): Promise<EnrollmentWindow> {
    return this.#lock.withWrite(() => {
      if (this.repository.getCredential() !== null) {
        throw new DomainError(
          "passkey_already_registered",
          "A passkey is already registered for the lab account.",
        );
      }

      const token = randomBytes(32).toString("base64url");
      const expiresAt = this.clock.now().getTime() + ENROLLMENT_TTL_MS;
      this.#activeEnrollment = {
        tokenDigest: digestToken(token),
        expiresAt,
        challenge: null,
      };

      return {
        setupUrl: `${SWDS_ORIGIN}/lab/passkey/setup?token=${encodeURIComponent(token)}`,
        expiresAt: new Date(expiresAt).toISOString(),
      };
    });
  }

  async createOptions(
    token: string,
  ): Promise<PublicKeyCredentialCreationOptionsJSON> {
    return this.#lock.withWrite(async () => {
      const enrollment = this.#requireEnrollment(token);
      if (enrollment.challenge !== null) {
        throw new DomainError(
          "invalid_enrollment",
          "Registration options were already issued.",
        );
      }

      const account = this.repository.getAccount();
      if (account === null) {
        throw new DomainError(
          "invalid_enrollment",
          "The lab account has not been seeded.",
        );
      }

      const options = await this.functions.generateOptions({
        rpName: SWDS_RP_NAME,
        rpID: SWDS_RP_ID,
        userID: new TextEncoder().encode(account.id),
        userName: account.email,
        userDisplayName: account.displayName,
        timeout: ENROLLMENT_TTL_MS,
        attestationType: "none",
        authenticatorSelection: {
          residentKey: "required",
          userVerification: "required",
        },
        preferredAuthenticatorType: "localDevice",
        supportedAlgorithmIDs: SUPPORTED_ALGORITHMS,
      });
      enrollment.challenge = options.challenge;
      return options;
    });
  }

  async verify(
    token: string,
    response: RegistrationResponseJSON,
  ): Promise<void> {
    await this.#lock.withWrite(async () => {
      const enrollment = this.#requireEnrollment(token);
      if (enrollment.challenge === null) {
        throw new DomainError(
          "invalid_enrollment",
          "Registration options were not issued.",
        );
      }

      let verification: VerifiedRegistrationResponse;
      try {
        verification = await this.functions.verifyResponse({
          response,
          expectedChallenge: enrollment.challenge,
          expectedOrigin: this.expectedOrigin,
          expectedRPID: SWDS_RP_ID,
          requireUserPresence: true,
          requireUserVerification: true,
          supportedAlgorithmIDs: SUPPORTED_ALGORITHMS,
        });
      } catch {
        throw new DomainError(
          "invalid_registration",
          "The registration response was rejected.",
        );
      }

      if (!verification.verified) {
        throw new DomainError(
          "invalid_registration",
          "The registration response was rejected.",
        );
      }

      const { credential, credentialDeviceType, credentialBackedUp } =
        verification.registrationInfo;
      this.repository.insertCredential({
        credentialId: credential.id,
        publicKey: credential.publicKey,
        counter: credential.counter,
        deviceType: credentialDeviceType,
        backedUp: credentialBackedUp,
        transports: credential.transports ?? response.response.transports ?? [],
        createdAt: this.clock.now().toISOString(),
      });
      this.#activeEnrollment = null;
    });
  }

  #requireEnrollment(token: string): EnrollmentState {
    const enrollment = this.#activeEnrollment;
    if (enrollment === null || !matchesToken(enrollment.tokenDigest, token)) {
      throw new DomainError(
        "invalid_enrollment",
        "The enrollment token is invalid.",
      );
    }
    if (this.clock.now().getTime() >= enrollment.expiresAt) {
      this.#activeEnrollment = null;
      throw new DomainError(
        "enrollment_expired",
        "The enrollment token has expired.",
      );
    }
    return enrollment;
  }
}

function digestToken(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}

function matchesToken(expectedDigest: Buffer, token: string): boolean {
  const actualDigest = digestToken(token);
  return (
    actualDigest.length === expectedDigest.length &&
    timingSafeEqual(actualDigest, expectedDigest)
  );
}
