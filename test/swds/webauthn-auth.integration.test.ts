import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  generateAuthenticationOptions,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type VerifiedAuthenticationResponse,
  type VerifyAuthenticationResponseOpts,
} from "@simplewebauthn/server";
import request from "supertest";

import { SWDS_ORIGIN, SWDS_RP_ID } from "../../src/swds/config.js";
import {
  beginPasswordLogin,
  createAuthFixture,
  readFlowId,
  readSessionCookie,
} from "./auth-fixture.js";

void describe("SWDS WebAuthn authentication", () => {
  void it("binds options and verification to the flow, credential, origin and RP ID", async () => {
    const captured: { value: VerifyAuthenticationResponseOpts | null } = {
      value: null,
    };
    const fixture = createAuthFixture({
      mode: "webauthn",
      webauthnFunctions: {
        generateOptions: generateAuthenticationOptions,
        verifyResponse: (options) => {
          captured.value = options;
          return Promise.resolve(successfulVerification({ newCounter: 1 }));
        },
      },
    });
    try {
      const password = await beginPasswordLogin(fixture);
      const flowId = readFlowId(password);
      const options = await request(fixture.app)
        .post("/api/auth/webauthn/options")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId });

      assert.equal(options.status, 200);
      const optionsBody =
        options.body as unknown as PublicKeyCredentialRequestOptionsJSON;
      assert.equal(optionsBody.rpId, SWDS_RP_ID);
      assert.equal(optionsBody.userVerification, "required");
      assert.deepEqual(optionsBody.allowCredentials, [
        { id: "credential-id", transports: ["internal"], type: "public-key" },
      ]);

      const login = await request(fixture.app)
        .post("/api/auth/webauthn/verify")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId, response: assertionResponse });
      assert.equal(login.status, 200);
      assert.match(readSessionCookie(login), /^swds_session=session_/);
      assert.equal(captured.value?.expectedChallenge, optionsBody.challenge);
      assert.equal(captured.value?.expectedOrigin, SWDS_ORIGIN);
      assert.equal(captured.value?.expectedRPID, SWDS_RP_ID);
      assert.equal(captured.value?.requireUserVerification, true);
      assert.equal(captured.value?.credential.id, "credential-id");
      assert.equal(fixture.repository.getCredential()?.counter, 1);

      const plan = await request(fixture.app)
        .get("/api/plans/demo")
        .set("Cookie", readSessionCookie(login));
      assert.equal(plan.status, 200);
      assert.equal(
        (plan.body as unknown as { id: string }).id,
        "SWDS-DEMO-4711",
      );
    } finally {
      fixture.close();
    }
  });

  void it("consumes the challenge and returns one generic failure for rejected assertions", async () => {
    for (const failure of ["challenge", "origin", "rp-id", "signature"]) {
      const fixture = createAuthFixture({
        mode: "webauthn",
        webauthnFunctions: {
          generateOptions: generateAuthenticationOptions,
          verifyResponse: () =>
            Promise.reject(new Error(`Rejected ${failure}`)),
        },
      });
      try {
        const flowId = readFlowId(await beginPasswordLogin(fixture));
        await issueOptions(fixture, flowId);
        const rejected = await verify(fixture, flowId, assertionResponse);
        assert.equal(rejected.status, 401);
        assert.deepEqual(rejected.body, {
          error: "invalid_or_expired_webauthn",
        });
        assert.equal(rejected.headers["set-cookie"], undefined);

        const repeated = await verify(fixture, flowId, assertionResponse);
        assert.equal(repeated.status, 401);
        assert.deepEqual(repeated.body, {
          error: "invalid_or_expired_webauthn",
        });
      } finally {
        fixture.close();
      }
    }
  });

  void it("rejects an unknown credential, missing UV, mismatched result metadata and a reused counter", async () => {
    const cases: Array<{
      name: string;
      response?: AuthenticationResponseJSON;
      result: VerifiedAuthenticationResponse;
      counter?: number;
    }> = [
      {
        name: "unknown credential",
        response: { ...assertionResponse, id: "unknown", rawId: "unknown" },
        result: successfulVerification({ newCounter: 1 }),
      },
      {
        name: "missing user verification",
        result: successfulVerification({ newCounter: 1, userVerified: false }),
      },
      {
        name: "unverified assertion",
        result: {
          ...successfulVerification({ newCounter: 1 }),
          verified: false,
        },
      },
      {
        name: "wrong verified credential",
        result: successfulVerification({
          credentialID: "other-credential",
          newCounter: 1,
        }),
      },
      {
        name: "wrong verified origin",
        result: successfulVerification({
          newCounter: 1,
          origin: "https://swds-login.test",
        }),
      },
      {
        name: "wrong verified RP ID",
        result: successfulVerification({ newCounter: 1, rpID: "other.test" }),
      },
      {
        name: "reused counter",
        counter: 4,
        result: successfulVerification({ newCounter: 4 }),
      },
    ];

    for (const testCase of cases) {
      const fixture = createAuthFixture({
        mode: "webauthn",
        ...(testCase.counter === undefined
          ? {}
          : { credentialCounter: testCase.counter }),
        webauthnFunctions: {
          generateOptions: generateAuthenticationOptions,
          verifyResponse: () => Promise.resolve(testCase.result),
        },
      });
      try {
        const flowId = readFlowId(await beginPasswordLogin(fixture));
        await issueOptions(fixture, flowId);
        const response = await verify(
          fixture,
          flowId,
          testCase.response ?? assertionResponse,
        );
        assert.equal(response.status, 401, testCase.name);
        assert.equal(response.headers["set-cookie"], undefined, testCase.name);
      } finally {
        fixture.close();
      }
    }
  });

  void it("rejects expired, generation-stale, repeated and malformed option requests", async () => {
    const fixture = createAuthFixture({ mode: "webauthn", flowTtlMs: 1_000 });
    try {
      const repeatedFlow = readFlowId(await beginPasswordLogin(fixture));
      assert.equal((await issueOptions(fixture, repeatedFlow)).status, 200);
      assert.equal((await issueOptions(fixture, repeatedFlow)).status, 401);

      const expiredFlow = readFlowId(await beginPasswordLogin(fixture));
      fixture.clock.advance(1_001);
      assert.equal((await issueOptions(fixture, expiredFlow)).status, 401);

      const staleFlow = readFlowId(await beginPasswordLogin(fixture));
      fixture.repository.incrementAuthGeneration(
        fixture.clock.now().toISOString(),
      );
      assert.equal((await issueOptions(fixture, staleFlow)).status, 401);

      const malformed = await request(fixture.app)
        .post("/api/auth/webauthn/options")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId: staleFlow, target: "https://example.com" });
      assert.equal(malformed.status, 400);

      const foreignOrigin = await request(fixture.app)
        .post("/api/auth/webauthn/options")
        .set("Origin", "https://swds-login.test")
        .send({ flowId: staleFlow });
      assert.equal(foreignOrigin.status, 400);

      const extraVerifyField = await request(fixture.app)
        .post("/api/auth/webauthn/verify")
        .set("Origin", SWDS_ORIGIN)
        .send({
          flowId: staleFlow,
          response: assertionResponse,
          redirect: "https://example.com",
        });
      assert.equal(extraVerifyField.status, 400);

      const oversized = await request(fixture.app)
        .post("/api/auth/webauthn/verify")
        .set("Origin", SWDS_ORIGIN)
        .set("Content-Type", "application/json")
        .send(
          JSON.stringify({
            flowId: staleFlow,
            response: {
              ...assertionResponse,
              response: {
                ...assertionResponse.response,
                signature: "A".repeat(17_000),
              },
            },
          }),
        );
      assert.equal(oversized.status, 413);
    } finally {
      fixture.close();
    }
  });
});

async function issueOptions(
  fixture: ReturnType<typeof createAuthFixture>,
  flowId: string,
) {
  return request(fixture.app)
    .post("/api/auth/webauthn/options")
    .set("Origin", SWDS_ORIGIN)
    .send({ flowId });
}

async function verify(
  fixture: ReturnType<typeof createAuthFixture>,
  flowId: string,
  response: AuthenticationResponseJSON,
) {
  return request(fixture.app)
    .post("/api/auth/webauthn/verify")
    .set("Origin", SWDS_ORIGIN)
    .send({ flowId, response });
}

function successfulVerification(
  overrides: Partial<VerifiedAuthenticationResponse["authenticationInfo"]> = {},
): VerifiedAuthenticationResponse {
  return {
    verified: true,
    authenticationInfo: {
      credentialID: "credential-id",
      newCounter: 0,
      userVerified: true,
      credentialDeviceType: "multiDevice",
      credentialBackedUp: true,
      origin: SWDS_ORIGIN,
      rpID: SWDS_RP_ID,
      ...overrides,
    },
  };
}

const assertionResponse: AuthenticationResponseJSON = {
  id: "credential-id",
  rawId: "credential-id",
  response: {
    clientDataJSON: "client-data",
    authenticatorData: "authenticator-data",
    signature: "signature",
  },
  clientExtensionResults: {},
  type: "public-key",
};
