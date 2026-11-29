import assert from "node:assert/strict";
import { it } from "node:test";
import {
  generateAuthenticationOptions,
  type AuthenticationResponseJSON,
} from "@simplewebauthn/server";
import request from "supertest";

import { SWDS_ORIGIN, SWDS_RP_ID } from "../../src/swds/config.js";
import {
  beginPasswordLogin,
  createAuthFixture,
  readFlowId,
} from "./auth-fixture.js";

void it("issues at most one session for two parallel uses of one WebAuthn flow", async () => {
  const gate = deferred<void>();
  let verificationCalls = 0;
  const fixture = createAuthFixture({
    mode: "webauthn",
    webauthnFunctions: {
      generateOptions: generateAuthenticationOptions,
      verifyResponse: async () => {
        verificationCalls += 1;
        await gate.promise;
        return {
          verified: true,
          authenticationInfo: {
            credentialID: "credential-id",
            newCounter: 1,
            userVerified: true,
            credentialDeviceType: "multiDevice",
            credentialBackedUp: true,
            origin: SWDS_ORIGIN,
            rpID: SWDS_RP_ID,
          },
        };
      },
    },
  });
  try {
    const flowId = readFlowId(await beginPasswordLogin(fixture));
    await request(fixture.app)
      .post("/api/auth/webauthn/options")
      .set("Origin", SWDS_ORIGIN)
      .send({ flowId });

    const requests = [1, 2].map(() =>
      request(fixture.app)
        .post("/api/auth/webauthn/verify")
        .set("Origin", SWDS_ORIGIN)
        .send({ flowId, response: assertionResponse }),
    );
    await new Promise<void>((resolve) => setImmediate(resolve));
    gate.resolve();
    const responses = await Promise.all(requests);

    assert.deepEqual(
      responses.map((response) => response.status).sort(),
      [200, 401],
    );
    assert.equal(verificationCalls, 1);
    assert.equal(
      responses.filter(
        (response) => response.headers["set-cookie"] !== undefined,
      ).length,
      1,
    );
    assert.equal(fixture.repository.getCredential()?.counter, 1);
  } finally {
    fixture.close();
  }
});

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
