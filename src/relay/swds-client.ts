import { request as httpsRequest } from "node:https";

import { z } from "zod";
import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/browser";

import { DomainError } from "../shared/errors.js";
import { flowIdSchema, sessionIdSchema } from "../shared/ids.js";
import type { DemoPlan } from "../swds/demo-plan.js";
import { SWDS_ORIGIN, SWDS_RP_ID } from "../swds/config.js";

const passwordResponseSchema = z
  .object({
    flowId: flowIdSchema,
    factor: z.enum(["totp", "webauthn"]),
    expiresAt: z.string().datetime(),
  })
  .strict();

const totpResponseSchema = z
  .object({
    authenticated: z.literal(true),
    expiresAt: z.string().datetime(),
  })
  .strict();

const base64UrlSchema = z
  .string()
  .min(1)
  .max(16_384)
  .regex(/^[A-Za-z0-9_-]+$/);

const webauthnOptionsSchema = z
  .object({
    challenge: base64UrlSchema,
    timeout: z
      .number()
      .int()
      .positive()
      .max(5 * 60 * 1000),
    rpId: z.literal(SWDS_RP_ID),
    allowCredentials: z
      .array(
        z
          .object({
            id: base64UrlSchema,
            type: z.literal("public-key"),
            transports: z
              .array(z.enum(["ble", "hybrid", "internal", "nfc", "usb"]))
              .max(5)
              .optional(),
          })
          .strict(),
      )
      .min(1)
      .max(8),
    userVerification: z.literal("required"),
    hints: z
      .array(z.enum(["hybrid", "security-key", "client-device"]))
      .max(3)
      .optional(),
  })
  .strict()
  .transform((value) => value as PublicKeyCredentialRequestOptionsJSON);

const demoPlanSchema = z
  .object({
    id: z.literal("SWDS-DEMO-4711"),
    project: z.literal("Projekt Morgenstern (fiktiv)"),
    title: z.literal("Generalplan · Deck 3 und Wartungszugänge"),
    vessel: z.literal("Neubau N-4711 · Forschungsschiff"),
    classification: z.literal("Nur für die lokale Lehrdemonstration"),
    discipline: z.literal("Schiffbau / Ausrüstung"),
    updatedAt: z.string().datetime(),
    changed: z.boolean(),
    sections: z
      .array(
        z
          .object({
            code: z.enum(["G-01", "A-07", "S-14"]),
            label: z.string().min(1).max(120),
            value: z.string().min(1).max(120),
            changed: z.boolean(),
          })
          .strict(),
      )
      .length(3),
  })
  .strict();

const errorResponseSchema = z
  .object({
    error: z.enum([
      "invalid_credentials",
      "invalid_or_expired_totp",
      "invalid_or_expired_webauthn",
      "session_required",
    ]),
  })
  .strict();

export type SwdsPasswordResult = z.infer<typeof passwordResponseSchema>;

export type SwdsClientConnection =
  | {
      kind: "lab-https";
      ca: string | Buffer;
      connectPort?: number;
    }
  | {
      kind: "test-loopback-http";
      baseUrl: URL;
    };

export type SwdsClientPort = {
  startPassword: (
    username: string,
    password: string,
    signal?: AbortSignal,
  ) => Promise<SwdsPasswordResult>;
  completeTotp: (
    flowId: string,
    code: string,
    signal?: AbortSignal,
  ) => Promise<{ sessionCookie: string }>;
  createWebAuthnOptions: (
    flowId: string,
    signal?: AbortSignal,
  ) => Promise<PublicKeyCredentialRequestOptionsJSON>;
  readDemoPlan: (
    sessionCookie: string,
    signal?: AbortSignal,
  ) => Promise<DemoPlan>;
  applyDemoPlanChange: (
    sessionCookie: string,
    signal?: AbortSignal,
  ) => Promise<DemoPlan>;
  downloadDemoPlan: (
    sessionCookie: string,
    signal?: AbortSignal,
  ) => Promise<{
    fileName: string;
    contentType: "image/svg+xml; charset=utf-8";
    body: Uint8Array;
  }>;
  assertDemoPlanRequiresSession: (signal?: AbortSignal) => Promise<never>;
};

export class SwdsClient implements SwdsClientPort {
  readonly #baseUrl: URL;
  readonly #connection: SwdsClientConnection;

  constructor(connection: SwdsClientConnection) {
    if (connection.kind === "test-loopback-http") {
      const { baseUrl } = connection;
      if (
        baseUrl.protocol !== "http:" ||
        baseUrl.hostname !== "127.0.0.1" ||
        baseUrl.pathname !== "/" ||
        baseUrl.username !== "" ||
        baseUrl.password !== "" ||
        baseUrl.search !== "" ||
        baseUrl.hash !== ""
      ) {
        throw new Error(
          "The SWDS test client base URL must be a loopback HTTP root.",
        );
      }
      this.#baseUrl = new URL(baseUrl);
    } else {
      if (
        connection.ca.length === 0 ||
        (connection.connectPort !== undefined &&
          (!Number.isInteger(connection.connectPort) ||
            connection.connectPort < 1 ||
            connection.connectPort > 65_535))
      ) {
        throw new Error("The SWDS laboratory TLS connection is invalid.");
      }
      this.#baseUrl = new URL(SWDS_ORIGIN);
    }
    this.#connection = connection;
  }

  async startPassword(
    username: string,
    password: string,
    signal?: AbortSignal,
  ): Promise<SwdsPasswordResult> {
    const response = await this.#post(
      "/api/auth/password",
      {
        username,
        password,
      },
      signal,
    );
    if (!response.ok) await throwExpectedError(response, "invalid_credentials");
    return passwordResponseSchema.parse(await readJson(response));
  }

  async completeTotp(
    flowId: string,
    code: string,
    signal?: AbortSignal,
  ): Promise<{ sessionCookie: string }> {
    const response = await this.#post(
      "/api/auth/totp",
      { flowId, code },
      signal,
    );
    if (!response.ok) {
      await throwExpectedError(response, "invalid_or_expired_totp");
    }
    totpResponseSchema.parse(await readJson(response));

    const matchingCookies = response.headers
      .getSetCookie()
      .map((cookie) => cookie.split(";", 1)[0])
      .filter((cookie) => cookie?.startsWith("swds_session=") ?? false);
    if (matchingCookies.length !== 1 || matchingCookies[0] === undefined) {
      throw new Error("SWDS did not issue exactly one session cookie.");
    }
    const value = matchingCookies[0].slice("swds_session=".length);
    const sessionId = sessionIdSchema.parse(value);
    return { sessionCookie: `swds_session=${sessionId}` };
  }

  async createWebAuthnOptions(
    flowId: string,
    signal?: AbortSignal,
  ): Promise<PublicKeyCredentialRequestOptionsJSON> {
    const response = await this.#post(
      "/api/auth/webauthn/options",
      {
        flowId,
      },
      signal,
    );
    if (!response.ok) {
      await throwExpectedError(response, "invalid_or_expired_webauthn");
    }
    return webauthnOptionsSchema.parse(await readJson(response));
  }

  async readDemoPlan(
    sessionCookie: string,
    signal?: AbortSignal,
  ): Promise<DemoPlan> {
    const response = await this.#request("/api/plans/demo", {
      method: "GET",
      headers: { Cookie: sessionCookie },
      signal: withTimeout(signal),
    });
    if (!response.ok) await throwExpectedError(response, "session_required");
    return demoPlanSchema.parse(await readJson(response));
  }

  async applyDemoPlanChange(
    sessionCookie: string,
    signal?: AbortSignal,
  ): Promise<DemoPlan> {
    const response = await this.#request("/api/plans/demo/apply-lab-change", {
      method: "POST",
      headers: {
        Cookie: sessionCookie,
        "Content-Type": "application/json",
        Origin: SWDS_ORIGIN,
      },
      body: "{}",
      signal: withTimeout(signal),
    });
    if (!response.ok) await throwExpectedError(response, "session_required");
    return demoPlanSchema.parse(await readJson(response));
  }

  async downloadDemoPlan(
    sessionCookie: string,
    signal?: AbortSignal,
  ): Promise<{
    fileName: string;
    contentType: "image/svg+xml; charset=utf-8";
    body: Uint8Array;
  }> {
    const response = await this.#request("/api/plans/demo/download", {
      method: "GET",
      headers: { Cookie: sessionCookie },
      signal: withTimeout(signal),
    });
    if (!response.ok) await throwExpectedError(response, "session_required");
    const contentType = response.headers.get("content-type");
    const disposition = response.headers.get("content-disposition");
    const match = disposition?.match(
      /^attachment; filename="(SWDS-DEMO-4711(?:-geaendert)?\.svg)"$/,
    );
    if (!contentType?.startsWith("image/svg+xml") || match?.[1] === undefined) {
      await response.body?.cancel();
      throw new Error("SWDS returned an invalid plan download.");
    }
    return {
      fileName: match[1],
      contentType: "image/svg+xml; charset=utf-8",
      body: new Uint8Array(await response.arrayBuffer()),
    };
  }

  async assertDemoPlanRequiresSession(signal?: AbortSignal): Promise<never> {
    const response = await this.#request("/api/plans/demo", {
      method: "GET",
      signal: withTimeout(signal),
    });
    if (response.ok) {
      await response.body?.cancel();
      throw new Error("SWDS exposed the protected plan without a session.");
    }
    return throwExpectedError(response, "session_required");
  }

  #post(
    path:
      "/api/auth/password" | "/api/auth/totp" | "/api/auth/webauthn/options",
    body: unknown,
    signal?: AbortSignal,
  ) {
    return this.#request(path, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: SWDS_ORIGIN,
      },
      body: JSON.stringify(body),
      signal: withTimeout(signal),
    });
  }

  #request(path: string, init: RequestInit): Promise<Response> {
    const url = new URL(path, this.#baseUrl);
    if (this.#connection.kind === "test-loopback-http") {
      return fetch(url, { ...init, redirect: "error" });
    }
    return requestLaboratoryHttps(url, init, this.#connection);
  }
}

function requestLaboratoryHttps(
  url: URL,
  init: RequestInit,
  connection: Extract<SwdsClientConnection, { kind: "lab-https" }>,
): Promise<Response> {
  if (url.origin !== SWDS_ORIGIN) {
    return Promise.reject(new Error("The SWDS laboratory origin changed."));
  }
  const body = init.body;
  if (body !== undefined && typeof body !== "string") {
    return Promise.reject(
      new Error("The SWDS request body must be JSON text."),
    );
  }
  const headers = new Headers(init.headers);
  headers.set("Host", SWDS_RP_ID);

  return new Promise((resolve, reject) => {
    const request = httpsRequest(
      {
        hostname: "127.0.0.1",
        port: connection.connectPort ?? 443,
        servername: SWDS_RP_ID,
        path: `${url.pathname}${url.search}`,
        method: init.method,
        headers: Object.fromEntries(headers.entries()),
        ca: connection.ca,
        rejectUnauthorized: true,
        signal: init.signal ?? undefined,
      },
      (incoming) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        incoming.on("data", (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes > 64 * 1024) {
            incoming.destroy(new Error("The SWDS response is too large."));
            return;
          }
          chunks.push(chunk);
        });
        incoming.once("error", reject);
        incoming.once("end", () => {
          const responseHeaders = new Headers();
          for (let index = 0; index < incoming.rawHeaders.length; index += 2) {
            const name = incoming.rawHeaders[index];
            const value = incoming.rawHeaders[index + 1];
            if (name !== undefined && value !== undefined) {
              responseHeaders.append(name, value);
            }
          }
          resolve(
            new Response(Buffer.concat(chunks), {
              status: incoming.statusCode ?? 500,
              headers: responseHeaders,
            }),
          );
        });
      },
    );
    request.once("error", reject);
    if (body !== undefined) request.write(body);
    request.end();
  });
}

function withTimeout(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(5_000);
  return signal === undefined ? timeout : AbortSignal.any([signal, timeout]);
}

async function throwExpectedError(
  response: Response,
  expected: z.infer<typeof errorResponseSchema>["error"],
): Promise<never> {
  const parsed = errorResponseSchema.safeParse(await readJson(response));
  if (parsed.success && parsed.data.error === expected) {
    throw new DomainError(expected, "The SWDS request was rejected.");
  }
  throw new Error("SWDS returned an unexpected response.");
}

async function readJson(response: Response): Promise<unknown> {
  const contentLength = Number(response.headers.get("content-length") ?? 0);
  if (contentLength > 64 * 1024) {
    throw new Error("The SWDS response is too large.");
  }
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > 64 * 1024) {
    throw new Error("The SWDS response is too large.");
  }
  return JSON.parse(text) as unknown;
}
