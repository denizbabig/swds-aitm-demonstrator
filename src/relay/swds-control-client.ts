import {
  controlReadinessResponseSchema,
  controlResetResponseSchema,
  type ControlReadinessResponse,
  type ControlResetRequest,
  type ControlResetResponse,
} from "../shared/control-contracts.js";

export type SwdsControlClientPort = {
  resetAuthentication: (
    request: ControlResetRequest,
    signal?: AbortSignal,
  ) => Promise<ControlResetResponse>;
  readiness: (signal?: AbortSignal) => Promise<ControlReadinessResponse>;
};

export class SwdsControlClient implements SwdsControlClientPort {
  readonly #baseUrl: URL;

  constructor(baseUrl: URL) {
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
        "The SWDS control client base URL must be a loopback HTTP root.",
      );
    }
    this.#baseUrl = new URL(baseUrl);
  }

  async resetAuthentication(
    request: ControlResetRequest,
    signal?: AbortSignal,
  ): Promise<ControlResetResponse> {
    const response = await fetch(
      new URL("/internal/lab/reset", this.#baseUrl),
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(request),
        redirect: "error",
        signal: withTimeout(signal),
      },
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error("The SWDS control reset was rejected.");
    }
    return controlResetResponseSchema.parse(await readJson(response));
  }

  async readiness(signal?: AbortSignal): Promise<ControlReadinessResponse> {
    const response = await fetch(
      new URL("/internal/lab/readiness", this.#baseUrl),
      {
        method: "GET",
        redirect: "error",
        signal: withTimeout(signal),
      },
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error("The SWDS control readiness check was rejected.");
    }
    return controlReadinessResponseSchema.parse(await readJson(response));
  }
}

function withTimeout(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(5_000);
  return signal === undefined ? timeout : AbortSignal.any([signal, timeout]);
}

async function readJson(response: Response): Promise<unknown> {
  const contentLength = Number(response.headers.get("content-length") ?? 0);
  if (contentLength > 16 * 1024) {
    throw new Error("The SWDS control response is too large.");
  }
  const text = await response.text();
  if (Buffer.byteLength(text, "utf8") > 16 * 1024) {
    throw new Error("The SWDS control response is too large.");
  }
  return JSON.parse(text) as unknown;
}
