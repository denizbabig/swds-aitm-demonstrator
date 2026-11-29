import { resolve } from "node:path";
import express, {
  type ErrorRequestHandler,
  type RequestHandler,
} from "express";
import { rateLimit } from "express-rate-limit";
import { ZodError, type ZodType } from "zod";

import { controlResetRequestSchema } from "../shared/control-contracts.js";
import {
  DomainError,
  statusForErrorCode,
  type ErrorCode,
} from "../shared/errors.js";
import type { AuthCoordinator } from "./auth-coordinator.js";
import { REGISTRATION_BODY_LIMIT, SWDS_ORIGIN } from "./config.js";
import {
  openEnrollmentRequestSchema,
  registrationOptionsRequestSchema,
  registrationVerifyRequestSchema,
} from "./passkey-registration-contracts.js";
import type { PasskeyRegistrationService } from "./passkey-registration.js";

export function createSetupApps(options: {
  authCoordinator: AuthCoordinator;
  registrationService: PasskeyRegistrationService;
  staticAssetsPath?: string;
  reportError?: (error: unknown) => void;
  expectedOrigin?: string;
}): { publicApp: express.Express; controlApp: express.Express } {
  const staticAssetsPath =
    options.staticAssetsPath ?? resolve(process.cwd(), "dist/browser");
  const reportError = options.reportError ?? reportSanitizedError;
  const requireExpectedOrigin = requireOrigin(
    options.expectedOrigin ?? SWDS_ORIGIN,
  );

  const publicApp = express();
  configureApp(publicApp);
  publicApp.use(
    "/assets",
    express.static(staticAssetsPath, { fallthrough: true }),
  );
  publicApp.get("/lab/passkey/setup", (_request, response) => {
    response.type("html").send(enrollmentPage);
  });
  const registrationLimiter = createRateLimiter(20);
  publicApp.post(
    "/api/lab/passkey/registration/options",
    registrationLimiter,
    requireExpectedOrigin,
    asyncRoute(async (request, response) => {
      const body = parseBody(registrationOptionsRequestSchema, request.body);
      response.json(
        await options.registrationService.createOptions(body.token),
      );
    }),
  );
  publicApp.post(
    "/api/lab/passkey/registration/verify",
    registrationLimiter,
    requireExpectedOrigin,
    asyncRoute(async (request, response) => {
      const body = parseBody(registrationVerifyRequestSchema, request.body);
      await options.registrationService.verify(body.token, body.response);
      response.status(200).json({ registered: true });
    }),
  );
  publicApp.use(notFound);
  publicApp.use(createErrorHandler(reportError));

  const controlApp = express();
  configureApp(controlApp);
  controlApp.get(
    "/internal/lab/readiness",
    requireNonBrowserControlRequest,
    asyncRoute(async (_request, response) => {
      response.json(await options.authCoordinator.readiness());
    }),
  );
  controlApp.post(
    "/internal/lab/reset",
    createRateLimiter(30),
    requireLocalControlRequest,
    asyncRoute(async (request, response) => {
      const body = parseBody(controlResetRequestSchema, request.body);
      response.json(
        await options.authCoordinator.resetAuthentication(
          body.operationId,
          body.mode,
        ),
      );
    }),
  );
  controlApp.post(
    "/internal/lab/passkey-enrollment",
    createRateLimiter(10),
    requireLocalControlRequest,
    asyncRoute(async (request, response) => {
      parseBody(openEnrollmentRequestSchema, request.body ?? {});
      response
        .status(201)
        .json(await options.registrationService.openEnrollment());
    }),
  );
  controlApp.use(notFound);
  controlApp.use(createErrorHandler(reportError));

  return { publicApp, controlApp };
}

function configureApp(app: express.Express): void {
  app.disable("x-powered-by");
  app.use((_request, response, next) => {
    response.set({
      "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    });
    next();
  });
  app.use(express.json({ limit: REGISTRATION_BODY_LIMIT, strict: true }));
}

function createRateLimiter(limit: number): RequestHandler {
  return rateLimit({
    windowMs: 60_000,
    limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    handler: (_request, response) => {
      response.status(429).json({ error: "rate_limited" satisfies ErrorCode });
    },
  });
}

function requireOrigin(expectedOrigin: string): RequestHandler {
  return (request, _response, next) => {
    if (request.get("origin") !== expectedOrigin) {
      next(
        new DomainError(
          "invalid_request",
          "The request origin is not allowed.",
        ),
      );
      return;
    }
    next();
  };
}

const requireNonBrowserControlRequest: RequestHandler = (
  request,
  _response,
  next,
) => {
  if (request.get("origin") !== undefined) {
    next(
      new DomainError(
        "invalid_request",
        "The control request must come from a non-browser local client.",
      ),
    );
    return;
  }
  next();
};

const requireLocalControlRequest: RequestHandler = (
  request,
  _response,
  next,
) => {
  if (request.get("origin") !== undefined || !request.is("application/json")) {
    next(
      new DomainError(
        "invalid_request",
        "The control request must come from a non-browser JSON client.",
      ),
    );
    return;
  }
  next();
};

function parseBody<T>(schema: ZodType<T>, body: unknown): T {
  try {
    return schema.parse(body);
  } catch (error) {
    if (error instanceof ZodError) {
      throw new DomainError("invalid_request", "The request body is invalid.");
    }
    throw error;
  }
}

function asyncRoute(
  handler: (
    request: express.Request,
    response: express.Response,
  ) => Promise<void>,
): RequestHandler {
  return (request, response, next) => {
    void handler(request, response).catch(next);
  };
}

const notFound: RequestHandler = (_request, response) => {
  response.status(404).json({ error: "not_found" satisfies ErrorCode });
};

function createErrorHandler(
  reportError: (error: unknown) => void,
): ErrorRequestHandler {
  return (error: unknown, _request, response, _next) => {
    void _next;
    if (error instanceof DomainError) {
      response
        .status(statusForErrorCode(error.code))
        .json({ error: error.code });
      return;
    }
    if (isBodyParserError(error)) {
      response
        .status(error.status)
        .json({ error: "invalid_request" satisfies ErrorCode });
      return;
    }

    reportError(error);
    response.status(500).json({ error: "internal_error" satisfies ErrorCode });
  };
}

function isBodyParserError(error: unknown): error is { status: 400 | 413 } {
  return (
    error instanceof Error &&
    "status" in error &&
    (error.status === 400 || error.status === 413)
  );
}

function reportSanitizedError(error: unknown): void {
  const name = error instanceof Error ? error.name : "UnknownError";
  console.error("SWDS setup request failed.", { name });
}

const enrollmentPage = `<!doctype html>
<html lang="de">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>Passkey einrichten · SWDS Werftportal</title>
    <link rel="stylesheet" href="/assets/styles/passkey-enrollment.css">
  </head>
  <body>
    <header class="masthead"><strong>SWDS</strong><span>Werftportal</span></header>
    <main>
      <section aria-labelledby="page-title">
        <p class="eyebrow">Lokale Laboreinrichtung</p>
        <h1 id="page-title">Passkey einrichten</h1>
        <p>Dieser einmalige Vorgang registriert den Passkey ausschließlich für <code>swds.test</code>.</p>
        <button id="register-passkey" type="button">Passkey jetzt registrieren</button>
        <p id="registration-status" role="status" aria-live="polite" aria-atomic="true">Bereit zur Einrichtung.</p>
      </section>
    </main>
    <script type="module" src="/assets/passkey-enrollment.js"></script>
  </body>
</html>`;
