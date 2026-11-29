import { resolve } from "node:path";
import cookieParser from "cookie-parser";
import express, {
  type ErrorRequestHandler,
  type RequestHandler,
} from "express";
import { rateLimit } from "express-rate-limit";
import { z, ZodError, type ZodType } from "zod";

import {
  DomainError,
  statusForErrorCode,
  type ErrorCode,
} from "../shared/errors.js";
import { buildPlanDrawingInner, PLAN_VIEWBOX } from "../shared/plan-drawing.js";
import type { AuthCoordinator } from "./auth-coordinator.js";
import {
  passwordLoginRequestSchema,
  totpLoginRequestSchema,
  webauthnOptionsRequestSchema,
  webauthnVerifyRequestSchema,
} from "./auth-contracts.js";
import { AUTH_BODY_LIMIT, SESSION_TTL_MS, SWDS_ORIGIN } from "./config.js";

const emptyRequestSchema = z.object({}).strict();

export function createAuthApp(options: {
  authCoordinator: AuthCoordinator;
  staticAssetsPath?: string;
  reportError?: (error: unknown) => void;
  expectedOrigin?: string;
}): express.Express {
  const app = express();
  const staticAssetsPath =
    options.staticAssetsPath ?? resolve(process.cwd(), "dist/browser");
  const reportError = options.reportError ?? reportSanitizedError;
  const requireExpectedOrigin = requireOrigin(
    options.expectedOrigin ?? SWDS_ORIGIN,
  );

  app.disable("x-powered-by");
  app.use((_request, response, next) => {
    response.set({
      "Cache-Control": "no-store",
      "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
    });
    next();
  });
  app.use(express.json({ limit: AUTH_BODY_LIMIT, strict: true }));
  app.use(cookieParser());
  app.use(
    "/assets",
    express.static(staticAssetsPath, { fallthrough: true, etag: false }),
  );

  app.get("/health", (_request, response) => {
    response.json({ status: "ok", service: "swds" });
  });

  app.get("/", (_request, response) => {
    response.type("html").send(loginPage);
  });

  app.post(
    "/api/auth/password",
    createRateLimiter(6),
    requireExpectedOrigin,
    asyncRoute(async (request, response) => {
      const body = parseBody(passwordLoginRequestSchema, request.body);
      response.json(
        await options.authCoordinator.startPassword(
          body.username,
          body.password,
        ),
      );
    }),
  );

  app.post(
    "/api/auth/totp",
    createRateLimiter(12),
    requireExpectedOrigin,
    asyncRoute(async (request, response) => {
      const body = parseBody(totpLoginRequestSchema, request.body);
      const session = await options.authCoordinator.completeTotp(
        body.flowId,
        body.code,
      );
      setSessionCookie(response, session.sessionId);
      response.json({ authenticated: true, expiresAt: session.expiresAt });
    }),
  );

  app.post(
    "/api/auth/webauthn/options",
    createRateLimiter(12),
    requireExpectedOrigin,
    asyncRoute(async (request, response) => {
      const body = parseBody(webauthnOptionsRequestSchema, request.body);
      response.json(
        await options.authCoordinator.createWebAuthnOptions(body.flowId),
      );
    }),
  );

  app.post(
    "/api/auth/webauthn/verify",
    createRateLimiter(12),
    requireExpectedOrigin,
    asyncRoute(async (request, response) => {
      const body = parseBody(webauthnVerifyRequestSchema, request.body);
      const session = await options.authCoordinator.completeWebAuthn(
        body.flowId,
        body.response,
      );
      setSessionCookie(response, session.sessionId);
      response.json({ authenticated: true, expiresAt: session.expiresAt });
    }),
  );

  app.get(
    "/api/plans/demo",
    createRateLimiter(60),
    asyncRoute(async (request, response) => {
      const sessionId = readCookie(request.cookies, "swds_session");
      response.json(await options.authCoordinator.readDemoPlan(sessionId));
    }),
  );

  app.get(
    "/api/plans/demo/download",
    createRateLimiter(30),
    asyncRoute(async (request, response) => {
      const sessionId = readCookie(request.cookies, "swds_session");
      const download =
        await options.authCoordinator.downloadDemoPlan(sessionId);
      response
        .type(download.contentType)
        .set(
          "Content-Disposition",
          `attachment; filename="${download.fileName}"`,
        )
        .send(download.body);
    }),
  );

  app.post(
    "/api/plans/demo/apply-lab-change",
    createRateLimiter(12),
    requireExpectedOrigin,
    asyncRoute(async (request, response) => {
      parseBody(emptyRequestSchema, request.body);
      const sessionId = readCookie(request.cookies, "swds_session");
      response.json(
        await options.authCoordinator.applyDemoPlanChange(sessionId),
      );
    }),
  );

  app.use(notFound);
  app.use(createErrorHandler(reportError));
  return app;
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

function readCookie(cookies: unknown, name: string): unknown {
  if (typeof cookies !== "object" || cookies === null || !(name in cookies)) {
    return undefined;
  }
  return (cookies as Record<string, unknown>)[name];
}

function setSessionCookie(response: express.Response, sessionId: string): void {
  response.cookie("swds_session", sessionId, {
    httpOnly: true,
    secure: true,
    sameSite: "strict",
    path: "/",
    maxAge: SESSION_TTL_MS,
  });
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
  console.error("SWDS authentication request failed.", { name });
}

const loginPage = `<!doctype html>
<html lang="de">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>Anmelden · SWDS Werftportal</title>
    <link rel="stylesheet" href="/assets/styles/swds-login.css">
  </head>
  <body>
    <header class="masthead">
      <a class="brand" href="/"><strong>SWDS</strong><span>Werftportal</span></a>
      <span class="environment">Werftnetz · Intern</span>
    </header>
    <main>
      <div id="login-view" class="login-layout">
        <section class="auth-panel" aria-labelledby="page-title">
        <p class="eyebrow">Mitarbeiterzugang</p>
        <h1 id="page-title">Im Werftportal anmelden</h1>
        <p class="intro">Zugang zu internen Projekt- und Wartungsunterlagen.</p>

        <form id="password-form">
          <div class="field">
            <label for="username">E-Mail-Adresse</label>
            <input id="username" name="username" type="email" autocomplete="username" required maxlength="254">
          </div>
          <div class="field">
            <label for="password">Passwort</label>
            <input id="password" name="password" type="password" autocomplete="current-password" required maxlength="256">
          </div>
          <button type="submit">Weiter</button>
        </form>

        <form id="totp-form" hidden>
          <div class="field">
            <label for="totp-code">Bestätigungscode</label>
            <p class="field-hint" id="totp-hint">Geben Sie den sechsstelligen Code aus Ihrer Authenticator-App ein.</p>
            <input id="totp-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" aria-describedby="totp-hint" required>
          </div>
          <button type="submit">Anmeldung bestätigen</button>
        </form>

        <form id="webauthn-form" hidden>
          <p class="field-hint">Bestätigen Sie die Anmeldung mit dem für dieses Werftportal registrierten Passkey.</p>
          <button type="submit">Mit Passkey bestätigen</button>
        </form>

        <p id="login-status" class="status" role="status" aria-live="polite" aria-atomic="true">Bitte melden Sie sich mit Ihrem SWDS-Laborkonto an.</p>
        </section>

        <aside class="context" aria-label="Hinweis zum Portal">
        <p class="context-label">SWDS Werft · Standort Nord</p>
        <h2>Projektunterlagen</h2>
        <p>Dieses interne Portal ist Teil der abgeschotteten Lehrdemonstration. Sämtliche Projekte und Daten sind fiktiv.</p>
        <dl>
          <div><dt>System</dt><dd>Werftportal 4.7</dd></div>
          <div><dt>Betrieb</dt><dd>Lokales Labornetz</dd></div>
        </dl>
        </aside>
      </div>

      <section id="portal-view" class="portal" aria-labelledby="portal-title" hidden>
        <nav class="portal-nav" aria-label="Portalnavigation">
          <strong>SWDS Projekte</strong>
          <span>Übersicht</span>
          <span aria-current="page">Dokumente</span>
        </nav>
        <div class="portal-content">
          <p class="breadcrumb">Projekte / Morgenstern / Konstruktion / Generalplan</p>
          <header class="portal-heading">
            <div>
              <p class="eyebrow">Projektakte N-4711</p>
              <h1 id="portal-title">Projekt Morgenstern</h1>
              <p id="plan-vessel" class="intro"></p>
            </div>
            <span id="plan-updated" class="plan-chip"></span>
          </header>
          <p id="portal-status" class="portal-status" role="status" aria-live="polite" aria-atomic="true"></p>

          <div class="portal-grid">
            <article class="drawing-panel" aria-labelledby="plan-title">
              <div class="drawing-toolbar">
                <div>
                  <p class="eyebrow">Konstruktionsunterlage</p>
                  <h2 id="plan-title"></h2>
                </div>
                <a id="plan-download" class="button-link" href="/api/plans/demo/download" download>Plan herunterladen</a>
              </div>
              <div class="technical-drawing">
                <svg viewBox="${PLAN_VIEWBOX}" class="plan-drawing" role="img" aria-labelledby="drawing-title drawing-desc">
                  <title id="drawing-title">Generalplan Deck 3 des fiktiven Neubaus N-4711</title>
                  <desc id="drawing-desc">Vereinfachter Decksriss mit Antriebssektion A-07, Deckzone G-01 und der bemaßten Wartungsöffnung S-14.</desc>
                  ${buildPlanDrawingInner(false)}
                </svg>
              </div>
              <p id="plan-classification" class="classification"></p>
            </article>

            <aside class="plan-details" aria-labelledby="details-title">
              <h2 id="details-title">Dokumentdetails</h2>
              <dl>
                <div><dt>Plan-ID</dt><dd id="plan-id"></dd></div>
                <div><dt>Fachbereich</dt><dd id="plan-discipline"></dd></div>
                <div><dt>Stand</dt><dd id="plan-updated-detail"></dd></div>
              </dl>
            </aside>
          </div>

          <section class="data-section" aria-labelledby="sections-title">
            <h2 id="sections-title">Planbereiche</h2>
            <div class="table-scroll"><table><thead><tr><th>Kennung</th><th>Bereich</th><th>Angabe</th><th>Zustand</th></tr></thead><tbody id="plan-sections"></tbody></table></div>
          </section>
        </div>
      </section>
    </main>
    <script type="module" src="/assets/swds-login.js"></script>
  </body>
</html>`;
