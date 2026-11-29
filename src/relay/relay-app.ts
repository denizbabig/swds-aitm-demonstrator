import { resolve } from "node:path";
import express, {
  type ErrorRequestHandler,
  type RequestHandler,
} from "express";
import { rateLimit } from "express-rate-limit";
import { z, ZodError, type ZodType } from "zod";

import {
  clientEventSchema,
  prepareRequestSchema,
  relayReadPlanRequestSchema,
  relayStartRequestSchema,
  relayTotpRequestSchema,
  type PublicEvent,
} from "../shared/contracts.js";
import {
  DomainError,
  statusForErrorCode,
  type ErrorCode,
} from "../shared/errors.js";
import { buildPlanDrawingInner, PLAN_VIEWBOX } from "../shared/plan-drawing.js";
import { DASHBOARD_ORIGIN, PHISHING_ORIGIN } from "../swds/config.js";
import type { EventJournal } from "./event-journal.js";
import type { RelayService } from "./relay-service.js";

const BODY_LIMIT = "16kb";
const resetRequestSchema = z.object({}).strict();

export function createRelayApps(options: {
  relayService: RelayService;
  eventJournal: EventJournal;
  staticAssetsPath?: string;
  reportError?: (error: unknown) => void;
  phishingOrigin?: string;
}): { publicApp: express.Express; dashboardApp: express.Express } {
  const staticAssetsPath =
    options.staticAssetsPath ?? resolve(process.cwd(), "dist/browser");
  const reportError = options.reportError ?? reportSanitizedError;
  const phishingOrigin = options.phishingOrigin ?? PHISHING_ORIGIN;

  const publicApp = express();
  configureApp(publicApp);
  publicApp.use(
    "/assets",
    express.static(staticAssetsPath, { fallthrough: true, etag: false }),
  );
  publicApp.get("/health", (_request, response) => {
    response.json({ status: "ok", service: "relay" });
  });
  publicApp.get("/", (_request, response) => {
    response.type("html").send(phishingPage(options.relayService.runContext));
  });
  publicApp.post(
    "/lab/relay/start",
    createRateLimiter(6),
    requireOrigin(phishingOrigin),
    asyncRoute(async (request, response) => {
      const body = parseBody(relayStartRequestSchema, request.body);
      response.json(
        await options.relayService.start(
          body.runId,
          body.username,
          body.password,
        ),
      );
    }),
  );
  publicApp.post(
    "/lab/relay/totp",
    createRateLimiter(12),
    requireOrigin(phishingOrigin),
    asyncRoute(async (request, response) => {
      const body = parseBody(relayTotpRequestSchema, request.body);
      response.json(
        await options.relayService.completeTotp(
          body.runId,
          body.attemptId,
          body.code,
        ),
      );
    }),
  );
  publicApp.post(
    "/lab/relay/webauthn-blocked",
    createRateLimiter(12),
    requireOrigin(phishingOrigin),
    asyncRoute(async (request, response) => {
      const body = parseBody(clientEventSchema, request.body);
      response.json(
        await options.relayService.markWebAuthnBlocked(
          body.runId,
          body.attemptId,
        ),
      );
    }),
  );
  publicApp.use(notFound);
  publicApp.use(createErrorHandler(reportError));

  const dashboardApp = express();
  configureApp(dashboardApp);
  dashboardApp.use(
    "/assets",
    express.static(staticAssetsPath, { fallthrough: true, etag: false }),
  );
  dashboardApp.get("/", (_request, response) => {
    response.type("html").send(dashboardPage(options.relayService.runContext));
  });
  dashboardApp.get("/lab/events", (request, response) => {
    response.status(200).set({
      "Content-Type": "text/event-stream",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    });
    response.flushHeaders();

    const subscriber = {
      send: (event: PublicEvent) => writeEvent(response, event),
      close: () => response.end(),
    };
    const connection = options.eventJournal.connect(subscriber);
    for (const event of connection.snapshot) writeEvent(response, event);
    request.once("close", connection.unsubscribe);
  });
  dashboardApp.post(
    "/lab/prepare",
    createRateLimiter(12),
    requireOrigin(DASHBOARD_ORIGIN),
    asyncRoute(async (request, response) => {
      const body = parseBody(prepareRequestSchema, request.body);
      response.json(await options.relayService.prepare(body.mode));
    }),
  );
  dashboardApp.post(
    "/lab/reset",
    createRateLimiter(12),
    requireOrigin(DASHBOARD_ORIGIN),
    asyncRoute(async (request, response) => {
      parseBody(resetRequestSchema, request.body);
      response.json(await options.relayService.reset());
    }),
  );
  dashboardApp.post(
    "/lab/session/read-plan",
    createRateLimiter(30),
    requireOrigin(DASHBOARD_ORIGIN),
    asyncRoute(async (request, response) => {
      const body = parseBody(relayReadPlanRequestSchema, request.body);
      response.json(
        await options.relayService.readPlan(body.runId, body.attemptId),
      );
    }),
  );
  dashboardApp.post(
    "/lab/session/download-plan",
    createRateLimiter(20),
    requireOrigin(DASHBOARD_ORIGIN),
    asyncRoute(async (request, response) => {
      const body = parseBody(relayReadPlanRequestSchema, request.body);
      const download = await options.relayService.downloadPlan(
        body.runId,
        body.attemptId,
      );
      response
        .type(download.contentType)
        .set(
          "Content-Disposition",
          `attachment; filename="${download.fileName}"`,
        )
        .send(Buffer.from(download.body));
    }),
  );
  dashboardApp.post(
    "/lab/session/change-plan",
    createRateLimiter(12),
    requireOrigin(DASHBOARD_ORIGIN),
    asyncRoute(async (request, response) => {
      const body = parseBody(relayReadPlanRequestSchema, request.body);
      response.json(
        await options.relayService.changePlan(body.runId, body.attemptId),
      );
    }),
  );
  dashboardApp.use(notFound);
  dashboardApp.use(createErrorHandler(reportError));

  return { publicApp, dashboardApp };
}

function configureApp(app: express.Express): void {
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
  app.use(express.json({ limit: BODY_LIMIT, strict: true }));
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

function requireOrigin(origin: string): RequestHandler {
  return (request, _response, next) => {
    if (request.get("origin") !== origin) {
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
  console.error("Relay request failed.", { name });
}

function writeEvent(response: express.Response, event: PublicEvent): void {
  response.write(`data: ${JSON.stringify(event)}\n\n`);
}

function phishingPage(context: RelayService["runContext"]): string {
  return `<!doctype html>
<html lang="de">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>Anmelden · SWDS Werftportal</title>
    <link rel="stylesheet" href="/assets/styles/phishing-login.css">
  </head>
  <body>
    <header class="masthead">
      <span class="brand"><strong>SWDS</strong><span>Werftportal</span></span>
      <span class="environment">Werftnetz · Intern</span>
    </header>
    <main id="relay-login" class="login-layout" data-run-id="${context.runId}">
      <section class="auth-panel" aria-labelledby="page-title">
        <p class="eyebrow">Mitarbeiterzugang</p>
        <h1 id="page-title">Im Werftportal anmelden</h1>
        <p class="intro">Zugang zu freigegebenen Projekt- und Wartungsunterlagen.</p>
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
          <button type="submit">Mit Passkey anmelden</button>
        </form>
        <p id="login-status" class="status" role="status" aria-live="polite" aria-atomic="true">Bitte melden Sie sich mit Ihrem SWDS-Konto an.</p>
      </section>
      <aside class="context" aria-label="Hinweis zum Portal">
        <p class="context-label">SWDS Werft · Standort Nord</p>
        <h2>Projektunterlagen</h2>
        <p>Bitte bestätigen Sie Ihre Anmeldung, um auf die internen Arbeitsunterlagen zuzugreifen.</p>
        <dl>
          <div><dt>System</dt><dd>Werftportal 4.7</dd></div>
          <div><dt>Status</dt><dd>Verbindung bereit</dd></div>
        </dl>
      </aside>
    </main>
    <script type="module" src="/assets/phishing-login.js"></script>
  </body>
</html>`;
}

function dashboardPage(context: RelayService["runContext"]): string {
  const isWebAuthn = context.mode === "webauthn";
  const heading = context.ready
    ? isWebAuthn
      ? "Nachweis der WebAuthn-Blockierung"
      : "Nachweis des TOTP-Relay"
    : "Durchlauf vorbereiten";
  const mode = context.ready
    ? isWebAuthn
      ? "WebAuthn verpflichtend"
      : "TOTP verpflichtend"
    : "Nicht vorbereitet";
  const eventRows = isWebAuthn
    ? `<li data-state="started"><span aria-hidden="true">01</span><div><strong>Versuch gestartet</strong><small>Wartet auf Eingabe</small></div></li>
          <li data-state="password_accepted"><span aria-hidden="true">02</span><div><strong>Passwort akzeptiert</strong><small>Noch nicht beobachtet</small></div></li>
          <li data-state="factor_requested"><span aria-hidden="true">03</span><div><strong>WebAuthn angefordert</strong><small>Noch nicht beobachtet</small></div></li>
          <li data-state="blocked_by_browser"><span aria-hidden="true">04</span><div><strong>Browser blockiert fremde RP-ID</strong><small>Noch nicht beobachtet</small></div></li>
          <li data-state="session_denied"><span aria-hidden="true">05</span><div><strong>Keine SWDS-Sitzung</strong><small>Noch nicht nachgewiesen</small></div></li>
          <li data-state="resource_blocked"><span aria-hidden="true">06</span><div><strong>Plan bleibt gesperrt</strong><small>Noch nicht nachgewiesen</small></div></li>`
    : `<li data-state="started"><span aria-hidden="true">01</span><div><strong>Versuch gestartet</strong><small>Wartet auf Eingabe</small></div></li>
          <li data-state="password_accepted"><span aria-hidden="true">02</span><div><strong>Passwort akzeptiert</strong><small>Noch nicht beobachtet</small></div></li>
          <li data-state="factor_requested"><span aria-hidden="true">03</span><div><strong>TOTP angefordert</strong><small>Noch nicht beobachtet</small></div></li>
          <li data-state="factor_accepted"><span aria-hidden="true">04</span><div><strong>TOTP akzeptiert</strong><small>Noch nicht beobachtet</small></div></li>
          <li data-state="session_received"><span aria-hidden="true">05</span><div><strong>SWDS-Sitzung erhalten</strong><small>Noch nicht beobachtet</small></div></li>
          <li data-state="resource_retrieved"><span aria-hidden="true">06</span><div><strong>Geschützte Ressource gelesen</strong><small>Noch nicht beobachtet</small></div></li>`;
  return `<!doctype html>
<html lang="de">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="referrer" content="no-referrer">
    <title>Demonstrationsnachweis · SWDS-Labor</title>
    <link rel="stylesheet" href="/assets/styles/relay-dashboard.css">
  </head>
  <body>
    <header class="dashboard-header">
      <div><p class="eyebrow">SWDS-Labor</p><h1>${heading}</h1></div>
      <div class="run-controls" aria-label="Durchlauf vorbereiten">
        <button type="button" data-prepare-mode="totp">TOTP-Durchlauf vorbereiten</button>
        <button type="button" data-prepare-mode="webauthn">WebAuthn-Durchlauf vorbereiten</button>
      </div>
      <div class="qr-entry">
        <img src="/assets/swds-login-qr.svg" alt="QR-Code zur Laboradresse swds-login.test">
        <span>Am iPhone scannen</span>
      </div>
      <dl class="run-meta">
        <div><dt>Modus</dt><dd>${mode}</dd></div>
        <div><dt>Lauf</dt><dd>${context.runId.slice(-8)}</dd></div>
      </dl>
    </header>
    <main id="dashboard" data-run-id="${context.runId}">
      <section class="evidence-chain" aria-labelledby="chain-title">
        <div class="section-heading"><p class="eyebrow">Live-Ereignisse</p><h2 id="chain-title">Beweiskette</h2></div>
        <ol id="event-list" class="event-list" aria-label="Beweiskette mit sechs Schritten">
          ${eventRows}
        </ol>
      </section>
      <section class="evidence" aria-labelledby="evidence-title">
        <div class="section-heading"><p class="eyebrow">Tatsächlicher Zugriff</p><h2 id="evidence-title">Erbeutete Sitzung</h2></div>
        <p id="dashboard-status" class="dashboard-status" role="status" aria-live="polite" aria-atomic="true">Ereignisstrom verbunden.</p>
        <div id="empty-evidence" class="empty-evidence"><strong>Noch kein Zugriff</strong><p>Der Beleg erscheint erst, wenn SWDS eine echte Labsitzung ausgestellt hat.</p></div>
        <article id="session-evidence" class="session-card" hidden>
          <p class="eyebrow">Folgehandlung mit erbeuteter Sitzung</p>
          <dl>
            <div><dt>Angemeldet als</dt><dd id="session-identity">—</dd></div>
            <div><dt>Sitzungsnachweis</dt><dd id="session-fingerprint">—</dd></div>
          </dl>
          <button id="portal-open" type="button" class="portal-open" disabled>Mitarbeiterportal mit erbeuteter Sitzung öffnen</button>
          <p id="impact-status" class="impact-status" role="status" aria-live="polite">Noch keine Sitzung verfügbar.</p>
        </article>
      </section>
      <section class="relay-stream" aria-labelledby="stream-title">
        <div class="section-heading"><p class="eyebrow">Unter der Motorhaube</p><h2 id="stream-title">Relay-Mitschnitt in Echtzeit</h2></div>
        <p class="stream-caption">Was der Relay beim Durchreichen wirklich mitliest. Alle Konten und Werte sind fiktiv, alles bleibt auf 127.0.0.1.</p>
        <div id="relay-terminal" class="terminal" role="log" aria-live="polite" aria-label="Echtzeit-Mitschnitt des Relay" tabindex="0"></div>
      </section>
    </main>
    <div id="portal-overlay" class="portal-overlay" hidden role="dialog" aria-modal="true" aria-label="SWDS Mitarbeiterportal über erbeutete Sitzung">
      <div class="swds-portal">
        <header class="sp-topbar">
          <div class="sp-brand"><span class="sp-logo">SWDS</span><span>Werftportal</span></div>
          <div class="sp-search" aria-hidden="true">Projekte, Dokumente und Personen durchsuchen …</div>
          <div class="sp-user">
            <span class="sp-badge">Angreifer-Ansicht · erbeutete Sitzung</span>
            <span class="sp-account"><span id="portal-initials" class="sp-avatar">–</span><span id="portal-account">—</span></span>
            <button id="portal-close" type="button" class="sp-close">Zurück zum Dashboard</button>
          </div>
        </header>
        <div class="sp-body">
          <nav class="sp-sidebar" aria-label="Portalnavigation">
            <button type="button" class="sp-nav" data-pane="overview">Übersicht</button>
            <button type="button" class="sp-nav is-active" data-pane="plans" aria-current="page">Konstruktionspläne</button>
            <button type="button" class="sp-nav" data-pane="messages">Nachrichten</button>
            <button type="button" class="sp-nav" data-pane="account">Konto</button>
            <button type="button" class="sp-nav" data-pane="settings">Einstellungen</button>
            <p class="sp-sidenote">SWDS Werftportal 4.7<br>Standort Nord · Labornetz</p>
          </nav>
          <main class="sp-main">
            <section class="sp-pane" data-pane-content="overview" hidden aria-label="Übersicht">
              <h2>Übersicht</h2>
              <div class="sp-cards">
                <div class="sp-card"><p class="sp-card-k">Offene Aufgaben</p><p class="sp-card-v">3</p></div>
                <div class="sp-card"><p class="sp-card-k">Aktive Projekte</p><p class="sp-card-v">5</p></div>
                <div class="sp-card"><p class="sp-card-k">Dokumente</p><p class="sp-card-v">128</p></div>
              </div>
              <h3>Zuletzt geöffnet</h3>
              <ul class="sp-list">
                <li><span>Generalplan · Projekt Morgenstern</span><span class="sp-muted">heute</span></li>
                <li><span>Materialbedarf N-4711</span><span class="sp-muted">gestern</span></li>
                <li><span>Wartungsplan Pumpenraum</span><span class="sp-muted">vor 3 Tagen</span></li>
              </ul>
            </section>
            <section class="sp-pane" data-pane-content="plans" aria-label="Konstruktionspläne">
              <p class="sp-breadcrumb">Projekte / Morgenstern / Konstruktion / Generalplan</p>
              <div class="sp-pane-head">
                <div><p class="eyebrow">Projektakte N-4711</p><h2 id="pf-project">Projekt Morgenstern</h2></div>
                <span id="pf-state" class="sp-chip" data-changed="false">Aktuell</span>
              </div>
              <div class="sp-plan-grid">
                <article class="sp-drawing">
                  <div class="sp-drawing-head">
                    <div><p class="eyebrow">Konstruktionsunterlage</p><h3 id="pf-title">—</h3></div>
                  </div>
                  <div class="sp-canvas">
                    <svg viewBox="${PLAN_VIEWBOX}" class="plan-drawing" role="img" aria-labelledby="pf-drawing-title pf-drawing-desc">
                      <title id="pf-drawing-title">Generalplan Deck 3 des fiktiven Neubaus N-4711</title>
                      <desc id="pf-drawing-desc">Vereinfachter Decksriss mit Antriebssektion A-07, Deckzone G-01 und der bemaßten Wartungsöffnung S-14.</desc>
                      ${buildPlanDrawingInner(false)}
                    </svg>
                  </div>
                  <p id="pf-classification" class="sp-classification">—</p>
                  <div class="sp-actions">
                    <button id="portal-download" type="button" disabled>Plan herunterladen</button>
                    <button id="portal-edit" type="button" disabled>Plan bearbeiten</button>
                  </div>
                  <p id="portal-status" class="sp-status" role="status" aria-live="polite"></p>
                </article>
                <aside class="sp-details">
                  <h3>Dokumentdetails</h3>
                  <dl>
                    <div><dt>Plan-ID</dt><dd id="pf-id">—</dd></div>
                    <div><dt>Fachbereich</dt><dd id="pf-discipline">—</dd></div>
                    <div><dt>Stand</dt><dd id="pf-updated">—</dd></div>
                  </dl>
                  <div class="sp-table-scroll">
                    <table class="sp-sections">
                      <thead><tr><th>Kennung</th><th>Bereich</th><th>Angabe</th></tr></thead>
                      <tbody id="pf-sections"></tbody>
                    </table>
                  </div>
                </aside>
              </div>
            </section>
            <section class="sp-pane" data-pane-content="messages" hidden aria-label="Nachrichten">
              <h2>Posteingang</h2>
              <ul class="sp-list">
                <li><span><strong>Konstruktion Nord</strong> · Abstimmung Deck 3</span><span class="sp-muted">08:14</span></li>
                <li><span><strong>Einkauf</strong> · Liefertermin Stahl</span><span class="sp-muted">gestern</span></li>
                <li><span><strong>IT-Administration</strong> · Wartungsfenster</span><span class="sp-muted">Mo.</span></li>
              </ul>
            </section>
            <section class="sp-pane" data-pane-content="account" hidden aria-label="Konto">
              <h2>Konto</h2>
              <dl class="sp-kv">
                <div><dt>Name</dt><dd>SWDS-Laborkonto</dd></div>
                <div><dt>Rolle</dt><dd>Konstruktion · Änderungsrecht</dd></div>
                <div><dt>E-Mail</dt><dd id="portal-account-email">—</dd></div>
                <div><dt>Standort</dt><dd>Standort Nord</dd></div>
              </dl>
            </section>
            <section class="sp-pane" data-pane-content="settings" hidden aria-label="Einstellungen">
              <h2>Einstellungen</h2>
              <ul class="sp-settings">
                <li><span>Zwei-Faktor-Anmeldung</span><span class="sp-toggle" data-on="true" aria-hidden="true"></span></li>
                <li><span>E-Mail-Benachrichtigungen</span><span class="sp-toggle" data-on="true" aria-hidden="true"></span></li>
                <li><span>Dunkles Design</span><span class="sp-toggle" data-on="false" aria-hidden="true"></span></li>
              </ul>
              <p class="sp-muted">Attrappe — in dieser Lehrdemonstration ohne Funktion.</p>
            </section>
          </main>
        </div>
      </div>
    </div>
    <script type="module" src="/assets/relay-dashboard.js"></script>
  </body>
</html>`;
}
