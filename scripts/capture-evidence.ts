import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer as createHttpServer } from "node:http";
import type { Server as HttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { Server as HttpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { DatabaseSync } from "node:sqlite";
import express from "express";
import { chromium } from "playwright";

import { EventJournal } from "../src/relay/event-journal.js";
import { createRelayApps } from "../src/relay/relay-app.js";
import { RelayService } from "../src/relay/relay-service.js";
import { SwdsClient } from "../src/relay/swds-client.js";
import type { SwdsControlClientPort } from "../src/relay/swds-control-client.js";
import { FixedClock } from "../src/shared/clock.js";
import { createRunId } from "../src/shared/ids.js";
import { AuthCoordinator } from "../src/swds/auth-coordinator.js";
import { createAuthApp } from "../src/swds/auth-app.js";
import {
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
  SWDS_ORIGIN,
} from "../src/swds/config.js";
import { PasskeyRegistrationService } from "../src/swds/passkey-registration.js";
import { hashPassword } from "../src/swds/password.js";
import { applyMigrations } from "../src/swds/persistence/database.js";
import { LabRepository } from "../src/swds/persistence/repository.js";
import { createSetupApps } from "../src/swds/setup-app.js";
import { createTotp } from "../src/swds/totp.js";

// Erzeugt die drei Belegscreenshots des durchgeführten Laborlaufs über die lokale
// Loopback-Strecke (host-resolver-rules statt caddy und DNS). Es wird nichts nachgestellt:
// Der echte Relay greift die echten Werte eines echten Anmeldelaufs ab.

const execFileAsync = promisify(execFile);
const STATIC_ASSETS = resolve(process.cwd(), "dist/browser");
const TOTP_SECRET = "JBSWY3DPEHPK3PXP";
const LAB_PASSWORD = "SWDS-Laborlauf-2026!";
const FIXED = new Date("2026-10-26T12:00:00.000Z");
const DASHBOARD_PORT = 4301;

const unreachableControl: SwdsControlClientPort = {
  resetAuthentication: () => Promise.reject(new Error("control not used")),
  readiness: () => Promise.reject(new Error("control not used")),
};

async function createLabCertificate(
  directory: string,
): Promise<{ key: Buffer; cert: Buffer }> {
  const configPath = join(directory, "openssl.cnf");
  const keyPath = join(directory, "key.pem");
  const certPath = join(directory, "cert.pem");
  await writeFile(
    configPath,
    `[req]\nprompt = no\ndistinguished_name = dn\nx509_extensions = extensions\n[dn]\nCN = swds.test\n[extensions]\nsubjectAltName = DNS:swds.test,DNS:swds-login.test\nkeyUsage = digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\n`,
    { mode: 0o600 },
  );
  await execFileAsync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-sha256",
    "-nodes",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-config",
    configPath,
  ]);
  return { key: await readFile(keyPath), cert: await readFile(certPath) };
}

function listen(server: HttpServer | HttpsServer, port: number): Promise<void> {
  return new Promise((resolveListen, reject) => {
    const onError = (error: Error): void => reject(error);
    server.once("error", onError);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", onError);
      resolveListen();
    });
  });
}

async function captureTotpRun(outputDirectory: string): Promise<void> {
  const directory = await mkdtemp(join(tmpdir(), "swds-evidence-totp-"));
  const database = new DatabaseSync(":memory:");
  const browser = await chromium.launch({
    channel: "chrome",
    headless: true,
    args: [
      "--host-resolver-rules=MAP swds.test 127.0.0.1, MAP swds-login.test 127.0.0.1",
    ],
  });
  let httpsServer: HttpsServer | null = null;
  let dashboardServer: HttpServer | null = null;
  try {
    applyMigrations(database);
    const repository = new LabRepository(database);
    const clock = new FixedClock(FIXED);
    repository.insertAccount({
      email: LAB_ACCOUNT_EMAIL,
      displayName: LAB_ACCOUNT_DISPLAY_NAME,
      passwordHash: await hashPassword(LAB_PASSWORD),
      totpSecret: TOTP_SECRET,
      createdAt: clock.now().toISOString(),
    });

    const certificate = await createLabCertificate(directory);
    const httpsDispatcher = express();
    httpsServer = createHttpsServer(certificate, httpsDispatcher);
    await listen(httpsServer, 0);
    const address = httpsServer.address();
    if (address === null || typeof address === "string") {
      throw new Error("The HTTPS listener did not report an address.");
    }
    const phishingOrigin = `https://swds-login.test:${address.port}`;

    const authCoordinator = new AuthCoordinator(repository, {
      clock,
      mode: "totp",
    });
    const swdsAuthApp = createAuthApp({
      authCoordinator,
      expectedOrigin: SWDS_ORIGIN,
      staticAssetsPath: STATIC_ASSETS,
    });

    const runId = createRunId();
    const eventJournal = new EventJournal(runId);
    const relayService = new RelayService(
      new SwdsClient({
        kind: "lab-https",
        ca: certificate.cert,
        connectPort: address.port,
      }),
      unreachableControl,
      eventJournal,
      { runId, mode: "totp", ready: true, clock },
    );
    const { publicApp: relayApp, dashboardApp } = createRelayApps({
      relayService,
      eventJournal,
      phishingOrigin,
      staticAssetsPath: STATIC_ASSETS,
    });

    httpsDispatcher.use((request, response) => {
      if (request.hostname === "swds-login.test") {
        relayApp(request, response);
        return;
      }
      if (request.hostname === "swds.test") {
        swdsAuthApp(request, response);
        return;
      }
      response.status(421).end();
    });

    dashboardServer = createHttpServer(dashboardApp);
    await listen(dashboardServer, DASHBOARD_PORT);
    const dashboardOrigin = `http://127.0.0.1:${DASHBOARD_PORT}`;

    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      viewport: { width: 1280, height: 960 },
    });

    // Opfer meldet sich auf der Phishing-Seite an. Der Relay liest mit.
    const victim = await context.newPage();
    await victim.goto(phishingOrigin);
    await victim.getByLabel("E-Mail-Adresse").fill(LAB_ACCOUNT_EMAIL);
    await victim.getByLabel("Passwort").fill(LAB_PASSWORD);
    await victim.getByRole("button", { name: "Weiter" }).click();
    await victim
      .getByText("Bestätigen Sie die Anmeldung mit Ihrer Authenticator-App.")
      .waitFor();
    const code = createTotp(TOTP_SECRET, LAB_ACCOUNT_EMAIL).generate({
      timestamp: FIXED.getTime(),
    });
    await victim.getByLabel("Bestätigungscode").fill(code);
    await victim.getByRole("button", { name: "Anmeldung bestätigen" }).click();
    await victim
      .getByText("Die Verbindung wurde unterbrochen.", { exact: false })
      .waitFor();

    // Angreifer-Dashboard zeigt den Mitschnitt und lädt den Plan automatisch.
    const dashboard = await context.newPage();
    await dashboard.goto(dashboardOrigin);
    await dashboard.locator("#session-evidence").waitFor({ state: "visible" });
    await dashboard
      .getByText(
        "Konstruktionsplan SWDS-DEMO-4711 über die fremde Sitzung gelesen",
      )
      .waitFor();
    await dashboard.locator("#portal-open:not([disabled])").waitFor();
    await dashboard.screenshot({
      path: join(outputDirectory, "01-live-mitschnitt.png"),
      fullPage: true,
    });

    // Angreifer öffnet das Portal und ändert den Plan über die erbeutete Sitzung.
    await dashboard.locator("#portal-open").click();
    await dashboard.locator("#portal-overlay").waitFor({ state: "visible" });
    await dashboard.locator("#portal-edit:not([disabled])").click();
    await dashboard
      .getByText("Neue Fassung gespeichert: Wartungsöffnung S-14 jetzt 820 mm.")
      .waitFor();
    await dashboard.locator('#pf-state[data-changed="true"]').waitFor();
    await dashboard.screenshot({
      path: join(outputDirectory, "02-plan-geaendert.png"),
      fullPage: true,
    });

    await context.close();
  } finally {
    await browser.close();
    if (dashboardServer !== null) {
      await new Promise<void>((done) => dashboardServer!.close(() => done()));
    }
    if (httpsServer !== null) {
      await new Promise<void>((done) => httpsServer!.close(() => done()));
    }
    database.close();
    await rm(directory, { recursive: true, force: true });
  }
}

async function captureWebauthnRun(outputDirectory: string): Promise<void> {
  const directory = await mkdtemp(join(tmpdir(), "swds-evidence-webauthn-"));
  const database = new DatabaseSync(":memory:");
  const browser = await chromium.launch({
    channel: "chrome",
    headless: true,
    args: [
      "--host-resolver-rules=MAP swds.test 127.0.0.1, MAP swds-login.test 127.0.0.1",
    ],
  });
  let httpsServer: HttpsServer | null = null;
  try {
    applyMigrations(database);
    const repository = new LabRepository(database);
    const clock = new FixedClock(FIXED);
    repository.insertAccount({
      email: LAB_ACCOUNT_EMAIL,
      displayName: LAB_ACCOUNT_DISPLAY_NAME,
      passwordHash: await hashPassword(LAB_PASSWORD),
      totpSecret: TOTP_SECRET,
      createdAt: clock.now().toISOString(),
    });

    const certificate = await createLabCertificate(directory);
    const httpsDispatcher = express();
    httpsServer = createHttpsServer(certificate, httpsDispatcher);
    await listen(httpsServer, 0);
    const address = httpsServer.address();
    if (address === null || typeof address === "string") {
      throw new Error("The HTTPS listener did not report an address.");
    }
    const swdsOrigin = `https://swds.test:${address.port}`;
    const phishingOrigin = `https://swds-login.test:${address.port}`;

    const registrationService = new PasskeyRegistrationService(
      repository,
      clock,
      undefined,
      swdsOrigin,
    );
    const authCoordinator = new AuthCoordinator(repository, {
      clock,
      mode: "webauthn",
      webauthnExpectedOrigin: swdsOrigin,
    });
    const { publicApp: setupApp } = createSetupApps({
      authCoordinator,
      registrationService,
      expectedOrigin: swdsOrigin,
      staticAssetsPath: STATIC_ASSETS,
    });
    const swdsAuthApp = createAuthApp({
      authCoordinator,
      expectedOrigin: SWDS_ORIGIN,
      staticAssetsPath: STATIC_ASSETS,
    });

    const runId = createRunId();
    const eventJournal = new EventJournal(runId);
    const relayService = new RelayService(
      new SwdsClient({
        kind: "lab-https",
        ca: certificate.cert,
        connectPort: address.port,
      }),
      unreachableControl,
      eventJournal,
      { runId, mode: "webauthn", ready: true, clock },
    );
    const { publicApp: relayApp } = createRelayApps({
      relayService,
      eventJournal,
      phishingOrigin,
      staticAssetsPath: STATIC_ASSETS,
    });

    httpsDispatcher.use((request, response) => {
      if (request.hostname === "swds-login.test") {
        relayApp(request, response);
        return;
      }
      if (request.hostname === "swds.test") {
        if (
          request.path.startsWith("/lab/passkey/") ||
          request.path.startsWith("/api/lab/passkey/")
        ) {
          setupApp(request, response);
          return;
        }
        swdsAuthApp(request, response);
        return;
      }
      response.status(421).end();
    });

    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      viewport: { width: 1280, height: 960 },
    });
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });

    // Passkey auf der echten Origin registrieren.
    const enrollment = await registrationService.openEnrollment();
    const token = new URL(enrollment.setupUrl).searchParams.get("token");
    if (token === null) throw new Error("The enrollment token is missing.");
    await page.goto(`${swdsOrigin}/lab/passkey/setup?token=${token}`);
    await page
      .getByRole("button", { name: "Passkey jetzt registrieren" })
      .click();
    await page
      .getByText("Passkey wurde für das SWDS Werftportal registriert.")
      .waitFor();

    // Angriff auf der fremden Origin: der Browser lehnt die RP-ID ab.
    await page.goto(phishingOrigin);
    await page.getByLabel("E-Mail-Adresse").fill(LAB_ACCOUNT_EMAIL);
    await page.getByLabel("Passwort").fill(LAB_PASSWORD);
    await page.getByRole("button", { name: "Weiter" }).click();
    await page
      .getByText("Der registrierte Passkey ist zur Bestätigung bereit.")
      .waitFor();
    await page.getByRole("button", { name: "Mit Passkey anmelden" }).click();
    await page
      .getByText("Passkey für diese Website nicht verfügbar.")
      .waitFor();
    await page.screenshot({
      path: join(outputDirectory, "03-webauthn-abbruch.png"),
      fullPage: true,
    });

    await context.close();
  } finally {
    await browser.close();
    if (httpsServer !== null) {
      await new Promise<void>((done) => httpsServer!.close(() => done()));
    }
    database.close();
    await rm(directory, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  const outputDirectory = resolve(
    process.argv[2] ?? resolve(process.cwd(), "docs/screenshots"),
  );
  await mkdir(outputDirectory, { recursive: true });
  await captureTotpRun(outputDirectory);
  await captureWebauthnRun(outputDirectory);
  console.log(`Evidence screenshots written to ${outputDirectory}`);
}

await main();
