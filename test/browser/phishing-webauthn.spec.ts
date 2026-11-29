import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, type Server as HttpsServer } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { it } from "node:test";
import { DatabaseSync } from "node:sqlite";
import express from "express";
import { chromium } from "playwright";

import { EventJournal } from "../../src/relay/event-journal.js";
import { createRelayApps } from "../../src/relay/relay-app.js";
import { RelayService } from "../../src/relay/relay-service.js";
import { SwdsClient } from "../../src/relay/swds-client.js";
import { directControlClient } from "../relay/control-fixture.js";
import { FixedClock } from "../../src/shared/clock.js";
import { createRunId } from "../../src/shared/ids.js";
import { AuthCoordinator } from "../../src/swds/auth-coordinator.js";
import { createAuthApp } from "../../src/swds/auth-app.js";
import {
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
  SWDS_ORIGIN,
} from "../../src/swds/config.js";
import { PasskeyRegistrationService } from "../../src/swds/passkey-registration.js";
import { hashPassword } from "../../src/swds/password.js";
import { applyMigrations } from "../../src/swds/persistence/database.js";
import { LabRepository } from "../../src/swds/persistence/repository.js";
import { createSetupApps } from "../../src/swds/setup-app.js";
import {
  closeHttps,
  createLaboratoryCertificate,
  listenHttps,
} from "./browser-https.js";

const TEST_PASSWORD = "SWDS-Fremdorigin-2026!";

void it(
  "blocks the real SWDS WebAuthn request on the phishing origin before an assertion",
  { timeout: 60_000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), "swds-phishing-browser-"));
    const database = new DatabaseSync(":memory:");
    let httpsServer: HttpsServer | null = null;
    const browser = await chromium.launch({
      channel: "chrome",
      headless: true,
      args: [
        "--host-resolver-rules=MAP swds.test 127.0.0.1, MAP swds-login.test 127.0.0.1",
      ],
    });

    try {
      applyMigrations(database);
      const repository = new LabRepository(database);
      const clock = new FixedClock(new Date("2026-10-26T12:00:00.000Z"));
      repository.insertAccount({
        email: LAB_ACCOUNT_EMAIL,
        displayName: LAB_ACCOUNT_DISPLAY_NAME,
        passwordHash: await hashPassword(TEST_PASSWORD),
        totpSecret: "JBSWY3DPEHPK3PXP",
        createdAt: clock.now().toISOString(),
      });

      const certificate = await createLaboratoryCertificate(directory);
      const httpsDispatcher = express();
      httpsServer = createServer(certificate, httpsDispatcher);
      await listenHttps(httpsServer);
      const httpsAddress = httpsServer.address();
      assert.ok(httpsAddress !== null && typeof httpsAddress !== "string");
      const swdsOrigin = `https://swds.test:${httpsAddress.port}`;
      const phishingOrigin = `https://swds-login.test:${httpsAddress.port}`;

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
        staticAssetsPath: resolve(process.cwd(), "dist/browser"),
      });
      const authApp = createAuthApp({
        authCoordinator,
        expectedOrigin: SWDS_ORIGIN,
        staticAssetsPath: resolve(process.cwd(), "dist/browser"),
      });
      let verifyRequests = 0;
      const swdsDispatcher = express();
      swdsDispatcher.use((request, response) => {
        if (request.path === "/api/auth/webauthn/verify") {
          verifyRequests += 1;
        }
        authApp(request, response);
      });
      const runId = createRunId();
      const eventJournal = new EventJournal(runId);
      const relayService = new RelayService(
        new SwdsClient({
          kind: "lab-https",
          ca: certificate.cert,
          connectPort: httpsAddress.port,
        }),
        directControlClient(authCoordinator),
        eventJournal,
        { runId, mode: "webauthn", clock },
      );
      const { publicApp: relayApp } = createRelayApps({
        relayService,
        eventJournal,
        phishingOrigin,
        staticAssetsPath: resolve(process.cwd(), "dist/browser"),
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
          swdsDispatcher(request, response);
          return;
        }
        response.status(421).end();
      });

      const context = await browser.newContext({ ignoreHTTPSErrors: true });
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
      let assertedCredentials = 0;
      cdp.on("WebAuthn.credentialAsserted", () => {
        assertedCredentials += 1;
      });

      const enrollment = await registrationService.openEnrollment();
      const token = new URL(enrollment.setupUrl).searchParams.get("token");
      assert.ok(token);
      await page.goto(`${swdsOrigin}/lab/passkey/setup?token=${token}`);
      await page
        .getByRole("button", { name: "Passkey jetzt registrieren" })
        .click();
      await page
        .getByText("Passkey wurde für das SWDS Werftportal registriert.")
        .waitFor();
      const counterAfterRegistration = repository.getCredential()?.counter;
      assert.notEqual(counterAfterRegistration, undefined);

      await page.goto(phishingOrigin);
      await page.getByLabel("E-Mail-Adresse").fill(LAB_ACCOUNT_EMAIL);
      await page.getByLabel("Passwort").fill(TEST_PASSWORD);
      await page.getByRole("button", { name: "Weiter" }).click();
      await page
        .getByText("Der registrierte Passkey ist zur Bestätigung bereit.")
        .waitFor();

      assert.equal(assertedCredentials, 0);
      assert.equal(verifyRequests, 0);
      assert.deepEqual(
        eventJournal.snapshot().map((event) => event.state),
        ["started", "password_accepted", "factor_requested"],
      );

      await page.getByRole("button", { name: "Mit Passkey anmelden" }).click();
      await page
        .getByText("Passkey für diese Website nicht verfügbar.")
        .waitFor();

      assert.equal(
        await page.locator("#login-status").getAttribute("data-state"),
        "webauthn-blocked",
      );
      assert.equal(assertedCredentials, 0);
      assert.equal(verifyRequests, 0);
      assert.equal(
        repository.getCredential()?.counter,
        counterAfterRegistration,
      );
      assert.deepEqual(
        eventJournal.snapshot().map((event) => event.state),
        [
          "started",
          "password_accepted",
          "factor_requested",
          "blocked_by_browser",
        ],
      );

      await context.close();
    } finally {
      await browser.close();
      if (httpsServer !== null) await closeHttps(httpsServer);
      database.close();
      await rm(directory, { recursive: true, force: true });
    }
  },
);
