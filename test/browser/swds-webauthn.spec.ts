import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, type Server } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { it } from "node:test";
import { DatabaseSync } from "node:sqlite";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import AxeBuilder from "@axe-core/playwright";
import express from "express";
import { chromium, type Page, type Route } from "playwright";

import { FixedClock } from "../../src/shared/clock.js";
import { AuthCoordinator } from "../../src/swds/auth-coordinator.js";
import { createAuthApp } from "../../src/swds/auth-app.js";
import {
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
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

const TEST_PASSWORD = "SWDS-Browserlabor-2026!";

void it(
  "registers a passkey and signs in on the legitimate SWDS origin",
  { timeout: 60_000 },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), "swds-webauthn-browser-"));
    const database = new DatabaseSync(":memory:");
    let server: Server | null = null;
    const browser = await chromium.launch({
      channel: "chrome",
      headless: true,
      args: ["--host-resolver-rules=MAP swds.test 127.0.0.1"],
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
      const dispatcher = express();
      server = createServer(certificate, dispatcher);
      await listenHttps(server);
      const address = server.address();
      assert.ok(address !== null && typeof address !== "string");
      const origin = `https://swds.test:${address.port}`;

      const registrationService = new PasskeyRegistrationService(
        repository,
        clock,
        undefined,
        origin,
      );
      const authCoordinator = new AuthCoordinator(repository, {
        clock,
        mode: "webauthn",
        webauthnExpectedOrigin: origin,
      });
      const { publicApp: setupApp } = createSetupApps({
        authCoordinator,
        registrationService,
        expectedOrigin: origin,
        staticAssetsPath: resolve(process.cwd(), "dist/browser"),
      });
      const authApp = createAuthApp({
        authCoordinator,
        expectedOrigin: origin,
        staticAssetsPath: resolve(process.cwd(), "dist/browser"),
      });
      dispatcher.use((request, response) => {
        if (
          request.path.startsWith("/lab/passkey/") ||
          request.path.startsWith("/api/lab/passkey/")
        ) {
          setupApp(request, response);
          return;
        }
        authApp(request, response);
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

      const enrollment = await registrationService.openEnrollment();
      const token = new URL(enrollment.setupUrl).searchParams.get("token");
      assert.ok(token);
      await page.goto(`${origin}/lab/passkey/setup?token=${token}`);
      await page
        .getByRole("button", { name: "Passkey jetzt registrieren" })
        .click();
      await page
        .getByText("Passkey wurde für das SWDS Werftportal registriert.")
        .waitFor();
      const registrationCounter = repository.getCredential()?.counter;
      assert.notEqual(registrationCounter, undefined);

      for (const mutation of assertionMutations) {
        await page.goto(origin);
        const payload = await captureAssertion(page);
        const result = await submitAssertion(page, mutation.mutate(payload));
        assert.equal(result.status, 401, mutation.name);
        assert.deepEqual(
          result.body,
          { error: "invalid_or_expired_webauthn" },
          mutation.name,
        );
      }

      await page.goto(origin);
      await page.getByLabel("E-Mail-Adresse").fill(LAB_ACCOUNT_EMAIL);
      await page.getByLabel("Passwort").fill(TEST_PASSWORD);
      await page.getByRole("button", { name: "Weiter" }).click();
      await page
        .getByText("Der registrierte Passkey ist zur Bestätigung bereit.")
        .waitFor();
      await page
        .getByRole("button", { name: "Mit Passkey bestätigen" })
        .click();
      await page.getByText("SWDS-DEMO-4711").first().waitFor();

      assert.equal(
        await page
          .getByText(
            "Anmeldung erfolgreich. Die geschützte Ressource wurde geladen.",
          )
          .isVisible(),
        true,
      );
      assert.equal(
        await page.getByRole("cell", { name: "620 mm" }).isVisible(),
        true,
      );
      for (const width of [320, 390, 768, 1024, 1440]) {
        await page.setViewportSize({ width, height: 900 });
        const overflow = await page.evaluate(() => {
          const clientWidth = document.documentElement.clientWidth;
          if (document.documentElement.scrollWidth <= clientWidth + 1)
            return [];
          return [...document.querySelectorAll<HTMLElement>("body *")]
            .filter((element) => {
              const rect = element.getBoundingClientRect();
              return rect.right > clientWidth + 1 || rect.left < -1;
            })
            .map((element) => ({
              tag: element.tagName,
              id: element.id,
              className: element.className,
              right: Math.round(element.getBoundingClientRect().right),
              scrollWidth: element.scrollWidth,
            }))
            .slice(0, 12);
        });
        assert.deepEqual(
          overflow,
          [],
          `employee portal overflows at ${String(width)}px`,
        );
      }
      const axe = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
        .analyze();
      assert.deepEqual(
        axe.violations.map((violation) => violation.id),
        [],
        "employee portal has accessibility violations",
      );
      assert.ok(
        (repository.getCredential()?.counter ?? -1) >
          (registrationCounter ?? Number.MAX_SAFE_INTEGER),
      );
      await context.close();
    } finally {
      await browser.close();
      if (server !== null) await closeHttps(server);
      database.close();
      await rm(directory, { recursive: true, force: true });
    }
  },
);

type VerifyPayload = {
  flowId: string;
  response: AuthenticationResponseJSON;
};

const assertionMutations: ReadonlyArray<{
  name: string;
  mutate: (payload: VerifyPayload) => VerifyPayload;
}> = [
  {
    name: "unknown credential",
    mutate: (payload) => ({
      ...payload,
      response: { ...payload.response, id: "unknown", rawId: "unknown" },
    }),
  },
  {
    name: "wrong challenge",
    mutate: (payload) => ({
      ...payload,
      response: {
        ...payload.response,
        response: {
          ...payload.response.response,
          clientDataJSON: rewriteClientData(
            payload.response.response.clientDataJSON,
            { challenge: "wrong-challenge" },
          ),
        },
      },
    }),
  },
  {
    name: "wrong origin",
    mutate: (payload) => ({
      ...payload,
      response: {
        ...payload.response,
        response: {
          ...payload.response.response,
          clientDataJSON: rewriteClientData(
            payload.response.response.clientDataJSON,
            { origin: "https://swds-login.test" },
          ),
        },
      },
    }),
  },
  {
    name: "wrong RP ID hash",
    mutate: (payload) => {
      const authenticatorData = Buffer.from(
        payload.response.response.authenticatorData,
        "base64url",
      );
      authenticatorData.fill(0, 0, 32);
      return {
        ...payload,
        response: {
          ...payload.response,
          response: {
            ...payload.response.response,
            authenticatorData: authenticatorData.toString("base64url"),
          },
        },
      };
    },
  },
  {
    name: "invalid signature",
    mutate: (payload) => ({
      ...payload,
      response: {
        ...payload.response,
        response: { ...payload.response.response, signature: "AA" },
      },
    }),
  },
];

async function captureAssertion(page: Page): Promise<VerifyPayload> {
  let resolvePayload!: (payload: VerifyPayload) => void;
  const payloadPromise = new Promise<VerifyPayload>((resolvePayloadPromise) => {
    resolvePayload = resolvePayloadPromise;
  });
  const intercept = async (route: Route): Promise<void> => {
    resolvePayload(route.request().postDataJSON() as VerifyPayload);
    await route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({ error: "invalid_or_expired_webauthn" }),
    });
  };
  await page.route("**/api/auth/webauthn/verify", intercept);
  await page.getByLabel("E-Mail-Adresse").fill(LAB_ACCOUNT_EMAIL);
  await page.getByLabel("Passwort").fill(TEST_PASSWORD);
  await page.getByRole("button", { name: "Weiter" }).click();
  await page
    .getByText("Der registrierte Passkey ist zur Bestätigung bereit.")
    .waitFor();
  await page.getByRole("button", { name: "Mit Passkey bestätigen" }).click();
  const payload = await payloadPromise;
  await page.unroute("**/api/auth/webauthn/verify", intercept);
  await page
    .getByText(
      "Die Passkey-Anmeldung konnte nicht abgeschlossen werden. Starten Sie die Anmeldung erneut.",
    )
    .waitFor();
  return payload;
}

async function submitAssertion(
  page: Page,
  payload: VerifyPayload,
): Promise<{ status: number; body: unknown }> {
  return page.evaluate(async (requestBody) => {
    const response = await fetch("/api/auth/webauthn/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(requestBody),
      credentials: "same-origin",
    });
    return {
      status: response.status,
      body: (await response.json()) as unknown,
    };
  }, payload);
}

function rewriteClientData(
  encoded: string,
  patch: Record<string, string>,
): string {
  const parsed = JSON.parse(
    Buffer.from(encoded, "base64url").toString("utf8"),
  ) as unknown;
  assert.ok(typeof parsed === "object" && parsed !== null);
  return Buffer.from(
    JSON.stringify({ ...(parsed as Record<string, unknown>), ...patch }),
    "utf8",
  ).toString("base64url");
}
