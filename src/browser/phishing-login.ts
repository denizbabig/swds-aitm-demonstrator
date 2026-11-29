import {
  startAuthentication,
  WebAuthnError,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";

import type { AttemptId, RunId } from "../shared/id-contracts.js";

const login = requiredElement<HTMLElement>("relay-login");
const passwordForm = requiredElement<HTMLFormElement>("password-form");
const totpForm = requiredElement<HTMLFormElement>("totp-form");
const webauthnForm = requiredElement<HTMLFormElement>("webauthn-form");
const usernameInput = requiredElement<HTMLInputElement>("username");
const passwordInput = requiredElement<HTMLInputElement>("password");
const totpInput = requiredElement<HTMLInputElement>("totp-code");
const status = requiredElement<HTMLElement>("login-status");
const runId = parseId(login.dataset.runId, "run") as RunId;

let attemptId: AttemptId | null = null;
let webauthnOptions: PublicKeyCredentialRequestOptionsJSON | null = null;

passwordForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void submitPassword();
});

totpForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void submitTotp();
});

webauthnForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void submitWebAuthn();
});

async function submitPassword(): Promise<void> {
  setFormsDisabled(true);
  setStatus("Anmeldedaten werden geprüft.", false);
  try {
    const response = parseStartResponse(
      await postJson("/lab/relay/start", {
        runId,
        username: usernameInput.value,
        password: passwordInput.value,
      }),
    );
    attemptId = response.attemptId;
    passwordInput.value = "";
    passwordForm.hidden = true;
    if (response.factor === "totp") {
      totpForm.hidden = false;
      setStatus(
        "Bestätigen Sie die Anmeldung mit Ihrer Authenticator-App.",
        false,
      );
      totpInput.focus();
    } else {
      webauthnOptions = response.options;
      webauthnForm.hidden = false;
      setStatus("Der registrierte Passkey ist zur Bestätigung bereit.", false);
      webauthnForm.querySelector<HTMLButtonElement>("button")?.focus();
    }
  } catch {
    setStatus("E-Mail-Adresse oder Passwort wurden nicht akzeptiert.", true);
  } finally {
    setFormsDisabled(false);
  }
}

async function submitWebAuthn(): Promise<void> {
  if (attemptId === null || webauthnOptions === null) return;
  setFormsDisabled(true);
  setStatus("Passkey-Anfrage wird geprüft.", false);
  try {
    await startAuthentication({ optionsJSON: webauthnOptions });
    webauthnOptions = null;
    setStatus(
      "Die Passkey-Anmeldung wurde aus Sicherheitsgründen abgebrochen.",
      true,
    );
  } catch (error) {
    webauthnOptions = null;
    if (!isExpectedRpIdBlock(error)) {
      setStatus(
        "Die Passkey-Anmeldung konnte nicht abgeschlossen werden.",
        true,
      );
      return;
    }
    try {
      await postJson("/lab/relay/webauthn-blocked", {
        runId,
        attemptId,
        event: "webauthn_blocked_by_browser",
      });
      webauthnForm.hidden = true;
      setStatus("Passkey für diese Website nicht verfügbar.", true);
      status.dataset.state = "webauthn-blocked";
    } catch {
      setStatus("Die Verbindung zum Werftportal wurde unterbrochen.", true);
    }
  } finally {
    setFormsDisabled(false);
  }
}

async function submitTotp(): Promise<void> {
  if (attemptId === null) return;
  setFormsDisabled(true);
  setStatus("Bestätigungscode wird geprüft.", false);
  try {
    await postJson("/lab/relay/totp", {
      runId,
      attemptId,
      code: totpInput.value,
    });
    totpInput.value = "";
    totpForm.hidden = true;
    showConnectionFailure();
  } catch {
    totpInput.value = "";
    setStatus("Der Bestätigungscode ist ungültig oder abgelaufen.", true);
    totpInput.focus();
  } finally {
    setFormsDisabled(false);
  }
}

function showConnectionFailure(): void {
  let remaining = 3;
  setStatus(
    `Die Verbindung wurde unterbrochen. Neuer Versuch in ${remaining} Sekunden.`,
    true,
  );
  const interval = window.setInterval(() => {
    remaining -= 1;
    if (remaining > 0) {
      setStatus(
        `Die Verbindung wurde unterbrochen. Neuer Versuch in ${remaining} Sekunden.`,
        true,
      );
    }
  }, 1_000);
  window.setTimeout(() => {
    window.clearInterval(interval);
    window.location.assign("https://swds.test/");
  }, 3_000);
}

async function postJson(path: string, body: unknown): Promise<unknown> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  if (!response.ok) throw new Error("The relay request was rejected.");
  return (await response.json()) as unknown;
}

function setFormsDisabled(disabled: boolean): void {
  for (const control of document.querySelectorAll<
    HTMLInputElement | HTMLButtonElement
  >("form input, form button")) {
    control.disabled = disabled;
  }
}

function setStatus(message: string, failed: boolean): void {
  status.textContent = message;
  status.dataset.state = failed ? "error" : "normal";
}

function requiredElement<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (element === null) throw new Error(`Missing required element: ${id}`);
  return element as T;
}

function parseStartResponse(value: unknown):
  | { attemptId: AttemptId; factor: "totp" }
  | {
      attemptId: AttemptId;
      factor: "webauthn";
      options: PublicKeyCredentialRequestOptionsJSON;
    } {
  if (!isRecord(value)) {
    throw new Error("The relay returned an invalid start response.");
  }
  const parsedAttemptId = parseId(value.attemptId, "attempt") as AttemptId;
  if (value.factor === "totp") {
    return { attemptId: parsedAttemptId, factor: "totp" };
  }
  if (value.factor !== "webauthn") {
    throw new Error("The relay returned an invalid start response.");
  }
  return {
    attemptId: parsedAttemptId,
    factor: "webauthn",
    options: parseWebAuthnOptions(value.options),
  };
}

function parseWebAuthnOptions(
  value: unknown,
): PublicKeyCredentialRequestOptionsJSON {
  if (
    !isRecord(value) ||
    typeof value.challenge !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(value.challenge) ||
    value.rpId !== "swds.test" ||
    value.userVerification !== "required" ||
    !Array.isArray(value.allowCredentials) ||
    value.allowCredentials.length === 0
  ) {
    throw new Error("The relay returned invalid WebAuthn options.");
  }
  return value as unknown as PublicKeyCredentialRequestOptionsJSON;
}

function isExpectedRpIdBlock(error: unknown): boolean {
  return (
    error instanceof WebAuthnError &&
    error.name === "SecurityError" &&
    error.code === "ERROR_INVALID_RP_ID" &&
    error.cause instanceof DOMException &&
    error.cause.name === "SecurityError"
  );
}

function parseId(value: unknown, prefix: "run" | "attempt"): string {
  const pattern = new RegExp(`^${prefix}_[A-Za-z0-9_-]{24}$`);
  if (typeof value !== "string" || !pattern.test(value)) {
    throw new Error("The relay identifier is invalid.");
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
