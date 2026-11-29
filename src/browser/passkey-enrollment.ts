import { startRegistration } from "@simplewebauthn/browser";
import type {
  PublicKeyCredentialCreationOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/browser";

const button = requiredElement<HTMLButtonElement>("register-passkey");
const status = requiredElement<HTMLElement>("registration-status");

button.addEventListener("click", () => {
  void registerPasskey();
});

async function registerPasskey(): Promise<void> {
  const token = new URL(window.location.href).searchParams.get("token");
  if (token === null) {
    setStatus("Der Einrichtungslink ist unvollständig.", true);
    return;
  }

  button.disabled = true;
  setStatus("Passkey-Anfrage wird vorbereitet.", false);
  try {
    const optionsJSON = await postJson<PublicKeyCredentialCreationOptionsJSON>(
      "/api/lab/passkey/registration/options",
      { token },
    );
    const response = await startRegistration({ optionsJSON });
    await postJson<{ registered: true }>(
      "/api/lab/passkey/registration/verify",
      {
        token,
        response: response satisfies RegistrationResponseJSON,
      },
    );
    setStatus("Passkey wurde für das SWDS Werftportal registriert.", false);
  } catch {
    setStatus(
      "Die Passkey-Einrichtung konnte nicht abgeschlossen werden.",
      true,
    );
    button.disabled = false;
  }
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  if (!response.ok) throw new Error("The setup request was rejected.");
  return (await response.json()) as T;
}

function setStatus(message: string, failed: boolean): void {
  status.textContent = message;
  status.dataset.state = failed ? "error" : "normal";
}

function requiredElement<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (element === null) throw new Error(`Missing required element: ${id}`);
  return element as T;
}
