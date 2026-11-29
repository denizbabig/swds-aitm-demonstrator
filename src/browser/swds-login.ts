import { startAuthentication } from "@simplewebauthn/browser";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";

import { PLAN_OPENING } from "../shared/plan-drawing.js";

type PasswordResponse = {
  flowId: string;
  factor: "totp" | "webauthn";
};

type DemoPlan = {
  id: string;
  project: string;
  title: string;
  vessel: string;
  classification: string;
  discipline: string;
  updatedAt: string;
  changed: boolean;
  sections: Array<{
    code: string;
    label: string;
    value: string;
    changed: boolean;
  }>;
};

const passwordForm = requiredElement<HTMLFormElement>("password-form");
const totpForm = requiredElement<HTMLFormElement>("totp-form");
const webauthnForm = requiredElement<HTMLFormElement>("webauthn-form");
const usernameInput = requiredElement<HTMLInputElement>("username");
const passwordInput = requiredElement<HTMLInputElement>("password");
const totpInput = requiredElement<HTMLInputElement>("totp-code");
const status = requiredElement<HTMLElement>("login-status");
const loginView = requiredElement<HTMLElement>("login-view");
const portalView = requiredElement<HTMLElement>("portal-view");

let flowId: string | null = null;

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
    const result = await postJson<PasswordResponse>("/api/auth/password", {
      username: usernameInput.value,
      password: passwordInput.value,
    });
    flowId = result.flowId;
    passwordInput.value = "";
    passwordForm.hidden = true;
    if (result.factor === "totp") {
      totpForm.hidden = false;
      setStatus(
        "Bestätigen Sie die Anmeldung mit Ihrer Authenticator-App.",
        false,
      );
      totpInput.focus();
    } else {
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
  if (flowId === null) return;
  setFormsDisabled(true);
  setStatus("Passkey-Anfrage wird vorbereitet.", false);
  try {
    const optionsJSON = await postJson<PublicKeyCredentialRequestOptionsJSON>(
      "/api/auth/webauthn/options",
      { flowId },
    );
    setStatus("Bestätigen Sie die Anfrage auf Ihrem Gerät.", false);
    const response = await startAuthentication({ optionsJSON });
    await postJson<{ authenticated: true }>("/api/auth/webauthn/verify", {
      flowId,
      response: response satisfies AuthenticationResponseJSON,
    });
    const plan = await getJson<DemoPlan>("/api/plans/demo");
    renderPlan(plan);
    webauthnForm.hidden = true;
    setPortalStatus(
      "Anmeldung erfolgreich. Die geschützte Ressource wurde geladen.",
      false,
    );
  } catch {
    setStatus(
      "Die Passkey-Anmeldung konnte nicht abgeschlossen werden. Starten Sie die Anmeldung erneut.",
      true,
    );
    webauthnForm.hidden = true;
    passwordForm.hidden = false;
    flowId = null;
    usernameInput.focus();
  } finally {
    setFormsDisabled(false);
  }
}

async function submitTotp(): Promise<void> {
  if (flowId === null) return;
  setFormsDisabled(true);
  setStatus("Bestätigungscode wird geprüft.", false);
  try {
    await postJson<{ authenticated: true }>("/api/auth/totp", {
      flowId,
      code: totpInput.value,
    });
    const plan = await getJson<DemoPlan>("/api/plans/demo");
    renderPlan(plan);
    totpForm.hidden = true;
    setPortalStatus(
      "Anmeldung erfolgreich. Die geschützte Ressource wurde geladen.",
      false,
    );
  } catch {
    totpInput.value = "";
    setStatus("Der Bestätigungscode ist ungültig oder abgelaufen.", true);
    totpInput.focus();
  } finally {
    setFormsDisabled(false);
  }
}

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  if (!response.ok) throw new Error("The SWDS request was rejected.");
  return (await response.json()) as T;
}

async function getJson<T>(path: string): Promise<T> {
  const response = await fetch(path, { credentials: "same-origin" });
  if (!response.ok) throw new Error("The protected request was rejected.");
  return (await response.json()) as T;
}

function renderPlan(plan: DemoPlan): void {
  requiredElement("portal-title").textContent = plan.project;
  requiredElement("plan-title").textContent = plan.title;
  requiredElement("plan-vessel").textContent = plan.vessel;
  requiredElement("plan-classification").textContent = plan.classification;
  requiredElement("plan-id").textContent = plan.id;
  requiredElement("plan-discipline").textContent = plan.discipline;
  const stand = formatDateTime(plan.updatedAt);
  requiredElement("plan-updated").textContent = `Stand ${stand}`;
  requiredElement("plan-updated-detail").textContent = stand;
  morphPlanDrawing(plan.changed);
  const download = requiredElement<HTMLAnchorElement>("plan-download");
  download.download = plan.changed
    ? `${plan.id}-geaendert.svg`
    : `${plan.id}.svg`;

  const sections = requiredElement<HTMLTableSectionElement>("plan-sections");
  sections.replaceChildren(
    ...plan.sections.map((section) => {
      const row = document.createElement("tr");
      row.append(
        cell(section.code),
        cell(section.label),
        cell(section.value),
        cell(section.changed ? "Geändert" : "Unverändert"),
      );
      if (section.changed) row.dataset.changed = "true";
      return row;
    }),
  );
  loginView.hidden = true;
  portalView.hidden = false;
}

function morphPlanDrawing(changed: boolean): void {
  const opening = PLAN_OPENING;
  const width = changed ? opening.width.changed : opening.width.original;
  const edge = opening.x + width;
  const stroke = changed ? opening.stroke.changed : opening.stroke.original;
  const fill = changed ? opening.fill.changed : opening.fill.original;
  const rect = document.getElementById("drawing-opening");
  rect?.setAttribute("width", String(width));
  rect?.setAttribute("fill", fill);
  rect?.setAttribute("stroke", stroke);
  for (const id of ["drawing-ext-left", "drawing-ext-right", "drawing-dim"]) {
    document.getElementById(id)?.setAttribute("stroke", stroke);
  }
  const right = document.getElementById("drawing-ext-right");
  right?.setAttribute("x1", String(edge));
  right?.setAttribute("x2", String(edge));
  document.getElementById("drawing-dim")?.setAttribute("x2", String(edge));
  const value = document.getElementById("drawing-opening-value");
  if (value !== null) {
    value.textContent = changed
      ? opening.value.changed
      : opening.value.original;
    value.setAttribute("x", String(opening.x + width / 2));
    value.setAttribute("fill", stroke);
  }
  document
    .getElementById("drawing-stamp")
    ?.setAttribute("opacity", changed ? "1" : "0");
}

function cell(value: string): HTMLTableCellElement {
  const element = document.createElement("td");
  element.textContent = value;
  return element;
}

function formatDateTime(value: string): string {
  return new Intl.DateTimeFormat("de-DE", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(value));
}

function setPortalStatus(message: string, failed: boolean): void {
  const portalStatus = requiredElement("portal-status");
  portalStatus.textContent = message;
  portalStatus.dataset.state = failed ? "error" : "normal";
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
