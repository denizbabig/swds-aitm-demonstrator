import type { PublicEvent } from "../shared/contracts.js";
import type { RunId } from "../shared/id-contracts.js";
import { PLAN_OPENING } from "../shared/plan-drawing.js";

type BrowserPlan = {
  id: "SWDS-DEMO-4711";
  project: "Projekt Morgenstern (fiktiv)";
  classification: "Nur für die lokale Lehrdemonstration";
  title: "Generalplan · Deck 3 und Wartungszugänge";
  vessel: "Neubau N-4711 · Forschungsschiff";
  discipline: "Schiffbau / Ausrüstung";
  updatedAt: string;
  changed: boolean;
  sections: Array<{
    code: "G-01" | "A-07" | "S-14";
    label: string;
    value: string;
    changed: boolean;
  }>;
};

const eventStates: readonly PublicEvent["state"][] = [
  "started",
  "password_accepted",
  "factor_requested",
  "factor_accepted",
  "session_received",
  "resource_retrieved",
  "blocked_by_browser",
  "failed",
];

const dashboard = requiredElement<HTMLElement>("dashboard");
const status = requiredElement<HTMLElement>("dashboard-status");
const runId = parseId(dashboard.dataset.runId, "run") as RunId;
const requestedPlans = new Set<string>();
const portalOpenButton = requiredElement<HTMLButtonElement>("portal-open");
const portalCloseButton = requiredElement<HTMLButtonElement>("portal-close");
const portalOverlay = requiredElement<HTMLElement>("portal-overlay");
const portalDownload = requiredElement<HTMLButtonElement>("portal-download");
const portalEdit = requiredElement<HTMLButtonElement>("portal-edit");
let sessionFingerprint = "—";
let capturedIdentity: string | null = null;
let activeAttemptId: PublicEvent["attemptId"] | null = null;
const terminal = requiredElement<HTMLElement>("relay-terminal");
const seenTerminalKeys = new Set<string>();
let lastEventAt: number | null = null;

portalOpenButton.addEventListener("click", () => {
  openPortal();
});
portalCloseButton.addEventListener("click", () => {
  closePortal();
});
portalDownload.addEventListener("click", () => {
  void downloadPlan();
});
portalEdit.addEventListener("click", () => {
  void changePlan();
});
for (const button of document.querySelectorAll<HTMLButtonElement>(
  "[data-pane]",
)) {
  button.addEventListener("click", () => {
    switchPane(button.dataset.pane ?? "plans");
  });
}
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !portalOverlay.hidden) closePortal();
});

for (const button of document.querySelectorAll<HTMLButtonElement>(
  "[data-prepare-mode]",
)) {
  button.addEventListener("click", () => {
    void prepareRun(button);
  });
}

const source = new EventSource("/lab/events");
source.addEventListener("message", (message) => {
  if (!(message instanceof MessageEvent) || typeof message.data !== "string") {
    return;
  }
  try {
    const event = parseEvent(JSON.parse(message.data) as unknown);
    if (event.runId !== runId) return;
    renderEvent(event);
    appendTerminal(event);
    if (event.display.identity !== undefined) {
      capturedIdentity = event.display.identity;
      updateIdentity();
    }
    if (event.state === "session_received") {
      sessionFingerprint = event.display.sessionFingerprint ?? "—";
      if (!requestedPlans.has(event.attemptId)) {
        requestedPlans.add(event.attemptId);
        void loadPlan(event);
      }
    } else if (
      event.state === "blocked_by_browser" &&
      !requestedPlans.has(event.attemptId)
    ) {
      requestedPlans.add(event.attemptId);
      void verifyPlanBlocked(event);
    }
  } catch {
    status.textContent = "Ein ungültiges Ereignis wurde verworfen.";
    status.dataset.state = "error";
  }
});
source.addEventListener("open", () => {
  status.textContent = "Ereignisstrom verbunden.";
  status.dataset.state = "normal";
  if (terminal.childElementCount === 0) {
    termLine("meta", [
      {
        text: "● Relay-Mitschnitt verbunden — warte auf das Opfer …",
        cls: "t-meta",
      },
    ]);
  }
});
source.addEventListener("error", () => {
  status.textContent = "Ereignisstrom wird wieder verbunden.";
  status.dataset.state = "pending";
});

async function prepareRun(button: HTMLButtonElement): Promise<void> {
  const mode = button.dataset.prepareMode;
  if (mode !== "totp" && mode !== "webauthn") return;
  setPrepareDisabled(true);
  status.textContent = "SWDS wird zurückgesetzt und der neue Lauf vorbereitet.";
  status.dataset.state = "pending";
  try {
    await postJson("/lab/prepare", { mode });
    window.location.reload();
  } catch {
    status.textContent = "Der neue Durchlauf konnte nicht vorbereitet werden.";
    status.dataset.state = "error";
    setPrepareDisabled(false);
  }
}

function setPrepareDisabled(disabled: boolean): void {
  for (const button of document.querySelectorAll<HTMLButtonElement>(
    "[data-prepare-mode]",
  )) {
    button.disabled = disabled;
  }
}

async function loadPlan(event: PublicEvent): Promise<void> {
  try {
    const plan = parsePlan(
      await postJson("/lab/session/read-plan", {
        runId,
        attemptId: event.attemptId,
      }),
    );
    renderPlan(plan, event.attemptId);
  } catch {
    status.textContent = "Der geschützte Plan konnte nicht geladen werden.";
    status.dataset.state = "error";
  }
}

async function verifyPlanBlocked(event: PublicEvent): Promise<void> {
  try {
    const response = await fetch("/lab/session/read-plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ runId, attemptId: event.attemptId }),
      credentials: "same-origin",
    });
    const body: unknown = await response.json();
    if (
      response.status !== 401 ||
      !isRecord(body) ||
      body.error !== "session_required"
    ) {
      throw new Error("SWDS did not return the expected session boundary.");
    }
    const evidence = requiredElement("empty-evidence");
    evidence.querySelector("strong")!.textContent = "Zugriff blockiert";
    evidence.querySelector("p")!.textContent =
      "SWDS hat keine Sitzung ausgestellt; der geschützte Plan bleibt gesperrt.";
    markRowObserved(
      "session_denied",
      `${formatTime(event.occurredAt)} · SWDS antwortet ohne Sitzung`,
      "blocked",
    );
    markRowObserved(
      "resource_blocked",
      `${formatTime(event.occurredAt)} · Zugriff mit 401 abgewiesen`,
      "blocked",
    );
    status.textContent =
      "Browser blockiert fremde RP-ID · SWDS antwortet mit session_required.";
    status.dataset.state = "success";
  } catch {
    status.textContent = "Der negative Sitzungsnachweis ist fehlgeschlagen.";
    status.dataset.state = "error";
  }
}

type TerminalSegment = { text: string; cls?: string };

function termLine(kind: string, segments: TerminalSegment[]): void {
  const line = document.createElement("div");
  line.className = "terminal-line";
  line.dataset.kind = kind;
  for (const segment of segments) {
    const span = document.createElement("span");
    if (segment.cls !== undefined) span.className = segment.cls;
    span.textContent = segment.text;
    line.append(span);
  }
  terminal.append(line);
  terminal.scrollTop = terminal.scrollHeight;
}

function appendTerminal(event: PublicEvent): void {
  const key = `${event.attemptId}:${event.state}:${event.occurredAt}`;
  if (seenTerminalKeys.has(key)) return;
  seenTerminalKeys.add(key);
  const at = Date.parse(event.occurredAt);
  const delta = lastEventAt === null ? null : Math.max(0, at - lastEventAt);
  lastEventAt = at;
  const time = formatTime(event.occurredAt);
  const d = event.display;

  switch (event.state) {
    case "started": {
      termLine("request", [
        { text: time, cls: "t-time" },
        {
          text: "  › POST /lab/relay/start — Opfer schickt das Formular",
          cls: "t-head",
        },
      ]);
      if (d.identity !== undefined) {
        termLine("detail", [
          { text: "      email    = ", cls: "t-label" },
          { text: d.identity, cls: "t-value" },
        ]);
      }
      if (d.password !== undefined) {
        termLine("detail", [
          { text: "      passwort = ", cls: "t-label" },
          { text: d.password, cls: "t-secret" },
          { text: "   (Klartext — der Relay liest mit)", cls: "t-note" },
        ]);
      }
      break;
    }
    case "password_accepted": {
      const segments: TerminalSegment[] = [
        { text: time, cls: "t-time" },
        { text: "  ✓ swds.test akzeptiert das Passwort", cls: "t-ok" },
      ];
      if (delta !== null) {
        segments.push({
          text: `   (weitergereicht in ${delta} ms)`,
          cls: "t-note",
        });
      }
      termLine("ok", segments);
      break;
    }
    case "factor_requested": {
      termLine("detail", [
        { text: time, cls: "t-time" },
        { text: "  → zweiter Faktor angefordert", cls: "t-label" },
      ]);
      break;
    }
    case "factor_accepted": {
      if (d.totpCode !== undefined) {
        termLine("detail", [
          { text: "      totp     = ", cls: "t-label" },
          { text: d.totpCode, cls: "t-secret" },
          { text: "   → sofort an swds.test weitergereicht", cls: "t-note" },
        ]);
      }
      break;
    }
    case "session_received": {
      termLine("ok", [
        { text: time, cls: "t-time" },
        { text: "  ✓ Sitzung erbeutet", cls: "t-ok" },
      ]);
      if (d.sessionCookie !== undefined) {
        termLine("detail", [
          { text: "      cookie   = ", cls: "t-label" },
          { text: d.sessionCookie, cls: "t-secret" },
        ]);
      }
      if (d.sessionFingerprint !== undefined) {
        termLine("detail", [
          { text: "      fingerabdruck = ", cls: "t-label" },
          { text: d.sessionFingerprint, cls: "t-value" },
        ]);
      }
      break;
    }
    case "resource_retrieved": {
      termLine("ok", [
        { text: time, cls: "t-time" },
        {
          text: "  ✓ Konstruktionsplan SWDS-DEMO-4711 über die fremde Sitzung gelesen",
          cls: "t-ok",
        },
      ]);
      break;
    }
    case "blocked_by_browser": {
      termLine("blocked", [
        { text: time, cls: "t-time" },
        {
          text: "  ✕ Browser blockiert die fremde RP-ID — keine Signatur, keine Sitzung",
          cls: "t-blocked",
        },
      ]);
      break;
    }
    case "failed": {
      termLine("fail", [
        { text: time, cls: "t-time" },
        { text: "  ✕ Versuch abgewiesen", cls: "t-blocked" },
      ]);
      break;
    }
  }
}

function renderEvent(event: PublicEvent): void {
  const row = document.querySelector<HTMLElement>(
    `[data-state="${event.state}"]`,
  );
  if (row === null) {
    if (event.state === "failed") {
      status.textContent = "Der aktuelle Anmeldeversuch wurde abgewiesen.";
      status.dataset.state = "error";
    }
    return;
  }
  markRowObserved(
    event.state,
    `${formatTime(event.occurredAt)} · bestätigt`,
    event.display.result,
  );
}

function markRowObserved(
  state: string,
  detailText: string,
  result?: "pending" | "accepted" | "blocked" | "failed",
): void {
  const row = document.querySelector<HTMLElement>(`[data-state="${state}"]`);
  if (row === null) return;
  row.dataset.observed = "true";
  if (result !== undefined) row.dataset.result = result;
  row.querySelector("small")!.textContent = detailText;
  for (const current of document.querySelectorAll<HTMLElement>(
    "#event-list [aria-current]",
  )) {
    current.removeAttribute("aria-current");
  }
  row.setAttribute("aria-current", "step");
}

function updateIdentity(): void {
  const identity = capturedIdentity ?? "—";
  requiredElement("session-identity").textContent = identity;
  requiredElement("portal-account").textContent = identity;
  requiredElement("portal-account-email").textContent = identity;
  const initials =
    capturedIdentity === null
      ? "–"
      : capturedIdentity.slice(0, 2).toUpperCase();
  requiredElement("portal-initials").textContent = initials;
}

function renderPlan(
  plan: BrowserPlan,
  attemptId: PublicEvent["attemptId"] | null = activeAttemptId,
): void {
  activeAttemptId = attemptId;
  requiredElement("empty-evidence").hidden = true;
  requiredElement("session-evidence").hidden = false;
  requiredElement("session-fingerprint").textContent = sessionFingerprint;
  updateIdentity();
  portalOpenButton.disabled = false;

  requiredElement("pf-project").textContent = plan.project;
  requiredElement("pf-title").textContent = plan.title;
  requiredElement("pf-classification").textContent = plan.classification;
  requiredElement("pf-id").textContent = plan.id;
  requiredElement("pf-discipline").textContent = plan.discipline;
  requiredElement("pf-updated").textContent = formatDateTime(plan.updatedAt);
  const chip = requiredElement("pf-state");
  chip.textContent = plan.changed ? "Geändert" : "Aktuell";
  chip.dataset.changed = plan.changed ? "true" : "false";
  morphPlanDrawing(plan.changed);

  const sections = requiredElement<HTMLTableSectionElement>("pf-sections");
  sections.replaceChildren(
    ...plan.sections.map((section) => {
      const row = document.createElement("tr");
      row.append(cell(section.code), cell(section.label), cell(section.value));
      if (section.changed) row.dataset.changed = "true";
      return row;
    }),
  );

  portalDownload.disabled = false;
  portalEdit.disabled = plan.changed;
  portalEdit.textContent = plan.changed
    ? "Plan bereits bearbeitet"
    : "Plan bearbeiten";
  setImpactStatus(
    "Sitzung erbeutet — das Mitarbeiterportal kann geöffnet werden.",
    false,
  );
  status.textContent = "Geschützte Ressource mit der SWDS-Labsitzung geladen.";
  status.dataset.state = "success";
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

function openPortal(): void {
  if (portalOpenButton.disabled) return;
  portalOverlay.hidden = false;
  document.body.dataset.portalOpen = "true";
  switchPane("plans");
  portalCloseButton.focus();
}

function closePortal(): void {
  portalOverlay.hidden = true;
  delete document.body.dataset.portalOpen;
  portalOpenButton.focus();
}

function switchPane(pane: string): void {
  for (const section of document.querySelectorAll<HTMLElement>(
    "[data-pane-content]",
  )) {
    section.hidden = section.dataset.paneContent !== pane;
  }
  for (const button of document.querySelectorAll<HTMLButtonElement>(
    "[data-pane]",
  )) {
    const active = button.dataset.pane === pane;
    button.classList.toggle("is-active", active);
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
}

async function changePlan(): Promise<void> {
  if (activeAttemptId === null) return;
  setPortalDisabled(true);
  setPortalStatus(
    "Bearbeitung wird über die erbeutete Sitzung gespeichert.",
    false,
  );
  try {
    const plan = parsePlan(
      await postJson("/lab/session/change-plan", {
        runId,
        attemptId: activeAttemptId,
      }),
    );
    renderPlan(plan);
    setPortalStatus(
      "Neue Fassung gespeichert: Wartungsöffnung S-14 jetzt 820 mm.",
      false,
    );
  } catch {
    setPortalDisabled(false);
    setPortalStatus("Die Bearbeitung wurde abgewiesen.", true);
  }
}

async function downloadPlan(): Promise<void> {
  if (activeAttemptId === null) return;
  setPortalDisabled(true);
  setPortalStatus("Plan wird mit der übernommenen Sitzung abgerufen.", false);
  try {
    const response = await fetch("/lab/session/download-plan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ runId, attemptId: activeAttemptId }),
      credentials: "same-origin",
    });
    const disposition = response.headers.get("content-disposition");
    const fileName = disposition?.match(
      /^attachment; filename="(SWDS-DEMO-4711(?:-geaendert)?\.svg)"$/,
    )?.[1];
    if (!response.ok || fileName === undefined) {
      throw new Error("The plan download was rejected.");
    }
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = fileName;
    anchor.click();
    URL.revokeObjectURL(url);
    setPortalStatus(`${fileName} wurde über die SWDS-Sitzung geladen.`, false);
  } catch {
    setPortalStatus("Der Plan konnte nicht heruntergeladen werden.", true);
  } finally {
    portalDownload.disabled = false;
    portalEdit.disabled =
      requiredElement("pf-state").dataset.changed === "true";
  }
}

function setPortalDisabled(disabled: boolean): void {
  portalDownload.disabled = disabled;
  portalEdit.disabled = disabled;
}

function setPortalStatus(message: string, failed: boolean): void {
  const portalStatus = requiredElement("portal-status");
  portalStatus.textContent = message;
  portalStatus.dataset.state = failed ? "error" : "normal";
}

function setImpactStatus(message: string, failed: boolean): void {
  const impactStatus = requiredElement("impact-status");
  impactStatus.textContent = message;
  impactStatus.dataset.state = failed ? "error" : "normal";
}

function cell(value: string): HTMLTableCellElement {
  const element = document.createElement("td");
  element.textContent = value;
  return element;
}

async function postJson(path: string, body: unknown): Promise<unknown> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  if (!response.ok) throw new Error("The dashboard request was rejected.");
  return (await response.json()) as unknown;
}

function formatTime(value: string): string {
  return new Intl.DateTimeFormat("de-DE", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(new Date(value));
}

function formatDateTime(value: string): string {
  return new Intl.DateTimeFormat("de-DE", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(new Date(value));
}

function requiredElement<T extends HTMLElement = HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (element === null) throw new Error(`Missing required element: ${id}`);
  return element as T;
}

function parseEvent(value: unknown): PublicEvent {
  if (!isRecord(value) || !isRecord(value.display)) {
    throw new Error("The dashboard event is invalid.");
  }
  const state = value.state;
  if (
    typeof state !== "string" ||
    !eventStates.includes(state as PublicEvent["state"]) ||
    typeof value.occurredAt !== "string" ||
    Number.isNaN(Date.parse(value.occurredAt))
  ) {
    throw new Error("The dashboard event is invalid.");
  }
  const result = value.display.result;
  if (
    result !== undefined &&
    result !== "pending" &&
    result !== "accepted" &&
    result !== "blocked" &&
    result !== "failed"
  ) {
    throw new Error("The dashboard event result is invalid.");
  }
  const fingerprint = value.display.sessionFingerprint;
  if (
    fingerprint !== undefined &&
    (typeof fingerprint !== "string" || !/^[a-f0-9]{12}$/.test(fingerprint))
  ) {
    throw new Error("The session fingerprint is invalid.");
  }
  const identity = optionalString(value.display.identity, 254, "identity");
  const password = optionalString(value.display.password, 256, "password");
  const sessionCookie = optionalString(
    value.display.sessionCookie,
    2048,
    "session cookie",
  );
  const totpCode = value.display.totpCode;
  if (
    totpCode !== undefined &&
    (typeof totpCode !== "string" || !/^\d{6}$/.test(totpCode))
  ) {
    throw new Error("The captured code is invalid.");
  }
  return {
    runId: parseId(value.runId, "run") as PublicEvent["runId"],
    attemptId: parseId(value.attemptId, "attempt") as PublicEvent["attemptId"],
    state: state as PublicEvent["state"],
    occurredAt: value.occurredAt,
    display: {
      ...(result === undefined ? {} : { result }),
      ...(identity === undefined ? {} : { identity }),
      ...(password === undefined ? {} : { password }),
      ...(totpCode === undefined ? {} : { totpCode }),
      ...(sessionCookie === undefined ? {} : { sessionCookie }),
      ...(fingerprint === undefined ? {} : { sessionFingerprint: fingerprint }),
    },
  };
}

function optionalString(
  value: unknown,
  maxLength: number,
  label: string,
): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length > maxLength) {
    throw new Error(`The captured ${label} is invalid.`);
  }
  return value;
}

function parsePlan(value: unknown): BrowserPlan {
  const sections = isRecord(value) ? value.sections : undefined;
  if (
    !isRecord(value) ||
    value.id !== "SWDS-DEMO-4711" ||
    value.project !== "Projekt Morgenstern (fiktiv)" ||
    value.title !== "Generalplan · Deck 3 und Wartungszugänge" ||
    value.vessel !== "Neubau N-4711 · Forschungsschiff" ||
    value.classification !== "Nur für die lokale Lehrdemonstration" ||
    value.discipline !== "Schiffbau / Ausrüstung" ||
    typeof value.updatedAt !== "string" ||
    Number.isNaN(Date.parse(value.updatedAt)) ||
    typeof value.changed !== "boolean" ||
    !Array.isArray(sections) ||
    sections.length !== 3 ||
    !sections.every(isPlanSection)
  ) {
    throw new Error("The protected plan response is invalid.");
  }
  return {
    id: value.id,
    project: value.project,
    title: value.title,
    vessel: value.vessel,
    classification: value.classification,
    discipline: value.discipline,
    updatedAt: value.updatedAt,
    changed: value.changed,
    sections,
  };
}

function isPlanSection(
  value: unknown,
): value is BrowserPlan["sections"][number] {
  return (
    isRecord(value) &&
    (value.code === "G-01" || value.code === "A-07" || value.code === "S-14") &&
    typeof value.label === "string" &&
    typeof value.value === "string" &&
    typeof value.changed === "boolean"
  );
}

function parseId(value: unknown, prefix: "run" | "attempt"): string {
  const pattern = new RegExp(`^${prefix}_[A-Za-z0-9_-]{24}$`);
  if (typeof value !== "string" || !pattern.test(value)) {
    throw new Error("The dashboard identifier is invalid.");
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
