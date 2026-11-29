import { buildPlanDrawingDocument } from "../shared/plan-drawing.js";

export type DemoPlanSection = {
  code: "G-01" | "A-07" | "S-14";
  label: string;
  value: string;
  changed: boolean;
};

export type DemoPlan = {
  id: "SWDS-DEMO-4711";
  project: "Projekt Morgenstern (fiktiv)";
  title: "Generalplan · Deck 3 und Wartungszugänge";
  vessel: "Neubau N-4711 · Forschungsschiff";
  classification: "Nur für die lokale Lehrdemonstration";
  discipline: "Schiffbau / Ausrüstung";
  updatedAt: string;
  changed: boolean;
  sections: readonly DemoPlanSection[];
};

export type DemoPlanState = {
  changed: boolean;
  updatedAt: string;
  maintenanceOpening: "620 mm" | "820 mm";
};

const BASELINE_AT = "2026-10-25T10:30:00.000Z";

export function createDemoPlanState(): DemoPlanState {
  return {
    changed: false,
    updatedAt: BASELINE_AT,
    maintenanceOpening: "620 mm",
  };
}

export function snapshotDemoPlan(state: DemoPlanState): DemoPlan {
  return {
    id: "SWDS-DEMO-4711",
    project: "Projekt Morgenstern (fiktiv)",
    title: "Generalplan · Deck 3 und Wartungszugänge",
    vessel: "Neubau N-4711 · Forschungsschiff",
    classification: "Nur für die lokale Lehrdemonstration",
    discipline: "Schiffbau / Ausrüstung",
    updatedAt: state.updatedAt,
    changed: state.changed,
    sections: [
      {
        code: "G-01",
        label: "Generalplan Deck 3",
        value: "Spant 42–68",
        changed: false,
      },
      {
        code: "A-07",
        label: "Antriebssektion",
        value: "Schott 55 / Steuerbord",
        changed: false,
      },
      {
        code: "S-14",
        label: "Wartungsöffnung Pumpenraum",
        value: state.maintenanceOpening,
        changed: state.changed,
      },
    ],
  };
}

export function applyFixedDemoPlanChange(
  state: DemoPlanState,
  changedAt: string,
): void {
  if (state.changed) return;
  state.changed = true;
  state.updatedAt = changedAt;
  state.maintenanceOpening = "820 mm";
}

export function createDemoPlanSvg(plan: DemoPlan): string {
  const opening = plan.sections.find((section) => section.code === "S-14");
  return buildPlanDrawingDocument({
    changed: plan.changed,
    openingValue: opening?.value ?? "—",
  });
}
