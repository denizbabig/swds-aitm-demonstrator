// Shared, dependency-free builder for the fictional SWDS general-arrangement
// drawing. One source feeds three surfaces so geometry never drifts: the
// downloadable SVG file (server), the victim portal on swds.test (server
// template), and the attacker portal in the dashboard (server template). The
// browser clients morph only the S-14 opening via `PLAN_OPENING` constants and
// `setAttribute`/`textContent` — never `innerHTML`, never foreign values.

export const PLAN_VIEWBOX = "0 0 1200 760";

export const PLAN_OPENING = {
  x: 792,
  y: 338,
  height: 52,
  dimY: 306,
  width: { original: 70, changed: 94 },
  stroke: { original: "#1f6f8b", changed: "#b5462f" },
  fill: { original: "#ffffff", changed: "#f7e4df" },
  value: { original: "620 mm", changed: "820 mm" },
} as const;

const INK = "#17334d";
const DRAFT = "#2f5d78";
const FAINT = "#eef3f6";
const FONT = "'IBM Plex Sans', Arial, sans-serif";

function openingGroup(changed: boolean): string {
  const o = PLAN_OPENING;
  const w = changed ? o.width.changed : o.width.original;
  const x2 = o.x + w;
  const stroke = changed ? o.stroke.changed : o.stroke.original;
  const fill = changed ? o.fill.changed : o.fill.original;
  const value = changed ? o.value.changed : o.value.original;
  const cx = o.x + w / 2;
  return `
    <g>
      <rect id="drawing-opening" x="${o.x}" y="${o.y}" width="${w}" height="${o.height}" rx="3" fill="${fill}" stroke="${stroke}" stroke-width="4"/>
      <line id="drawing-ext-left" x1="${o.x}" y1="${o.y}" x2="${o.x}" y2="${o.dimY}" stroke="${stroke}" stroke-width="1.5"/>
      <line id="drawing-ext-right" x1="${x2}" y1="${o.y}" x2="${x2}" y2="${o.dimY}" stroke="${stroke}" stroke-width="1.5"/>
      <line id="drawing-dim" x1="${o.x}" y1="${o.dimY}" x2="${x2}" y2="${o.dimY}" stroke="${stroke}" stroke-width="1.5"/>
      <text id="drawing-opening-value" x="${cx}" y="${o.dimY - 9}" text-anchor="middle" fill="${stroke}" font-size="21" font-weight="700" font-family="${FONT}">${value}</text>
      <text x="${o.x}" y="${o.y + o.height + 23}" fill="${INK}" font-size="18" font-weight="600" font-family="${FONT}">S-14</text>
      <g id="drawing-stamp" opacity="${changed ? "1" : "0"}" transform="rotate(-7 974 262)">
        <rect x="904" y="238" width="142" height="40" rx="4" fill="none" stroke="#b5462f" stroke-width="2.5"/>
        <text x="975" y="265" text-anchor="middle" fill="#b5462f" font-size="18" font-weight="700" letter-spacing="1" font-family="${FONT}">GEÄNDERT</text>
      </g>
    </g>`;
}

/** The full drawing contents (everything inside the `<svg>` element). */
export function buildPlanDrawingInner(changed: boolean): string {
  return `
    <rect x="0" y="0" width="1200" height="760" fill="#ffffff"/>
    <rect x="24" y="24" width="1152" height="712" fill="none" stroke="${INK}" stroke-width="3"/>
    <rect x="30" y="30" width="1140" height="700" fill="none" stroke="${INK}" stroke-width="1"/>
    <g font-family="${FONT}" fill="${INK}">
      <text x="56" y="84" font-size="30" font-weight="700">SWDS · PROJEKT MORGENSTERN (FIKTIV)</text>
      <text x="56" y="116" font-size="19" letter-spacing="0.5">GENERALPLAN · DECK 3 UND WARTUNGSZUGÄNGE</text>
    </g>

    <g fill="none" stroke="${DRAFT}" stroke-width="3">
      <path d="M150 210 H860 Q1010 210 1070 335 Q1010 460 860 460 H150 Z"/>
    </g>
    <line x1="150" y1="335" x2="1040" y2="335" stroke="${DRAFT}" stroke-width="1.5" stroke-dasharray="10 8"/>

    <g stroke="${DRAFT}" stroke-width="1" opacity="0.55">
      <line x1="300" y1="210" x2="300" y2="460"/>
      <line x1="560" y1="210" x2="560" y2="460"/>
      <line x1="690" y1="210" x2="690" y2="460"/>
    </g>
    <g font-family="${FONT}" fill="${DRAFT}" font-size="14" text-anchor="middle">
      <text x="300" y="195">Spant 48</text>
      <text x="560" y="195">Spant 56</text>
      <text x="690" y="195">Spant 62</text>
    </g>

    <g stroke="${INK}" stroke-width="3">
      <line x1="372" y1="210" x2="372" y2="460"/>
      <line x1="740" y1="210" x2="740" y2="460"/>
    </g>

    <rect x="196" y="250" width="150" height="170" fill="${FAINT}" stroke="${DRAFT}" stroke-width="2"/>
    <g stroke="${DRAFT}" stroke-width="1" opacity="0.5">
      <line x1="196" y1="420" x2="346" y2="250"/>
      <line x1="196" y1="370" x2="296" y2="250"/>
      <line x1="246" y1="420" x2="346" y2="300"/>
    </g>
    <rect x="400" y="240" width="320" height="200" fill="none" stroke="${DRAFT}" stroke-width="1.5" stroke-dasharray="4 4"/>
    <rect x="756" y="250" width="150" height="170" fill="${FAINT}" stroke="${DRAFT}" stroke-width="2"/>

    <g font-family="${FONT}" fill="${INK}">
      <text x="210" y="242" font-size="17" font-weight="600">A-07</text>
      <text x="210" y="440" font-size="13" fill="${DRAFT}">Antriebssektion</text>
      <text x="414" y="262" font-size="17" font-weight="600">G-01 · Deck 3</text>
      <text x="768" y="242" font-size="15" fill="${DRAFT}">Pumpenraum</text>
    </g>

    ${openingGroup(changed)}

    <g font-family="${FONT}">
      <rect x="744" y="560" width="432" height="152" fill="#ffffff" stroke="${INK}" stroke-width="1.5"/>
      <g stroke="${INK}" stroke-width="1">
        <line x1="744" y1="596" x2="1176" y2="596"/>
        <line x1="960" y1="596" x2="960" y2="712"/>
      </g>
      <g stroke="${INK}" stroke-width="0.75" opacity="0.4">
        <line x1="744" y1="635" x2="1176" y2="635"/>
        <line x1="744" y1="674" x2="1176" y2="674"/>
      </g>
      <text x="756" y="584" font-size="14" font-weight="700" letter-spacing="1" fill="${INK}">SWDS WERFT · KONSTRUKTION</text>
      <g fill="${DRAFT}" font-size="11" letter-spacing="0.5">
        <text x="756" y="614">PLAN-NR.</text>
        <text x="756" y="653">PROJEKT</text>
        <text x="756" y="692">FACHBEREICH</text>
        <text x="972" y="614">MASSSTAB</text>
        <text x="972" y="653">ZWECK</text>
        <text x="972" y="692">DATEN</text>
      </g>
      <g fill="${INK}" font-size="14" font-weight="600">
        <text x="756" y="630">SWDS-DEMO-4711</text>
        <text x="756" y="669">Morgenstern</text>
        <text x="756" y="708">Schiffbau</text>
        <text x="972" y="630">nicht maßstabsgetreu</text>
        <text x="972" y="669">Lehrdemonstration</text>
        <text x="972" y="708">fiktiv</text>
      </g>
    </g>

    <text x="56" y="704" font-family="${FONT}" font-size="13" letter-spacing="2" fill="${DRAFT}">LEHRDEMONSTRATION · ALLE DATEN FIKTIV</text>`;
}

/** Standalone, downloadable SVG file for the current plan state. */
export function buildPlanDrawingDocument(options: {
  changed: boolean;
  openingValue: string;
}): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="760" viewBox="${PLAN_VIEWBOX}" role="img" aria-labelledby="plan-title plan-desc">
  <title id="plan-title">Fiktiver SWDS-Generalplan SWDS-DEMO-4711</title>
  <desc id="plan-desc">Lehrdemonstration, Wartungsöffnung S-14 ${escapeXml(options.openingValue)}</desc>${buildPlanDrawingInner(options.changed)}
</svg>`;
}

function escapeXml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => {
    const entities: Record<string, string> = {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&apos;",
    };
    return entities[character] ?? character;
  });
}
