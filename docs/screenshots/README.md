# Belege aus dem Laborlauf

Die drei Bilder stammen aus einem echten Lauf des Systems, erzeugt mit `npm run evidence`
(Skript `scripts/capture-evidence.ts`). Das Skript baut dieselbe Strecke wie die Vorführung auf, nur
vollständig über Loopback: Statt Caddy und DNS leitet ein `host-resolver-rules`-Eintrag die beiden
Origins `swds.test` und `swds-login.test` auf `127.0.0.1`, und ein headless Chromium fährt den Ablauf.
Der Relay greift dabei die echten Werte des Anmeldelaufs ab, es wird nichts nachgestellt. Der
Gerätebetrieb mit iPhone läuft identisch, nur über Caddy, DNS und den Hotspot.

- `01-live-mitschnitt.png` — Dashboard mit den abgegriffenen Werten (E-Mail, Passwort, TOTP-Code, Sitzungscookie).
- `02-plan-geaendert.png` — Mitarbeiterportal mit der über die erbeutete Sitzung geänderten Maßangabe S-14.
- `03-webauthn-abbruch.png` — WebAuthn-Gegenlauf, der die fremde RP-ID ablehnt und mit `session_required` endet.
