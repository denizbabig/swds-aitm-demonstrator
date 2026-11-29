# SWDS-AiTM-Demonstrator

Ein vollständig lokaler Lehrdemonstrator für einen Adversary-in-the-Middle-Angriff auf die Anmeldung. Er
stellt zwei Faktoren gegenüber: einen zeitbasierten Einmalcode (TOTP), der weitergereicht werden kann, und
einen WebAuthn-Passkey, dessen Bindung an die Origin denselben Angriff stoppt. Alle Konten, Passwörter,
TOTP-Geheimnisse, Passkeys und Konstruktionsdaten sind für den Versuch erfunden.

Der Demonstrator entstand für eine Belegarbeit im Modul Informationssicherheit (HTW Berlin). Das Szenario
ist die fiktive Werft „Ships-Without-Diesel-Solution" (SWDS), deren Konstruktionsplan ein Angreifer über
eine gefälschte Anmeldeseite abgreift.

## Was der Demonstrator zeigt

Die echte Anwendung läuft unter `swds.test`, die Phishing-Seite unter `swds-login.test`. Beide sind
getrennte HTTPS-Origins.

- **TOTP-Durchlauf:** Die gefälschte Seite nimmt E-Mail, Passwort und TOTP-Code entgegen und reicht sie an
  die echte Anwendung weiter. Der Angreifer-Dienst nutzt die dort ausgestellte Sitzung serverseitig und
  lädt, ändert und speichert den Konstruktionsplan. Der zweite Faktor verhindert das nicht, weil der Code
  auf der falschen Origin eingegeben wurde.
- **WebAuthn-Gegenlauf:** An die Stelle des Codes tritt ein Passkey. Der Browser verlangt eine Assertion
  für die RP-ID `swds.test`, die nicht zur aufgerufenen Origin `swds-login.test` passt. Er bricht vor der
  Signatur ab. Es entsteht keine Sitzung, und der Zugriff auf den Plan endet mit `401 session_required`.

Ein Dashboard zeigt beide Läufe mit, inklusive eines Live-Mitschnitts der Werte, die der Angreifer-Dienst
je Anfrage tatsächlich empfängt.

## Sicherheitsrahmen

Der Demonstrator ist ein abgeschottetes Lehrsystem, kein Angriffswerkzeug.

- Er läuft ausschließlich in einer eigenen Laborumgebung gegen eigene, erfundene Konten. Unbefugtes
  Eindringen in fremde Systeme ist strafbar (§§ 202a bis 202c StGB), auch zu Übungszwecken.
- Der Angreifer-Dienst ist kein allgemeiner Reverse Proxy. Ziele, Hosts und Pfade sind im Servercode fest
  verdrahtet. Frei wählbare Upstreams, Seitenimporte und das dauerhafte Behalten erbeuteter Sitzungen sind
  ausgeschlossen.
- Der Live-Mitschnitt zeigt bewusst Klartext (E-Mail, Passwort, TOTP-Code, Sitzungscookie). Das ist der
  Lehrpunkt. Zulässig ist es nur, weil alle Daten fiktiv sind und der Mitschnitt allein über den
  Loopback-Strom des Dashboards läuft, den der Webserver nicht nach außen veröffentlicht.
- Das TOTP-Geheimnis und die interne Flow-Kennung bleiben aus dem Strom. Das Terminal rendert jeden Wert
  als Text, nie als HTML.

## Architektur

Zwei getrennte Node-Dienste und ein Reverse Proxy für die TLS-Terminierung:

- **Echte SWDS-Anwendung** mit Passwort-, TOTP- und WebAuthn-Prüfung, Sitzungsausstellung und geschützter
  Projektakte. Listener: Anwendung `127.0.0.1:4200`, Passkey-Einrichtung `127.0.0.1:4100`, lokale
  Kontrolle `127.0.0.1:4101`.
- **Angreifer-Dienst** mit der gefälschten Anmeldung und dem Dashboard. Listener: Mitarbeiteransicht
  `127.0.0.1:4300`, Dashboard `127.0.0.1:4301`. Das Dashboard bindet nur an Loopback und wird nicht nach
  außen veröffentlicht.
- **Caddy** terminiert TLS für die beiden Origins `swds.test` und `swds-login.test` an der privaten
  Lab-Adresse und reicht zusätzlich eine zweite TLS-Verbindung des Angreifer-Dienstes auf Loopback an die
  echte Anwendung weiter.

Für jeden Schritt öffnet der Angreifer-Dienst eine eigene, gegen die Labor-CA geprüfte HTTPS-Verbindung zu
`swds.test`. Wie bei einem echten AiTM-Angriff bestehen damit zwei getrennte Verbindungen.

### Gewählter Stack und Gründe

- **Node.js 26.10 und TypeScript**, ein Prozess je Dienst, keine externe Laufzeitabhängigkeit zur Vorführung.
- **Express 5** für die HTTP-Schicht, **`node:sqlite`** für die Persistenz ohne zusätzlichen Treiber.
- **Zod** prüft jede externe Eingabe mit strikten Schemas, unbekannte Felder sind ein Fehler.
- **OTPAuth** für TOTP, **SimpleWebAuthn** für Registrierung und Prüfung der Passkeys.
- Clientwerte beschreiben nur Absichten. Modus, Ziel, Lauf, Sitzung und Berechtigung bestimmt der Server.

## Voraussetzungen

- Node.js in der Version aus `.nvmrc`.
- Für den Gerätebetrieb mit iPhone zusätzlich `caddy`, `mkcert` und `dnsmasq` (unter macOS über Homebrew).
- Ein privater, passwortgeschützter Hotspot eines Zweitgeräts. Laptop und Vorführgerät sind die einzigen
  Teilnehmer. Fremd verwaltete Netze werden nicht verwendet.

## Einrichtung

```bash
npm ci
npm run lab:seed          # Laborkonto und lokale TOTP-Einrichtung erzeugen
npm run lab:certs         # projektlokale CA und Zertifikat erzeugen
npm run lab:trust-ca      # der Labor-CA auf dem Rechner vertrauen
npm run lab:configure -- --ip <private-IPv4>
```

`lab:seed` schreibt Passwort und TOTP-URI ausschließlich in die ignorierte Datei `var/setup/lab-setup.json`
(`0600`). `lab:configure` erzeugt unter `var/network/` einen Caddyfile, eine dnsmasq-Konfiguration und
`lab.json` und lehnt öffentliche, Loopback- und nicht zugewiesene Adressen ab. Nach jedem Wechsel des
Netzes wird es erneut ausgeführt. Nichts unter `var/` gehört in die Versionskontrolle.

## Vorführung

Vier Prozesse laufen während der Demo. Die beiden Node-Dienste als normaler Benutzer, Caddy und dnsmasq mit
erhöhten Rechten für Port 443 und 53:

```bash
npm run lab:swds-server
npm run lab:relay-server
sudo "$(brew --prefix)/sbin/dnsmasq" --keep-in-foreground --log-facility=- -C "$PWD/var/network/dnsmasq.conf"
sudo "$(brew --prefix)/bin/caddy" run --config "$PWD/var/network/Caddyfile" --adapter caddyfile
```

Das Dashboard unter `http://127.0.0.1:4301` steuert den Ablauf. „TOTP-Durchlauf vorbereiten" und
„WebAuthn-Durchlauf vorbereiten" setzen den fiktiven Plan auf den Ausgangsstand zurück und sperren den
alten Lauf. Das iPhone ruft die gefälschte Seite über einen QR-Code auf.

Vor der ersten Vorführung prüft ein Bereitschaftstest Laufzeit, Werkzeuge, Konfiguration, Zertifikatskette,
Seed, Listener-Grenzen, DNS-Antworten, beide HTTPS-Endpunkte und die zugewiesene Lab-Adresse:

```bash
npm run lab:doctor
```

Ein roter Punkt sperrt die Vorführung.

## Tests

```bash
npm run check         # Typecheck, Lint und die gesamte lokale Prüfung
npm run test:browser  # echter Chromium-Lauf mit virtuellem Authenticator
```

Der Browser-Test registriert einen Passkey auf einer kurzlebigen `swds.test`-Origin, meldet sich damit an
und lädt den geschützten Plan. Ein zweiter Lauf registriert denselben Passkey auf `swds.test`, ruft dann
die fremde Origin `swds-login.test` auf und prüft, dass der Browser die RP-ID lokal ablehnt und weder eine
Authenticator-Aktion noch ein Verify-Request entsteht. Zertifikate entstehen nur in einem temporären
Verzeichnis und werden danach gelöscht.

## Belege aus dem Laborlauf

Die Screenshots unter [`docs/screenshots/`](docs/screenshots/) zeigen einen echten Lauf des Systems:

- den Live-Mitschnitt des Angreifer-Dienstes mit den abgegriffenen Werten,
- das Mitarbeiterportal mit der über die erbeutete Sitzung geänderten Maßangabe,
- den WebAuthn-Gegenlauf, der die fremde RP-ID ablehnt und mit `session_required` endet.

Sie entstehen mit `npm run evidence`. Das Skript fährt dieselbe Strecke wie die Vorführung, nur über
Loopback statt über Caddy und DNS. Es wird nichts nachgestellt. Die Herkunft steht in
[`docs/screenshots/README.md`](docs/screenshots/README.md).

## Lizenz

Siehe [`LICENSE`](LICENSE).
