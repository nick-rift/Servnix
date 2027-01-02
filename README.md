<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="public/brand/servnix-logo.svg">
  <img src="public/brand/servnix-logo-light.svg" width="300" alt="Servnix">
</picture>

**Deutsch** · [English](README.en.md)

# Servnix
### Selbst gehostetes Security-Monitoring und -Response für Linux-Server

Open source · Self-hosted · Transparent · Built for real Linux servers

[![License](https://img.shields.io/badge/License-LGPL_2.1-blue?style=flat-square)](LICENSE)
![Status](https://img.shields.io/badge/Status-aktive%20Entwicklung%20·%20Beta-orange?style=flat-square)
![Node](https://img.shields.io/badge/Node-%3E%3D22-informational?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-node%3Atest-success?style=flat-square)

<img src="docs/screenshots/de-desktop-overview.png" width="880" alt="Servnix-Dashboard, Übersicht mit Schutzstatus, Sicherheitsbewertung und Verfügbarkeit">

<img src="docs/screenshots/de-desktop-decisions.png" width="580" alt="Entscheidung mit bestandenen Healthchecks und Erreichbarkeit vorher/nachher"> <img src="docs/screenshots/de-mobile-overview.png" width="200" alt="Dashboard auf dem Smartphone">

<sub>**Beispieldaten · Testinstanz (Dezember 2026).** Echte Screenshots des aktuellen Dashboards: echter Scan der Testumgebung, echter Agent (abgeschottet, Heartbeat), ein Beispiel-Incident und eine über den Freigabe-Workflow ausgeführte Sperre der Dokumentations-IP 203.0.113.10. IP-Adressen außerhalb der Dokumentationsbereiche sind geschwärzt. Alle Bereiche: [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md).</sub>

</div>

---

## Überblick

Servnix verbindet ein lokales Security-Dashboard mit einem **unabhängigen Hintergrund-Agenten** für Linux-Server. Es wertet echte Daten zu Firewall, Netzwerk, SSH, Web, TLS, Abhängigkeiten und System aus und bietet **nachvollziehbare, umkehrbare** Sicherheits­maßnahmen.

**Wichtigste Funktionen:**

- Eigenständige **nftables-Firewall** mit Default-Deny und Rate-Limiting
- **SSH-Brute-Force- und Portscan-Erkennung** mit automatischer IP-Sperrung
- **Web-Angriffserkennung** aus dem echten Access-Log
- Nachvollziehbarer **Security-Score** (jede Regel liegt im Code)
- Echtes **Port-Inventar** mit Prozess, Benutzer, Dienst und Risiko
- **Incident- und Ereignisübersicht** mit manipulationssicherem Audit-Log
- **Angriffskarte** ausschließlich mit echten Geodaten
- Maßnahmen mit **Dry-Run, Backup, Healthcheck und Rollback**
- Optionale Anbindung an **OPNsense / Sophos** über deren API (experimentell: nicht gegen echte Geräte automatisiert getestet)

### Einordnung

- **Open-Source-Projekt** unter LGPL 2.1.
- **Aktive Entwicklung / Beta** – Schnittstellen und Oberfläche können sich ändern.
- **Keine 100-Prozent-Sicherheitsgarantie.** Servnix reduziert Angriffsfläche und erkennt verbreitete Angriffsmuster, ersetzt aber keinen Pentest.
- **Keine vollständige WAF** und **kein Enterprise-DDoS-Schutz.** Layer-7-Fluten und Volumen-DDoS gehören auf eine vorgelagerte Ebene (z. B. Reverse-Proxy/Provider).
- Fehlt ein Werkzeug (z. B. `fail2ban`), steht ehrlich **„nicht installiert"** – kein grüner Haken.

---

## Architektur

Servnix besteht aus zwei getrennten Prozessen. **Der Schutz läuft im Hintergrund – unabhängig davon, ob ein Browser offen ist.**

| Prozess | Rolle | läuft als |
|---|---|---|
| **servnix-agent** | gesamte Sicherheitslogik: Guard-Schleife, Shield, Korrelation, Maßnahmen, Baseline-Drift, Honeypot, Heartbeat | root-Dienst, `Restart=always` |
| **servnix-dashboard** | nur Oberfläche + API, liest den Agent-Zustand aus SQLite/Heartbeat | nicht-root, gehärtet |

- Beide starten über **systemd** automatisch beim Boot.
- Schließt du **Browser, SSH-Sitzung oder Dashboard**, arbeitet der Agent weiter.
- Fehlen, veralten oder fehlen Agent-Daten, zeigt das Dashboard dies ehrlich an und **nie fälschlich „sicher"**.
- Der Root-Agent veröffentlicht den privilegiert gelesenen Firewall-Zustand als
  kurzlebigen, atomaren Read-only-Nachweis. Das Dashboard muss dafür kein
  `sudo` ausführen und bleibt `NoNewPrivileges`-gehärtet.

---

## Funktionen

- **nftables-Firewall** (`scripts/servnix-firewall.sh`): Default-Deny, Stateful Filtering, Portscan-Erkennung, Rate-Limiting, Persistenz per systemd sowie getrennte IPv4-/IPv6-Blocklisten.
- **SSH-Brute-Force- & Portscan-Erkennung** (`server/lib/intrusionDetection.js`): schwellenbasiert aus `journalctl`/Firewall-Log; auffällige IPs werden automatisch gesperrt.
- **Web-Angriffserkennung** (`server/lib/webAttackDetection.js`): erkennt Exploit-Sondierung, SQLi-/XSS-/Path-Traversal-Muster und bekannte Scanner im Access-Log.
- **Security-Score** (`server/lib/score.js`): aus echten Checks berechnet; jede Regel steht im Code. Nicht prüfbare Bereiche werden nicht als Schwachstelle gewertet, aber separat als **nicht geprüft** und mit einer Prüf-Abdeckung angezeigt. Ein vollständiger Score ist nur bei 100 % Abdeckung möglich. Jedes Finding ist klassifiziert und trägt ID, Kategorie, Schweregrad, Beweis, Quelle, Prüfzeitpunkt, betroffenen Dienst und Empfehlung. Die Klassen `active_attack · config_gap · missing_tool · not_configured · not_available` trennen echte Probleme von „nicht eingerichtet/nicht verfügbar"; Findings sind nach Priorität sortiert (1 aktiv gefährlich → 4 nicht eingerichtet). Jeder Scan vergleicht sich mit dem vorherigen (Delta + Begründung, warum der Score gestiegen oder gefallen ist).
- **Firewall-Nachweis** (`server/lib/firewallStatus.js`): Der Root-Agent misst
  nftables/fail2ban/Kernel-Schutz und übergibt den Snapshot atomar an das
  Dashboard. Veraltete oder ungültige Snapshots werden nicht akzeptiert.
- **Port-Inventar** (`server/lib/portClassify.js`): alle lauschenden TCP/UDP-Ports (IPv4+IPv6), klassifiziert nach öffentlich · LAN · lokal (Loopback) · Container · unerwartet · blockiert, verknüpft mit Prozess, PID, Benutzer, systemd-Unit, Container, Listen-Adresse und Zweck.
- **Incident- & Ereignisübersicht**: korrelierte Vorfälle (`server/lib/correlation.js`) und ein manipulationssicheres Audit-Log mit SHA-256-Hash-Kette (`server/lib/events.js`, Verifikation über `/api/v1/events/verify`).
- **Angriffskarte**: lokale GeoJSON-Weltkarte (keine externen Kartendienste), nur echte Geodaten; fehlt eine Geo-Zuordnung, steht „Standort unbekannt"; angezeigt wird nur die ungefähre Region.
- **Maßnahmen mit Rollback** (`server/lib/actions.js`): Vorschau (Dry-Run) → Backup → Ausführung → Healthcheck → automatischer Rollback bei Fehlschlag → Ablaufzeit. Ein Healthcheck (`managementIntact`) schützt vor Selbst-Aussperren.
- **Servnix Sentinel** (`server/lib/sentinel/`, Teil von *Servnix Intelligence*, im Aufbau): lokaler, regelbasierter Sicherheitskern mit 16 Detection Scenarios, Incidents mit Deduplizierung und Cooldown sowie nachvollziehbarer Konfidenz. Er **empfiehlt nur** und führt nie selbst eine Aktion aus – vollständig ohne KI, API-Key und Internet. Details: [Abschnitt unten](#servnix-intelligence--sentinel-rules-only).
- **Honeypot-Falle**: ein Köder-Login, der sondierende IPs erkennt und sperrt.
- **OPNsense / Sophos (optional, experimentell)**: Verbindungstest, Status/Regeln abfragen und IPs über die jeweilige API sperren. Ohne gültige Zugangsdaten zeigt das Dashboard „nicht konfiguriert" bzw. den echten Fehler.

> **Verfügbarkeitsschutz:** Der pauschale Servnix-Shield-Lockdown ist standardmäßig
> **nur Beobachtung** (`SHIELD_AUTO=false`). Er kann bei einer Fehlklassifizierung
> öffentliche Dienste offline nehmen und wird deshalb erst nach Prüfung der
> Management-Allowlist und der externen Erreichbarkeit bewusst aktiviert. Die
> gezielte Erkennung und Sperrung bestätigter Angreifer bleibt davon getrennt.

> Alle Ansichten haben echte Zustände: Laden · geladen · keine Daten · Fehler · veraltet · Agent nicht erreichbar. Keine Demo-Angreifer, keine Zufallsmarker, keine erfundenen Werte.

---

## Quickstart

Getestet auf Ubuntu 24.04. Ubuntu 26.04 ist nur teilweise geprüft (ohne systemd-Boot), 22.04 und
Debian 12 gar nicht (Details und alle Schritte inkl. MFA, KI, Backup, Update, Rollback,
Deinstallation: **[docs/INSTALLATION.md](docs/INSTALLATION.md)**).

```bash
git clone https://github.com/nick-rift/Servnix.git
cd Servnix
sudo ./scripts/install.sh --with-deps --admin admin   # prüft System, Node.js 22, .env (0600), Konto, Dienste, doctor
ssh -L 3000:localhost:3000 <benutzer>@<server>         # dann http://localhost:3000
```

Danach: `./scripts/doctor.sh` (Prüfung), `./scripts/backup.sh` (Backup),
`sudo ./scripts/update.sh` (Update mit Backup und Rückweg), `sudo ./scripts/restore.sh <archiv>`,
`sudo ./scripts/uninstall.sh`. **Vor dem Aktivieren von Sperren:** eigene Management-IP in
`GUARD_ALLOWLIST` eintragen. Das Dashboard ist standardmäßig nur lokal erreichbar;
Heimnetz/VPN/Reverse-Proxy: [docs/DASHBOARD-ACCESS.md](docs/DASHBOARD-ACCESS.md).

## Firewall (eigenständig, ohne OPNsense)

`scripts/servnix-firewall.sh` legt eine nftables-Tabelle `servnix_fw` an:

- **Default-Deny** auf Eingang; nur explizit Erlaubtes passiert.
- **Stateful Filtering** für etablierte/eigene Verbindungen.
- **Portscan-Erkennung** (NULL-/SYN-FIN-/SYN-RST-Muster).
- **Rate-Limiting** neuer Verbindungen, SSH strenger.
- **Kernel-Härtung** per `sysctl` (SYN-Cookies, rp_filter, ICMP-Redirects aus).
- **Docker-/Container-kompatibel:** Die `forward`-Kette erlaubt Container-Bridge-Verkehr (`docker0`, alle `br-*` inkl. Mailcow), damit veröffentlichte Container-Dienste (z. B. Mail) erreichbar bleiben — bei vollem Default-Deny für den Host selbst.
- **Vorprüfung vor jeder Aktivierung:** erkennt lauschende TCP-/UDP-Dienste, Docker/Mailcow, WireGuard, DNS, Website, SSH und Dashboard. Würde ein aktiver Dienst unerreichbar, wird **nichts** angewendet. Die Meldung nennt Dienst, Port, fehlende Regel und einen Vorschlag, der nur nach Freigabe übernommen wird.
- **Geschützt, aber nicht automatisch öffentlich:** SSH, 80/443 (auch UDP 443), Mailports, Dashboard (falls nicht nur lokal), LAN, Loopback und Allowlist. DNS 53/853 wird nur bei ausdrücklich konfiguriertem öffentlichem DNS freigegeben. UDP-Ports, interne Dienste und Netze lassen sich ausdrücklich verwalten.
- **Befehlsleiste:** Über `Ctrl/Cmd+K` gibt es einen festen, sicheren Katalog für Vorprüfung, Status, öffentliche TCP-/UDP-Ports, interne Netzfreigaben sowie Honeypot-Start/-Stopp. Keine freie Shell; Änderungen brauchen Admin, Passwort/MFA und laufen über den Root-Agenten.
- **Rollback:** Sicherung vor jeder Änderung, Nachprüfung, automatischer Rollback, optional Bestätigungsfrist.

```bash
sudo ./scripts/servnix-firewall.sh preflight                      # nur prüfen
sudo ./scripts/servnix-firewall.sh dry-run                        # Regelwerk ansehen, nichts ändern
sudo ./scripts/servnix-firewall.sh install --confirm-within 120   # einrichten; ohne confirm: Rollback
sudo ./scripts/servnix-firewall.sh allow-udp-port 51820           # z. B. WireGuard freigeben
sudo ./scripts/servnix-firewall.sh status                         # Regelwerk anzeigen
sudo ./scripts/servnix-firewall.sh disable                        # nur im Notfall – Server ist danach ungeschützt
```

Alles zur Vorprüfung, zur Konfiguration (`/etc/nftables.servnix/config.json`) und zum Lockdown: **[docs/FIREWALL.md](docs/FIREWALL.md)**.

Anpassbar über `SERVNIX_ALLOW_TCP_PORTS="22,80,443"`, `SERVNIX_SSH_PORT="22"`, `SERVNIX_FORWARD_BRIDGES="br-xyz,…"` (zusätzliche Container-Bridges) und `SERVNIX_ALLOW_CONTAINER_FORWARD=0` (Container-Forwarding abschalten, nur für Hosts ohne Docker). Das nicht-root Dashboard delegiert Steuerungen und manuelle IP-Sperren über eine geprüfte Warteschlange an den laufenden Root-Agenten; es braucht dafür kein `sudo`. Ist der Agent nicht erreichbar, bleibt die Aktion aus und das Dashboard zeigt den echten Fehler.

---

## Angriffserkennung (Servnix Guard)

Regelbasierte, transparente Schwellenwert-Erkennung auf echten Log-Daten – **keine Blackbox, kein ML**:

- **SSH-Brute-Force**: zählt fehlgeschlagene Logins pro IP (`GUARD_SSH_MAX_FAILURES` in `GUARD_SSH_WINDOW_MINUTES`); bei Überschreitung wird die IP gesperrt.
- **Portscan**: zählt verschiedene angefragte Ports pro IP aus dem Firewall-Log (`GUARD_PORTSCAN_MAX_PORTS` in `GUARD_PORTSCAN_WINDOW_MINUTES`).
- **Web-Angriffe**: wer mehrfach auffällt (`WEBGUARD_MAX_HITS`), wird serverweit gesperrt.

Eine gesperrte IP landet in der nftables-Menge der Firewall und wird damit **für den gesamten Server-Traffic** blockiert, nicht nur fürs Dashboard. Sperrungen/Entsperrungen sind im Dashboard einsehbar und manuell per Klick möglich. Ist OPNsense/Sophos konfiguriert, wird die IP zusätzlich dort eingetragen.

> Die Allowlist (`server/lib/allowlist.js`) versteht exakte IPv4-/IPv6-Adressen, IPv4-/IPv6-CIDR, IPv4-Präfixe und DDNS-Hostnamen – das reduziert das Risiko, sich bei wechselnder Provider-IP selbst auszusperren.

---

## USB-Überwachung

- **Standard:** Servnix **erkennt und protokolliert** neu eingesteckte USB-Geräte als Security-Event (Erkennung, kein Blockieren).
- **Optionales Deautorisieren:** Nur wenn `USB_LOCKDOWN=true` gesetzt ist **und** der Agent mit Root-Rechten läuft, werden neue, nicht erlaubte Geräte per Kernel-`authorized`-Flag deautorisiert.

```bash
# in .env
USB_LOCKDOWN=false          # Standard: nur Erkennung/Protokollierung
# USB_LOCKDOWN=true         # neue, fremde Massenspeicher deautorisieren (Root nötig)
# USB_LOCKDOWN_ALL=true     # optional: JEDES neue, nicht erlaubte Gerät
# USB_ALLOW=046d:c52b,8087:0024   # dauerhaft erlaubte Geräte (vendor:product)
```

Beim ersten Agent-Lauf vorhandene Geräte gelten als vertrauenswürdig (Baseline). Der Standard ist bewusst „nur Massenspeicher", damit eine Konsolentastatur nicht versehentlich deaktiviert wird.

---

## Schutzmodi & Maßnahmen

Jede automatische Reaktion wird durch den **Schutzmodus** begrenzt (`server/lib/protectionMode.js`). **Standard ist `recommend`: Servnix sperrt nichts automatisch.** Automatik gibt es nur nach ausdrücklichem Opt-in.

| Modus | Automatische Sperre einzelner IPs | Eingreifende Automatik | Empfehlungen | Manuelle Sperre / Freigabe |
|---|---|---|---|---|
| `monitor` | nein (nur protokolliert) | nein | ja | ja |
| **`recommend` (Standard)** | nein (nur protokolliert) | nein | ja | ja |
| `safe_auto` (Opt-in) | ja – Guard, Rate-Limiter, Honeypot, Dashboard-Bruteforce; Schutzziele nie | nein | ja | ja |
| `full_auto` (Opt-in, nicht empfohlen) | ja | ja | ja | ja |
| `emergency` (Opt-in, kurzzeitig) | ja | ja | ja | ja |

Fehlt `PROTECTION_MODE` oder ist der Wert ungültig, gilt `recommend`. Ist ein Auto-Modus aktiv,
zeigt die Übersicht eine deutliche Warnung. Der pauschale Shield-Lockdown wird nur automatisch
gesetzt, wenn **beides** gewählt ist: `SHIELD_AUTO=true` und Modus `full_auto` oder `emergency`. Im
Standard, in `monitor` und in `safe_auto` meldet er Überlast nur (`shield-suppressed`).

Maßnahmen sind nachvollziehbar und umkehrbar: **Status** (vorgeschlagen · angewandt · fehlgeschlagen · zurückgerollt · abgelaufen), **Detailansicht** (Action-ID, Grund, Beweise, Backup, Healthcheck, Ablaufzeit), **manueller Rollback** nur mit Bestätigung und Risikohinweis über die sichere API.

---

## Verfügbarkeit (Monitor-Modus)

Ziel ist **Verfügbarkeit**: Server und Webseiten sollen bei Angriffen möglichst online bleiben. Die erste Stufe **beobachtet nur** – sie führt **keine** Neustarts, Firewall-Änderungen oder Lockdowns aus.

- **Getrennte, ehrliche Zustände:** `OK · Warnung · Kritisch · Nicht verfügbar · Veraltet · Nicht eingerichtet`. Grün nur bei nachweislich OK.
- **Lokal vs. extern getrennt:** Ein lokaler Check meldet **nie allein** „Webseite erreichbar". `reachable=true` nur, wenn ein **externer** Probe-Dienst (von einer anderen Maschine) es bestätigt; ohne Probe steht ehrlich „externe Prüfung nicht eingerichtet".
- **Checks:** HTTP/HTTPS (Timeout, Statuscode, Antwortzeit), TLS-Gültigkeit, systemd-Dienste, Ressourcen (CPU/RAM/Disk/Verbindungen/SYN_RECV), Datenbank (fester Timeout), Log-/Speicherüberwachung.
- **Agent-Ehrlichkeit:** ein fehlender oder veralteter Heartbeat wird **nie** als „aktiv" angezeigt. Keine Schreibaktionen, keine Secrets im Log (URLs ohne Query).
- **Differenzierte Dienst-Zustände:** `Nicht installiert` (Unit fehlt) · `Nicht verfügbar` (kein systemd/keine Berechtigung) · `Kritisch` (installiert, aber failed/inactive) · `Veraltet` (läuft, aber Heartbeat alt) · `OK`. „Kritisch" nur, wenn der Dienst tatsächlich installiert und erwartet ist – **kein falsches Rot in Dev/Test**.

```bash
# in .env
AVAILABILITY_URL=https://meine-seite.example/health   # lokaler HTTP/HTTPS-Check
AVAILABILITY_PROBE_URL=https://probe.anderer-host/…   # externe Prüfung (andere Maschine)
AVAILABILITY_UNITS=servnix-agent,servnix-dashboard,nginx
```
Status read-only über `GET /api/v1/availability` und im Dashboard-Panel „Verfügbarkeit".

**Read-only Handlungsempfehlungen** (`GET /api/v1/availability/recommendations`): aus echten Signalen abgeleitete Vorschläge – **ohne jede automatische Aktion** (keine Firewall-Änderung, keine Sperre, kein Rate-Limit-Wechsel, kein Lockdown). Jede Empfehlung nennt Grund, Beweise, Konfidenz, betroffenen Dienst, erwartete Auswirkung, **ob die Webseite offline gehen könnte**, Ablaufzeit sowie Backup-/Rollback-Verfügbarkeit. Eine öffentliche Webseite wird **nie** als „blockieren" empfohlen, und ein Emergency-Lockdown wird **nie automatisch** vorgeschlagen. **Dry-Run & Vorschau** (`GET /api/v1/availability/dry-run`): zeigt zu jeder umsetzbaren Empfehlung, **was** sich ändern würde (z. B. `block_ip` einer bestätigten Einzel-IP oder Rate-Limit `120 → 60`), inkl. geplantem Backup, Healthcheck, Rollback, Ablaufzeit und dem Plan, nach einer späteren Ausführung die externe Erreichbarkeit zu prüfen und bei Fehler zurückzurollen. **Es wird nichts ausgeführt** (`wouldExecute:false`), eine Allowlist-/Management-IP wird nie als Sperre vorgeschlagen, und es gibt **keinen Ausführen-Button**. Die eigentliche Ausführung (mit manueller Freigabe, später begrenzte automatische Rate-Limits – **nie** automatischer Emergency-Lockdown, nach jeder Aktion externe Erreichbarkeitsprüfung + Rollback bei Fehler) kommt erst in einer späteren Stufe.

**DDoS-Lage** (`GET /api/v1/availability/ddos`, Panel „DDoS-Lage“): SYN-Cookies, halboffene Verbindungen (SYN_RECV), Connection-Tracking, Verbindungen je IP, Reverse-Proxy und nginx-Rate-Limits, OPNsense-Status, externe Prüfung und ein **vorgelagerter Schutz**, erkannt an Antwort-Headern (z. B. Cloudflare). Fehlt ein vorgelagerter Schutz, steht dort ehrlich „Kein vorgelagerter DDoS-Schutz erkannt“. Empfehlungen sind nur Vorschläge; **nichts davon wird automatisch ausgeführt**, und keine automatische Aktion kann die Webseite offline nehmen. Servnix ist **kein Ersatz** für Cloudflare oder einen Scrubbing-Dienst.

**Updates & Patches** (`GET /api/v1/patches`, Panel „Updates & Patches“): Der Agent prüft alle 6 Stunden offene Ubuntu-Updates und Sicherheitsupdates (per Simulation), Kernel und Neustartbedarf, nginx, OpenSSH, Docker, Mailcow, die npm-Abhängigkeiten von Servnix, optional Trivy, Zertifikatsabläufe und fehlgeschlagene bzw. veraltete Dienste. **Servnix installiert keine Updates und startet nichts neu**; automatische Updates sind nicht umgesetzt.

**Grenze:** Servnix verbessert die Verfügbarkeit und reduziert Angriffsfolgen, kann aber **keine 100-prozentige Erreichbarkeit** garantieren und **keine vollständig überlastete Providerleitung** (volumetrischer DDoS) retten. Dafür braucht es eine vorgelagerte Ebene (Provider/CDN).

---

## Servnix Intelligence – Sentinel (rules-only)

> **Status: im Aufbau (Etappe 1 von 7).** Verfügbar sind der Sentinel-Kern, die lesende API und eine Kommandozeile. Dashboard-Ansicht, manuelle Freigabe von Maßnahmen und die **optionale** KI-Unterstützung (Servnix Copilot) folgen in späteren Etappen – siehe [docs/SERVNIX-INTELLIGENCE-PLAN.md](docs/SERVNIX-INTELLIGENCE-PLAN.md).

**Servnix Sentinel** ist der lokale, regelbasierte und deterministische Sicherheitskern. Er läuft im Agenten (`servnix-agent`) und arbeitet **vollständig ohne KI, ohne API-Key und ohne Internet**:

```
System-/Web-Logs · Live-Zustände → Collector → Parser & Normalisierung → Detection Scenarios
  → Incident (Deduplizierung, Cooldown) → Konfidenz → Empfehlung (nie automatisch)
```

**Sicherheitsgrenzen – fest eingebaut und durch Tests abgesichert:**

- Der Sentinel **führt nichts aus**: keine IP-Sperre, keine Firewall-Änderung, kein Lockdown, kein Dienst-Neustart. Jede Empfehlung trägt `auto: false`.
- Nie Empfehlungen gegen SSH (inkl. eigenem SSH-Port), Dashboard, Web (80/443) oder Mail-Ports; keine Sperr-Empfehlung für Allowlist-, Admin-, LAN- oder eigene Server-IPs (dort nur „prüfen").
- Logdaten sind **untrusted input**: Steuerzeichen entfernt, Längen begrenzt, Passwörter/Tokens/API-Keys/private Schlüssel geschwärzt – bevor irgendetwas gespeichert oder angezeigt wird.
- Eigene Tabellen (`sentinel_incidents`, `sentinel_runs`, Migration `m005`) und eigene Audit-Typen (`sentinel-*`): bestehende Incidents, Korrelation und Gesamtstatus bleiben unverändert; die bestehende Auto-Korrelation wird **nicht** ausgelöst.
- Fehlt eine Quelle, steht dort ehrlich **„nicht konfiguriert"** oder **„nicht verfügbar"** – nie „alles ruhig".

**16 Detection Scenarios** (Schwellen/Fenster per `.env` änderbar, siehe `.env.example`):

| ID | Scenario | Quelle | Standard |
|---|---|---|---|
| SN-SSH-001 | SSH-Brute-Force | journald `sshd`, Fallback auth.log | 8 Fehlversuche / 10 min je IP |
| SN-DASH-001 | Fehlgeschlagene Dashboard-Logins | Login-Protokoll (Session- und Basic-Modus), Fallback Audit-Events | 5 / 10 min je Quell-IP |
| SN-SCAN-001 | Portscan | Kernel-Log der Servnix-Firewall | 15 Zielports / 5 min je IP |
| SN-SCAN-002 | Ungewöhnlich viele Zielports (Frühwarnung) | Kernel-Log | 6 Zielports / 10 min je IP |
| SN-WEB-001 | Wiederholte 404- und Exploit-Anfragen | Web-Access-Log | 20 / 10 min je IP |
| SN-WEB-002 | Verdächtige HTTP-Methoden | Web-Access-Log | 3 / 10 min je IP |
| SN-WEB-003 | Ungewöhnliche User-Agents | Web-Access-Log | 5 / 10 min je IP |
| SN-WEB-004 | Wiederholte Zugriffe auf sensible Pfade | Web-Access-Log | 5 / 10 min je IP |
| SN-AUTH-001 | Authentifizierungsfehler (sudo/su/login) | journald, Fallback auth.log | 5 / 10 min je Benutzer |
| SN-MAIL-001 | Ungewöhnliche Mailserver-Logins | Postfix/Dovecot-Log (`SENTINEL_MAIL_LOGS`) | 10 / 10 min je IP |
| SN-NET-001 | SYN_RECV-Spitzen | `ss` (Live) | 80 in 2 Stichproben in Folge |
| SN-NET-002 | Zu viele Verbindungen einer Quelle | `ss` (Live) | 100 gleichzeitig je IP |
| SN-NET-003 | Ungewöhnliche Egress-Verbindungen | Baseline-Vergleich | neues Ziel |
| SN-WEB-005 | Fehlgeschlagene TLS-/Webchecks | `AVAILABILITY_URL` (nicht localhost) | 2 Fehlschläge in Folge |
| SN-CFG-001 | Verdächtige Konfigurationsänderungen | Baseline-Drift | jede Abweichung · *Datei-Hash-Überwachung geplant* |
| SN-SVC-001 | Fehlgeschlagene Dienste | systemd | jede fehlgeschlagene Unit · *„veraltete Pakete" geplant* |

**Konfidenz** ist deterministisch und vollständig aufgeschlüsselt (Grundwert × Stärke × Quellenqualität, Obergrenze 0,95 – Regeln liefern Indizien, keine Gewissheit). **Deduplizierung:** höchstens ein offener Incident je Scenario und Entität; weitere Treffer aktualisieren ihn. **Cooldown:** nach „gelöst"/„Fehlalarm" wird dieselbe Erkennung eine Zeit lang nur gezählt, nicht neu geöffnet.

**Lesender Testlauf** – zeigt Quellen, Scenarios und Erkennungen, ohne irgendetwas zu speichern:

```bash
node server/cli-sentinel.js            # Textausgabe, Datenbank strikt read-only
node server/cli-sentinel.js --json     # dasselbe als JSON
node server/cli-sentinel.js --persist  # wie der Agent: Ergebnisse speichern
```

Ohne `--persist` ist die CLI **strikt read-only**: Datenbank und WAL werden nur gelesen und in einen privaten Temp-Ordner kopiert (0700, außerhalb des Datenordners); geöffnet wird nur diese Kopie, geprüft per `quick_check`, gelöscht beim Beenden. Im Datenordner entsteht dadurch **keine Datei** (auch keine SQLite-Hilfsdatei `-wal`/`-shm`), und keine Datei ändert Inhalt, Größe oder Änderungszeit – auch nicht bei laufendem Agenten (durch Tests und `verify:readonly` nachgewiesen). Keine Migration, kein Schreiben. Ohne Root-Rechte sind Kernel- und Auth-Logs oft nicht lesbar – das wird ehrlich als „nicht verfügbar" angezeigt.

**Login-Protokoll mit Quell-IP:** Jeder fehlgeschlagene Dashboard-Login (falsches Passwort, falscher MFA-Code, MFA-Sperre; Session- und Basic-Modus) wird mit der normalisierten Quell-IP (IPv4 oder kanonische IPv6) gespeichert. Gespeichert werden nur feste Felder – nie Passwort, MFA-Code, Token oder Header; der Benutzername nur, wenn er existiert (sonst „unbekannt", auch in der Audit-Kette). `X-Forwarded-For` wird nur von Adressen in `TRUSTED_PROXIES` ausgewertet, sonst immer ignoriert. Aufbewahrung: `AUTH_FAILURE_RETENTION_DAYS` (Standard 30) und `AUTH_FAILURE_MAX_ROWS` (Standard 10 000). Details: `docs/SECURITY.md`.

**Abschalten:** `SENTINEL_ENABLED=false` und Agent neu starten – alle anderen Schutzfunktionen laufen unverändert weiter.

> Servnix ist keine Garantie für vollständige Sicherheit. Es verbessert Sichtbarkeit, Erkennung und kontrollierte Reaktion – sichere Updates, Backups, eine korrekte Netzwerkkonfiguration und verantwortungsvolle Administration bleiben notwendig.

---

## KI-Provider (optional, Standard: aus)

Servnix arbeitet ohne jede KI vollständig regelbasiert. Optional lässt sich **ein eigener**
Anbieter anbinden – **OpenAI**, **Anthropic (Claude)**, **Google Gemini**, **Ollama** (lokal)
oder ein **OpenAI-kompatibler** Endpunkt (z. B. gehostete Anbieter, LM Studio, vLLM). Die Model-ID
ist frei wählbar; „Modelle abrufen" holt die verfügbaren Modelle beim Anbieter.

**Stand:** Gateway, Dashboard-Seite „KI-Provider", Recovery-CLI und der **Servnix
Copilot** (nur lesend, siehe unten) sind umgesetzt. Für berechtigte ChatGPT-Konten gibt
es zusätzlich die offizielle **ChatGPT-Abo-Verbindung** im Dashboard: Anmeldung über
OpenAI mit OAuth/PKCE, ohne API-Key. Ein normales Claude- oder Google-Abo wird nicht
fälschlich als API-Zugang behandelt; dort bleiben die offiziell vorgesehenen API- bzw.
lokalen Wege.

Details und der SSH-Tunnel für einen entfernten Server stehen in
docs/AI-CONNECTIONS.md.

| | |
|---|---|
| Standard | `AI_ENABLED=false`, `AI_MODE=rules-only` – keine Anfrage ohne Opt-in |
| Verwalten | Dashboard → **KI-Provider**: nur Admin, nur `AUTH_MODE=session`, Re-Auth mit Passwort und ggf. MFA, CSRF/Origin |
| API-Keys | **write-only**: werden sofort an den Agenten übergeben und nur dort gespeichert (`0700`/`0600`), nie angezeigt, nie zurückgegeben |
| Status | „ungetestet" → erst nach erfolgreichem **Verbindung testen** „verfügbar"; jede Änderung setzt den Status zurück |
| Limits | Anfragen/Stunde, Tokens je Anfrage und pro Tag, Kostenlimit/Monat (Schätzung aus hinterlegten Preisen), Timeout, Wiederholungen |
| Privacy | `strict` (Standard): Secrets, Tokens, Passwörter, private Schlüssel geschwärzt, IPs/Benutzer/E-Mails/Hosts pseudonymisiert |
| SSRF-Schutz | Cloud nur HTTPS zu öffentlichen Adressen, keine Redirects, TLS-Prüfung nicht abschaltbar; Ollama/lokale Server nur `127.0.0.1` und nur per Server-Umgebung freigeschaltet |
| Not-Aus | `AI_FORCE_DISABLED=true` in der Umgebung, oder `node server/cli-ai.js disable` |

Google Gemini ist im Dashboard ein echter Provider: **API-Key konfigurieren**,
**Modelle abrufen** und **Verbindung testen** laufen über den Agenten. Den Key erzeugst du
offiziell in Google AI Studio; ein Google-AI-Abo wird dabei nicht als API-Key ausgegeben.

### Servnix Copilot (nur lesend)

Der Copilot erklärt einen Sentinel-Incident anhand seiner gespeicherten Belege – **nur auf
Anforderung eines Admins** (Dashboard → **Copilot** → „Mit Copilot analysieren“ oder
`sudo node server/cli-ai.js copilot <incidentId>`). Er **führt nichts aus**: keine Shell,
keine Firewall, keine Sperre, kein Emergency-Lockdown.

Jede Antwort enthält Zusammenfassung, Schwere, Konfidenz, **Belege** (nur Verweise auf
echte Belege des Incidents – erfundene Verweise verwerfen die Antwort), betroffenen Dienst,
mögliche Auswirkung, empfohlenen nächsten Schritt, ob die Website offline gehen könnte,
**manuelle Freigabe erforderlich**, Rollback, Ablaufzeit, Datenquellen, **Unsicherheit**
und Grundlage (`measured` / `suspected` / `not_verifiable`). Ohne Belege lautet das
Ergebnis „Insufficient evidence — manual investigation required.“

Feste Leitplanken: Konfidenz höchstens die der Regel, Empfehlung nie stärker als die
Sentinel-Empfehlung, `block_ip` nur für das von der Regel bestätigte Ziel, Ablauf
höchstens 24 h. Logtext gilt als Fremdtext; erkannte Anweisungsversuche (Prompt-Injection)
werden angezeigt. Ist keine KI aktiv, liefert der Copilot ehrlich „rules-only“.

**Geplante Analysen (Standard: aus).** Der Copilot kann im Analyse-Intervall automatisch
**neue** relevante Incidents erklären – nur lesend, nie mit einer Aktion. Das passiert nur,
wenn **alles** zutrifft: `AI_ENABLED=true` in der Server-Umgebung des Agenten, KI
aktiviert, Schalter „Geplante Copilot-Analysen“ an (Dashboard oder
`sudo node server/cli-ai.js schedule on`) und ein erfolgreich getestetes Modell. Analysiert
werden nur offene Incidents ab Schwere `medium` (`AI_COPILOT_MIN_SEVERITY`), die sich seit
der letzten Analyse verändert haben – höchstens `AI_COPILOT_MAX_PER_RUN` (Standard 3) je
Lauf, je Incident eine zusammengefasste, bereinigte Anfrage. Rate-, Token- und
Kostenlimits gelten; greift eines, endet der Lauf. Ohne neuen relevanten Incident wird
nichts gesendet. Fehler stoppen den Agenten nie.

**Recovery-CLI** (auf dem Server, als Agent-Benutzer – in der Regel `sudo`):

```bash
sudo node server/cli-ai.js status
sudo node server/cli-ai.js set-provider anthropic --model <MODELL-ID> --price-in <USD> --price-out <USD>
sudo node server/cli-ai.js set-key anthropic     # Key wird verdeckt abgefragt, nie als Argument
sudo node server/cli-ai.js test anthropic        # echter Verbindungstest (sendet eine Anfrage)
sudo node server/cli-ai.js enable anthropic      # wirksam erst nach erfolgreichem Test
sudo node server/cli-ai.js disable               # zurück zu rules-only
sudo node server/cli-ai.js copilot <incidentId>  # lesende Copilot-Analyse (sendet eine Anfrage, wenn KI aktiv)
sudo node server/cli-ai.js schedule on|off|run   # geplante Analysen ein/aus bzw. einen Lauf sofort
```

**Lokal mit Ollama:** In der Umgebung des Agenten `AI_OLLAMA_ALLOWED=true` (und ggf.
`AI_OLLAMA_PORT`) setzen, Agent neu starten, dann im Dashboard „Ollama" wählen. Ein
OpenAI-kompatibler Server auf demselben Host braucht `AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED=true`
und `AI_LOCAL_OPENAI_COMPATIBLE_PORT`. Server im LAN werden per SSH-Tunnel auf
`127.0.0.1` angebunden – direkte LAN-Ziele sind bewusst gesperrt.

Details, Rechtemodell und Bedrohungsmodell: `docs/SECURITY.md`; API: `docs/API.md`.


### Entscheidungen – manuelle Freigabe

Empfehlungen von Sentinel oder Copilot werden **nie automatisch** ausgeführt. Im Dashboard
unter **Entscheidungen** (oder in einer Copilot-Karte über „Freigabe-Vorschau erstellen“)
entsteht zuerst eine **Vorschau**: Änderung, betroffener Dienst, Risiko, Offline-Auswirkung,
Ablaufzeit, Rollback und Backup. Ausgeführt wird erst nach einem **ausdrücklichen
Admin-Klick** mit Passwort und – falls aktiv – MFA-Code. Danach: Backup → Pre-Apply-Guard →
Sperre über die Firewall-Warteschlange des Agenten → Healthchecks inkl. Erreichbarkeit von
Website, Dashboard, SSH und Mail → bei Fehler automatisches Rollback. Jede Freigabe läuft ab
(5 min–24 h) und wird dann vom Agenten zurückgenommen; „Zurücknehmen“ geht jederzeit.

- Freigebbar ist nur **`block_ip`** (einzelne IP). Kein Emergency-Lockdown, kein Port
  schließen, keine Sperre von SSH, Dashboard, 80/443 oder Mail-Ports.
- Nie gesperrt werden Allowlist-, Admin-, LAN-/Loopback-, Proxy- und eigene Server-IPs.
- Nur im Session-Modus für Admins; Readonly-Benutzer und `SERVNIX_DB_READONLY=1` → 403.
- Vollständiges Audit (`source=decisions`) ohne Passwörter, MFA-Codes oder Tokens.

Details: [docs/SECURITY.md](docs/SECURITY.md#manueller-freigabe-workflow-entscheidungen),
API: [docs/API.md](docs/API.md#entscheidungen-apiv1decisions).

---

## Website

Die öffentliche, englische Projektseite liegt statisch unter [`website/`](website/) (Landingpage +
Installationsseite, keine externen Skripte). Sie verlinkt nie auf ein privates Dashboard.

## Dashboard im Heimnetz, per VPN oder Reverse-Proxy

Standard ist `127.0.0.1` (SSH-Tunnel). Mit `DASHBOARD_BIND_ADDRESS` (interne IP),
`DASHBOARD_PORT`, `DASHBOARD_ALLOWED_NETWORKS` und `DASHBOARD_PUBLIC_ACCESS=false` ist das
Dashboard gezielt im Heimnetz oder VPN erreichbar; Anfragen aus dem Internet werden
abgewiesen. Ohne Anmeldung startet es nur lokal, bei `0.0.0.0` warnt es deutlich.
Anleitung: [docs/DASHBOARD-ACCESS.md](docs/DASHBOARD-ACCESS.md).

## Identität & Zugriff

Neue Installationen (`install.sh`, `.env.example`) nutzen das **Session-basierte Identitätssystem** (`AUTH_MODE=session`). Ohne Eintrag gilt aus Kompatibilitätsgründen weiter HTTP-Basic-Auth (ein Benutzer über `DASHBOARD_PASSWORD_HASH`) – so sperrt ein Update niemanden auf einem laufenden Server aus.

- **MFA (TOTP)** nach RFC 6238 – kompatibel mit gängigen Authenticator-Apps. **Replay-Schutz:** jeder Code ist nur einmal gültig (pro Benutzer, in jeder Sitzung, auch nach Neustart); nach einer Anmeldung braucht eine erneute Bestätigung den nächsten Code oder einen Wiederherstellungscode.
- **Rollen:** `admin` (voller Zugriff) und `readonly` (nur lesen); getrennte Benutzer.
- **Sichere Sessions** mit HttpOnly-Cookie, **Inaktivitäts-Timeout** (Standard 30 min, `SESSION_IDLE_TIMEOUT_MINUTES`; Hintergrund-Abfragen zählen nicht), absoluter Höchstdauer 12 h, Einzel- und Benutzer-weitem **Widerruf**.
- **CSRF-/Origin-Schutz** (Double-Submit-Token + Origin-Prüfung) für alle Schreibzugriffe.
- **MFA-Wiederherstellungscodes** (10 einmalige Codes), **Rate-Limit** (temporäre Sperre nach wiederholten Fehlversuchen) und **Re-Auth** (Passwort nötig) für MFA-Neueinrichtung/-Deaktivierung.
- **Session-Härtung:** HttpOnly-Session-Cookie mit SameSite=Lax für den geschützten OAuth-Rückweg, separates CSRF-Cookie mit SameSite=Strict, Secure konfigurierbar, Schutz vor Session-Fixation (frische Session bei Login). Identitätsdateien `0600` (nur Dashboard-Benutzer; der Root-Agent liest sie nie).
- **fail-closed:** ungültige/abgelaufene/widerrufene Session oder fehlende Berechtigung → Zugriff verweigert. Login/Logout werden als Audit-Events protokolliert.

```bash
# Benutzer anlegen (Passwort wird verdeckt abgefragt, nie als Argument)
node server/cli-user.js create admin --role admin
node server/cli-user.js create viewer --role readonly
# MFA für den Admin aktivieren
node server/cli-user.js mfa-setup admin      # Secret/otpauth-URL in die App eintragen
node server/cli-user.js mfa-confirm admin    # mit 6-stelligem Code bestätigen

# Session-Modus aktivieren und Dienst neu starten
echo 'AUTH_MODE=session' >> .env
```

**Rückfallweg / Aussperrschutz:** Verlierst du MFA und Wiederherstellungscodes oder sperrst dich aus, stoppe den Dashboard-Dienst, entferne `AUTH_MODE=session` aus der `.env` (bzw. setze es auf `basic`) und starte neu – dann greift wieder die HTTP-Basic-Auth über `DASHBOARD_PASSWORD_HASH`. Benutzer/MFA lassen sich per `node server/cli-user.js` (lokaler Shell-Zugang = Root/Server-Zugriff) zurücksetzen. Sichere `data/identity.json`, `data/sessions.json` und `data/session-secret` mit in dein Backup.

**Grenzen:** TOTP schützt nicht vor Phishing in Echtzeit; die Session-Sicherheit hängt an einem sauberen Transport (lokal gebunden oder TLS-Reverse-Proxy). Setze bei öffentlichem Zugriff `DASHBOARD_ALLOWED_HOSTS` und betreibe das Dashboard hinter HTTPS.

---

## API-Endpunkte (Auswahl)

Alle Endpunkte sind durch HTTP Basic Auth geschützt, sobald `DASHBOARD_PASSWORD_HASH` gesetzt ist.

```
# Kern
GET    /api/health                     Health-Check
GET    /api/scan/status                gibt es schon einen Scan? (immer 200)
GET    /api/scan/latest                letzten Scan abrufen
POST   /api/scan                       neuen Voll-Scan ausführen
GET    /api/firewall/status            Firewall-Rohdaten
POST   /api/firewall/servnix/:action   install | enable | disable | status
GET    /api/blocklist                  IP-Blockliste
POST   /api/blocklist                  IP sperren ({ ip, reason })
DELETE /api/blocklist/:ip              IP entsperren
GET    /api/security-events            Sperr-/Entsperr-/USB-Ereignisse
GET    /api/hardening/status           Dashboard-Härtung
# Identität (nur bei AUTH_MODE=session)
POST   /api/auth/login                Anmeldung (Passwort + optional MFA)
POST   /api/auth/logout               Abmeldung (Session-Widerruf)
GET    /api/auth/me                   aktueller Benutzer/Rolle
GET    /api/shield/status              Shield (+ /engage, /disengage)
GET    /api/honeypot/status            Honeypot (+ /enable, /disable)
GET    /api/opnsense/test              OPNsense: Verbindung (+ /rules, /health, /block-ip)

# Protection Engine (versioniert)
GET    /api/v1/agent/status            Schutzsystem-Status (Agent-Zustand, Heartbeat, Modus)
GET    /api/v1/backups                 Backup-Archive (nur Metadaten, read-only)
GET    /api/v1/events                  Audit-Ereignisse  (+ /verify)
GET    /api/v1/incidents               korrelierte Incidents  (+ /:id, /:id/status, /correlate)
GET    /api/v1/actions                 Maßnahmen  (+ /preview, /apply, /:id, /:id/rollback)
GET    /api/v1/protection/mode         aktiver Schutzmodus
GET    /api/v1/baseline                Baseline & Drift  (+ /capture)
GET    /api/v1/collectors              Rohdaten der Collectors
GET    /api/v1/availability            Verfügbarkeits-Healthchecks (read-only)
GET    /api/v1/availability/recommendations  Handlungsempfehlungen (read-only)
GET    /api/v1/availability/dry-run    Dry-Run/Vorschau (read-only, führt nichts aus)
GET    /api/v1/availability/ddos       DDoS-Lage: SYN, conntrack, Proxy, Upstream (read-only)
GET    /api/v1/patches                 Patch-Stand vom Agenten (read-only, installiert nichts)
GET    /api/v1/firewall/ports          klassifiziertes Port-Inventar
POST   /api/v1/firewall/close/preview  sichere Schließen-Vorschau (führt nichts aus)

# Servnix Intelligence – Sentinel (ausschließlich lesend)
GET    /api/v1/intelligence/status            Sentinel-Status, letzter Lauf, Quellen
GET    /api/v1/intelligence/scenarios         Scenario-Katalog (+ /:id)
GET    /api/v1/intelligence/incidents         Sentinel-Incidents (+ /:id; ?status, ?scenarioId, ?limit)
GET    /api/v1/intelligence/runs              letzte Analyseläufe
```

Vollständige Referenz: [docs/API.md](docs/API.md).

---

## Was Servnix schützt – und was nicht

| ✅ Was Servnix leistet | ❌ Was Servnix nicht ersetzt |
|---|---|
| Live geprüfte Firewall-/TLS-/Header-/Dependency-Daten | Einen Pentest oder Security-Audit durch Dritte |
| Eine eigenständige nftables-Firewall mit Default-Deny | Eine vollständige WAF (z. B. ModSecurity/Coraza) |
| Automatische IP-Sperrung bei SSH-Brute-Force-/Portscan-/Web-Mustern | Enterprise-DDoS-/Volumen-Schutz (Provider-Ebene nötig) |
| Echtes, klassifiziertes Port-Inventar mit Prozess/Dienst/Risiko | Schutz vor unbekannten Zero-Days in der eigenen Anwendung |
| Nachvollziehbaren Score + Audit-Log mit erkennbarer Manipulation (Hash-Kette) | Eine Garantie für „100 % sicher" |
| USB-Erkennung/-Protokollierung, optional Deautorisieren (Root) | Physische Zugriffskontrolle |
| Maßnahmen mit Dry-Run, Backup, Healthcheck und Rollback | Eine vollständig autonome, unbeaufsichtigte Abwehr |

---

## Dokumentation

| Datei | Inhalt |
|-------|--------|
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Ausführlicher Setup-Guide inkl. sudo-Rechte fürs Firewall-Script |
| [docs/SECURITY.md](docs/SECURITY.md) | Was Servnix prüft, was nicht, wie man Findings meldet |
| [docs/API.md](docs/API.md) | Vollständige API-Referenz |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Einstellungen, Vorrang, typische Profile |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Betrieb: Routinen, Dienste, Konten, Sperren |
| [docs/UPGRADES.md](docs/UPGRADES.md) | Updates und Rückweg |
| [docs/RECOVERY.md](docs/RECOVERY.md) | Wiederherstellung und Notfälle |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Aufbau: Agent, Dashboard, Datenordner, Module |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | Bedrohungsmodell und Grenzen |
| [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md) | Screenshots aller Bereiche (Beispieldaten) |
| [docs/PRODUCTION-READINESS.md](docs/PRODUCTION-READINESS.md) | Was produktionsbereit, optional, nur beobachtend, experimentell oder geplant ist; Backup, Restore, Rollback, Grenzen, Testnachweis |
| [docs/DASHBOARD-ACCESS.md](docs/DASHBOARD-ACCESS.md) | Dashboard im Heimnetz, per VPN oder Reverse-Proxy |
| [docs/BRANDING.md](docs/BRANDING.md) | Logo, Farben, Schrift, Varianten |
| [docs/SERVNIX-INTELLIGENCE-PLAN.md](docs/SERVNIX-INTELLIGENCE-PLAN.md) | Architektur- und Umsetzungsplan für Servnix Intelligence |
| [CHANGELOG.md](CHANGELOG.md) | Alle Entwicklungsstufen |

---

## Contributing

```bash
1. Repository forken
2. git checkout -b feature/meine-aenderung
3. npm test        # Tests grün halten
4. git commit -m "..."  &&  git push origin feature/meine-aenderung
5. Pull Request öffnen
```

---

<div align="center">

📜 Lizenz: [LGPL 2.1](LICENSE)

<sub>Projekt & Updates: [TikTok @nick.rift](https://www.tiktok.com/@nick.rift) · [Instagram @nick.rift](https://www.instagram.com/nick.rift)</sub>

</div>
