# Servnix – Produktionsreife

Stand: Branch `servnix-intelligence` (Etappen 1–13). Dieses Dokument sagt ehrlich, was
Servnix im Betrieb leistet, was optional ist, was nur beobachtet und was noch fehlt.

> **Keine 100-Prozent-Sicherheit.** Servnix reduziert Angriffsfläche und Angriffsfolgen,
> erkennt bekannte Muster und hilft bei Entscheidungen. Es garantiert nicht, dass jeder
> Angriff erkannt oder verhindert wird, und es ersetzt weder Updates und Backups noch einen
> vorgelagerten DDoS-Schutz oder eine Prüfung durch Fachleute.

## Inhalt

1. [Produktionsbereite Funktionen](#produktionsbereite-funktionen)
2. [Optionale Funktionen](#optionale-funktionen)
3. [Monitor-only-Funktionen](#monitor-only-funktionen)
4. [Experimentelle Funktionen](#experimentelle-funktionen)
5. [Geplante Funktionen](#geplante-funktionen)
6. [Benötigte API-Keys](#benötigte-api-keys)
7. [Funktionen ohne API-Key](#funktionen-ohne-api-key)
8. [Backup-Anleitung](#backup-anleitung)
9. [Restore-Anleitung](#restore-anleitung)
10. [Rollback-Anleitung](#rollback-anleitung)
11. [Agent-Deaktivierung](#agent-deaktivierung)
12. [Dashboard-interner Zugriff](#dashboard-interner-zugriff)
13. [Sicherheitsgrenzen](#sicherheitsgrenzen)
14. [Bekannte Einschränkungen](#bekannte-einschränkungen)
15. [DDoS-Einschränkung](#ddos-einschränkung)
16. [Patch-Management-Einschränkung](#patch-management-einschränkung)
17. [Testnachweis (Etappe 12)](#testnachweis-etappe-12)

## Produktionsbereite Funktionen

Getestet (automatisierte Tests, Browser-Tests, Frische-Installation auf Ubuntu 24.04) und im
Standard-Setup aktiv bzw. direkt nutzbar:

| Funktion | Kurz | Nachweis |
|---|---|---|
| Trennung Agent (root) / Dashboard (eigener Benutzer) | Firewall-Änderungen nur über die Whitelist-Queue des Agenten | `fw-command-queue`, `agent`, `decisions` |
| Anmeldung | Session-Login, scrypt-Passwort-Hash, Rollen `admin` und `readonly`, CSRF, Bruteforce-Sperre | `identity`, `auth-failures` |
| MFA | TOTP mit Replay-Schutz, 10 einmalige Wiederherstellungscodes | `identity`, `mfa-replay`, Browser |
| Read-only-Modus | Schreibzugriffe → 403, Datenbank ohne Migration aus Snapshot | `sentinel-readonly`, `verify:readonly` (41 Prüfungen) |
| Servnix Sentinel | Regelbasierte Erkennung (SSH, Web, Portscan, Mail, Dashboard-Login, Drift), ohne KI | `sentinel-*` |
| Incidents | Korrelation mit Belegen, Konfidenz, Status, Filter | `incidents`, `sentinel-incidents`, `intelligence-api` |
| Entscheidungen | Dry-Run → Vorschau → Freigabe mit Passwort + MFA → Backup → Guard → Ausführung durch den Agenten → Healthcheck → Erreichbarkeit → Auto-Rollback, TTL | `decisions`, `decisions-core` |
| Schutzziele | SSH, Dashboard, 80/443, Mail-Ports, DNS 53/853, Allowlist-, Admin-, LAN-, Loopback-, Proxy-, Server-IPs werden nie gesperrt | `decisions-core`, `actions`, `protected-ports` |
| Agent-Zustand | aktiv, gestoppt, Heartbeat veraltet, nicht installiert, nicht erreichbar, unbekannt – nur „aktiv“ kann grün werden | `agent-state` (mit echtem Agenten) |
| Firewall & Blockliste | nftables-Set mit Ablaufzeit, Port-Inventar, Management-Allowlist (inkl. DDNS) | `blocklist-ip`, `firewall-*`, `allowlist-ddns` |
| Audit-Log | Hash-Kette, Prüfung per `/api/v1/events/verify`, ohne Passwörter/Codes/Keys | `foundation`, `decisions` |
| Dashboard-Zugriff | nur lokal (Standard), interne Netze per Liste, öffentlich nur ausdrücklich | `dashboard-access` |
| Sicherheitsscan & Score | Ports, TLS, Header, Härtung, Abhängigkeiten | `score`, `frontend-integrity` |
| Backup/Restore | `cli-backup.js` mit Prüfsummen, konsistenter DB-Kopie, Schutz bei laufenden Diensten; Anzeige im Dashboard (nur Metadaten) | `backup`, `backups-overview` |
| Installation | `install.sh`, `update.sh`, `uninstall.sh`, `backup.sh`, `restore.sh`, `doctor.sh` | `scripts/test/fresh-install-test.sh` (33/33), `scripts/test/systemd-container-test.sh` (19/19), `install-scripts`, `cli-user`, `db-permissions` |
| Datenbank-Migrationen | 9 Migrationen, Upgrade von jedem früheren Stand | `migrations-upgrade` |

## Optionale Funktionen

Brauchen eigene Konfiguration; ohne sie bleibt Servnix voll funktionsfähig.

| Funktion | Einschalten | Hinweis |
|---|---|---|
| KI-Provider (OpenAI, Anthropic, Google Gemini, OpenAI-kompatibel, Ollama lokal) | Dashboard „KI-Provider“ oder `cli-ai.js` | eigener Key, ausdrückliches Opt-in, Kosten-/Token-/Rate-Limits, SSRF-Schutz, Redaction |
| Servnix Copilot | nach erfolgreichem Provider-Test; Zeitplan zusätzlich `AI_ENABLED=true` im Agenten | nur lesend, nie eine Aktion; ohne Provider rules-only |
| Externe Erreichbarkeitsprüfung | `AVAILABILITY_PROBE_URL` | Prüfdienst auf einer **anderen** Maschine |
| Firewall-Grundkonfiguration | `servnix-firewall.sh install` | Default-Deny, vorher SSH-Port prüfen |
| fail2ban | `install-dependencies.sh --fail2ban` | unabhängig von Servnix |
| Selbst-Update von Servnix | `AUTO_UPDATE=true` (Standard: aus) | `git pull --ff-only` + `npm install`; ohne automatischen Test, daher nicht empfohlen |
| Automatische Sperren | `PROTECTION_MODE=safe_auto` | Opt-in; Standard `recommend` sperrt nichts automatisch |

## Monitor-only-Funktionen

Beobachten und empfehlen, ändern nie etwas:

- **Verfügbarkeit** – HTTP/TLS, systemd-Dienste, Ressourcen, Datenbank; Empfehlungen und
  Dry-Run (`/api/v1/availability*`).
- **DDoS-Lage** – SYN-Cookies, SYN_RECV, conntrack, Verbindungen je IP, Reverse-Proxy und
  nginx-Limits, OPNsense-Status, vorgelagerter Schutz (`/api/v1/availability/ddos`).
- **Patch-Stand** – Updates, Kernel, Pakete, Mailcow, npm audit, Trivy, Zertifikate, Dienste
  (`/api/v1/patches`).
- **Servnix Shield** – der pauschale Lockdown ist nur Beobachtung (`SHIELD_AUTO=false`).
- **USB-Überwachung** im Standard (`USB_LOCKDOWN=false`): Erkennung und Protokoll.

## Experimentelle Funktionen

Vorhanden, aber nicht ausreichend getestet, um sie als produktionsbereit zu bezeichnen:

- **Honeypot** (eigener Port, standardmäßig aus) – sperrt sondierende IPs.
- **OPNsense- und Sophos-Adapter** – Statusabfrage und Sperren über die jeweilige API.
  Es gibt keinen automatisierten Test gegen ein echtes Gerät.
- **USB-Deautorisierung** (`USB_LOCKDOWN=true`) – greift in den Kernel ein, nicht automatisiert getestet.

## Geplante Funktionen

Nicht in der Software; dürfen nicht als vorhanden dargestellt werden:

- Automatische Betriebssystem-Updates (nur optional und mit den Voraussetzungen unter
  [Patch-Management-Einschränkung](#patch-management-einschränkung)).
- CDN-/WAF-Adapter (z. B. Regeln bei einem vorgelagerten Anbieter setzen).
- Ausführbare Rate-Limit-Änderungen (`tighten_ratelimit`) und Port-Schließen über Freigaben –
  heute nur Vorschau.
- nginx-/fail2ban-Adapter für Freigaben, lokale Threat-Intelligence-Listen.
- Zentraler clientIp-Resolver für Bruteforce-Sperre und Rate-Limit (Voraussetzung für jede
  spätere automatische Login-Sperre, siehe SECURITY.md).
- Gehashte Session-IDs in `sessions.json`.

## Benötigte API-Keys

**Keine.** Servnix läuft vollständig ohne API-Key, ohne Konto und ohne Cloud-Dienst.

Nur für optionale Funktionen:

| Funktion | Key / Zugang | Wo hinterlegen |
|---|---|---|
| KI über OpenAI | OpenAI-API-Key | Dashboard (write-only) oder `sudo node server/cli-ai.js set-key openai` (verdeckt) |
| KI über Anthropic | Anthropic-API-Key | wie oben, `set-key anthropic` |
| KI über Google Gemini | Google-Gemini-API-Key | Dashboard (write-only) oder `sudo node server/cli-ai.js set-key google-gemini` (verdeckt) |
| KI über OpenAI-kompatiblen Dienst | Key des Anbieters + HTTPS-Basis-URL | wie oben, `openai-compatible` |
| KI lokal über Ollama | kein Key (nur `127.0.0.1`) | `set-provider ollama` |
| OPNsense (experimentell) | API-Key + API-Secret | `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET` in `.env` (0600) |
| Sophos (experimentell) | API-Benutzer + Passwort | `SOPHOS_API_USER`, `SOPHOS_API_PASSWORD` in `.env` (0600) |

KI-Keys liegen in `/var/lib/servnix/agent-secrets` (root, 0700/0600), nie im Frontend, im Git,
im Audit-Log oder in normalen Logs; sie werden nie zurück an den Browser geschickt und nie als
Kommandozeilen-Argument angenommen.

## Funktionen ohne API-Key

Alles außer der KI-Analyse und den Firewall-Adaptern: Sentinel, Incidents, Entscheidungen mit
Freigabe, Firewall und Blockliste, Audit-Log, Verfügbarkeit, DDoS-Lage, Patch-Stand,
Sicherheitsscan, SSH-/Netzwerk-Echtzeit, MFA, Rollen, Backup/Restore. Der Copilot liefert
ohne Provider ein ehrliches rules-only-Ergebnis.

**Externe Dienste ohne Key** (abschaltbar):

- Geo-Anzeige für öffentliche IPs: **Standard aus**. Mit `GEO_LOOKUP=true` gehen öffentliche
  Gegenstellen-IPs per HTTPS an einen Drittanbieter (Vorgabe `ipwho.is`); das Dashboard zeigt es an.
- Anzeige der öffentlichen Server-IP: `api.ipify.org`, `ifconfig.me` bzw. `icanhazip.com`
  (entfällt, wenn `SERVER_PUBLIC_IP` gesetzt ist).
- `npm audit` im Patch-Stand: Liste der Servnix-Abhängigkeiten an die npm-Registry.
- `trivy` (falls installiert): lädt seine Schwachstellen-Datenbank.

## Backup-Anleitung

```bash
cd /pfad/zu/Servnix
./scripts/backup.sh                       # backups/servnix-backup-<zeit>.tar.gz (0600), sofort geprüft
sudo ./scripts/backup.sh --with-secrets   # zusätzlich KI-Keys – wie ein Passwort schützen
```

Enthalten: Datenordner mit konsistenter Datenbank-Kopie (auch im laufenden Betrieb), `.env`,
Manifest mit SHA-256-Prüfsummen, Commit und Migrationsstand. Archiv auf einen anderen Rechner
kopieren. Vor jedem Update ein Backup anlegen – Migrationen gehen nur vorwärts.

## Restore-Anleitung

```bash
sudo ./scripts/restore.sh backups/servnix-backup-<zeit>.tar.gz
```

`restore.sh` prüft alle Prüfsummen, stoppt die Dienste, sichert vorher den aktuellen Stand unter
`backups/before-restore/`, behält die bisherige `.env` als `.env.before-restore-<zeit>` (0600),
setzt die richtigen Rechte, startet die Dienste und ruft `doctor` auf. Notfälle:
[RECOVERY.md](RECOVERY.md).

## Rollback-Anleitung

**Software-Version zurück** (`update.sh` gibt die konkreten Werte aus, siehe [UPGRADES.md](UPGRADES.md)):

```bash
sudo systemctl stop servnix-dashboard servnix-agent
git checkout <commit-vor-dem-update> && npm ci --omit=dev
sudo ./scripts/restore.sh backups/<backup-vor-dem-update>.tar.gz   # wenn das Update migriert hat
```

**Einzelne Maßnahme zurück:** Dashboard → „Entscheidungen“ → „Zurücknehmen“ (Passwort + MFA)
oder Ablauf der TTL (300 s – 24 h, aufgehoben vom Agenten). Schlägt nach einer Freigabe ein Healthcheck oder die
Erreichbarkeitsprüfung fehl, rollt Servnix selbst zurück.

**Servnix-Firewall-Tabelle deaktivieren:** `sudo ./scripts/servnix-firewall.sh disable`
(andere nftables-Tabellen bleiben unberührt).

## Agent-Deaktivierung

```bash
sudo systemctl stop servnix-agent                     # nur den Agenten anhalten
sudo ./scripts/servnix-services.sh disable            # beide Dienste stoppen, nicht mehr beim Boot
sudo ./scripts/servnix-services.sh uninstall          # Dienste entfernen, Daten bleiben
sudo ./scripts/servnix-services.sh uninstall --purge  # zusätzlich Datenordner und KI-Keys löschen
```

Ohne Agent zeigt das Dashboard „Agent ausgefallen“; Freigaben werden dann nicht ausgeführt
(die nftables-Bestätigung bleibt „ausstehend“). Abgelaufene Sperren hebt der Agent auf –
ist er gestoppt, bleiben gesetzte Sperren im nftables-Set, bis er wieder läuft. Alle
Servnix-Sperren sofort entfernen: `sudo ./scripts/servnix-firewall.sh disable`. Automatische Sperren der alten Schutz-Engine abschalten, ohne
den Agenten zu stoppen: `PROTECTION_MODE=recommend`.

## Dashboard-interner Zugriff

Standard: nur `127.0.0.1:3000` (Zugriff per SSH-Tunnel). Für Heimnetz/VPN in `.env`:

```bash
DASHBOARD_BIND_ADDRESS=192.168.1.20        # eigene LAN-IP (nicht 0.0.0.0, wenn vermeidbar)
DASHBOARD_PORT=3000
DASHBOARD_ALLOWED_NETWORKS=192.168.1.0/24,10.8.0.0/24
DASHBOARD_PUBLIC_ACCESS=false              # Standard: öffentliche IPs werden abgewiesen (403)
```

Ohne Anmeldung startet das Dashboard auf keinem Netzwerk-Interface. Bei `0.0.0.0` warnt es:
„Listening on all interfaces can expose the dashboard to the internet.“ Details:
[DASHBOARD-ACCESS.md](DASHBOARD-ACCESS.md).

## Sicherheitsgrenzen

- Copilot und Sentinel führen **nie** eine Aktion aus; jede Sperre braucht eine Freigabe mit
  Passwort und MFA; automatische Einzel-IP-Sperren nur nach Opt-in (`PROTECTION_MODE=safe_auto`).
- Kein automatischer Emergency-Lockdown, keine automatische Firewall-Grundänderung.
- KI nur nach ausdrücklichem Opt-in, nur über HTTPS (Cloud) bzw. `127.0.0.1` (Ollama), TLS-Prüfung
  immer an, keine Ziele in LAN, Loopback, Metadaten-Diensten oder Proxmox.
- Secrets werden vor KI-Anfragen, in Logs und im Audit geschwärzt – nach bekannten Mustern.
- Das Dashboard läuft ohne root und ruft keine Shell- oder sudo-Befehle für Änderungen auf.
- Servnix prüft seine eigene Konfiguration, nicht die Sicherheit anderer Anwendungen auf dem Server.

## Bekannte Einschränkungen

- **Automatische Sperren (nur Opt-in):** Standard ist `recommend`. Mit `PROTECTION_MODE=safe_auto`
  sperren Guard-Regeln, Rate-Limiter, Honeypot und Dashboard-Bruteforce einzelne IPs automatisch
  (Schutzziele ausgenommen); das Dashboard warnt dann deutlich. Wer einen Honeypot nutzt, braucht
  dafür einen Auto-Modus – im Standard protokolliert er nur. Wer vorher (bis PR #39) ohne
  Eintrag lief, hatte `safe_auto`; nach dem Update gilt `recommend`.
- **Proxy-IP:** Bruteforce-Sperre und Rate-Limit nutzen die Socket-Adresse. Hinter einem
  Reverse-Proxy sehen sie die Proxy-Adresse; das Login-Protokoll zeigt die echte Client-IP.
  Bewusst unverändert; harte Voraussetzung für jede spätere automatische Login-Sperre.
- **Erreichbarkeitsprüfung bei Freigaben** läuft lokal; sie beweist nicht, dass entfernte
  Clients die Dienste erreichen. Freigaben gibt es nur im Session-Modus.
- **Sitzungen:** Inaktivitäts-Timeout (Standard 30 min, `SESSION_IDLE_TIMEOUT_MINUTES`) und absolute
  Höchstdauer 12 h; `sessions.json` (0600)
  speichert Session-IDs ungehasht.
- **Geo-Anzeige** (nur mit `GEO_LOOKUP=true`): der Drittanbieter sieht die angefragten IPs.
- **Redaction** erkennt bekannte Muster; unbekannte Secret-Formate können durchrutschen.
- **Ohne root** sind Kernel- und Auth-Logs oft nicht lesbar; der Sentinel zeigt sie dann als
  „nicht verfügbar“.
- **Installationstests:** `scripts/test/fresh-install-test.sh` (33/33, ohne systemd) und
  `scripts/test/systemd-container-test.sh` (19/19, echtes systemd als PID 1 in einem
  nspawn-Container, inklusive Neustart, `--with-deps` und `--purge`). Nicht geprüft: der
  NodeSource-Schritt von `--with-deps` (in der Testumgebung blockiert), ein Boot auf eigener
  Hardware oder VM mit eigenem Kernel und andere Distributionen als Ubuntu 24.04.
- **Ubuntu 26.04 LTS: nicht vollständig getestet.** Der systemd-Boot war in der Testumgebung nicht
  möglich (systemd 259 braucht cgroup v2, die Umgebung hat nur cgroup v1). Teilweise geprüft in einer
  chroot ohne systemd: Installation mit `--with-deps --no-services`, Rechte, Standardwerte, doctor,
  `systemd-analyze verify` der Units, `npm test` (0 Fehler) und `verify:readonly`. Nicht geprüft:
  Dienste, Neustart, Backup/Restore, Update/Rollback und Deinstallation unter systemd sowie
  NodeSource. Ubuntu 22.04 und Debian 12 sind gar nicht getestet.
- **Servnix-Firewall** (nur auf ausdrücklichen Aufruf aktiv, nicht durch `install.sh`, siehe
  [FIREWALL.md](FIREWALL.md)):
  - Vor jeder Aktivierung werden alle lauschenden TCP-/UDP-Dienste, Docker/Mailcow, WireGuard, DNS,
    Website, SSH und Dashboard geprüft. Würde ein aktiver Dienst unerreichbar, wird nichts angewendet.
  - Geschützt sind SSH, 80/443 (auch UDP 443), Mailports, LAN, Loopback und die Allowlist. Lokaler
    DNS bleibt über Loopback erreichbar; DNS 53 TCP/UDP und 853 werden öffentlich nur bei
    ausdrücklich konfiguriertem DNS-Dienst freigegeben. UDP- und interne Freigaben sind konfigurierbar.
  - Geprüft mit echtem nftables in einem eigenen Netzwerk-Namespace (`test/fw-netns.test.js`), aber
    **nicht** auf einem echten Server mit Mailcow, WireGuard oder Docker. Die Erkennung dieser
    Dienste ist mit festen Beispieldaten getestet (`test/fw-preflight-scenarios.test.js`).
  - Vor dem ersten Einschalten auf dem Produktionsserver zuerst `preflight` und `dry-run`
    ausführen, dann mit `--confirm-within 120` aktivieren.
  - Erkannt wird nur, was gerade lauscht; ein gestoppter Dienst fehlt in der Prüfung.
  - Die Rate-Limits für SSH (10/min) und TCP (200/s) gelten global, nicht je Quelle (Allowlist und LAN
    ausgenommen).
- **Behobene Firewall-Fehler** (bis PR #40 vorhanden):
  - Neu-Laden hängte das Regelwerk an, statt es zu ersetzen. Dadurch schloss `block-port` einen Port
    erst nach einem Neustart.
  - `allow-port` ohne vorhandene Portliste verlor 80/443.
  - ICMPv6-Nachbarerkennung fehlte; mit `policy drop` konnte IPv6 ausfallen.
- **Schutz von 80/443, DNS, Mail, SSH und Dashboard:** Keine automatische Aktion und keine Freigabe
  schließt diese Ports oder sperrt eigene, Admin-, Allowlist- oder LAN-IPs. Der **pauschale
  Lockdown** lässt außer der Allowlist nichts Neues herein, also auch nicht 80/443/DNS/Mail. Das
  Dashboard warnt davor und verlangt eine ausdrückliche Bestätigung. Automatisch nur bei
  `SHIELD_AUTO=true` **und** `full_auto`/`emergency`.
- **IPv6-Login-Test** wird übersprungen, wenn die Umgebung kein `::1` hat (siehe unten).

## DDoS-Einschränkung

Servnix ist **kein DDoS-Schutz** und kein Ersatz für Cloudflare, einen anderen CDN- oder einen
Scrubbing-Dienst. Volumetrische Angriffe, die den Internetanschluss oder die Leitung des
Providers füllen, kann kein einzelner Server abfangen. Servnix zeigt lokal messbare Signale,
erkennt einen vorgelagerten Anbieter an Antwort-Headern (ohne prüfen zu können, ob dessen
Schutz greift) und schlägt Härtungen vor. Es führt keine davon automatisch aus, und keine
automatische Maßnahme kann die Webseite offline nehmen. Einzelne IPs lassen sich über
Entscheidungen sperren – gegen verteilte Angriffe hilft das kaum.

## Patch-Management-Einschränkung

Servnix **zeigt** den Patch-Stand, installiert aber **nichts**: kein `apt update`, kein
Upgrade, kein Neustart von Diensten, kein Reboot, keine Änderung an Paketquellen oder
Signaturprüfung. Weil kein `apt update` läuft, sind die Ergebnisse nur so aktuell wie die
Paketlisten (deren Alter wird angezeigt). Docker-Images in Mailcow werden nicht einzeln
geprüft, nur das Alter des letzten Mailcow-Updates. Automatische Updates kämen – wenn
überhaupt – nur optional und erst mit Backup, Snapshot, Testumgebung,
Paketintegritätsprüfung, Healthcheck, Erreichbarkeitsprüfung, Rollback oder dokumentiertem
Rückfallweg, Wartungsfenster, manueller Freigabe und Reboot-Schutz; nie ein ungefragter
Kernel-Reboot. Ubuntus eigenes `unattended-upgrades` steuert Servnix nicht, es zeigt nur an,
ob es aktiv ist.

## Testnachweis (Etappe 12)

Letzter Lauf: `npm test` 699 Tests, 698 bestanden, 0 fehlgeschlagen, 1 übersprungen;
`npm run verify:readonly` 41/41. `npm run lint` und `npm run build` gibt es nicht.

| Prüfpunkt | Nachweis |
|---|---|
| Migrationstest alter Datenbanken | `migrations-upgrade` (Stand 1 … 8 → 9), `sentinel-persistence` |
| CI (GitHub Actions) | `.github/workflows/ci.yml` ohne root: `git diff --check` (ganzer Baum und PR), Secret-Scan Arbeitsbaum und Historie, Shellcheck (`-S warning`), `npm test`, `verify:readonly`. Root-Tests (echter Agent, Mehrbenutzer) werden dort übersprungen |
| frische Installation | `scripts/test/fresh-install-test.sh` (33/33): Ubuntu 24.04, neuer Benutzer, Install, Login, doctor, Backup/Restore, Neustart, Update, Proxy, LAN |
| Installation unter echtem systemd | `scripts/test/systemd-container-test.sh` (19/19): `--with-deps` (apt-Teil), Units, Benutzer/Capabilities, Absturz-Neustart, Backup/Restore, Update/Rollback, System-Neustart mit Autostart, Deinstallation, `--purge` |
| Dashboard-Login, MFA, Recovery-Codes | `identity`, `mfa-replay`, `auth-failures`; Browser: TOTP, falscher Code, Replay, Recovery einmalig |
| RBAC, Readonly-Zugriff | `decisions`, `ai-dashboard-api`, `intelligence-api`, `sentinel-readonly`, `verify:readonly` |
| Provider-Konfiguration, -Ausfall, -Timeout | `ai-dashboard-api`, `ai-cli`, `ai-gateway`, `ai-http-client`, `ai-copilot` |
| Secret-Redaction | `ai-privacy`, `sentinel-redact`, `ai-permissions` |
| SSRF-Schutz | `ai-url-guard`, `ai-http-client`, `ai-gateway` |
| Prompt-Injection-Schutz | `ai-copilot`, `ai-privacy`, `sentinel-redact`, `sentinel-parsers` |
| Rate-, Token-, Kostenlimits | `ai-gateway`, `ai-copilot-schedule`, `auth-failures` |
| Copilot ohne API-Key | `ai-copilot`, `ai-copilot-schedule` (rules-only, keine Anfrage) |
| Dry-Run, Freigabe, Backup, Healthcheck, Rollback, TTL | `decisions`, `decisions-core`, `actions`, `availability-actions` |
| Website-Erreichbarkeit | `decisions-core` (reachability), `availability-checks` |
| interne Dashboard-IP | `dashboard-access`; Frische-Installation (403/200) |
| Desktop-/Tablet-/Mobile-Browser | 1440/1024/768/390 px, DE/EN, leer/mit Daten, langsame API, KI-Ausfall |
| keine Console-Errors, keine Überbreite, keine doppelten IDs | Browser-Audit aller Bereiche, Website, Installationsseite |
| keine Secrets im Git-Diff | `secret-scan` + Scan der Branch-Historie seit `main` |
| keine Fake-Daten | `frontend-integrity`, `sentinel-parsers`, `sentinel-sources`, `website` |

**Übersprungen:** `auth-failures` – „IPv6: Login-Fehlversuch über ::1 wird als kanonische
IPv6 gespeichert“. Grund: Die Testumgebung hat keine IPv6-Loopback-Adresse (`::1` nicht
konfiguriert). Der Test läuft automatisch auf Systemen mit `::1`; die IPv6-Normalisierung
selbst prüfen `client-ip` und `blocklist-ip` ohne Netzwerk.
