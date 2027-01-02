# Changelog

Alle wesentlichen Änderungen an Servnix. Format orientiert an
[Keep a Changelog](https://keepachangelog.com/). Dokumentiert werden nur
Funktionen, die im `main`-Branch vorhanden und getestet sind.

Grundprinzipien: keine Demo-Daten, keine simulierten grünen Zustände, keine
Behauptung von 100-Prozent-Sicherheit. Reihenfolge jeder Schutzfunktion:
Monitor-only → Dry-Run → manuelle Freigabe → (später) begrenzte Automatik mit
Backup, Healthcheck, Ablaufzeit und Rollback. Emergency-Lockdown nie automatisch.

## [Unreleased]

### ChatGPT-OAuth-Rückweg repariert
- Das Session-Cookie wird beim Login mit `SameSite=Lax` gesetzt, damit OpenAIs geschützter
  Top-Level-GET-Rückweg auf `/auth/callback` die bestehende Dashboard-Sitzung mitnimmt.
  Das separate CSRF-Cookie bleibt `SameSite=Strict`.
- Der ChatGPT-Button startet den OAuth-Flow nur noch auf dem exakt registrierten Host
  `127.0.0.1`; `localhost`, `::1` und eine Server-IP werden vorher verständlich abgewiesen,
  statt später scheinbar auszuloggen.
- Regressionstests prüfen Cookie-Attribute und Hostbindung.

### KI-Provider: Key-Uebergabe nach Services-Installation repariert
- `servnix-services.sh prepare/install` haengt den Root-eigenen Ordner
  `server/data/ai-handoff` nicht mehr rekursiv an den Dashboard-Benutzer um.
- Der Agent uebernimmt einen bestehenden, vom Datenordner-Eigentuemer angelegten
  Uebergabeordner einmalig und sicher; fremde Eigentuemer bleiben fail-closed.
  Dadurch werden Keys, Modelltests und Modelllisten wieder vom Agenten verarbeitet.

### Firewall: DNS und öffentlich gebundene Dienste
- **DNS ist nicht mehr standardmäßig öffentlich:** TCP/UDP 53 und TCP 853 werden nur mit
  `services: ["dns"]` oder einer ausdrücklichen Portkonfiguration freigegeben. Loopback-DNS
  bleibt durch die Loopback-Regel funktionsfähig.
- **Legacy-Portliste gehärtet:** `allowed-tcp-ports` öffnet keine ungenutzten alten Ports mehr;
  DNS-Ports und TCP 8443 werden aus der alten Liste nicht automatisch übernommen. Laufende,
  nicht ausdrücklich konfigurierte öffentliche Dienste erscheinen als Blocker und Warnung.
- **WireGuard und Node64:** aktive UDP-Sockets werden weiter erkannt und nur für tatsächlich
  lauschende Ports vorgeschlagen. Mailcow TCP 8443 bleibt geschlossen, bis es ausdrücklich
  freigegeben wird.

### Firewall: sichere Befehlsleiste und interne Netze
- Das Dashboard besitzt jetzt eine Befehlsleiste (`Ctrl/Cmd+K`) mit einem festen Servnix-Katalog:
  Status/Vorprüfung, öffentliche TCP-/UDP-Ports, interne Netzfreigaben sowie Installieren,
  Aktivieren und Deaktivieren.
- Es gibt keine freie Shell-Eingabe. Mutierende Befehle verlangen Admin-Rechte, ausdrückliche
  Zustimmung, Passwort und MFA (falls aktiviert) und laufen weiterhin über die Root-Agent-Queue.
- Interne Regeln (`tcp|udp`, Port, CIDR-Netz) werden streng validiert und nie öffentlich gerendert.
  Die alte Firewall-API ist für Schreibzugriffe ebenfalls an denselben Re-Auth-Gate gebunden.
- Tests decken Katalog, Re-Auth, Queue-Revalidierung, Agent-Delegation, interne Regeln und die
  Browser-Verkabelung ab.

### Firewall: Port-Control-Panel und Honeypot-Anbindung
- Im Dashboard gibt es sichtbare Schnellaktionen für öffentliche TCP-/UDP-Ports und interne
  Freigaben; das manuelle Portfeld kann TCP oder UDP auswählen.
- Der Honeypot wird beim Einschalten über die sichere Befehlsleiste im Root-Agenten gestartet und
  gibt seinen TCP-Port nach der Vorprüfung automatisch öffentlich frei. Beim Ausschalten werden
  Prozess und eigene Firewall-Regel wieder entfernt; `.env`-/systemd-Sperren werden respektiert.
- Download und Upload sind in der Netzwerk-Karte als aktueller Server-Durchsatz klar beschriftet;
  die Oberfläche behauptet keinen externen Leitungstest.
- Tests decken die Honeypot-Queue, strikte Portvalidierung, Schnellaktionen und die UI-Integrität ab.


### Release-Blocker nach PR #39
- **Geo-IP standardmäßig aus:** ohne `GEO_LOOKUP=true` keine Anfrage nach außen. Eingeschaltet nur
  HTTPS an `GEO_LOOKUP_URL` (Vorgabe `https://ipwho.is/{ip}`) über den gehärteten Client; strenge
  URL-Prüfung (https, Port 443, keine Zugangsdaten, keine IP-Literale, genau ein `{ip}`);
  `GET /api/v1/geo/status`; Hinweis an der Angriffskarte, ob und an wen IPs übertragen werden.
  Der alte unverschlüsselte Abruf bei ip-api.com ist entfernt. Tests: `test/geo-lookup.test.js`.
- **Schutzmodus-Standard `recommend`:** ohne Eintrag oder bei ungültigem Wert sperrt Servnix nichts
  automatisch (bisher `safe_auto`). Automatische Einzel-IP-Sperren (Guard, Rate-Limiter, Honeypot,
  Dashboard-Bruteforce) nur nach Opt-in `PROTECTION_MODE=safe_auto` oder höher; manuelle Sperren und
  Freigaben in jedem Modus. Deutliche Warnung in der Übersicht bei Auto-Modi; Tabelle
  Modus → Aktionen in README/SECURITY. **Bestehende Installationen ohne Eintrag wechseln von
  `safe_auto` auf `recommend`.** Tests: `test/protection-mode.test.js`.
- **Shield-Lockdown an den Schutzmodus gekoppelt:** automatisch nur noch mit `SHIELD_AUTO=true`
  **und** `PROTECTION_MODE=full_auto` oder `emergency`. Bisher reichte `SHIELD_AUTO=true` allein, auch
  im Modus `recommend`. Sonst wird Überlast nur gemeldet (`shield-suppressed`).
  Tests: `test/shield-auto-mode.test.js`.
- **Inaktivitäts-Timeout:** `SESSION_IDLE_TIMEOUT_MINUTES` (Standard 30, 5–720) beendet Sitzungen vor
  der absoluten Höchstdauer (12 h). Nur echte Aktivität verlängert (schreibende Anfragen,
  `X-Servnix-Activity` nach Eingaben); Hintergrund-Abfragen nicht. Re-Auth/MFA für kritische Aktionen
  unverändert. `GET /api/auth/me` nennt `expiresAt`, `idleExpiresAt`, `idleTimeoutMinutes`.
  Tests: `test/session-idle.test.js`.
- **Behoben:** `install.sh --with-deps` brach als root ab (`-E: command not found`), weil
  `install-dependencies.sh` ohne `sudo` den Befehl `-E bash -` ausführte. Jetzt wird das
  NodeSource-Setup als Datei geladen und mit oder ohne `sudo` korrekt gestartet.
- **Installationstest unter echtem systemd:** `scripts/test/systemd-container-test.sh`
  (debootstrap + systemd-nspawn, systemd als PID 1), 19 von 19 Prüfungen, darunter
  `--with-deps`, System-Neustart mit Autostart der Dienste und `uninstall.sh --purge`. Nicht
  geprüft: der NodeSource-Schritt (in der Testumgebung blockiert) und ein Boot auf eigener
  Hardware oder VM.
- **Secret-Historie dokumentiert** (`docs/SECURITY.md`, „Bereinigte Test-Attrappen“): veröffentlichte
  Historie ohne tokenähnliche Werte; der lokale Sicherungs-Branch enthält die alten Attrappen
  noch und wurde nie gepusht.

- **CI:** `.github/workflows/ci.yml` (GitHub Actions, ohne root, ohne Secrets, Actions auf
  Commit-SHA gepinnt): `git diff --check` für den ganzen Baum und den PR, Secret-Scan des
  Arbeitsbaums und der ganzen Historie (`scripts/ci/secret-scan-history.cjs`), Shellcheck,
  `npm test`, `npm run verify:readonly`. `test/decisions.test.js` läuft jetzt auch ohne root.
  Drei alte Leerzeichenfehler wurden bereinigt.
- **Ubuntu 26.04 ehrlich eingestuft:** nicht vollständig getestet. Der systemd-Boot scheitert in der
  Testumgebung an cgroup v1; geprüft sind nur Installation ohne Dienste, doctor, Unit-Prüfung,
  `npm test` und `verify:readonly` in einer chroot. `systemd-container-test.sh` kann jetzt
  `SUITE=resolute` und meldet einen Container, der nicht bootet, als Fehler. Vorher zählte das still
  als bestanden.
- **Firewall-Garantie als Test:** `test/firewall-ssh-always.test.js` (SSH-Regel unabhängig von der
  Portliste, Lockdown-Drop nur in der Lockdown-Tabelle).

- **Firewall-Vorprüfung** ([docs/FIREWALL.md](docs/FIREWALL.md)):
  - Vor jeder Aktivierung und jedem Entfernen einer Freigabe werden erkannt: lauschende
    TCP-/UDP-Dienste, Docker-Veröffentlichungen (`docker ps`, `docker-proxy`), Mailcow, WireGuard,
    DNS, Website, SSH, Dashboard und systemd-Dienste.
  - Würde ein aktiver Dienst unerreichbar, wird nichts angewendet und kein Port geschlossen
    (Exit-Code 3). Die Meldung nennt Dienst, Port, fehlende Regel und Befehl.
  - Ein Vorschlag wird nur per Hash (CLI) bzw. mit Passwort/MFA (Dashboard) übernommen.
  - Neu: `config.json` mit TCP-/UDP-Ports, Diensten, vertrauenswürdigen Netzen, internen Diensten und
    „bewusst gesperrt“.
  - Immer erlaubt: SSH, Dashboard (falls nicht lokal), 80/443, UDP 443, DNS 53 TCP/UDP, Mailports,
    LAN, Loopback, Allowlist.
  - Neue Befehle: `preflight`, `dry-run`, `confirm`, `rollback`, `apply-proposal`,
    `allow-udp-port`/`block-udp-port`, `acknowledge`.
  - Dashboard-Karte „Firewall-Vorprüfung“, Agent-Snapshot alle 5 Minuten (nur lesend).
  - Tests: `fw-preflight-scenarios`, `fw-apply`, `fw-netns` (echtes nftables im Netzwerk-Namespace),
    `fw-agent-api`.
- **Behoben:** Neu-Laden der Firewall hängte das komplette Regelwerk an, statt es zu ersetzen.
  `block-port` meldete „geschlossen“, die alte Accept-Regel blieb aber bis zum Neustart aktiv. Jetzt
  ersetzt eine nft-Transaktion die Tabelle und übernimmt die Blockliste.
- **Behoben:** `allow-port` ohne vorhandene Portliste verlor 80/443.
- **Behoben:** ICMPv6-Nachbarerkennung fehlte im Regelwerk (IPv6 konnte mit `policy drop` ausfallen).
- **Lockdown:** Das Dashboard zeigt dauerhaft an, dass nur die Allowlist Zugriff erhält und
  öffentliche Dienste ausfallen können. Vor dem Lockdown erscheint ein Dialog mit den betroffenen
  Diensten und einer Pflichtbestätigung; die API verlangt sie ebenfalls (sonst 428).
- **Alter Branch `implementation/core-setup`:** Der tokenähnliche `x`-Platzhalter wurde aus seiner
  Historie entfernt (4 Commits umgeschrieben, kein PR betroffen).

### Release-Vorbereitung: Installation für andere Nutzer, Doku-Satz
- **Neu:** `scripts/install.sh`, `update.sh`, `uninstall.sh`, `backup.sh`, `restore.sh`, `doctor.sh`
  und `server/cli-doctor.js`; `servnix-services.sh prepare`; gehärtete Dashboard-Unit.
- **Getestet:** `scripts/test/fresh-install-test.sh` in einer Wegwerf-Umgebung (Ubuntu 24.04):
  33 von 33 Prüfungen – frisch und über bestehende Installation, Rechte, Login, doctor,
  Backup/Restore, Neustart, Update A→B, Reverse-Proxy, reiner LAN-Betrieb, Deinstallation.
- **Behoben (gefunden durch den Test):** `.env` wurde relativ zum Arbeitsverzeichnis gelesen;
  Restore setzte `identity.json`/`sessions.json` auf 0640; zwei Backups in derselben Sekunde
  überschrieben sich; die Startwarnung „ungeschützt“ erschien auch im Session-Modus;
  `echo | grep -q` unter `pipefail` in zwei Skripten.
- **Neue Doku:** `CONFIGURATION.md`, `OPERATIONS.md`, `UPGRADES.md`, `RECOVERY.md`,
  `ARCHITECTURE.md`, `THREAT-MODEL.md`; INSTALLATION, Website-Installationsseite, Quickstart DE/EN,
  SECURITY und PRODUCTION-READINESS auf die Skripte umgestellt; `.env.example` ergänzt
  (`PROTECTION_MODE` als Kommentar, `DASHBOARD_ALLOWED_HOSTS`, `SERVNIX_DATA_DIR`,
  `SERVNIX_QUARANTINE_DIR`).

### Release-Vorbereitung: Dashboard, Agent-Zustand, Schutzziele
- **Agent-Zustand:** `aktiv`, `ausgefallen` (sauber gestoppt oder lange still), `Heartbeat veraltet`,
  `nicht installiert`, `nicht erreichbar`, `unbekannt` – nur „aktiv“ kann grün werden. Der Agent
  markiert seinen Heartbeat beim Beenden als gestoppt. Neue Felder `agentState`/`heartbeatReason`
  in `/api/v1/agent/status`; Test mit dem echten Agentenprozess (abgeschottet per `unshare --net`).
- **Übersicht:** zusätzlich kritische Incidents, Prüfabdeckung, offene/unerwartete Ports, Firewall,
  TLS, Systemlast, Speicherplatz, Netzwerk, KI-Status, nächster Sentinel-Lauf – jeweils mit
  ehrlichem Zustand, wenn eine Quelle fehlt; Leerzustand „Noch keine Daten vorhanden …“.
- **Score:** Zeile „Geprüft x von y Bereichen · offen · nicht auswertbar · Scan-Zeitpunkt“.
- **Backups** im Dashboard (nur Metadaten, `GET /api/v1/backups`, `SERVNIX_BACKUP_DIR`) und
  **Dokumentation** als eigener Bereich; Navigation um Updates, Backups und Doku ergänzt.
- **Schutzziele:** DNS (53/853) ist jetzt geschützt – im Guard und in der Port-Schließen-Vorschau,
  die zusätzlich 80/443 und Mail-Ports schützt.
- **Freigaben:** Bezeichnungen „Dry-Run – wartet auf Freigabe“, „Freigegeben – wird ausgeführt“,
  „Angewendet (aktiv)“.
- `SERVNIX_UPDATE_CHECK=false` schaltet die Update-Prüfung (`git fetch`) des Agenten ab;
  `.env.example` dokumentiert `SESSION_COOKIE_SECURE` und `SERVNIX_BACKUP_DIR`.

### Release-Vorbereitung: Vorschauen und Test-Attrappen
- **Test-Attrappen:** alle tokenähnlichen Testwerte (Slack, GitHub, AWS, Google, OpenAI,
  Anthropic, JWT, PEM) werden zur Laufzeit aus eindeutig unechten Teilen („TEST“, „NOT“, „A“,
  „REAL“) zusammengesetzt; sie lösen dieselben Redaction-Regeln aus, stehen aber nicht mehr als
  Token im Quelltext. Die noch unveröffentlichte Branch-Historie wurde entsprechend bereinigt
  (Sicherungs-Branch lokal, `main` unverändert).
- **Alte Vorschau entfernt:** `assets/dashboard-preview.svg` (alte Neon-Grafik mit Beispielwerten),
  `assets/how-it-works.svg` und das Entwurfsverzeichnis `review/`.
- **Neue Screenshots** aller Bereiche in 1440 × 900, 768 × 1024 und 390 × 844 (EN, Übersicht und
  Entscheidungen auch DE) unter `docs/screenshots/`, Galerie `docs/SCREENSHOTS.md`, erzeugt mit
  `scripts/screenshots/preview-shots.cjs`: echte Testinstanz mit echtem, abgeschottetem Agenten,
  sichtbares Etikett „Preview data“/„Beispieldaten“, fremde IPs geschwärzt. README DE/EN und
  Website nutzen die neuen Bilder.

### Etappe 13: Dokumentation
- **Neu:** `docs/PRODUCTION-READINESS.md` – produktionsbereite, optionale, Monitor-only-,
  experimentelle und geplante Funktionen, benötigte API-Keys (keine; nur optional), Funktionen
  ohne Key, Backup/Restore/Rollback, Agent-Deaktivierung, interner Dashboard-Zugriff,
  Sicherheitsgrenzen, bekannte Einschränkungen, DDoS- und Patch-Management-Grenzen,
  Testnachweis mit Begründung für den übersprungenen IPv6-Test.
- **Korrigiert (SECURITY.md):** Externe Dienste, die ohne Konfiguration angefragt werden, sind
  jetzt benannt – Geo-Anzeige (`ip-api.com`, unverschlüsseltes HTTP, `GEO_LOOKUP=false`),
  öffentliche IP (`api.ipify.org`, `ifconfig.me`, `icanhazip.com`), `npm audit`. Rechte der
  Datenbank im Diagramm (0660 im gemeinsamen Ordner, sonst 0600).
- `.env.example`: `GEO_LOOKUP` dokumentiert. READMEs: Links auf Produktionsreife,
  Dashboard-Zugriff und Branding. Einstufung OPNsense-/Sophos-Adapter und USB-Deautorisierung:
  experimentell (kein automatisierter Test gegen echte Geräte).

### Etappe 12: Abschlusstests
- **Neu:** `test/migrations-upgrade.test.js` – für jeden früheren Datenbankstand (nach 1 … 8
  Migrationen) wird eine DB exakt mit den damaligen Migrationen gebaut und befüllt; der
  aktuelle Code zieht alle Migrationen nach, alte Zeilen bleiben unverändert, erneutes Öffnen
  ist idempotent, die Datei ist nicht weltlesbar. (`db._migrations` nur für Tests.)
- **Neu:** `test/secret-scan.test.js` – keine echten Keys/Tokens/privaten Schlüssel im
  Repository (Attrappen nur unter `test/`), keine `.env`-/Schlüssel-/Sitzungs-/DB-Dateien
  versioniert, `.env.example` ohne Werte für Schlüssel. Zusätzlich einmalig geprüft: die
  gesamte Branch-Historie seit `main` – keine Treffer.
- Ergebnis: `npm test` 611 Tests, 610 bestanden, 0 fehlgeschlagen, 1 übersprungen
  (IPv6-Loopback `::1` ist in der Testumgebung nicht konfiguriert; der Test prüft die
  Speicherung von IPv6-Login-Fehlversuchen und läuft auf Systemen mit `::1`).
  `verify:readonly` 41/41. Browser: Dashboard leer/mit Daten (1440/1024/768/390, DE/EN,
  langsame API, KI-Ausfall), Entscheidungen inkl. Viewer, DDoS-/Patch-Panels mit echten Werten,
  Login mit MFA (TOTP, falscher Code, Replay, Recovery-Code einmalig), Website und
  Installationsseite – kein Überlauf, keine Konsolenfehler, keine deutschen Texte in EN.

### Etappe 11: Patch-Stand (nur beobachten)
- **Neu:** `server/lib/patchStatus.js` im Agenten (erster Lauf nach 60 s, dann alle 6 h),
  `GET /api/v1/patches`, Dashboard-Panel „Updates & Patches“ (DE/EN): Ubuntu-/Sicherheitsupdates
  (Simulation), Kernel/Neustartbedarf, nginx, OpenSSH, Docker, Mailcow, npm audit, Trivy
  (optional), Zertifikatsablauf, fehlgeschlagene/veraltete Dienste, unattended-upgrades (Anzeige).
- Installiert nichts, startet nichts neu; fehlende Werkzeuge ehrlich „nicht eingerichtet“,
  nicht lesbares `systemctl` ehrlich „unbekannt“ (nicht „0 fehlgeschlagen“).
- `server/lib/exec.js`: `run()` reicht `cwd` weiter.
- Tests: `test/patch-status.test.js`.

### Etappe 10: DDoS-Lage und Verfügbarkeit (nur beobachten)
- **Neu:** `GET /api/v1/availability/ddos` und Dashboard-Panel „DDoS-Lage“: SYN-Cookies,
  SYN_RECV, Connection-Tracking, Verbindungen je IP (`DDOS_CONN_PER_IP_WARN`), Reverse-Proxy
  mit nginx-`limit_req`/`limit_conn`, OPNsense-Status, externe Prüfung, vorgelagerter Schutz
  (Header-Erkennung). Ohne vorgelagerten Schutz ehrlich „nicht erkannt“.
- Empfehlungen nur als Vorschlag (`auto:false`); nichts kann die Webseite automatisch offline
  nehmen. Kein Cloudflare-Ersatz; volumetrische Angriffe bleiben eine Grenze.
- Tests: `test/ddos-posture.test.js`.

### Etappe 9: Installation für andere Nutzer
- **Frische-Installationstest** (Ubuntu 24.04, neues Benutzerkonto, frische Kopie, `npm ci`,
  Units per `systemd-analyze verify`, Agent + Dashboard mit ihren `ExecStart`-Befehlen,
  Login, Heartbeat, Scan, Audit, Backup, interne IP). Gefundene und behobene Fehler:
  - Node.js 18 wurde installiert, Servnix braucht ≥ 22.5 (`node:sqlite`) → `engines`,
    `validate-system.sh`, `install-dependencies.sh` (NodeSource 22).
  - `install-dependencies.sh` brach auf Ubuntu 24.04 ab (pip/PEP 668, `npm -g`) und
    installierte ungefragt Docker → neu, minimal, `--fail2ban` optional.
  - systemd: `StartLimitIntervalSec=0` stand in `[Service]` und wurde ignoriert.
  - `cli-user.js` legte bei umgeleiteter Eingabe still **keinen** Benutzer an (Exit 0).
  - SQLite-Dateien 0644: das Dashboard konnte nicht in eine vom Agenten angelegte DB
    schreiben, und die DB war weltlesbar → 0660 im gemeinsamen Ordner, sonst 0600.
  - `.env.example` ohne `AUTH_MODE` → `AUTH_MODE=session` als Standard für neue Installationen.
- **Neu:** `server/cli-backup.js` (create/list/verify/restore),
  `servnix-services.sh print-units` und `uninstall [--purge]`.
- **Doku:** `docs/INSTALLATION.md` neu (schützt/schützt nicht, Agent/Dashboard, Regeln ohne KI,
  Voraussetzungen, Installation, Datenordner/Rechte, systemd, Firewall, interne IP, MFA,
  KI-Provider inkl. Abschalten, Backup/Restore, Update, Rollback, Deinstallation,
  Fehlersuche); `website/install.html` (Englisch); README-Quickstart DE/EN aktualisiert.

### Etappe 7: öffentliche Landingpage
- Neu `website/` (Englisch, statisch): Hero, Product, Features (Sentinel, Incidents, Copilot,
  AI Providers, Decisions, Firewall, Availability, Audit, Honeypot, Upstream-Adapter), How it
  works, Decisions, Dashboard, Installation, Documentation, GitHub, FAQ, Security limitations,
  Footer; Status-Badges Available/Optional/Monitor-only/Experimental/Planned; Pflichtsatz
  „Servnix improves visibility, detection and controlled response. It is not a guarantee of
  complete security.“
- Nur echte Screenshots (Beispieldaten als „Example data“ markiert), keine Kundenlogos,
  Preise oder Zahlen, keine externen Skripte/Schriften/Tracker, keine Links auf private
  Dashboard-Adressen. Logo, Favicon und Open-Graph-Bild aus `public/brand/`.
- Test `test/website.test.js`.

### Etappe 8: Dashboard-Zugriff im Heimnetz
- Neu `server/lib/dashboardAccess.js` und die Variablen `DASHBOARD_BIND_ADDRESS`,
  `DASHBOARD_PORT`, `DASHBOARD_ALLOWED_NETWORKS`, `DASHBOARD_PUBLIC_ACCESS` (Standard `false`);
  `HOST`/`PORT` bleiben als ältere Namen gültig.
- Netzwerkprüfung vor allem anderen: Loopback immer, sonst erlaubte Netze (Standard: private
  Netze), öffentliche Adressen nur mit `DASHBOARD_PUBLIC_ACCESS=true` → sonst `403`.
- **Verhaltensänderung:** Hinter einem Reverse-Proxy mit `TRUSTED_PROXIES` werden Clients mit
  öffentlicher IP jetzt abgewiesen, bis `DASHBOARD_PUBLIC_ACCESS=true` gesetzt ist. SSH-Tunnel
  und Proxys ohne `TRUSTED_PROXIES` sind nicht betroffen (Client kommt über Loopback).
- Startverweigerung bei ungültigen Werten und bei Netzwerk-Bind ohne Anmeldung; Warnung
  „Listening on all interfaces can expose the dashboard to the internet.“ bei `0.0.0.0`/`::`.
- Anleitung `docs/DASHBOARD-ACCESS.md` (interne IP, VPN, Reverse-Proxy, ufw-Freigabe nur fürs
  Heimnetz); Test `test/dashboard-access.test.js`.

### Etappe 5: Dashboard auf Produktionsniveau
- **Navigation:** alle Bereiche in Seitenreihenfolge, einzeilig und auf kleinen Bildschirmen
  wischbar, `aria-label`, `aria-current` per Scrollspy, Skip-Link „Zum Inhalt springen“.
- **Neue Bereiche:** *Intelligence* (Sentinel-Modus, letzter Lauf, veraltet-Warnung,
  Datenquellen, Incidents mit Status-/Szenario-Filter und Detailansicht), *Erkennung*
  (alle Szenarien mit Status/Schwelle/Zeitfenster, letzte Läufe), *Audit-Log* (Quelle/Schwere
  filtern, Hash-Kette prüfen). Jeweils Lade-, Leer-, Fehler- und Berechtigungszustand.
- **Design:** Cyan (`#22D3EE`) als Akzent; Emerald nur für echte OK-Zustände (Aktions-Buttons
  und leere Listen nicht mehr grün); Neon-Glows und Deko-Emojis entfernt; Nebentext-Kontrast
  von 3,4:1 auf ≥ 5:1; reduzierte Bewegung schaltet auch weiches Scrollen ab.
- **Bedienung:** Checkboxen 18 px, Schalter 24 px; Sprachschalter mit `aria-label`;
  Schutzmodus in DE/EN statt fester deutscher Server-Bezeichnung.
- **Login:** DE/EN mit Sprachschalter; das MFA-Feld nimmt jetzt auch Wiederherstellungscodes
  an (bisher blockierte `pattern="[0-9]*" maxlength="6"` die Eingabe im Browser).
- **README DE/EN:** echte Screenshots einer Testinstanz statt Vorschau-Grafik mit Beispieldaten.
- Test `test/dashboard-ui.test.js` (Navigation, DE/EN-Vollständigkeit, Barrierefreiheit,
  Farben, Leerzustände, Login).

### Etappe 6: Servnix-Logo und Branding
- Eigene Bildmarke „Sentinel Trace“ (S als Leiterbahn mit zwei Anschlusspunkten) und
  Wortmarke „servnix“ (Inter Display SemiBold als Pfade, SIL OFL 1.1).
- `public/brand/`: Logo dunkel/hell/mono/mono-weiß, Bildmarke, Wortmarke, Favicon (SVG +
  32 px), App-Icon (SVG, 512, 192, Apple Touch), Open-Graph-Grafik 1200 × 630.
- Eingebunden in Dashboard-Kopfzeile, Login, neue Fehlerseiten 404/500 und README DE/EN
  (`<picture>` für helles/dunkles Theme); `assets/logo*.svg` zeigen jetzt das App-Icon.
- Markendateien sind ohne Anmeldung abrufbar – nur `GET`, nur `/brand/<name>.svg|png`.
- Unbekannte Pfade: API → `404 {"error":"not-found"}`, Seiten → Fehlerseite; unerwartete
  Fehler → `500` ohne Details; kaputtes JSON → `400 {"error":"invalid-json"}`.
- `scripts/brand/generate.py` erzeugt die SVGs reproduzierbar; `docs/BRANDING.md`.
- Test `test/branding.test.js`.

### Etappe 4: Entscheidungen mit manueller Freigabe
- **Neu `server/lib/decisions.js` + `decisionsApi.js`:** Vorschau (Dry-Run) → ausdrücklicher
  Admin-Klick mit Passwort/MFA (Re-Auth im selben Klick, Replay-Schutz, Sperre nach 5
  Fehlversuchen) → Backup **vor** der Änderung → Pre-Apply-Guard → Ausführung über
  `actions.apply` und die Firewall-Warteschlange des Agenten → Healthchecks → automatisches
  Rollback. Freigebbar nur `block_ip` mit Ablaufzeit (5 min–24 h), Freigabefenster 10 min,
  Bindung an den Hash genau der gezeigten Vorschau, keine Doppel-Ausführung.
- **Neu `server/lib/protectedTargets.js`:** eine Stelle für geschützte IPs (Allowlist,
  Admin-IP, Trusted Proxies, eigene Server-IPs, LAN/Loopback/Sonderadressen) und Ports
  (SSH, Dashboard, 80/443, Mail). Wird im `block_ip`-Guard genutzt; `close_port` weist
  geschützte Ports jetzt ab – auch als Helper-Vorschau.
- **Neu `server/lib/reachability.js`:** Website-/Dashboard-/SSH-/Mail-Erreichbarkeit vor und
  nach der Änderung; nur ein Dienst, der vorher lief und danach fehlt, löst ein Rollback aus.
- **`actions.js`:** optionale Backup-Pflicht (`requireBackup`, `snapshot`), zusätzliche
  Healthchecks, Guard vor Helper-Aktionen; Rollback einer `block_ip`-Aktion lässt eine schon
  vorher bestehende Sperre stehen; `sweepExpired` bricht bei einem fehlschlagenden Rollback
  nicht mehr ab.
- **Migration m009 `decisions`** (+ Datei-Fallback, Readonly-Guard).
- **Agent:** Firewall-Warteschlange in `server/lib/agentFwQueue.js` ausgelagert; ein
  fehlschlagender Auftrag stoppt den Agenten nicht.
- **Sicherheit:** `POST /api/v1/actions/apply` führt ausführbare Aktionen nicht mehr aus
  (409 `approval-required`); Readonly-Modus → 403 für alle Schreibrouten unter
  `/api/v1/actions` und `/api/v1/decisions`.
- **Dashboard:** neuer Bereich „Entscheidungen“ (DE/EN) mit Vorschau-Dialog, Bestätigung,
  Passwort/MFA, Ergebnis mit Healthchecks und Erreichbarkeit, Rollback; Copilot-Karten
  bieten „Freigabe-Vorschau erstellen“, wenn die Regel `block_ip` empfiehlt.
- **Tests:** `test/decisions.test.js` (16, echter Server als Nicht-root, Test-Agent über die
  echte Warteschlange, keine nftables-Änderung) und `test/decisions-core.test.js` (13).
- **Test-Stabilität:** `mfa-replay.test.js` nicht mehr von 30-s-Grenzen abhängig (siehe oben).

### Fix: ein Datenordner für alles (`SERVNIX_DATA_DIR`)
- **Ursache:** `server/index.js` (Scans), `blocklist.js` (Blockliste, Sicherheitsereignisse),
  `shield.js`, `honeypot.js` und `usbMonitor.js` schrieben fest nach `server/data` –
  unabhängig von `SERVNIX_DATA_DIR`. Andere Module lasen die Variable je selbst aus.
- Neu `server/lib/dataDir.js` als einzige Auflösung: `SERVNIX_DATA_DIR` (getrimmt,
  absolut aufgelöst), sonst wie bisher `server/data`. Alle Module nutzen sie.
- `cli-user.js` und `cli-ai.js` laden `.env`, bevor ein Modul den Ordner auflöst.
- `servnix-services.sh` legt den aufgelösten Datenordner an und trägt ihn in
  `ReadWritePaths` ein; `servnix-firewall.sh` liest `shield-state.json` dort
  (Umgebung > `.env` > `server/data`).
- Standard ohne `SERVNIX_DATA_DIR` unverändert; vorhandene Daten werden nicht verschoben.
- Test `test/data-dir.test.js`: Standard- und eigener Pfad, keine fest codierten Pfade,
  echter Scan nur im eigenen Ordner, `server/data` bleibt byte- und mtime-gleich.

### Fix: Firewall-Ansicht nie gerendert, Leerzustand ohne Scan
- **Ursache:** `public/app.js` definierte `renderFirewall` zweimal. Die spätere Funktion
  (Scan-Karte) überschrieb per Hoisting die Firewall-Ansicht – jede Ladung warf
  `TypeError: Cannot read properties of undefined (reading 'servnix')`, und die
  Port-Liste mit Filtern wurde nie angezeigt.
- **Behoben:** eigene Funktion `renderFirewallCard`; ohne Scan zeigen alle Scan-Karten
  „Noch kein Scan vorhanden – „Scan ausführen“ starten.“ (keine Werte, kein Grün). Neuer
  Endpunkt `GET /api/scan/status` (immer 200), damit kein 404 in der Konsole entsteht.
- Mobil: Verfügbarkeits-Chips brachen auf schmalen Bildschirmen aus (4 feste Spalten) –
  jetzt 2 bzw. 1 Spalte. Login-Seite nutzt dasselbe Inline-Icon wie das Dashboard (keine
  `/favicon.ico`-Anfrage mit 401 vor der Anmeldung).
- Regressionstest `test/frontend-integrity.test.js` (keine doppelten Top-Level-Namen in den
  Browser-Skripten, Leerzustand, `/api/scan/status`); Browser-Test Desktop/Tablet/Mobil ohne
  Console-Fehler.

### Servnix Copilot: geplante Analysen (Standard aus)
- `server/lib/ai/copilotSchedule.js` im Agenten: läuft nur mit `AI_ENABLED=true` in der
  Agent-Umgebung, aktivierter KI, eingeschaltetem Zeitplan (`scheduledAnalysis`, Dashboard
  oder `cli-ai.js schedule on`) und getestetem Modell; sonst rules-only ohne Anfrage.
- Nur neue relevante Incidents (offen, Schwere ≥ `AI_COPILOT_MIN_SEVERITY`, Revision noch
  nicht analysiert – Deduplizierung), höchstens `AI_COPILOT_MAX_PER_RUN` je Lauf, je
  Incident eine zusammengefasste Anfrage; Limits beenden den Lauf; Fehler stoppen den
  Agenten nie; Status im Dashboard (letzter/nächster Lauf, analysiert, übersprungen).
- Tests: `test/ai-copilot-schedule.test.js`, Erweiterungen in `ai-cli`/`ai-dashboard-api`.

### Servnix Intelligence – Etappe 3: Servnix Copilot (nur lesend)
- **Copilot** (`server/lib/ai/copilot.js`, `copilotJob.js`, im Agenten): erklärt einen
  Sentinel-Incident auf Admin-Anforderung (Dashboard „Copilot“, API, CLI). Führt nichts
  aus; `requiresApproval` immer `true`, `auto`/`executable` immer `false`.
- **Strukturierte Antwort** mit allen Pflichtfeldern (Zusammenfassung, Schwere,
  Konfidenz, Belege, Dienst, Auswirkung, nächster Schritt, Offline-Risiko, Freigabe,
  Rollback, Ablauf, Datenquellen, Unsicherheit, Grundlage); strenges Schema.
- **Belegpflicht:** nur Verweise auf echte Beleg-IDs, sonst verworfen; ohne Belege keine
  Anfrage und „Insufficient evidence — manual investigation required.“
- **Leitplanken:** Konfidenz ≤ Regel, Empfehlung nie stärker als die Sentinel-Empfehlung,
  `block_ip` nur für das Regel-Ziel, berechnete Offline-/Rollback-Felder, Ablauf ≤ 24 h.
- **Prompt-Injection-Schutz:** Servnix-Anweisungen getrennt vom als UNTRUSTED markierten
  Datenblock (vorher wären Anweisungen im Datenblock bei 500 Zeichen abgeschnitten worden),
  Erkennung typischer Anweisungsversuche, Schwärzung der Antwort.
- **Speicherung:** Migration `m008` (`copilot_analyses`, nur validierte Ergebnisse),
  Aufbewahrung `AI_DATA_RETENTION_DAYS`.
- Tests: `test/ai-copilot.test.js`, Erweiterungen in `ai-dashboard-api`/`ai-cli`;
  Browser-Test der Copilot-Ansicht (Desktop/Mobil).

### Härtung: MFA-Replay-Schutz
- Ein erfolgreich verwendeter TOTP-Code ist verbraucht – pro Benutzer, in jeder Sitzung,
  auch nach Neustart (zuletzt akzeptierter Zeitschritt wird gespeichert, RFC 6238 5.2).
  Ältere Codes aus dem Toleranzfenster werden danach ebenfalls abgelehnt.
- Gilt für Login, Re-Auth der KI-Provider-Seite, MFA-Bestätigung bei der Einrichtung und
  MFA-Abschaltung. Recovery-Codes bleiben einmalig und unverändert nutzbar.
- Wiederverwendete Codes zählen als Fehlversuch (Sperre nach 5) und werden als
  `mfa-replay` im Login-Protokoll und Audit vermerkt (nie der Code selbst).
- **Hinweis:** Wer sich gerade angemeldet hat und sofort erneut bestätigen muss, braucht
  den nächsten Code (höchstens 30 s) oder einen Wiederherstellungscode.
- Tests: `test/mfa-replay.test.js`; bestehende Tests auf einmalige Codes umgestellt.

### Einstellungen: Umgebung hat Vorrang vor settings.json (Verhaltensänderung)
- **Vorher:** Beim Start überschrieb `server/data/settings.json` still jede gleichnamige
  Umgebungsvariable (`.env`, systemd) – auch ohne Hinweis.
- **Jetzt:** Server-Umgebung > `settings.json` > Standard. Von der Umgebung gesetzte
  Schlüssel sind im Dashboard gesperrt und werden dort mit Quelle angezeigt;
  `POST /api/settings` lehnt sie ab; der Start meldet widersprüchliche Werte (nur Namen).
  Das gilt auch für die Aktion „Rate-Limit senken“: ist `RATE_LIMIT_MAX_REQUESTS` in der
  Umgebung gesetzt, schlägt sie ehrlich fehl, statt `.env` zu überstimmen.
- `settings.json` liegt jetzt im Datenordner (`SERVNIX_DATA_DIR`, sonst wie bisher
  `server/data`). Neu: `SERVNIX_ENV_FILES` (optional).
- **Upgrade-Hinweis:** Werte, die bisher im Dashboard gespeichert waren und zugleich in
  `.env` stehen, gelten nicht mehr – der Start nennt die betroffenen Schlüssel. Entweder
  in `.env` anpassen oder dort entfernen, um sie wieder im Dashboard zu verwalten.
- Tests: `test/settings-priority.test.js`.

### Servnix Intelligence – Etappe 2: KI-Provider-Gateway (optional, Standard aus)
- **Gateway** (`server/lib/ai/`, nur im Agenten): einheitliche Adapter für OpenAI,
  Anthropic (Claude), Ollama und OpenAI-kompatible Endpunkte (gehostete Anbieter,
  LM Studio, vLLM); frei konfigurierbare Model-ID, Modellabruf je Anbieter, echter
  Verbindungstest. Standard `AI_ENABLED=false`, `AI_MODE=rules-only`; keine Anfrage ohne
  Opt-in. Servnix Copilot und automatische Aktionen bleiben deaktiviert.
- **Ehrlicher Status:** ein Modell ist erst nach erfolgreichem Test genau dieser
  Kombination (Provider, Modell, URL, Key-Version) „verfügbar"; sonst rules-only.
- **Limits:** Anfragen/Stunde, Tokens je Anfrage und pro Tag, Kostenlimit/Monat
  (ohne Preise fail-closed), Timeout, Wiederholungen nur bei vorübergehenden Fehlern;
  Nutzungs-Metadaten in Migration `m007` (`ai_usage`, ohne Inhalte).
- **SSRF-Schutz:** Cloud nur HTTPS zu öffentlichen Adressen (IPv4/IPv6, alle
  Schreibweisen, alle DNS-Adressen, Pinning gegen Rebinding), keine Redirects,
  TLS-Prüfung nicht abschaltbar; Ollama und lokale OpenAI-kompatible Server nur
  `127.0.0.1` und nur per Server-Umgebung freigeschaltet; `AI_BLOCKED_HOSTS` für
  Proxmox/eigene Infrastruktur.
- **Privacy:** `strict`-Modus schwärzt Secrets, Passwörter, Tokens, private Schlüssel
  und konfigurierte Keys und pseudonymisiert IPs, Benutzer, E-Mails, Hosts u. a.;
  Analysen nur aus zusammengefassten Incidents (nie Logzeilen), Antworten nur nach
  Schema-Prüfung.
- **Rechtemodell Dashboard/Agent:** Keys nur beim Agenten (`0700`/`0600`, Standard
  `/var/lib/servnix/agent-secrets`); das Dashboard übergibt sie write-only über
  `server/data/ai-handoff` (`01730`) und kann sie nie zurücklesen; geteilte
  Konfiguration `0640` in der Gruppe des Datenordners. Installer legt den Ordner an.
- **Dashboard-Seite „KI-Provider":** Provider, Modell, Base-URL (nur
  OpenAI-kompatibel), write-only Key-Feld, Aktivieren, Verbindung testen, Modelle
  abrufen, Entfernen, Intervall, Token-/Kostenlimits, Privacy-Mode; nur Admin im
  Session-Modus mit Re-Auth (Passwort, ggf. MFA) und CSRF/Origin; DE/EN, mobil.
- **Recovery-CLI** `server/cli-ai.js` (Keys nur verdeckt/stdin, nie als Argument).
- **Fix:** Dashboard stürzte ab, wenn ein Browser `/api/live` vor dem ersten Durchlauf
  schloss (bestand seit dem ersten Commit, auch auf `main`).
- **Tests:** `test/ai-*.test.js` (URL-Guard, HTTP-Client mit eigener Test-CA, Privacy,
  Rechte mit echten Prozessen unter anderer uid, Gateway, Dashboard-API mit echtem
  Server, CLI), `test/live-stream-close.test.js`; Browser-Test (Chrome) der Seite.

### Härtung: Quell-IP bei fehlgeschlagenen Dashboard-Logins
- **Login-Protokoll** (Migration `m006`, Tabelle `auth_failures`, Datei-Fallback
  `auth-failures.ndjson`): jeder fehlgeschlagene Dashboard-Login – falsches Passwort,
  falscher MFA-Code, MFA-Sperre; Session- **und** Basic-Modus – mit normalisierter
  Quell-IP (`server/lib/clientIp.js`: IPv4, IPv4-mapped, kanonische IPv6, Port/Klammern/
  Zonen-ID entfernt, Ungültiges = `null`).
- **Nie Secrets:** feste Feld-Whitelist (`server/lib/authFailures.js`); kein Passwort,
  MFA-/Recovery-Code, Token oder Header. Benutzername nur, wenn er existiert. Das
  Audit-Event `auth-login-failure` schreibt unbekannte Namen jetzt als `(unbekannt)` –
  vorher landete die rohe Eingabe (evtl. ein versehentlich eingetipptes Passwort) in der
  unveränderlichen Kette.
- **Trusted Proxies:** `TRUSTED_PROXIES` (IP/CIDR, IPv4/IPv6). Nur von dort wird
  `X-Forwarded-For` ausgewertet (von rechts, bis zur ersten fremden Adresse; Header-
  und Hop-Grenzen); leer = Header wird immer ignoriert. Ungültige Einträge werden beim
  Start gemeldet und ignoriert.
- **Aufbewahrung:** `AUTH_FAILURE_RETENTION_DAYS` (Standard 30, 1–365) und
  `AUTH_FAILURE_MAX_ROWS` (Standard 10 000, 100–100 000); Bereinigung bei jedem Eintrag
  und alle 6 h im Agenten.
- **Sentinel SN-DASH-001** nutzt das Login-Protokoll, gruppiert nach Quell-IP und
  funktioniert damit auch im Basic-Modus.
- **Unverändert:** Bruteforce-Sperre, Rate-Limit und Blockliste arbeiten weiter mit der
  Socket-Adresse (keine Änderung am Sperrverhalten).
- **Tests:** `test/client-ip.test.js`, `test/auth-failures.test.js` (u. a. Fälschung ohne
  Trusted Proxy, Proxy-Kette, IPv6, Passwort im Benutzerfeld, MFA, Basic-Challenge zählt
  nicht, Aufbewahrung, Migration, Read-only).

### Servnix Intelligence – Etappe 1: Servnix Sentinel (rules-only)
Erste Etappe des neuen Moduls *Servnix Intelligence* (Gesamtplan:
`docs/SERVNIX-INTELLIGENCE-PLAN.md`). Der Sentinel ist ein lokaler,
regelbasierter Sicherheitskern im Agenten und arbeitet **vollständig ohne KI,
API-Key und Internet**. Er erkennt, bewertet und **empfiehlt** – er führt nie
selbst eine Aktion aus.
- **Collector, Parser, Normalisierung** (`server/lib/sentinel/`): journald (JSON),
  auth.log/secure, Kernel-Log der Servnix-Firewall, Web-Access-Log, Postfix/Dovecot,
  Dashboard-Audit, `ss`, Baseline-Drift, systemd, Web-/TLS-Checks. Jede Quelle meldet
  ehrlich `available` · `not_configured` · `unavailable`; Zeilen ohne lesbaren
  Zeitstempel zählen nicht. Logdaten sind untrusted input: Steuerzeichen entfernt,
  Längen begrenzt, Secrets geschwärzt.
- **16 Detection Scenarios** (SN-SSH-001 … SN-SVC-001) mit allen Pflichtfeldern
  (ID, Name, Beschreibung, Dienst, Beweisquelle, Schwelle, Zeitfenster, Konfidenz,
  Schweregrad, Status, Cooldown, Deduplizierung, erlaubte Reaktion, Rollback-Info).
  SN-CFG-001 und SN-SVC-001 sind als `partial` gekennzeichnet (Datei-Hash-Überwachung
  bzw. veraltete Pakete: geplant).
- **Incidents** mit Deduplizierung (ein offener Incident je Scenario + Entität),
  Cooldown nach „gelöst"/„Fehlalarm", Eskalation nur nach oben und deterministischer,
  aufgeschlüsselter Konfidenz (Obergrenze 0,95).
- **Sicherheitsfilter:** Empfehlungen immer `auto: false`; nie gegen SSH, Dashboard,
  80/443 oder Mail-Ports; keine Sperr-Empfehlung für Allowlist-, Admin-, LAN- oder
  eigene Server-IPs; kein Emergency-Lockdown.
- **Persistenz:** Migration `m005_sentinel` (nur angehängt) mit eigenen Tabellen
  `sentinel_incidents`/`sentinel_runs`. Bestehende Incidents, Korrelation und
  Gesamtstatus bleiben unverändert; Audit nur mit eigenen Typen `sentinel-*` –
  die bestehende Auto-Korrelation wird nicht ausgelöst.
- **Agent:** Sentinel als Hintergrundjob (`SENTINEL_ENABLED`,
  `SENTINEL_INTERVAL_SECONDS`), gekapselt – ein Fehler stoppt weder den Agenten
  noch spätere Läufe.
- **CLI** `node server/cli-sentinel.js` (`--json`, `--persist`): lesender Testlauf.
- **Echter Read-only-Modus der Datenbank** (`SERVNIX_DB_READONLY=1` bzw.
  `db.setReadOnly()`): keine Migration, kein Anlegen von Datei/Ordner, kein Schreiben;
  fehlende Tabellen lesen sich ehrlich leer. **Behobener Befund:** Ein lesender
  CLI-Lauf hatte zuvor die Datenbank angelegt bzw. auf Schema 5 migriert.
- **Hardening Read-only-Snapshot:** Im Read-only-Modus öffnet SQLite die Datenbank im
  Datenordner nie direkt. Datenbank und WAL werden nur gelesen und in einen privaten
  Temp-Ordner (0700/0600, außerhalb des Datenordners) kopiert, dort per `quick_check`
  geprüft (bis zu 3 Versuche) und beim Beenden gelöscht. Damit entstehen keine
  SQLite-Hilfsdateien `-wal`/`-shm` mehr, und keine Datei im Datenordner ändert Inhalt,
  Größe oder Änderungszeit – auch bei laufendem Agenten; frische, nur im WAL stehende
  Daten sind trotzdem sichtbar. Tests vergleichen Dateien, Hash, mtime, ctime, Schema und
  Daten vor und nach dem Lauf.
- **Lesende API** `GET /api/v1/intelligence/{status,scenarios[/:id],incidents[/:id],runs}`
  – ausschließlich GET, bestehende Authentifizierung/RBAC, keine Schreib-, Aktions-
  oder KI-Endpunkte.
- **Konfiguration:** neue `SENTINEL_*`-Variablen in `.env.example`; Schwellen für
  SSH, Portscan und Dashboard-Login übernehmen ohne eigenen Wert die bestehenden
  Guard-/Dashboard-Werte.
- **Tests:** `test/sentinel-*.test.js` und `test/intelligence-api.test.js` – u. a.
  Parser, Scenarios, Dedup/Cooldown, Sicherheitsfilter, Migration (frisch,
  idempotent, Upgrade 4 → 5), Store-Vertrag (SQLite/Datei/In-Memory), Fehlerisolierung,
  Secret-Redaction bis in DB und Audit, Laufzeit-Spione gegen Firewall-/Sperr-/Apply-
  Aufrufe, Read-only-Nachweis mit der echten CLI, API mit 401/Readonly/Empty States.
  `scripts/verify-readonly.cjs` prüft zusätzlich Sentinel-API und Read-only-CLI.
- **Noch nicht enthalten (spätere Etappen, je mit eigener Freigabe):**
  Dashboard-Ansicht, Triage, Freigabe-Workflow für Maßnahmen, KI-Provider-Gateway und
  Servnix Copilot.

### Firewall-Fix: Container-/Docker-Verkehr wurde blockiert (Bug)
- **Bug:** Die `forward`-Kette der Servnix-Firewall war `policy drop` **ohne jede
  Regel**. Auf einem Host mit Docker-Containern (z. B. Mailcow auf `br-mailcow`)
  hat das **jeglichen Container-Verkehr verworfen** — nach außen veröffentlichte
  Dienste wie Mail (SMTP/IMAP/…) waren von außen tot, obwohl die Container liefen.
  SSH/HTTP/HTTPS (Host-Prozesse über die `input`-Kette) waren nicht betroffen,
  weshalb der Fehler leicht zu übersehen war.
- **Fix:** Die `forward`-Kette erlaubt jetzt `established,related` (Rückverkehr)
  und das Forwarding zu/von Container-Bridges. Standard: `docker0` und alle
  `br-*`-Bridges (Docker-user-networks inkl. Mailcow). `iifname`/`oifname` werden
  zur Laufzeit ausgewertet, der Fix hält also auch, wenn Docker die Bridge erst
  nach der Firewall startet (Boot-Reihenfolge).
- **Konfigurierbar:** `SERVNIX_FORWARD_BRIDGES` für zusätzliche Bridges;
  `SERVNIX_ALLOW_CONTAINER_FORWARD=0` schaltet es auf Hosts ohne Container ab.
  Der Grundsatz bleibt `policy drop` (kein offenes Routing); nur der Container-
  Verkehr wird gezielt erlaubt. Die `input`-Kette bleibt unverändert streng.
- Tests: `test/firewall-forward.test.js` (4) prüft das generierte Regelwerk
  (Bridge-Regeln vorhanden, konfigurierbar, abschaltbar, `input` unverändert).

### Security-Score: ehrliche Prüf-Abdeckung
- Nicht erreichbare oder nicht berechtigbare Checks werden nicht mehr mit null
  Punkten als echte Schwachstelle gewertet. Sie erscheinen separat als
  `unverified`.
- Der Score enthält jetzt `coveragePercent`, `assessmentStatus`, `possibleMax`
  und `unverified`. Ein grüner/vollständiger Score ist nur bei 100 % Prüf-
  Abdeckung möglich; ein Teilscan bleibt sichtbar als „teilweise geprüft".
- Dashboard und CLI zeigen offene Findings und nicht geprüfte Bereiche getrennt.

### Security-Score: strukturierte Findings, Klassifizierung & Vergleich
- Zusätzlich zu den Text-Findings liefert der Score jetzt `classifiedFindings`:
  jedes Finding mit eindeutiger **ID, Kategorie, Schweregrad, Typ, Beweis,
  Quelle, Prüfzeitpunkt (`checkedAt`), betroffenem Dienst und konkreter
  Empfehlung**.
- **Klassifizierung** `type ∈ {active_attack, config_gap, missing_tool,
  not_configured, not_available}`. Regeln: fehlende externe Prüfung ist kein
  aktiver Angriff; „nicht konfiguriert"/„nicht verfügbar" ist nicht automatisch
  kritisch; ein roter HTTP-Check ohne gesetztes Prüfziel zählt NICHT als
  Web-Konfigurationslücke (`not_configured`). `targetConfigured` unterscheidet
  „kein Prüfziel gesetzt" (not_configured) von „Ziel gesetzt, aber down"
  (not_available). Echte Firewall-/TLS-/Dependency-/SSH-Probleme senken den
  Score weiterhin und werden nicht verschwiegen.
- fail2ban „nicht installiert" ist ein optionaler, fehlender Layer
  (`missing_tool`) – neutral bewertet, kein Abzug, da der Servnix Guard den
  SSH-Bruteforce-Schutz übernimmt. „Installiert, aber inaktiv" bleibt ein echtes
  `config_gap`.
- **Priorisierung** in 4 Buckets: 1 aktiv gefährlich · 2 hohe
  Konfigurationslücke · 3 mittlere Empfehlung · 4 nicht eingerichtet/nicht
  verfügbar. `classifiedFindings` sind danach sortiert; `summary` zählt je Klasse.
- **Vorher/Nachher-Vergleich** (`compareScans`): Delta, Richtung, gelöste und
  neue Findings, Begründung inkl. Abdeckungsänderung. Der Server lädt den letzten
  Scan und hängt den Vergleich an; Dashboard und CLI zeigen ihn.
- Frontend: Findings mit Prioritäts-Badge, Typ, Kategorie, Dienst, Quelle,
  Prüfzeitpunkt, Beweis und Empfehlung (DOM-sicher via `textContent`,
  CSP-konform); Scan-Vergleich als Banner über der Liste.
- `mergeAgentSnapshot` ist jetzt eine reine Funktion (die `isRoot()`-Entscheidung
  liegt im Aufrufer) – dadurch deterministisch testbar, auch wenn der Testlauf
  als Root läuft.
- Tests: `test/score.test.js` um 14 Klassifizierungs-, Sortier- und
  Vergleichstests erweitert (gesamt **198**).

### Firewall-Nachweis zwischen Agent und Dashboard
- Der Root-Agent schreibt alle 30 Sekunden einen atomaren, kurzlebigen
  `firewall-status.json`-Snapshot mit dem echten nftables-, fail2ban-,
  Kernel- und Port-Status.
- Das nicht-root Dashboard liest diesen Nachweis nur lesend. Es braucht dafür
  weder `sudo` noch `NoNewPrivileges`-Ausnahmen. Alte, ungültige oder fremde
  Snapshots werden verworfen und bleiben „nicht prüfbar".
- Ein fehlender Pflicht-Layer (insbesondere die Netzwerk-Firewall) kann nicht
  mehr durch optionale Schutzkarten überstimmt werden: Der Schutzstatus bleibt
  dann sichtbar „unvollständig" statt fälschlich grün.

### IPv6-Blocklisten-Härtung
- Serverseitige IP-Sperren akzeptieren jetzt echte IPv4- und IPv6-Adressen und
  schreiben in getrennte nftables-Sets (`blackhole_v4`/`blackhole_v6`).
- Loopback-, private-, link-local-, ULA- und Multicast-Adressen bleiben durch
  den Selbstaussperr-Schutz ausgeschlossen. Tests decken die IP-Familien und
  die Set-Auswahl ab.

### IPv6-Allowlist und gehärtete Delegation
- Management-Allowlists unterstützen jetzt IPv6-Literale, IPv6-CIDR und
  komprimierte Schreibweisen; das verhindert falsche Selbstaussperrungen.
- Manuelle IP-Sperren aus dem nicht-root Dashboard werden über die geprüfte
  Agent-Warteschlange am richtigen IPv4-/IPv6-nftables-Set angewandt. Bis der
  Agent bestätigt, bleibt der Status sichtbar „ausstehend"; bei Fehlern wird
  nichts als erfolgreich ausgegeben.

### Sicherheit (Privilege-Boundary-Review der Firewall-Queue)
- Root-Agent vertraut der Dashboard-Validierung NIE: jedes beanspruchte Kommando
  wird erneut geprüft (Whitelist + Portnummer 1–65535). `lockdown` bleibt außerhalb
  der Queue. Keine Shell, nur execFile mit Array-Argumenten.
- Status-Maschine pending→running→success|failed|expired, atomare Beanspruchung
  (claim unter Datei-Lock) verhindert Doppelausführung; Request-ID + Einmal-Nonce,
  Ablaufzeit (60s), max. Queue-Größe, Symlink-Schutz, Dateimodus 0660 (kein World).
  Jede Ausführung erzeugt ein Audit-Event mit Status.
- Riskante Aktionen (disable/allow-port/block-port) erfordern sichtbare
  Bestätigung (HTTP 428). `block-port` kritischer Dienst-Ports (SSH/Web/Mail)
  warnt vor dem betroffenen Dienst. status/list-ports bleiben read-only.

### Behoben
- Firewall-Steuerung aus dem gehärteten Dashboard: statt `sudo` (durch
  `NoNewPrivileges` blockiert) delegiert das nicht-root-Dashboard Firewall-
  Kommandos jetzt an den root-Agenten (feste Whitelist, geprüfte Ports, Audit).
  Reihenfolge: root-Prozess direkt → sudo (nicht gehärtet) → Agent-Delegation →
  sonst ehrliche, umsetzbare Meldung.
- Einstellungen speichern: „API-Fehler 400" behoben. Leere Zahlen-/Enum-Felder
  werden nicht mehr gesendet, Enums sind Dropdowns, echte Validierungsmeldung
  wird angezeigt.

### Verfügbarkeit (Availability Protection Mode)
- **Policy-Modell** (`availabilityMode.js`): Profile NORMAL/ELEVATED/ATTACK/
  EMERGENCY, pro Dienst getrennt (web/ssh/mail/dashboard). Öffentliche Dienste
  nie über die Management-Allowlist gesperrt; ATTACK hält 80/443 offen; IPv4/IPv6
  gleich; Emergency nie automatisch.
- **Healthchecks im Monitor-Modus** (`availabilityChecks.js`,
  `availabilityMonitor.js`): HTTP/HTTPS, TLS, systemd (not installed/unavailable/
  failed/stale/ok), Ressourcen (CPU/RAM/Disk/Connections/SYN_RECV), Datenbank,
  externer Probe. Lokal allein meldet nie „erreichbar"; fehlende externe Prüfung
  = „nicht eingerichtet". `GET /api/v1/availability`.
- **Read-only Empfehlungen** (`availabilityAdvisor.js`): Grund, Beweise,
  Konfidenz, Dienst, Auswirkung, Website-offline-Flag, Ablaufzeit, Backup/
  Rollback. Nie Website-Block/Emergency. `GET /api/v1/availability/recommendations`.
- **Dry-Run & Vorschau** (`availabilityActions.js`): zeigt die geplante Änderung
  über das Aktions-Framework, führt nichts aus (`wouldExecute:false`), schützt
  Allowlist-/Management-IPs. `GET /api/v1/availability/dry-run`.
- Read-only-Produktionsprüfung `scripts/verify-readonly.cjs` (`npm run
  verify:readonly`).

### Identität & Zugriff (opt-in, `AUTH_MODE=session`)
- MFA/TOTP (RFC 6238) mit 10 einmaligen, gehashten Recovery-Codes, Rate-Limit/
  temporärer Sperre, Re-Auth für MFA-Reset.
- Rollen admin/readonly serverseitig erzwungen (fail-closed).
- Sichere Sessions: HttpOnly/SameSite/Secure, Ablauf, Widerruf, Session-Fixation-
  Schutz. CSRF-/Origin-Schutz. Login/Logout als Audit-Events.
- `server/cli-user.js`, CSP-sichere Login-Seite.

### Firewall · Port-Inventar
- `portClassify.js`: echte TCP/UDP-Ports (IPv4+IPv6), klassifiziert nach
  öffentlich/LAN/Loopback/Container/unerwartet/blockiert, mit Prozess/PID/User/
  systemd-Unit/Container/Zweck. Sichere Schließen-Vorschau (schützt SSH/
  Management/Dashboard). `GET /api/v1/firewall/ports`.

### SOC-Dashboard & Protection Engine
- Zwei getrennte Prozesse: `servnix-agent` (Schutz, root) + `servnix-dashboard`
  (UI, nicht-root); `scripts/servnix-services.sh`. Schutz läuft weiter, wenn
  Browser/SSH/Dashboard geschlossen werden.
- Dual-Status (Schutzsystem vs. Sicherheitszustand), ehrliche Zustände, nie
  falsches Grün.
- Einheitliches Ereignismodell mit SHA-256-Hash-Kette (`events.js`), SQLite +
  Migrationen (`db.js`), Incident-Korrelation (`correlation.js`),
  Maßnahmen-Framework mit Vorschau/Backup/Healthcheck/Rollback/Ablaufzeit
  (`actions.js`), Schutzmodi (`protectionMode.js`), Baseline-Drift.
- Live-Angriffskarte (lokale GeoJSON, nur echte Geodaten), Maßnahmen-Center,
  versionierte `/api/v1`-API.

### Qualität
- `npm test` (node:test, 178 Tests), `npm ci`, Testisolation über
  `SERVNIX_DATA_DIR`.

## [1.0.0] – Basis
- Selbst gehostetes Node.js/Express-Dashboard mit eigener nftables-Firewall,
  Servnix Guard (SSH-Bruteforce-/Portscan-/Web-Angriffserkennung), Honeypot,
  TLS-/Header-/Dependency-Checks, nachvollziehbarem Security-Score, optionaler
  OPNsense/Sophos-Anbindung.

---

Servnix reduziert typische Serverrisiken, erkennt bekannte Angriffsmuster,
unterstützt sichere Reaktionen und hilft, wichtige Dienste verfügbar zu halten.
Es ersetzt keinen professionellen Pentest, keinen vorgeschalteten DDoS-Anbieter,
keine Backups und keine regelmäßigen Sicherheitsupdates.
