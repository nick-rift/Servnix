# Changelog

Alle wesentlichen Änderungen an Servnix. Format orientiert an
[Keep a Changelog](https://keepachangelog.com/). Dokumentiert werden nur
Funktionen, die im `main`-Branch vorhanden und getestet sind.

Grundprinzipien: keine Demo-Daten, keine simulierten grünen Zustände, keine
Behauptung von 100-Prozent-Sicherheit. Reihenfolge jeder Schutzfunktion:
Monitor-only → Dry-Run → manuelle Freigabe → (später) begrenzte Automatik mit
Backup, Healthcheck, Ablaufzeit und Rollback. Emergency-Lockdown nie automatisch.

## [Unreleased]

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

### Neu: Ein-Befehl-Setup für einen gehärteten Webserver
- **`scripts/servnix-webserver-setup.sh`**: richtet auf einem frischen
  Ubuntu/Debian-Server einen schlanken, von außen gehärteten Webserver ein und
  installiert Servnix als Dauerschutz. Baut auf den bestehenden Skripten auf
  (`servnix-firewall.sh`, `servnix-services.sh`), installiert **kein** Docker und
  keine schweren Dev-Tools (schont RAM/CPU), und ist idempotent.
- Umfang: schlanke Pakete + Node 18+, automatische Sicherheitsupdates
  (`unattended-upgrades`), Kernel-/Netzwerk-Härtung gegen SYN-Flood & Spoofing
  (`sysctl`, IPv4+IPv6), SSH-Härtung **ohne Aussperr-Gefahr** (Passwort-Login
  bleibt an, bis ein Key hinterlegt ist), Servnix-Firewall (nur 22/80/443),
  `nginx` für die statische Seite mit pro-IP-Rate-/Verbindungslimit und
  Security-Headern, `fail2ban` (SSH + nginx), Servnix-Agent + Dashboard als
  Dienste.
- **Sicherheitsvorgaben:** Das Skript setzt **kein** Passwort für den Benutzer –
  am Ende tippt der Benutzer es selbst (`passwd`). Es erzeugt keinen und
  verarbeitet keinen VPN-PrivateKey. Das Dashboard bindet nur an `127.0.0.1`;
  die Guard-Allowlist wird mit dem eigenen LAN vorbelegt (Selbst-Aussperren
  verhindern). Geprüft mit `bash -n` und `shellcheck` (keine Warnungen).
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
