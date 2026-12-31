# Servnix installieren (Ubuntu 24.04 / Debian)

Diese Anleitung führt von einem frischen Ubuntu-Server zu einer laufenden Servnix-Instanz
mit Hintergrund-Agent und Dashboard. Englische Kurzfassung: [`website/install.html`](../website/install.html).

> **Geprüft (31.12.2026):** frische Kopie des Branches in einem neuen Benutzerkonto auf
> Ubuntu 24.04, `validate-system.sh`, `npm ci --omit=dev`, `.env` aus `.env.example`,
> Admin per `cli-user.js`, Units per `print-units` + `systemd-analyze verify`, Agent und
> Dashboard mit genau ihren `ExecStart`-Befehlen gestartet (Agent zuerst, als root),
> Login, Agent-Heartbeat, Scan, Audit in die gemeinsame Datenbank, Backup + Verify,
> Zugriff über die interne IP. **Nicht geprüft:** ein echter systemd-Boot (die Testumgebung
> hat kein systemd als PID 1) und `install-dependencies.sh` (Paketquellen dort gesperrt).

## Was Servnix schützt – und was nicht

**Servnix hilft bei:** Erkennung aus echten Logs (SSH-Bruteforce, Portscans, Web-Angriffs-
muster, Dashboard-Bruteforce, Kernel/Dienste), Incidents mit Belegen, Sperre einzelner
Angreifer-IPs (nftables), Verfügbarkeits- und Konfigurationsprüfungen, nachvollziehbare
Entscheidungen mit Backup, Healthcheck und Rollback, Audit-Log.

**Servnix ist nicht:** ein Ersatz für Updates, Backups Ihrer Anwendungen, einen
vorgelagerten DDoS-Schutz oder eine Web Application Firewall. Es erkennt nur, was in den
verfügbaren Quellen sichtbar ist, und garantiert keine vollständige Sicherheit.

## Wie es funktioniert

- **Agent** (`servnix-agent`, root): liest Logs, führt den Sentinel (Regeln, ohne KI) aus,
  verwaltet die Blockliste, führt freigegebene Firewall-Aufträge aus einer fest
  zugelassenen Warteschlange aus, nimmt abgelaufene Sperren zurück, schreibt einen Heartbeat.
- **Dashboard** (`servnix-dashboard`, normaler Benutzer): Oberfläche und API. Kein
  Shell-/sudo-Zugriff; Änderungen gehen als Auftrag an den Agenten.
- **Regeln ohne KI:** 16 Szenarien mit Schwellwert und Zeitfenster; ein Treffer wird zu
  einem Incident mit Belegen und einer Empfehlung (immer `auto: false`).
- **KI (optional):** nur Erklärungen im Copilot; nichts wird ausgeführt.

## 1. Voraussetzungen

- Ubuntu 24.04 oder Debian 12 mit systemd und `sudo`
- **Node.js ≥ 22.5** (Servnix nutzt `node:sqlite`), git, nftables
- ein normaler Benutzer mit sudo, unter dem das Dashboard laufen soll (nicht root)

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/nick-rift/Servnix.git
cd Servnix
./scripts/install-dependencies.sh        # Node.js 22 (NodeSource), nftables, curl, jq …
./scripts/validate-system.sh             # prüft u. a. Node.js >= 22.5
```

`install-dependencies.sh` nutzt nur die Ubuntu/Debian-Paketquellen und – falls Node.js
fehlt oder zu alt ist – das NodeSource-Repository für Node.js 22 (mit Signaturprüfung).
Optional: `--fail2ban`.

## 2. Servnix installieren

```bash
npm ci --omit=dev
cp .env.example .env
chmod 600 .env
nano .env                                 # mindestens AUTH_MODE=session (Standard in .env.example)
node server/cli-user.js create admin --role admin     # Passwort wird verdeckt abgefragt
sudo ./scripts/servnix-services.sh install
```

`install` legt an:

| Was | Wo | Rechte |
|---|---|---|
| Datenordner | `SERVNIX_DATA_DIR`, sonst `server/data/` | Benutzer + Gruppe des Dashboard-Benutzers, `2775` (setgid) |
| Datenbank | `<Datenordner>/servnix.db` (+ `-wal`, `-shm`) | `0660` – Agent und Dashboard schreiben |
| Anmeldedaten | `identity.json`, `sessions.json` | `0600` |
| KI-Provider-Keys | `/var/lib/servnix/agent-secrets` | root, `0700`/`0600` |
| Dienste | `servnix-agent.service` (root), `servnix-dashboard.service` (Ihr Benutzer) | Start beim Boot, Neustart bei Absturz |

Units vorab ansehen (ändert nichts): `./scripts/servnix-services.sh print-units`.

Prüfen:

```bash
sudo systemctl is-active servnix-agent servnix-dashboard
sudo journalctl -u servnix-agent -n 30
```

## 3. Dashboard öffnen

Standard ist nur lokal (`127.0.0.1:3000`). Vom eigenen Rechner:

```bash
ssh -L 3000:localhost:3000 <benutzer>@<server>
# Browser: http://localhost:3000  → mit dem Admin anmelden
```

**Interne IP / Heimnetz / VPN / Reverse-Proxy:** siehe
[DASHBOARD-ACCESS.md](DASHBOARD-ACCESS.md) (`DASHBOARD_BIND_ADDRESS`,
`DASHBOARD_ALLOWED_NETWORKS`, `DASHBOARD_PUBLIC_ACCESS=false`). Das Dashboard startet ohne
Anmeldung nicht auf einem Netzwerk-Interface und weist Anfragen aus dem Internet ab.

## 4. MFA einrichten (empfohlen für alle Admins)

```bash
node server/cli-user.js mfa-setup admin       # zeigt Secret + otpauth-URL für die Authenticator-App
node server/cli-user.js mfa-confirm admin     # mit dem 6-stelligen Code aktivieren → Wiederherstellungscodes notieren
```

Beim Login fragt das Dashboard danach den Code (oder einen Wiederherstellungscode) ab.
Freigaben im Bereich „Entscheidungen“ verlangen Passwort **und** MFA-Code.

## 5. Firewall (optional, empfohlen)

```bash
sudo ./scripts/servnix-firewall.sh install    # nftables: Default-Deny, SSH/HTTP/HTTPS offen, Blockliste
sudo ./scripts/servnix-firewall.sh status
```

Weitere offene Ports über `SERVNIX_ALLOW_TCP_PORTS` (z. B. `"22,80,443,3000"`, wenn das
Dashboard im Heimnetz erreichbar sein soll – die Netzprüfung des Dashboards weist Anfragen
aus dem Internet trotzdem ab). Vorher sicherstellen, dass der SSH-Port stimmt
(`SERVNIX_SSH_PORT`). Deaktivieren nur der Servnix-Tabelle:
`sudo ./scripts/servnix-firewall.sh disable`.

## 6. KI-Provider (optional)

Ohne Provider arbeitet Servnix vollständig regelbasiert. Jede Instanz nutzt **eigene** Keys.

- **Dashboard:** Bereich „KI-Provider“ (Admin, Passwort + MFA): Provider wählen, Modell,
  Key eintragen (write-only, wird nie wieder angezeigt), testen, aktivieren.
- **Server (CLI):**

```bash
sudo node server/cli-ai.js set-provider anthropic --model <modell-id>
sudo node server/cli-ai.js set-key anthropic          # Key verdeckt eingeben
sudo node server/cli-ai.js test anthropic             # sendet eine echte Testanfrage
sudo node server/cli-ai.js enable anthropic
# OpenAI: openai · lokal: ollama (nur 127.0.0.1) · andere: openai-compatible --base-url https://…
```

**KI abschalten:** im Dashboard deaktivieren oder `sudo node server/cli-ai.js disable`;
hart für alle: `AI_FORCE_DISABLED=true` in der `.env` und Dienste neu starten.

## 7. Backup und Wiederherstellung

```bash
node server/cli-backup.js create                      # → backups/servnix-backup-<zeit>.tar.gz (0600)
sudo node server/cli-backup.js create --with-secrets  # zusätzlich KI-Keys – Archiv wie ein Passwort schützen
node server/cli-backup.js list
node server/cli-backup.js verify backups/servnix-backup-<zeit>.tar.gz
```

Enthalten: Datenordner (Datenbank konsistent, auch im laufenden Betrieb), `.env`,
Manifest mit Prüfsummen, Servnix-Commit und Migrationsstand. Das Archiv auf einen anderen
Rechner kopieren.

```bash
sudo systemctl stop servnix-dashboard servnix-agent
sudo node server/cli-backup.js restore backups/servnix-backup-<zeit>.tar.gz
sudo systemctl start servnix-agent servnix-dashboard
```

`restore` prüft alle Prüfsummen, verweigert bei laufenden Diensten, sichert vorher den
aktuellen Stand (`backups/before-restore/`) und behält die bisherige `.env` als
`.env.before-restore-<zeit>`.

## 8. Update

```bash
node server/cli-backup.js create                     # IMMER vorher – Migrationen gehen nur vorwärts
git fetch && git log --oneline HEAD..origin/main     # was kommt?
git pull --ff-only
npm ci --omit=dev
sudo systemctl restart servnix-agent servnix-dashboard
sudo journalctl -u servnix-agent -n 30
```

## 9. Rollback

```bash
git log --oneline -n 10                              # vorherigen Stand finden
sudo systemctl stop servnix-dashboard servnix-agent
git checkout <commit-vor-dem-update>
npm ci --omit=dev
sudo node server/cli-backup.js restore backups/<backup-vor-dem-update>.tar.gz   # nötig, wenn das Update migriert hat
sudo systemctl start servnix-agent servnix-dashboard
```

Ältere Versionen kennen neuere Datenbank-Migrationen nicht; deshalb gehört zum Rollback
das Backup von **vor** dem Update. Zurück zum aktuellen Stand: `git checkout main`.

Einzelne Sperren nimmt man nicht per Rollback zurück, sondern im Dashboard
(„Entscheidungen“ → „Zurücknehmen“) oder sie laufen automatisch ab.

## 10. Agent deaktivieren / Deinstallation

```bash
sudo ./scripts/servnix-services.sh disable           # beide Dienste stoppen + nicht mehr beim Boot starten
sudo ./scripts/servnix-services.sh uninstall          # Dienste entfernen, Daten bleiben
sudo ./scripts/servnix-services.sh uninstall --purge  # zusätzlich Datenordner und KI-Keys löschen
sudo ./scripts/servnix-firewall.sh disable            # falls eingerichtet: Servnix-Tabelle deaktivieren
```

Danach kann das Repository-Verzeichnis gelöscht werden (vorher Backup aufheben).

## Was ist produktionsbereit?

Welche Funktionen produktionsbereit, optional, nur beobachtend, experimentell oder geplant
sind, welche externen Dienste ohne Key angefragt werden (z. B. Geo-Anzeige, abschaltbar mit
`GEO_LOOKUP=false`) und wo die Grenzen liegen: [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).

## 11. Fehlersuche

| Symptom | Ursache / Lösung |
|---|---|
| `node:sqlite` nicht gefunden, Start bricht ab | Node.js < 22.5 → `./scripts/install-dependencies.sh` |
| Dashboard startet nicht: „keine Anmeldung konfiguriert“ | Bind an Netzwerk-IP ohne `AUTH_MODE=session` bzw. Passwort-Hash |
| Dashboard startet nicht: „… ist keine IP-Adresse / kein gültiger Port“ | `DASHBOARD_BIND_ADDRESS` / `DASHBOARD_PORT` in `.env` prüfen |
| Browser zeigt „403 – Zugriff aus diesem Netz nicht erlaubt“ | Adresse nicht in `DASHBOARD_ALLOWED_NETWORKS` oder öffentlich bei `DASHBOARD_PUBLIC_ACCESS=false` |
| Dashboard zeigt „Agent ausgefallen“ | `sudo systemctl status servnix-agent`, `sudo journalctl -u servnix-agent` |
| Sentinel-Quellen „nicht verfügbar“ | Agent nicht als root oder Log fehlt (z. B. kein nginx) – ehrlich angezeigt, kein Fehler |
| Freigabe meldet „nftables ausstehend“ | Agent läuft nicht oder hat den Auftrag noch nicht bearbeitet; App-Sperre ist aktiv |
| Login: „Zu viele Fehlversuche“ | Wartezeit abwarten; MFA-Probleme: Wiederherstellungscode verwenden |
| Benutzer anlegen per Skript | `printf '%s\n%s\n' "$PW" "$PW" \| node server/cli-user.js create name --role admin` (Exit-Code 1 bei Fehler) |
