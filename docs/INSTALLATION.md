# Servnix installieren (Ubuntu 24.04 / Debian)

Diese Anleitung führt von einem frischen Ubuntu-Server zu einer laufenden Servnix-Instanz
mit Hintergrund-Agent und Dashboard. Englische Kurzfassung: [`website/install.html`](../website/install.html).

> **Geprüft (31.12.2026)** mit `scripts/test/fresh-install-test.sh` (Wegwerf-Umgebung, Ubuntu
> 24.04, neues Benutzerkonto, frische Kopie): `install.sh` ohne Datenordner und erneut über eine
> bestehende Installation (vorher automatisches Backup, `.env` unverändert), Rechte (`.env`
> 0600, Datenordner 2775, Agent-Secrets 0700 root), Dashboard als normaler Benutzer, echter
> Agent mit Heartbeat, Login, doctor ohne Fehler, Betrieb ohne KI/Docker/Mailserver,
> `backup.sh` → Änderung → `restore.sh` (Stand wiederhergestellt, Sicherung davor angelegt),
> Neustart, `update.sh` von Version A auf B (Backup, Fast-Forward, Rückweg-Befehl), zweites
> Update „bereits aktuell“, Reverse-Proxy (LAN-Client 200, öffentlicher Client 403, echte
> Client-IP im Login-Protokoll), reiner LAN-Betrieb (interne Adresse 200, öffentliche 403),
> `uninstall.sh` (Daten bleiben). 33 von 33 Prüfungen bestanden.
>
> **Zusätzlich unter echtem systemd geprüft (31.12.2026)** mit
> `scripts/test/systemd-container-test.sh` (frisches Ubuntu 24.04 per debootstrap, gebootet mit
> systemd-nspawn, systemd als PID 1): `install.sh --with-deps` mit Diensten, `systemd-analyze
> verify`, Dienste enabled, Dashboard als normaler Benutzer ohne Capabilities mit
> NoNewPrivileges, Agent als root, Neustart nach Absturz (`kill -9`), Login, Agent-Zustand und
> Modus `recommend`, Stop → „down“, `backup.sh`/`restore.sh` mit Dienst-Neustart, `update.sh` mit
> Neustart und Rückweg nach der ausgegebenen Anleitung, **Neustart des ganzen Systems (Dienste
> starten von selbst)**, doctor danach ohne Fehler, `uninstall.sh` (Daten bleiben) und
> `uninstall.sh --purge` (vorher Backup, Datenordner gelöscht). 19 von 19 Prüfungen bestanden;
> nftables des Testrechners vorher und nachher gleich.
>
> **Nicht geprüft:** der NodeSource-Schritt von `--with-deps` (in der Testumgebung blockiert;
> Node.js wurde vorher in den Container kopiert, der apt-Teil mit nftables, curl und jq lief
> echt), ein Bare-Metal- oder VM-Boot mit eigenem Kernel (der Container teilt Kernel und Netz mit
> dem Testrechner) sowie andere Distributionen als Ubuntu 24.04.
>
> **Ubuntu 26.04 LTS ist nicht vollständig getestet.** Ein Boot mit systemd war in der Testumgebung
> nicht möglich: systemd 259 aus 26.04 startet nicht unter cgroup v1, und die Testumgebung hat nur
> cgroup v1. Nur teilweise geprüft (chroot, ohne laufendes systemd, 01.01.2027):
> `install.sh --with-deps --no-services` (apt-Teil mit nftables 1.1.6 und jq 1.8.1), Rechte von
> `.env` und `identity.json`, die sicheren Standardwerte in `.env`, doctor, `systemd-analyze verify`
> der Units gegen systemd 259, `npm test` als normaler Benutzer (656 Tests, 642 bestanden,
> 0 fehlgeschlagen, 14 übersprungen, weil sie root brauchen) und `npm run verify:readonly` (41/41).
> **Nicht geprüft auf 26.04:** Dienste unter systemd, Neustart, Backup/Restore, Update/Rollback und
> Deinstallation mit laufenden Diensten, der NodeSource-Schritt. Ubuntu 22.04 und Debian 12 sind
> vorgesehen, aber gar nicht getestet.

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

- Ubuntu ≥ 22.04 oder Debian ≥ 12 mit systemd und `sudo` (andere Systeme: `--force-os`).
  Vollständig getestet ist nur **Ubuntu 24.04**; Ubuntu 26.04 nur teilweise (siehe oben), 22.04 und
  Debian 12 gar nicht.
- **Node.js ≥ 22.5** (Servnix nutzt `node:sqlite`), git, nftables – installiert `--with-deps`
- ein normaler Benutzer mit sudo, unter dem das Dashboard laufen soll (nicht root); das
  Repository gehört diesem Benutzer

## 2. Servnix installieren

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/nick-rift/Servnix.git
cd Servnix
sudo ./scripts/install.sh --with-deps --admin admin
```

| Option | Wirkung |
|---|---|
| `--with-deps` | Node.js 22 (NodeSource, signiert), nftables, curl, jq – nur bekannte Paketquellen |
| `--fail2ban` | zusätzlich fail2ban (mit `--with-deps`) |
| `--admin NAME` | erstes Admin-Konto anlegen, falls keins existiert (Passwort verdeckt) |
| `--no-services` | keine systemd-Dienste (z. B. Container ohne systemd) |
| `--force-os` | auch auf nicht getesteten Systemen |

`install.sh` bricht bei jedem Fehler ab und macht der Reihe nach:

1. prüft sudo-Aufruf aus normalem Konto, System, Repository-Eigentümer, Node.js ≥ 22.5
2. sichert eine bestehende Installation (`backups/servnix-backup-<zeit>.tar.gz`)
3. legt `.env` aus `.env.example` an (0600, zufälliges `SESSION_SECRET`, wird nie angezeigt) –
   eine vorhandene `.env` bleibt unverändert, nur die Rechte werden auf 0600 gesetzt
4. `npm ci --omit=dev` als normaler Benutzer
5. Datenordner und Agent-Secrets (`servnix-services.sh prepare`)
6. erstes Admin-Konto, systemd-Dienste (`servnix-services.sh install`), `doctor`

| Was | Wo | Rechte |
|---|---|---|
| Datenordner | `SERVNIX_DATA_DIR`, sonst `server/data/` | Benutzer + Gruppe des Dashboard-Benutzers, `2775` (setgid) |
| Datenbank | `<Datenordner>/servnix.db` (+ `-wal`, `-shm`) | `0660` – Agent und Dashboard schreiben |
| Anmeldedaten | `identity.json`, `sessions.json` | `0600` |
| KI-Provider-Keys | `/var/lib/servnix/agent-secrets` | root, `0700`/`0600` |
| Dienste | `servnix-agent.service` (root), `servnix-dashboard.service` (Ihr Benutzer, gehärtet) | Start beim Boot, Neustart bei Absturz |

Prüfen – jederzeit, ändert nichts:

```bash
./scripts/doctor.sh                 # mit sudo zusätzlich Agent-Secrets und Dienste
sudo journalctl -u servnix-agent -n 30
```

Units vorab ansehen: `./scripts/servnix-services.sh print-units`. Einstellungen:
[CONFIGURATION.md](CONFIGURATION.md).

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
sudo ./scripts/servnix-firewall.sh preflight                      # welche Dienste laufen, was wäre betroffen?
sudo ./scripts/servnix-firewall.sh dry-run                        # Regelwerk ansehen, nichts ändern
sudo ./scripts/servnix-firewall.sh install --confirm-within 120   # anwenden; ohne Bestätigung Rollback
sudo ./scripts/servnix-firewall.sh confirm <token>                # Token aus der Ausgabe
sudo ./scripts/servnix-firewall.sh status
```

Vor dem Anwenden prüft Servnix alle laufenden Dienste: TCP, UDP, Docker/Mailcow, WireGuard, DNS,
Website, SSH und Dashboard. Würde einer unerreichbar, wird nichts angewendet. Die Ausgabe nennt
die fehlende Regel (z. B. `allow-udp-port 51820` für WireGuard) und einen Vorschlag.

Geschützt sind SSH, 80/443, alle Mailports, LAN, Loopback und die Allowlist. Lokaler DNS bleibt
über Loopback erreichbar; DNS 53 TCP/UDP und 853 werden öffentlich nur bei ausdrücklich
konfiguriertem DNS-Dienst freigegeben.
Einzelheiten und `config.json`: [FIREWALL.md](FIREWALL.md). Deaktivieren nur der Servnix-Tabelle:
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
# OpenAI: openai · Google: google-gemini · lokal: ollama (nur 127.0.0.1) · andere: openai-compatible --base-url https://…
```

**KI abschalten:** im Dashboard deaktivieren oder `sudo node server/cli-ai.js disable`;
hart für alle: `AI_FORCE_DISABLED=true` in der `.env` und Dienste neu starten.

## 7. Backup und Wiederherstellung

```bash
./scripts/backup.sh                       # → backups/servnix-backup-<zeit>.tar.gz (0600), sofort geprüft
sudo ./scripts/backup.sh --with-secrets   # zusätzlich KI-Keys – Archiv wie ein Passwort schützen
sudo ./scripts/restore.sh backups/servnix-backup-<zeit>.tar.gz
```

Enthalten: Datenordner (Datenbank konsistent, auch im laufenden Betrieb), `.env`, Manifest mit
Prüfsummen, Servnix-Commit und Migrationsstand. Das Archiv auf einen anderen Rechner kopieren.
`restore.sh` prüft das Archiv, stoppt die Dienste, sichert den aktuellen Stand nach
`backups/before-restore/`, stellt mit den richtigen Rechten wieder her (Konten/Sitzungen 0600),
startet die Dienste und ruft doctor auf. Notfälle: [RECOVERY.md](RECOVERY.md).

## 8. Update

```bash
sudo ./scripts/update.sh            # zeigt die neuen Commits und fragt nach
```

Bricht bei lokalen Änderungen ab (verwirft nichts), sichert vor dem Einspielen, spielt nur
Fast-Forward ein, führt `npm ci` aus, startet die Dienste neu, ruft doctor auf und gibt den
Rückweg aus. Betriebssystem-Pakete aktualisiert Servnix nicht. Details: [UPGRADES.md](UPGRADES.md).

## 9. Rollback

`update.sh` gibt am Ende die genauen Befehle aus, z. B.:

```bash
sudo systemctl stop servnix-dashboard servnix-agent
git checkout <commit-vor-dem-update> && npm ci --omit=dev
sudo ./scripts/restore.sh backups/<backup-vor-dem-update>.tar.gz   # nötig, wenn das Update migriert hat
```

Ältere Versionen kennen neuere Datenbank-Migrationen nicht; deshalb gehört zum Rollback das
Backup von **vor** dem Update. Einzelne Sperren nimmt man nicht per Rollback zurück, sondern im
Dashboard („Entscheidungen“ → „Zurücknehmen“) oder sie laufen ab.

## 10. Agent deaktivieren / Deinstallation

```bash
sudo ./scripts/servnix-services.sh disable     # beide Dienste stoppen, nicht mehr beim Boot
sudo ./scripts/uninstall.sh                    # Dienste entfernen, Daten bleiben
sudo ./scripts/uninstall.sh --purge            # vorher Backup, dann Datenordner und KI-Keys löschen
sudo ./scripts/uninstall.sh --firewall         # zusätzlich die Servnix-nftables-Tabelle deaktivieren
```

Danach kann das Repository-Verzeichnis gelöscht werden (vorher die Backups aufheben).

## Was ist produktionsbereit?

Welche Funktionen produktionsbereit, optional, nur beobachtend, experimentell oder geplant
sind, welche externen Dienste ohne Key angefragt werden (Geo-Anzeige ist standardmäßig aus,
`GEO_LOOKUP=true` überträgt IPs per HTTPS an einen Drittanbieter) und wo die Grenzen liegen: [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md).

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

## 12. Installation selbst testen

In einer **Wegwerf-VM** (nie auf einem Produktionsserver) prüft
`sudo bash scripts/test/fresh-install-test.sh` die komplette Kette: frische Installation in
einem neuen Benutzerkonto, Rechte, Login, doctor, Backup/Restore, Neustart, Update A→B,
erneute Installation, Reverse-Proxy, reiner LAN-Betrieb, Deinstallation. Das Skript legt den
Benutzer `svtest` an und entfernt ihn am Ende wieder; der Agent läuft dabei abgeschottet in einem
eigenen Netzwerk-Namespace (`unshare --net`), die Firewall des Hosts bleibt unberührt.

Unter echtem systemd prüft `sudo NODE_FROM_HOST=1 bash scripts/test/systemd-container-test.sh`
(benötigt `debootstrap` und `systemd-container`) dieselbe Installation in einem frisch gebooteten
Ubuntu-24.04-Container: `--with-deps`, Dienste, Absturz-Neustart, Backup/Restore, Update/Rollback,
Neustart des Containers mit Autostart, Deinstallation und `--purge`. Der Container teilt sich das
Netz mit dem Host; das Skript richtet keine Firewall ein und vergleicht die nftables des Hosts vorher
und nachher. Nur auf einem Test- oder Entwicklungsrechner ausführen. Ohne `NODE_FROM_HOST=1` wird
Node.js über NodeSource installiert. Mit `SUITE=resolute` wird Ubuntu 26.04 gebaut. Das braucht
einen Testrechner mit cgroup v2, sonst bricht das Skript mit „Container bootet nicht mit systemd“
ab und meldet den Test als fehlgeschlagen.
