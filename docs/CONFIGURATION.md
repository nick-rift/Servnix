# Servnix – Konfiguration

Alle Einstellungen mit Kommentaren stehen in [`.env.example`](../.env.example). Diese Seite
erklärt, wo Konfiguration liegt, was Vorrang hat und welche Werte für typische Einsätze wichtig
sind. Prüfen, ohne etwas zu ändern: `./scripts/doctor.sh`.

## Wo und mit welchem Vorrang

1. **Umgebung des Dienstes** (z. B. systemd `Environment=`)
2. **`.env` im Repository** – wird unabhängig vom Arbeitsverzeichnis gelesen
   (`server/lib/loadEnv.js`); Rechte `0600`. Für Tests: `SERVNIX_ENV_FILES=<datei,…>`.
3. **Dashboard → Einstellungen** (`settings.json` im Datenordner)

Ein Schlüssel, der in Umgebung oder `.env` steht, **sperrt** die gleichnamige
Dashboard-Einstellung (dort steht dann „aus der Server-Umgebung (.env/systemd) – dort ändern“). Wer eine
Einstellung im Dashboard ändern möchte, entfernt die Zeile aus `.env` und startet die Dienste
neu. `.env.example` enthält einige Werte bereits aktiv (z. B. `GUARD_ALLOWLIST`, `SHIELD_AUTO`,
`AUTO_UPDATE`, `RATE_LIMIT_*`, `HONEYPOT_*`, `USB_*`); nach `install.sh` sind diese deshalb zunächst gesperrt.

Nach Änderungen an `.env`: `sudo systemctl restart servnix-agent servnix-dashboard`.

## Wichtige Einstellungen

| Bereich | Variable | Standard | Bedeutung |
|---|---|---|---|
| Anmeldung | `AUTH_MODE` | `session` (Vorlage) | Konten, MFA, Rollen `admin`/`readonly`, Freigaben; `basic` nur für Altinstallationen |
| | `SESSION_SECRET` | zufällig (`install.sh`) | nie teilen, nie ausgeben |
| | `SESSION_COOKIE_SECURE` | `auto` | `true` hinter HTTPS-Proxy |
| | `SESSION_IDLE_TIMEOUT_MINUTES` | `30` | Abmeldung nach Inaktivität (5–720); Höchstdauer bleibt 12 h |
| | `TRUSTED_PROXIES` | leer | nur bei Reverse-Proxy: dessen Adresse(n) |
| Dashboard-Zugriff | `DASHBOARD_BIND_ADDRESS` / `DASHBOARD_PORT` | `127.0.0.1` / `3000` | siehe [DASHBOARD-ACCESS.md](DASHBOARD-ACCESS.md) |
| | `DASHBOARD_ALLOWED_NETWORKS` | private Netze | wer zugreifen darf |
| | `DASHBOARD_PUBLIC_ACCESS` | `false` | öffentliche IPs → 403, auch über Proxy |
| | `DASHBOARD_ALLOWED_HOSTS` | leer | zusätzliche Host-Header (Proxy-Name) |
| Daten | `SERVNIX_DATA_DIR` | `server/data` | Datenbank, Konten, Heartbeat |
| | `SERVNIX_BACKUP_DIR` | `backups/` | Backups und Backup-Anzeige |
| | `SERVNIX_AGENT_SECRETS_DIR` | `/var/lib/servnix/agent-secrets` | KI-Keys (root, 0700) |
| Schutz | `PROTECTION_MODE` | `recommend` | nichts automatisch; `safe_auto` = Opt-in für automatische Einzel-IP-Sperren (Tabelle in SECURITY.md) |
| | `GUARD_ALLOWLIST` | leer | **vor** Sperren die eigene Management-IP eintragen |
| Firewall | `/etc/nftables.servnix/config.json` | Standardwerte | erlaubte TCP-/UDP-Ports, Dienste, Netze, interne Dienste; nur root, nur nach Vorprüfung ([FIREWALL.md](FIREWALL.md)) |
| | `SHIELD_AUTO` | `false` | pauschaler Lockdown nur beobachten; automatisch nur mit `true` **und** `PROTECTION_MODE=full_auto`/`emergency` |
| Verfügbarkeit | `AVAILABILITY_URL`, `AVAILABILITY_PROBE_URL` | leer | Website-URL; externe Prüfung von einer anderen Maschine |
| | `DDOS_CONN_PER_IP_WARN` | `100` | Warnschwelle Verbindungen je IP (nur Anzeige) |
| Patch-Stand | `MAILCOW_DIR`, `LETSENCRYPT_LIVE_DIR` | Standardpfade | nur Anzeige |
| KI | `AI_ENABLED` | `false` | Zeitplan des Copilot im Agenten |
| | `AI_FORCE_DISABLED` | `false` | harter Not-Aus für jede KI-Anfrage |
| | `AI_OLLAMA_ALLOWED`, `AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED` + `_PORT` | aus | lokale Modelle nur auf `127.0.0.1` (Ollama, LM Studio, vLLM) |
| Updates | `AUTO_UPDATE` | `false` | Servnix selbst automatisch aktualisieren (nicht empfohlen) |
| | `SERVNIX_UPDATE_CHECK` | `true` | `false`: kein `git fetch` durch den Agenten |
| Externe Dienste | `GEO_LOOKUP` | `false` | `true`: öffentliche IPs per HTTPS an einen Drittanbieter (`GEO_LOOKUP_URL`, Vorgabe `https://ipwho.is/{ip}`) |
| | `SERVER_PUBLIC_IP` | leer | gesetzt: keine Abfrage der öffentlichen IP |

## Typische Profile

**Nur im Heimnetz:** `DASHBOARD_BIND_ADDRESS=<LAN-IP>`, `DASHBOARD_ALLOWED_NETWORKS=192.168.1.0/24`,
`DASHBOARD_PUBLIC_ACCESS=false`, Port in der Firewall nur fürs LAN öffnen.

**Hinter einem Reverse-Proxy mit TLS:** Dashboard bleibt auf `127.0.0.1`, `TRUSTED_PROXIES=127.0.0.1`,
`SESSION_COOKIE_SECURE=true`, `DASHBOARD_ALLOWED_HOSTS=<name>`, `DASHBOARD_ALLOWED_NETWORKS`
für die erlaubten Client-Netze.

**Ohne KI:** nichts zu tun – Standard. Endgültig: `AI_FORCE_DISABLED=true`.

**Automatische Sperren (Opt-in):** `PROTECTION_MODE=safe_auto` – vorher die eigene Management-IP in `GUARD_ALLOWLIST`. Standard ist `recommend` (keine Automatik, Freigaben im Dashboard möglich).

**Offline / ohne Internet:** `SERVNIX_UPDATE_CHECK=false`, `SERVER_PUBLIC_IP=<ip>` (Geo-Lookup ist ohnehin aus).
