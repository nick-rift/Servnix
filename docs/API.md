# API-Referenz

Basis-URL: `http://127.0.0.1:3000` (Server bindet standardmäßig nur an localhost, siehe
[INSTALLATION.md](INSTALLATION.md) für den SSH-Tunnel-Zugriff von einem entfernten PC aus).
Alle Endpunkte sind per HTTP Basic Auth geschützt, sobald `DASHBOARD_PASSWORD_HASH` in `.env` gesetzt ist.
Alle Endpunkte sind zusätzlich per App-Ebene-Rate-Limiting geschützt (`429` bei zu vielen
Anfragen, siehe `GET /api/hardening/status`).

## Netzwerk-Zugriff

Jede Anfrage aus einem nicht erlaubten Netz (siehe `DASHBOARD_ALLOWED_NETWORKS`,
`DASHBOARD_PUBLIC_ACCESS`) wird vor der Anmeldung abgewiesen: API-Pfade mit
`403 {"error":"network-not-allowed"}`, Seiten mit `403` und kurzem Text. Loopback ist immer
erlaubt.

## Anmeldung (`AUTH_MODE=session`)

### `POST /api/auth/login`
`{ "username", "password", "mfa"? }` → setzt das Session-Cookie (HttpOnly, SameSite=Lax,
Secure bei HTTPS) und das separate CSRF-Cookie (SameSite=Strict). SameSite=Lax ist nötig,
damit der geschützte OAuth-Rückweg per Top-Level-GET die Sitzung erhält. Fehlversuche werden
protokolliert und begrenzt.

### `POST /api/auth/logout`
Widerruft die Session.

### `GET /api/auth/me`
`{ "authenticated": true, "user": { "username", "role" }, "expiresAt": "…", "idleExpiresAt": "…", "idleTimeoutMinutes": 30 }`
– `expiresAt` ist die absolute Höchstdauer (12 h), `idleExpiresAt` das Ende bei weiterer Inaktivität.

**Inaktivität:** Nach `SESSION_IDLE_TIMEOUT_MINUTES` (Standard 30, erlaubt 5–720) ohne Aktivität
antwortet jede geschützte Anfrage mit `401`. Aktivität sind schreibende Anfragen und Anfragen mit
dem Header `X-Servnix-Activity: 1`; Lese-Abfragen ohne den Header verlängern nicht. Kritische
Aktionen (Freigaben, Rücknahmen, KI-Keys) verlangen unabhängig davon Passwort und MFA.

## Health

### `GET /api/health`
```json
{ "ok": true, "uptime": 123.4 }
```

## Scans

### `GET /api/scan/status`
Immer `200`: `{ "available": false, "timestamp": null }` bzw. `{ "available": true, "timestamp": "…" }`.
Das Dashboard nutzt das für einen ehrlichen Leerzustand („Noch kein Scan vorhanden“) ohne 404.

### `GET /api/scan/latest`
Letzten gespeicherten Scan-Report zurückgeben. `404`, wenn noch kein Scan gelaufen ist.

### `POST /api/scan`
Führt einen vollständigen Scan aus (Firewall, TLS, Header, Website-Sicherheit, Dependencies,
System) und speichert ihn als neuesten Stand. Body optional:
```json
{ "sslHost": "meine-domain.de", "targetUrl": "https://meine-domain.de" }
```
Antwort: vollständiges Scan-Objekt inkl. `score` und `webVulnerabilities` (öffentlich erreichbare
sensible Dateien, gefährliche HTTP-Methoden, CORS-Fehlkonfiguration, Directory-Listing,
Versions-Banner).

## Firewall

### `GET /api/firewall/status`
Rohdaten des Firewall-Scans (Servnix-nftables, ufw, offene Ports, fail2ban, DDoS-Kernel-Parameter).

### `POST /api/firewall/servnix/:action`
`:action` ∈ `install | enable | disable | status`. Läuft über den Agenten (bzw. `sudo`). `install`
und `enable` machen vorher die **Vorprüfung** ([FIREWALL.md](FIREWALL.md)). Bei Blockern wird nichts
angewendet, `ok` ist `false` und `stdout` enthält den Bericht mit Dienst, Port und fehlender Regel.
```json
{ "action": "status", "ok": true, "stdout": "...", "stderr": "" }
```

### `GET /api/v1/firewall/preflight`
Letzter Vorprüf-Snapshot des Agenten (jede angemeldete Rolle):
`{ snapshot: { ok, active, blockers[], warnings[], endpoints[], plan, proposal, pendingConfirm:{deadline}|null, stale }, management }`.
Das Bestätigungs-Token wird nie ausgeliefert.

### `POST /api/v1/firewall/preflight/refresh`
Admin (Session-Modus). Der Agent prüft neu, nur lesend.

### `POST /api/v1/firewall/proposal/apply`
Admin, **Re-Auth Pflicht**: `{ "hash": "<16 hex>", "approve": true, "password": "…", "mfa": "123456" }`.
Der Hash muss zum aktuellen Vorschlag passen (sonst 409 `proposal-changed`). Der Agent prüft erneut
und wendet mit 120 Sekunden Bestätigungsfrist an. Fehler: 400 `explicit-approval-required` /
`invalid-hash`, 401 `reauth-failed`, 403 `admin-required`/`mfa-required`.

### `POST /api/v1/firewall/confirm`
Admin: Behält die neuen Regeln (das Token liegt nur serverseitig vor).

### `POST /api/v1/firewall/rollback`
Admin, Re-Auth Pflicht (`{ password, mfa? }`): stellt den Stand vor der letzten Änderung wieder her.

### Sichere Befehlsleiste

`GET /api/v1/command-center/catalog` liefert den festen Katalog der im Dashboard angebotenen
Servnix-Aktionen. `POST /api/v1/command-center/execute` führt ausschließlich eine Katalog-ID
aus – niemals Shell-Text. Status ist lesend; Firewall-Änderungen verlangen `approve: true`,
Admin-Rechte und Re-Auth mit `{ password, mfa? }`. Unterstützt werden öffentliche TCP-/UDP-
Ports sowie interne Regeln mit einem geprüften CIDR-Netz, zum Beispiel:

```json
{
  "command": "firewall-internal-add",
  "params": { "proto": "tcp", "port": 3306, "network": "10.8.0.0/24" },
  "approve": true,
  "password": "…",
  "mfa": "123456"
}
```

Interne Regeln werden nie als öffentliche Ports gerendert. Der Root-Agent validiert den Auftrag
beim Beanspruchen erneut und führt nur die fest erlaubten Firewall-Skripte aus.

Für den Honeypot stehen zusätzlich `honeypot-enable` (mit `{ "port": 2222 }`) und
`honeypot-disable` (ohne Parameter) im Katalog. `honeypot-enable` startet den Köder im Root-Agenten
und gibt denselben TCP-Port nach der Vorprüfung öffentlich frei; es ist keine direkte Dashboard-
Prozessaktion. Beide Befehle verlangen `approve: true`, Admin-Rechte und Re-Auth. Die Einstellung
wird dauerhaft gespeichert, sofern `HONEYPOT_ENABLE` und `HONEYPOT_PORT` nicht in `.env` oder
systemd fest vorgegeben sind.

### `POST /api/shield/engage`
Lockdown nur mit `{ "confirm": true, "acknowledge": "public-services-unavailable" }`. Ohne diese
Angaben kommt 428 mit `warning` (nur die Allowlist erhält Zugriff; Website, Mail, DNS und andere
öffentliche Dienste fallen aus), der `allowlist` und den erkannten `publicServices`.

## OPNsense

### `GET /api/opnsense/config`
```json
{ "configured": true, "host": "https://opnsense.example.local" }
```

### `GET /api/opnsense/test`
Echter Verbindungstest gegen die OPNsense-API.
```json
{ "connected": true, "info": { "...": "..." } }
```

### `GET /api/opnsense/rules`
Firewall-Regeln von OPNsense (`/api/firewall/filter/search_rule`).

### `GET /api/opnsense/health`
System-Health von OPNsense (`/api/diagnostics/system/system_information`).

### `POST /api/opnsense/block-ip`
```json
{ "ip": "203.0.113.5" }
```
Fügt die IP zum OPNsense-Alias `servnix_blocklist` hinzu (Alias muss in OPNsense existieren).

## Servnix Guard (Blockliste & Security-Events)

### `GET /api/blocklist`
Gibt die aktuelle Blockliste zurück (Objekt, Key = IP):
```json
{
  "203.0.113.5": {
    "reason": "SSH-Bruteforce: 8 fehlgeschlagene Logins in 10 Minuten",
    "source": "guard-ssh",
    "blockedAt": "2025-01-01T12:00:00.000Z",
    "nftSynced": true,
    "opnsenseSynced": false
  }
}
```

### `POST /api/blocklist`
Sperrt eine IP manuell. Private/Loopback-Adressen werden abgelehnt (Selbstaussperr-Schutz).
```json
{ "ip": "203.0.113.5", "reason": "Manueller Verdacht" }
```
Antwort enthält separat, ob die nftables- und OPNsense-Synchronisierung tatsächlich geklappt
hat (`nft.ok`, `opnsense.ok`) – es wird kein Erfolg vorgetäuscht, der nicht stattgefunden hat.

### `DELETE /api/blocklist/:ip`
Entsperrt eine IP wieder (nftables-Sync automatisch). **Hinweis:** Ein automatisches Entfernen
aus einem OPNsense-Alias ist nicht implementiert – dafür müsste die Alias-Item-UUID aufgelöst
werden. Wurde die IP über OPNsense gesperrt, muss sie dort manuell entfernt werden.

### `GET /api/security-events?limit=100`
Protokoll aller Sperrungen (`block`), Entsperrungen (`unblock`) und erkannten USB-Geräte
(`usb-detected`), neueste zuerst.
```json
[
  { "timestamp": "2025-01-01T12:00:00.000Z", "type": "block", "ip": "203.0.113.5", "reason": "...", "source": "guard-ssh", "nftSynced": true, "opnsenseSynced": false }
]
```

## SSH-Echtzeit

### `GET /api/ssh/events?limit=300`
Strukturierte SSH-Ereignisse aus `journalctl` (Fallback `/var/log/auth.log`, `/var/log/secure`)
der letzten `SSH_LIVE_WINDOW_MINUTES` (Standard 24h), neueste zuerst, plus Statistik
(`counts`, `uniqueIps`, `topIps`, `topUsers`, `timeline` je Stunde) und optionaler Geodaten.
```json
{
  "events": [{ "ts": 1763208000000, "type": "failed", "method": "password", "user": "root", "ip": "203.0.113.5", "port": 5122 }],
  "stats": { "counts": { "accepted": 2, "failed": 120, "invalid": 40, "closed": 9 }, "uniqueIps": 17, "topIps": [], "topUsers": [], "timeline": [] },
  "geo": { "203.0.113.5": { "country": "…", "countryCode": "XX", "city": "…", "org": "…" } },
  "source": "journalctl",
  "warning": null
}
```
`type` ∈ `accepted | failed | invalid | closed` (Pre-Auth-Abbruch).

### `GET /api/ssh/sessions`
Aktive Sitzungen (`who`): `{ "available": true, "sessions": [{ "user", "tty", "since", "from" }] }`

### `GET /api/ssh/geo?ips=1.2.3.4,5.6.7.8`
Geolokalisierung öffentlicher IPs – **Standard aus**: ohne `GEO_LOOKUP=true` antwortet der
Endpunkt mit `{}` und fragt nichts nach außen. Eingeschaltet: nur HTTPS an `GEO_LOOKUP_URL`
(Vorgabe `https://ipwho.is/{ip}`) über den gehärteten Client, höchstens 20 neue IPs je Aufruf,
6 h Cache; private/LAN-/Loopback-IPs werden nie gesendet.

### `GET /api/v1/geo/status`
Nur Status, keine Anfrage nach außen:
`{ "enabled": false, "active": false, "provider": "ipwho.is", "valid": true, "reason": null, "transfersIpsTo": null }`.
`transfersIpsTo` ist nur gesetzt, wenn wirklich übertragen wird; bei unzulässiger URL
(`reason`: `https-required`, `credentials-in-url`, `port-not-allowed`, `ip-literal-not-allowed`,
`host-not-allowed`, `placeholder`, `invalid-url`) wird nichts gesendet.

### `GET /api/live` (Server-Sent Events)
Ein dauerhafter Stream fuer das Dashboard. Events:
- `ssh` – neue SSH-Ereignisse (`{ events, geo, source, warning, initial }`)
- `stats` – aktualisierte 24h-Statistik
- `blocklist` – `{ blocked, events }` sobald sich Blockliste oder Security-Events aendern
- `pulse` – alle `SSH_LIVE_INTERVAL_SECONDS` (Standard 4s): Load, RAM, Uptime, Hostname, aktive Sitzungen
- `error` – Fehlermeldung aus dem Stream

## Dashboard-Härtung

### `GET /api/hardening/status`
Gibt den tatsächlich aktiven Schutzstatus der Dashboard-App zurück (keine Fake-Werte):
```json
{
  "securityHeaders": true,
  "dashboardAuth": true,
  "loginBruteforceProtection": { "maxFailures": 5, "windowMinutes": 10 },
  "rateLimiting": { "maxRequests": 120, "windowSeconds": 60 },
  "guardAllowlistConfigured": true,
  "hostBinding": "127.0.0.1"
}
```


## Servnix Intelligence – Sentinel (ausschließlich lesend)

Der Sentinel ist der lokale, regelbasierte Sicherheitskern (rules-only, ohne KI, ohne
API-Key, ohne Internet). Die Analyse läuft im Agenten; das Dashboard **liest nur**.

**Grenzen dieser Etappe:**

- Es gibt **nur `GET`-Endpunkte**. `POST`/`PUT`/`PATCH`/`DELETE` auf
  `/api/v1/intelligence/*` antworten mit `404` – auch für Admins mit gültigem
  CSRF-Token. Triage (Status ändern) und Maßnahmen folgen erst in einer späteren,
  eigens freigegebenen Etappe.
- Keine Firewall-Änderung, keine Sperre, keine KI-Anbindung.
- Authentifizierung wie bei allen Endpunkten: ohne gültige Anmeldung `401`
  (Session-Modus und Basic-Modus mit `DASHBOARD_PASSWORD_HASH`). Die Rolle
  `readonly` darf alle Intelligence-Endpunkte lesen.
- Eingaben werden geprüft (`400` bei ungültiger ID/Status), unbekannte IDs liefern
  `404`. Fehlerantworten enthalten keine Interna.
- Beweiszeilen sind bereits beim Einlesen bereinigt und geschwärzt (Passwörter,
  Tokens, API-Keys, private Schlüssel). Logdaten sind untrusted input – Clients
  müssen sie als Text darstellen, nie als HTML.

### `GET /api/v1/intelligence/status`

Gesamtzustand des Sentinel. **Ohne bisherigen Lauf** ehrlich leer – nichts wird als
„ok" dargestellt:

```json
{
  "mode": "rules-only",
  "ai": { "status": "not_implemented", "note": "…" },
  "enabled": true,
  "intervalSeconds": 60,
  "lastRun": null,
  "stale": null,
  "note": "Noch kein Sentinel-Lauf gespeichert. Der Sentinel laeuft im Servnix-Agenten (servnix-agent).",
  "sources": {},
  "scenarios": { "total": 16, "byStatus": {} },
  "incidents": { "open": 0, "acknowledged": 0, "active": 0, "bySeverity": {} },
  "autoActions": false,
  "recommendationsRequireApproval": true
}
```

Nach einem Lauf enthält `lastRun` `runId`, `at`, `ageSec`, `durationMs`,
`detections`, `opened`, `updated`, `suppressed`, `errors`. `stale: true`, wenn der
letzte Lauf älter als drei Intervalle ist (läuft der Agent?). `sources` nennt je
Quelle `status` (`available` · `not_configured` · `unavailable`), `reason`,
`origin`, `quality` und Zeilenstatistik.

### `GET /api/v1/intelligence/scenarios`

Katalog aller 16 Detection Scenarios: `{ "mode": "rules-only", "scenarios": [ … ] }`.
Je Scenario: `id`, `name`, `description`, `affectedService`, `evidenceSource`,
`threshold` (`value`, `default`, `unit`, `env`), `windowSec`, `baseConfidence`,
`severity`, `maxSeverity`, `status`, `statusReason`, `cooldownSec`, `dedup`,
`allowedResponse`, `rollback`, `implementation`, `plannedParts`.

`status` stammt aus dem letzten Lauf (`active` · `not_configured` ·
`unavailable`). Ohne Lauf: `"unknown"` mit `statusReason: "Noch kein Sentinel-Lauf"`.

### `GET /api/v1/intelligence/scenarios/:id`

Ein Scenario: `{ "scenario": { … } }`. `400` bei ungültigem ID-Format
(erlaubt: `SN-XXX-000`), `404` bei unbekannter ID.

### `GET /api/v1/intelligence/incidents`

Sentinel-Incidents, neueste zuerst: `{ "filter": { … }, "incidents": [ … ] }`.

| Parameter | Werte | Standard |
|---|---|---|
| `status` | `open` · `acknowledged` · `resolved` · `false_positive` | alle |
| `scenarioId` | z. B. `SN-WEB-004` | alle |
| `limit` | 1–500 | 100 |

Je Incident u. a.: `incidentId`, `dedupKey`, `scenarioId`, `entityType`,
`entityKey`, `affectedService`, `status`, `severity`, `confidence`,
`confidenceBreakdown`, `firstSeen`, `lastSeen`, `detections`, `lastCount`,
`peakCount`, `threshold`, `windowSec`, `suppressed`, `evidence`, `details`,
`recommendation` (immer `auto: false`), `sources`, `createdAt`, `updatedAt`,
`closedAt`, `reopenedFrom` sowie das berechnete Feld `active` (Treffer im letzten
Zeitfenster). Ohne Incidents: `"incidents": []`. Ungültiger `status` oder
`scenarioId` → `400`.

### `GET /api/v1/intelligence/incidents/:id`

Ein Incident mit Beweisen, Konfidenz-Aufschlüsselung, Empfehlung und dem
zugehörigen Scenario: `{ "incident": { … }, "scenario": { … } }`. `400` bei
ungültigem ID-Format, `404` bei unbekannter ID.

### `GET /api/v1/intelligence/runs?limit=20`

Die letzten Analyseläufe (neueste zuerst, `limit` 1–100, Standard 20):
`{ "runs": [ { "runId", "startedAt", "finishedAt", "durationMs", "sources",
"scenarios", "detections", "opened", "updated", "suppressed", "errors" } ] }`.
Gespeichert werden höchstens 500 Läufe. Ohne Lauf: `"runs": []`.

## Agent-Status (`GET /api/v1/agent/status`)

`status`: `protected` · `limited` · `attack` · `emergency` · `stale` (veraltete Daten) und – ohne
lebenden Agenten, nie grün – `agent_down` · `agent_stale` · `agent_not_installed` ·
`agent_unreachable` · `agent_unknown`. Zusätzlich:

- `agentState`: `active` | `down` (sauber gestoppt oder Heartbeat älter als 10 min bzw. 10
  Intervalle) | `heartbeat_stale` (Heartbeat überfällig, aber jünger) | `not_installed` (kein
  Heartbeat und keine `servnix-agent.service`-Unit) | `unreachable` (Heartbeat-Datei nicht
  lesbar) | `unknown` (Heartbeat ungültig, z. B. Zeit in der Zukunft)
- `heartbeatReason`: `ok` | `stale` | `stopped` | `missing` | `unreadable` | `invalid`
- `agentRunning`, `lastHeartbeat`, `heartbeatAgeSec`, `activeIncidents`, `seriousIncidents`,
  `protectionMode`, `blockedIps`, `lastAction`, `serverId`, `publicIp`

Der Agent markiert seinen Heartbeat beim sauberen Beenden (SIGTERM/SIGINT) als gestoppt.

## Backups (`GET /api/v1/backups`, nur lesend)

Nur Metadaten der Archive im Backup-Ordner (`SERVNIX_BACKUP_DIR`, sonst `<repo>/backups`):
`{ "available": true, "dir": "…", "items": [ { "name": "servnix-backup-<zeit>.tar.gz", "size": 2048, "at": "…" } ], "beforeRestore": 1, "create": "node server/cli-backup.js create", "auto": false }`.
Ohne Ordner: `"reason": "no-backup-dir"`; nicht lesbar: `"available": false, "reason": "no-permission"`.
Archivinhalte werden nie gelesen; Erstellen/Wiederherstellen nur per CLI.

## DDoS-Lage (`GET /api/v1/availability/ddos`, nur lesend)

Was sich **lokal** messen lässt – Beobachtung, keine Aktion. Jede Prüfung hat
`status`: `ok` · `warn` · `crit` · `not_configured` · `unavailable` (nie geraten).

```json
{ "at": "…", "auto": false,
  "checks": [ { "id": "syncookies", "status": "ok", "value": 1, "detail": "…" } ],
  "recommendations": [ { "id": "external-probe", "title": "…", "how": "…",
                         "auto": false, "websiteOfflineRisk": false } ],
  "upstream": { "status": "warn", "provider": null, "detail": "…" },
  "limitation": "…" }
```

Prüfungen (`id`): `syncookies` (`net.ipv4.tcp_syncookies`, Backlog, somaxconn),
`synRecv` (halboffene Verbindungen aus `/proc/net/tcp{,6}`), `conntrack`
(Belegung `nf_conntrack`, ab 80 % `warn`, ab 90 % `crit`), `connPerIp` (höchste
Verbindungszahl je entfernter IP, Schwelle `DDOS_CONN_PER_IP_WARN`, Loopback zählt
nicht), `reverseProxy` (laufendes nginx/HAProxy/Caddy/Traefik/Apache; bei nginx
`limit_req`/`limit_conn` aus `/etc/nginx`, Kommentare zählen nicht), `opnsense`
(nur ob der Adapter eingerichtet ist), `externalProbe` (`AVAILABILITY_PROBE_URL`),
`upstream` (vorgelagerter Schutz, erkannt an Antwort-Headern der öffentlichen URL:
Cloudflare, Fastly, Akamai, CloudFront, Bunny, Sucuri, Azure Front Door, Gcore).
Eine lokale oder fehlende URL ergibt `unavailable`/`not_configured`, **nie** `ok`.
Ohne erkannten Anbieter: `warn` mit „Kein vorgelagerter DDoS-Schutz erkannt“.

Empfehlungen sind **nur Vorschläge** (`auto:false`): `enable-syncookies`,
`conntrack-max`, `connection-limit` (mit `targets`), `nginx-rate-limit`
(`websiteOfflineRisk:true`), `external-probe`, `upstream-ddos`. Servnix führt
keine davon aus; eine Einzel-IP-Sperre geht nur über **Entscheidungen** (manuelle
Freigabe). Fehler: `500 { "error": "ddos-posture-unavailable" }`.

## Patch-Stand (`GET /api/v1/patches`, nur lesend)

Der Agent sammelt den Stand etwa 60 s nach dem Start und dann alle 6 Stunden in
`<Datenordner>/patch-status.json` (0640); das Dashboard liest nur diese Datei.

Vor der ersten Prüfung:
`{ "available": false, "reason": "not-collected-yet", "note": "…", "auto": false, "installs": false }`

Danach:
`{ "available": true, "at": "…", "auto": false, "installs": false,
   "items": [ { "id": "apt", "status": "crit", "detail": "…", "data": { "total": 3, "security": 2, "securityPackages": ["…"], "listsAgeDays": 1 } } ] }`

Punkte (`id`): `apt` (Simulation `apt-get -s dist-upgrade`; `crit` bei Sicherheitsupdates,
`warn` bei Paketlisten älter als 7 Tage), `kernel` (laufend vs. neuester installierter
Kernel, `rebootRequired`), `nginx`, `openssh`, `docker` (installierte Version, ob ein Update
ansteht), `mailcow` (Alter des letzten Updates unter `MAILCOW_DIR`), `npm`
(`npm audit` der Servnix-Abhängigkeiten), `trivy` (optional), `certificates` (Ablauf unter
`LETSENCRYPT_LIVE_DIR`; unter 7 Tagen `crit`, unter 21 Tagen `warn`), `services` (fehlgeschlagene
Units, `needrestart` falls installiert), `autoUpdates` (nur Anzeige, ob unattended-upgrades
eingerichtet ist). Status wie bei der DDoS-Lage; fehlende Werkzeuge ergeben
`not_configured`, nie `ok`. Servnix installiert nichts und startet nichts neu.

## Entscheidungen (`/api/v1/decisions`)

Manueller Freigabe-Workflow (Etappe 4). Lesen darf jede angemeldete Rolle. Schreiben nur
im Session-Modus, Rolle `admin`, mit CSRF-Token + Origin, nicht im Readonly-Modus
(`SERVNIX_DB_READONLY=1` → 403). Sentinel und Copilot rufen diese Routen nie auf.

| Methode | Pfad | Zweck |
|---|---|---|
| GET | `/api/v1/decisions?limit=50` | Liste, `management` (darf ich freigeben?), freigebbare Arten, geschützte Ports, TTL-Grenzen |
| GET | `/api/v1/decisions/:id` | eine Entscheidung (Status wird beim Lesen abgeleitet: `expired`, `preview-expired`) |
| GET | `/api/v1/decisions/incidents/:incidentId/suggestions` | Vorschlag zu einem Incident: Regel (maßgeblich) + Copilot-Hinweis; erzeugt nichts |
| POST | `/api/v1/decisions/preview` | Dry-Run: `{ kind:"block_ip", params:{ip}, ttlSeconds?, incidentId?, analysisId?, source? }` → 201 |
| POST | `/api/v1/decisions/:id/approve` | `{ approve:true, confirmHash, password, mfa?, reason? }` → Ausführung |
| POST | `/api/v1/decisions/:id/reject` | Vorschau verwerfen |
| POST | `/api/v1/decisions/:id/rollback` | `{ password, mfa? }` → manuelles Rollback |

**Vorschau-Antwort (Auszug):** `status` (`proposed` oder `blocked`), `preview.change`,
`preview.service`, `preview.affectedService`, `preview.risk`, `preview.offlineImpact`
(`website`, `dashboard`, `ssh`, `mail`, `text`), `preview.ttlSeconds`,
`preview.expiresIfApprovedNow`, `preview.rollback`, `preview.backup`,
`preview.healthchecks`, `preview.auto:false`, `guard` (`ok`, `codes`), `previewHash`,
`approvalExpiresAt` (10 min).

**Status:** `proposed` · `blocked` (Guard) · `applying` · `applied` · `rolledback`
(automatisch nach Healthcheck-Fehler oder manuell) · `expired` (Ablauf, vom Agenten
zurückgenommen) · `preview-expired` · `rejected` · `failed` (nichts geändert, z. B.
Backup fehlgeschlagen) · `rollback-failed`. Nach der Freigabe zusätzlich `backup`,
`healthchecks[]`, `reachability.before/after`, `actionId`, `expiresAt`, `agentPending`.

**Fehler:** 400 `kind-not-allowed` (z. B. `emergency_lockdown`, `close_port`,
`tighten_ratelimit`), `invalid-ip`, `invalid-ttl` (300–86400 s), `unknown-param`,
`explicit-approval-required`; 401 `reauth-failed`, `mfa-invalid`, `mfa-replay`;
403 `mfa-required`, `admin-required`, `read-only`, `decisions-require-session-mode`, CSRF;
409 `preview-mismatch`, `preview-expired`, `not-approvable`, `not-rollbackable`;
429 `reauth-locked`.

**Geändert:** `POST /api/v1/actions/apply` führt ausführbare Aktionen nicht mehr aus
(409 `approval-required`); nur Helper-Aktionen werden weiter ehrlich als Vorschau
protokolliert – geschützte Ports werden vorher abgewiesen.

## KI-Provider (`/api/v1/ai/*`)

Optional, Standard aus. **Lesen** darf jede angemeldete Rolle. **Ändern** nur `admin` im
`AUTH_MODE=session` mit CSRF-Token (`X-CSRF-Token`) und passendem `Origin`, nach
**Re-Auth** (`POST /api/v1/ai/reauth`, gültig 5 Minuten für diese Sitzung). Im Basic-Modus
und mit `AI_MANAGEMENT_LOCKED=true` antworten alle ändernden Endpunkte mit `403`.
**API-Keys werden nie zurückgegeben** – nur `configured`/`pending`/`rejected`.

### Offizielle ChatGPT-Abo-Verbindung

Für berechtigte ChatGPT-Konten kann der Administrator im Dashboard eine offizielle
OAuth/PKCE-Verbindung starten. Der Start liefert nur eine Autorisierungs-URL:

    POST /api/v1/ai/connect/openai/start

Antwort: authorizationUrl und redirectUri. Die Rückleitung erfolgt einmalig über
GET /auth/callback und leitet danach ohne Token zurück zum Dashboard. Trennen:

    POST /api/v1/ai/connect/openai/disconnect

Start und Trennen verlangen dieselbe Re-Auth wie andere Provideränderungen. Die
Statusantwort enthält bei dieser Verbindung auth.mode = chatgpt-plan und
auth.connected, aber niemals Access- oder Refresh-Tokens. Ein normales Claude- oder
Google-Abo wird nicht als API-Zugang angenommen.

| Methode | Pfad | Rolle | Re-Auth | Antwort |
|---|---|---|---|---|
| GET | `/api/v1/ai/status` | alle | – | Modus, Gründe, Provider-Status, Limits, Nutzung (ohne Keys) |
| GET | `/api/v1/ai/requests/:id` | alle | – | Ergebnis eines Agent-Auftrags (`pending`/`done`/`unknown`) |
| POST | `/api/v1/ai/reauth` | admin | – | `{ ok, validUntil, mfaUsed }` |
| PUT | `/api/v1/ai/settings` | admin | ja | Status |
| PUT | `/api/v1/ai/providers/:id` | admin | ja | `{ ok, key, provider }` |
| DELETE | `/api/v1/ai/providers/:id` | admin | ja | `{ ok, key, status }` |
| POST | `/api/v1/ai/providers/:id/test` | admin | – | `202 { requestId }` |
| POST | `/api/v1/ai/providers/:id/models` | admin | – | `202 { requestId }` |

`:id` ist `openai`, `anthropic`, `google-gemini`, `ollama` oder `openai-compatible`.

### `GET /api/v1/ai/status`

```json
{
  "mode": "rules-only",
  "reasons": ["disabled", "untested"],
  "enabled": false, "forceDisabled": false, "managementLocked": false,
  "activeProvider": "openai", "privacyMode": "strict", "copilot": "disabled",
  "settings": { "analysisIntervalMinutes": 60, "maxTokensPerRequest": 1024, "dailyTokenLimit": 50000,
                "maxRequestsPerHour": 20, "timeoutSeconds": 30, "maxRetries": 1, "monthlyCostLimit": 5 },
  "usage": { "hourRequests": 0, "dayTokens": 0, "monthRequests": 0, "monthCostEstimate": 0, "limits": { "…": "…" } },
  "providers": {
    "openai": { "model": "<MODELL-ID>", "baseUrl": null, "needsKey": true,
                "key": { "configured": true, "source": "agent-store", "problem": null },
                "modelStatus": "untested", "test": null, "models": null, "target": { "kind": "cloud", "allowed": true } }
  },
  "management": { "allowed": true, "reason": null },
  "reauthValidUntil": null
}
```

`schedule` (vom Agenten gemeldet, sonst `null`): `{ lastRunAt, nextRunAt, outcome
(skipped|idle|done|stopped|error), reason, analyzed, skippedDuplicates, candidates }`.

`mode` ist nur `"ai"`, wenn KI aktiviert ist, kein Not-Aus gilt und das Modell des aktiven
Providers **erfolgreich getestet** wurde. `modelStatus`: `untested` | `available` |
`unavailable`. `reasons`: u. a. `disabled`, `force-disabled`, `no-provider`, `model-missing`,
`key-missing`, `untested`, `model-unavailable`, `ollama-not-allowed`, `local-not-allowed`.

### `POST /api/v1/ai/reauth`

Body `{ "password": "…", "mfa": "123456" }` (`mfa` nur, wenn MFA aktiv; TOTP- oder
Wiederherstellungscode). Fehler: `401` `reauth-failed` | `mfa-required` | `mfa-invalid` |
`mfa-replay` (Code bereits verwendet – nächsten Code abwarten), `429 reauth-locked` (nach 5
Fehlversuchen 15 Minuten) bzw. `429 mfa-locked`. Fehlversuche landen ohne Passwort im Login-Protokoll.

### `PUT /api/v1/ai/settings`

Erlaubte Felder: `enabled` (bool), `activeProvider`, `privacyMode` (`strict`|`standard`),
`scheduledAnalysis` (bool, Standard `false`; wirksam nur mit `AI_ENABLED=true` in der
Agent-Umgebung),
`analysisIntervalMinutes` (15–1440), `maxTokensPerRequest` (64–8192), `dailyTokenLimit`
(1000–5000000), `maxRequestsPerHour` (1–500), `timeoutSeconds` (5–120), `maxRetries`
(0–3), `monthlyCostLimit` (0–10000 USD). Unbekannte Felder → `400 unknown-field`; außerhalb
der Grenzen → `400 out-of-range` mit `field`.

### `PUT /api/v1/ai/providers/:id`

Erlaubte Felder: `model` (frei, `[A-Za-z0-9._:/@+-]`, max. 200), `baseUrl` (nur
`openai-compatible`), `priceInputPerMTok`, `priceOutputPerMTok` (USD je 1 Mio. Tokens),
`apiKey` (write-only, 8–512 druckbare Zeichen; nicht für `ollama`). Das gilt für
`openai`, `anthropic`, `google-gemini` und `openai-compatible`. Die Base-URL wird vor
dem Speichern gegen SSRF geprüft (`400 url-not-allowed` mit `reason`, z. B.
`ip-blocked:private`, `ip-blocked:metadata`, `scheme-not-allowed`, `local-not-allowed`); der
Agent prüft vor jeder Verbindung erneut. `key`: `configured` (Agent hat gespeichert),
`pending` (noch keine Bestätigung), `rejected`, `null` (kein neuer Key). `503
agent-not-ready`, wenn der Agent den Übergabe-Ordner noch nicht angelegt hat.

### `POST /api/v1/ai/providers/:id/test` und `…/models`

Stößt im Agenten einen echten Verbindungstest (Modell-Liste + minimale JSON-Antwort) bzw.
einen Modellabruf an – mit denselben SSRF-, TLS-, Timeout-, Retry- und Limit-Regeln wie
jede andere Anfrage. Ergebnis über `GET /api/v1/ai/requests/:id`, z. B.
`{ "state": "done", "result": { "action": "test", "provider": "openai", "ok": true, "status": "available", "latencyMs": 412, "modelListed": true } }`.

## Einstellungen (`/api/settings`)

`GET /api/settings` liefert je Schlüssel `value`, Typ/Grenzen, `source`
(`environment` | `settings` | `default`) und `locked`. `POST /api/settings` speichert nur
ungesperrte Schlüssel; ein Schlüssel, den die Server-Umgebung setzt, wird mit `400` und
„wird von der Server-Umgebung (.env/systemd) gesetzt und ist hier gesperrt“ abgelehnt
(die ganze Änderung wird dann nicht gespeichert). Priorität: `docs/SECURITY.md`.

## Servnix Copilot (`/api/v1/ai/copilot/*`, nur lesend)

| Methode | Pfad | Rolle | Antwort |
|---|---|---|---|
| GET | `/api/v1/ai/copilot/analyses?limit=20` | alle | `{ analyses: [...] }` (neueste zuerst, max. 100) |
| GET | `/api/v1/ai/copilot/incidents/:id` | alle | `{ analysis }` – letzte Analyse oder `null` |
| POST | `/api/v1/ai/copilot/incidents/:id/analyze` | admin (Session, CSRF) | `202 { requestId }` → Ergebnis über `GET /api/v1/ai/requests/:id` |

Die Analyse läuft im Agenten. Ergebnis (`analysis.result`):

```json
{
  "incidentId": "…", "scenarioId": "SN-SSH-001", "status": "ok", "source": "ai",
  "summary": "…", "severity": "high", "modelSeverity": "high", "ruleSeverity": "high",
  "confidence": 0.7, "modelConfidence": 0.9, "ruleConfidence": 0.7,
  "evidence": [{ "ref": "E1", "text": "<Originalbeleg>", "note": "…" }],
  "affectedService": "ssh", "possibleImpact": "…",
  "recommendedNextStep": { "type": "block_ip", "target": "203.0.113.9", "description": "…" },
  "canTakeWebsiteOffline": false, "requiresApproval": true, "rollbackAvailable": true,
  "auto": false, "executable": false,
  "expiration": "…", "dataSources": ["journald"], "uncertainty": "…", "basis": "measured",
  "injectionSuspected": false, "notes": ["Konfidenz des Modells (0.9) auf die Regel-Konfidenz (0.7) begrenzt."]
}
```

`status`: `ok` | `insufficient-evidence` (Text: „Insufficient evidence — manual investigation
required.“) | `fallback` (`source: "rules-only"`, `reason` z. B. `disabled`, `untested`,
`unknown-evidence`, `schema-mismatch`, `rate-limit`). `recommendedNextStep.type`: nur
`observe` | `review` | `check_service` | `block_ip`. Ungültige Incident-ID → `400`.
