# Servnix Intelligence – Gesamtplan (Architektur & Umsetzung)

> **Status:** Plan freigegeben · **Branch:** `servnix-intelligence` · `main` und der
> Live-Server bleiben unangetastet.
> **Stand:** Etappe 1 – Servnix Sentinel (rules-only) ist auf dem Branch umgesetzt und
> getestet (Abschnitt 6.12); Review und Merge stehen aus. Etappe 2 startet erst nach Freigabe.
> Dieses Dokument wird nach **jeder** Etappe aktualisiert (Abschnitt 13: Änderungsprotokoll).

---

## Inhalt

1. Ziel und unverhandelbare Grundsätze
2. Ausgangslage – was es schon gibt
3. Gesamtarchitektur und Datenfluss
4. Etappenübersicht (alle 14 Punkte)
5. Pflicht nach jeder Etappe (Definition of Done)
6. Etappe 1 im Detail – Sentinel-Kern, Collector, Parser, Scenarios, Incidents
7. Etappe 2 – KI-Provider-Gateway und sichere Provider-Konfiguration
8. Etappe 3 – Servnix Copilot (Erklärungen, Empfehlungen, Zusammenfassungen)
9. Etappe 4 – Decisions & Remediation mit manueller Freigabe
10. Etappe 5 – Dashboard- und Website-Überarbeitung, Logo und Branding
11. Etappe 6 – Installation und Dokumentation
12. Etappe 7 – Tests, Sicherheitsreview, Rollback-Prüfung
13. Änderungsprotokoll dieses Plans
14. Später notwendige Änderungen an Dashboard, Logo, Website, README, Installation
15. Offene Entscheidungen

---

## 1. Ziel und unverhandelbare Grundsätze

Servnix Intelligence besteht aus zwei klar getrennten Teilen:

| Teil | Rolle | Pflicht? |
|---|---|---|
| **Servnix Sentinel** | lokaler, regelbasierter, deterministischer Sicherheitskern | **ja** – läuft immer, ohne KI, ohne API-Key, ohne Internet |
| **Servnix Copilot** | optionale KI: analysieren, erklären, priorisieren, empfehlen | **nein** – standardmäßig aus, jeder verbindet seinen eigenen Anbieter |

Grundsätze für **alle** Etappen:

1. **rules-only ist vollständig.** Ohne KI, ohne API-Key und ohne Internet funktionieren Erkennung, Incidents und Empfehlungen komplett. Ohne konfigurierten Anbieter ist automatisch `rules-only` aktiv.
2. **Nichts Bestehendes wird entfernt oder verschlechtert.** Guard, Shield, Firewall, Korrelation, Aktionen, Availability, Score, Backups, Healthchecks, Rollback, MFA, RBAC und das Dashboard bleiben; alle bestehenden Tests bleiben grün.
3. **KI darf nur analysieren, erklären und empfehlen.** Sie führt nie Shell-Befehle aus und ändert nie selbst Firewall-Regeln, SSH-Zugänge, Webports, Dienste, Benutzer, Passwörter oder Dateien.
4. **Jede riskante Aktion braucht manuelle Freigabe** – mit Dry-Run, Vorschau, Backup, Healthcheck, RBAC, MFA (falls aktiv), Rollback und Erreichbarkeitsprüfung danach.
5. **Kein API-Key** erscheint je im Frontend, in Logs, Fehlermeldungen, Auditdaten, Screenshots oder im Git-Repository.
6. **Keine erfundenen Daten.** Fehlende Quellen heißen ehrlich `not_configured` / `unavailable`; nichts wird grün geschönt. Keine 100-%-Versprechen.
7. **Management-Zugang und Website sind geschützt.** Nie automatische Sperre von SSH, Dashboard, 80/443 oder Mail-Ports; nie automatischer Emergency-Lockdown.
8. **Logdaten sind untrusted input** (User-Agents, Pfade, Mailheader, alle externen Texte).
9. **Eigene Servnix-Identität.** Nichts von CrowdSec (Logo, Texte, Assets, Layout) wird übernommen – nur die allgemeine Idee eines Security-Operations-Dashboards.
10. **Arbeitsweise:** nur auf `servnix-intelligence`, kleine getestete Schritte, nach jeder Etappe Tests + Liste geänderter Dateien + aktualisierter Plan.

---

## 2. Ausgangslage – was es schon gibt (wird wiederverwendet)

| Vorhanden | Datei | Nutzung |
|---|---|---|
| Manipulationssicheres Event-Modell (Hash-Kette) | `server/lib/events.js` | Audit für Sentinel/Copilot (eigene Typen) |
| SQLite + idempotente Migrationen + Datei-Fallback | `server/lib/db.js` | neue Migrationen nur anhängen |
| SSH-/Portscan-Erkennung mit reinen Parsern | `server/lib/intrusionDetection.js` | Zeitstempel-/IP-Logik |
| Web-Angriffsmuster | `server/lib/webAttackDetection.js` | `classifyLine()` |
| Live-Verbindungen, SYN_RECV, Top-Quellen | `server/lib/network.js` | `connections()` |
| Ist-Zustand + Baseline-Drift | `collectors.js`, `baseline.js` | Egress- und Konfig-Scenarios |
| Management-Allowlist (IPv4/IPv6/CIDR/DDNS) | `server/lib/allowlist.js` | Sicherheitsfilter |
| Aktions-Framework (Dry-Run → Guard → Backup → Audit → Healthcheck → Auto-Rollback) | `server/lib/actions.js` | einziger Weg für Aktionen ab Etappe 4 |
| Auth: Basic oder Session + MFA + RBAC + CSRF, global vor allen Routen | `server/index.js`, `sessionAuth.js` | neue Endpunkte automatisch geschützt |
| Agent als systemd-Dienst, unabhängig vom Dashboard | `server/agent.js` | Sentinel-/Copilot-Jobs |
| Read-only-Nachweis gegen den laufenden Server | `scripts/verify-readonly.cjs` | wird je Etappe erweitert |

**Zwei Befunde, die das Design bestimmen:**

- `correlation.js` löst bei Konfidenz ≥ 0,8 **automatisch** `block_ip` aus, sobald Events vom Typ `ssh-bruteforce`, `portscan`, `web-exploit` … vorliegen. → Sentinel und Copilot schreiben **nie** solche Typen, sonst entstünde eine versteckte Auto-Sperre.
- `agentStatus.compute()` zählt offene High/Critical-Einträge der bestehenden `incidents`-Tabelle für den großen Statusbereich. → Sentinel bekommt **eigene Tabellen**, damit sich die Gesamtanzeige nicht unbemerkt verändert.

---

## 3. Gesamtarchitektur und Datenfluss

```
System- und Web-Logs · Live-Zustände · Audit-Events
        │
        ▼
  Collector                     (Etappe 1)  sentinel/sources.js
        ▼
  Parser & Normalisierung       (Etappe 1)  sentinel/parsers.js, eventModel.js, redact.js
        ▼
  Detection Scenarios           (Etappe 1)  sentinel/scenarios.js, engine.js
        ▼
  Incident + Deduplizierung     (Etappe 1)  sentinel/incidents.js
        ▼
  Konfidenzbewertung            (Etappe 1)  sentinel/confidence.js
        ▼
  Empfehlung (rules-only)       (Etappe 1)  sentinel/safety.js        ── immer auto:false
        │
        ├──► optional: Servnix Copilot (Etappe 3)
        │       nur zeitgesteuert oder bei wichtigen Incidents,
        │       über das Provider-Gateway (Etappe 2), Ausgabe = strukturierte Empfehlung
        ▼
  Decision (Vorschau)           (Etappe 4)  actions.preview()
        ▼
  Manuelle Admin-Freigabe       (Etappe 4)  RBAC + MFA + Begründung
        ▼
  Remediation-Adapter           (Etappe 4)  actions.apply() → nftables / nginx / fail2ban / OPNsense
        ▼
  Healthcheck + Erreichbarkeit + Rollback   (bestehend, erweitert)
```

Komponenten-Grenzen:

| Komponente | läuft in | darf |
|---|---|---|
| Sentinel | Agent (root) | Logs/Zustände **lesen**, eigene Tabellen schreiben, `sentinel-*`-Audit |
| Provider-Gateway | Agent (Analysen) + Dashboard (nur Status/Test) | ausgehende HTTPS-Anfragen an den **vom Nutzer gewählten** Anbieter |
| Copilot | Agent (geplante Analysen), Dashboard („Ask Servnix" auf Anfrage) | Incidents lesen, Empfehlungen speichern |
| Decisions/Remediation | Dashboard → Aktions-Framework → Agent | **nur nach Freigabe** bestehende Aktionsarten ausführen |
| Dashboard | nicht-root | anzeigen, Triage, Freigaben anstoßen |

---

## 4. Etappenübersicht (alle 14 Punkte)

Nummerierung seit 2026-12-31 nach der Roadmap (Etappen 2–12):

| Etappe | Inhalt | Status |
|---|---|---|
| **1** | Sentinel-Kern rules-only + Härtung (Read-only-Snapshot, Login-Protokoll, SECURITY.md) | **umgesetzt auf Branch** |
| **2** | KI-Provider-Gateway; OpenAI, Anthropic/Claude, Google Gemini, Ollama, OpenAI-kompatibel; Dashboard-Seite „KI-Provider"; Recovery-CLI | **umgesetzt auf Branch, Review offen** |
| **3** | Servnix Copilot (Erklärungen, Beweise, Unsicherheit, strukturiertes JSON, Prompt-Injection-Schutz) – nur lesend | **umgesetzt auf Branch, Review offen** |
| **4** | Decisions & Remediation über das Aktions-Framework mit manueller Freigabe | geplant |
| **5** | Visuelle Fertigstellung: Dashboard auf Production-UI-Niveau, Logo und Branding, Landingpage, Installationsseite, README-Screenshots (Details 10.1) | **nicht umgesetzt** |
| **6** | Logo und Branding – **in Etappe 5 enthalten** | siehe 5 |
| **7** | Interne Dashboard-Adresse (`DASHBOARD_BIND_ADDRESS`, `DASHBOARD_ALLOWED_NETWORKS`, …) | geplant |
| **8** | Öffentliche Servnix-Website | geplant |
| **9** | Installation und Updates (geprüfte Doku) | geplant |
| **10** | DDoS und Verfügbarkeit (ehrlich, kein „Cloudflare-Ersatz") | **später, nicht vorhanden** |
| **11** | Automatische Sicherheitsupdates (zuerst nur Inventar und Empfehlungen) | **später, nicht vorhanden** |
| **12** | Abschlussprüfung und Produktionsbericht | geplant |

Jede Etappe ab 2 startet erst nach deiner ausdrücklichen Freigabe. Etappe 2 beginnt erst,
wenn die Härtungspunkte (Read-only-Snapshot, Login-Protokoll mit Quell-IP, `docs/SECURITY.md`)
abgeschlossen und dokumentiert sind. DDoS-Schutz (10) und automatische Sicherheitsupdates (11)
sind eigene spätere Etappen und werden bis dahin nirgends als vorhandene Funktion dargestellt.

---

## 5. Pflicht nach jeder Etappe (Definition of Done)

Nach **jeder** Etappe werden alle Bereiche geprüft. Ist ein Bereich nicht betroffen,
steht das mit Begründung im Etappenbericht – er wird nicht stillschweigend übersprungen.

| Bereich | Prüfung / Aktualisierung |
|---|---|
| Dashboard | neue/angepasste Ansichten, ehrliche Lade-/Fehler-/Leer-/Nicht-verfügbar-Zustände |
| Navigation | neue Punkte korrekt eingeordnet, nichts Bestehendes verloren |
| Logo und Branding | konsistent mit dem Servnix-Brand (ab Etappe 5 verbindlicher Leitfaden) |
| Öffentliche Landingpage | Feature-Liste und Status-Badges (Available/Optional/Monitor-only/Experimental/Planned) ehrlich nachziehen |
| Installationsseite | nur Befehle, die im Repo wirklich funktionieren |
| README.md + README.en.md | inhaltsgleich auf Deutsch und Englisch |
| `docs/API.md` | jeder neue Endpunkt mit Methode, Pfad, Rechten, Wirkung |
| `CHANGELOG.md` | Eintrag unter `[Unreleased]` |
| `.env.example` | jede neue Variable mit sicherem Standardwert und Kommentar |
| Tests | neue Tests + alle bestehenden grün (`npm test`), ab Etappe 1 auch `npm run verify:readonly` |
| Sicherheit & Datenschutz | `docs/SECURITY.md`: neue Grenzen, Datenflüsse, Aufbewahrung |
| Dieser Plan | Status, Änderungsprotokoll, offene Punkte |

---

## 6. Etappe 1 im Detail – Sentinel-Kern (rules-only)

### 6.1 Umfang

Collector, Parser/Normalisierung, Detection-Scenarios, Incident-System mit
Deduplizierung und Cooldown, Konfidenzbewertung, Sicherheitsfilter für
Empfehlungen, Migration, Agent-Job, lesende API, CLI, Tests, Dokumentation.
**Keine KI, keine API-Keys, keine automatischen Firewall-Änderungen, keine UI.**

Teilschritte: **1a** Event-Modell, Schwärzung, Collector · **1b** Parser ·
**1c** Scenarios & Engine · **1d** Incidents, Dedup, Cooldown, Konfidenz, Sicherheitsfilter ·
**1e** Migration, Agent-Job, API, CLI, Doku, `verify:readonly`.

### 6.2 Design-Entscheidungen

- **D1 Eigene Tabellen** `sentinel_incidents`, `sentinel_runs` (Gesamtstatus bleibt unverändert, s. Abschnitt 2).
- **D2 Nur `sentinel-*`-Audit-Typen** (`sentinel-incident-opened`, `-escalated`, `-status`); ein Test stellt sicher, dass keiner ein Korrelations-Signal ist.
- **D3 Analyse im Agenten, Dashboard liest nur.** Nur der Agent (root) kann Kernel-/Auth-Logs lesen. Manueller Test über `node server/cli-sentinel.js`.
- **D4 Wiederverwendung** bestehender reiner Funktionen; bestehende Module werden nicht umgeschrieben.
- **D5 Ehrlicher Status** je Quelle und Scenario: `available` · `not_configured` · `unavailable` · `planned`.
- **D6 Deterministisch:** Zeit, Quellen und Store werden injiziert; keine Zufallswerte in der Bewertung.
- **D7 Keine Aktionen:** Empfehlungen sind Daten mit `auto: false`, `requiresApproval: true`.

### 6.3 Neue und geänderte Dateien

Neu: `server/lib/sentinel/{index,eventModel,redact,sources,parsers,scenarios,engine,confidence,incidents,safety,store}.js`,
`server/cli-sentinel.js`, `test/sentinel-*.test.js`.

Geändert (nur additiv): `server/lib/db.js` (Migration `m005_sentinel` + Methoden
+ Read-only-Modus), `server/agent.js` (Hintergrundjob über `startJob()`, abschaltbar,
fehlertolerant), `server/index.js` (ausschließlich lesende Endpunkte),
`scripts/verify-readonly.cjs`, `.env.example`, `README.md`, `README.en.md`,
`docs/API.md`, `CHANGELOG.md`. *(Umgesetzt ohne `package.json`-Script und ohne
Triage-Endpunkt – s. 6.12.)*

### 6.4 Datenmodell

**Normalisiertes Sentinel-Event** (nur im Speicher):

```js
{
  source: 'sshd'|'auth'|'kernel-scan'|'nginx'|'mail'|'dashboard-auth',
  kind: 'ssh-auth-failure'|'ssh-invalid-user'|'pam-auth-failure'|'sudo-auth-failure'
      |'scan-attempt'|'http-request'|'mail-auth-failure'|'dashboard-login-failure',
  at: 1798725287000,            // aus dem Log; Zeilen ohne lesbaren Zeitstempel zählen NICHT
  sourceIp: '203.0.113.9'|null, user: 'root'|null, service: 'ssh'|'nginx'|…,
  attrs: { port, method, path, status, userAgent, tags },
  raw: '<bereinigt, geschwärzt, max. 512 Zeichen>',
  untrusted: true
}
```

**Scenario-Definition** – alle Pflichtfelder: `id`, `name`, `description`,
`affectedService`, `evidenceSource`, `threshold`, `windowSec`, `baseConfidence`,
`severity`, `status`, `cooldownSec`, `dedup`, `allowedResponse`, `rollback`,
plus reine Funktion `evaluate(input, ctx)`.

**Migration `m005_sentinel`:**

```sql
CREATE TABLE IF NOT EXISTS sentinel_incidents (
  rowid INTEGER PRIMARY KEY AUTOINCREMENT,
  incidentId TEXT UNIQUE NOT NULL, dedupKey TEXT NOT NULL, scenarioId TEXT NOT NULL,
  entityType TEXT, entityKey TEXT, affectedService TEXT,
  status TEXT NOT NULL,          -- open | acknowledged | resolved | false_positive
  severity TEXT NOT NULL, confidence REAL NOT NULL,
  firstSeen TEXT NOT NULL, lastSeen TEXT NOT NULL,
  detections INTEGER NOT NULL DEFAULT 1, lastCount INTEGER, peakCount INTEGER,
  suppressed INTEGER NOT NULL DEFAULT 0,
  evidence TEXT, confidenceBreakdown TEXT, recommendation TEXT, sources TEXT,
  createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL, closedAt TEXT
);
CREATE INDEX IF NOT EXISTS idx_sentinel_inc_key ON sentinel_incidents(dedupKey, status);
CREATE INDEX IF NOT EXISTS idx_sentinel_inc_status ON sentinel_incidents(status);
CREATE TABLE IF NOT EXISTS sentinel_runs (
  rowid INTEGER PRIMARY KEY AUTOINCREMENT, runId TEXT UNIQUE NOT NULL,
  startedAt TEXT NOT NULL, finishedAt TEXT, durationMs INTEGER, sources TEXT,
  detections INTEGER, opened INTEGER, updated INTEGER, suppressed INTEGER, errors TEXT
);
```

Migrationen 1–4 bleiben unberührt; `sentinel_runs` wird auf 500 Läufe begrenzt.

### 6.5 Scenario-Katalog

Standardschwellen orientieren sich an den bestehenden Guard-Werten; alle per `.env` änderbar.

| ID | Scenario | Quelle | Standard | Etappe 1 |
|---|---|---|---|---|
| SN-SSH-001 | SSH-Brute-Force | journald `sshd`/`sshd-session`, Fallback `auth.log`/`secure` | 8 / 10 min je IP | gebaut |
| SN-DASH-001 | Fehlgeschlagene Dashboard-Logins | Audit `auth-login-failure` | 5 / 10 min je Benutzer | gebaut (nur `AUTH_MODE=session`, sonst `not_configured`) |
| SN-SCAN-001 | Portscan | nftables-Kernel-Log `servnix-scan-attempt` | 15 Ports / 5 min je IP | gebaut |
| SN-SCAN-002 | Ungewöhnlich viele Zielports | wie oben | 6 Ports / 10 min je IP, nur beobachten | gebaut |
| SN-WEB-001 | Wiederholte 404 + Exploit-Anfragen | nginx access log | 20 / 10 min je IP | gebaut |
| SN-WEB-002 | Verdächtige HTTP-Methoden | nginx access log | 3 / 10 min je IP | gebaut |
| SN-WEB-003 | Ungewöhnliche User-Agents | nginx access log | 5 / 10 min je IP | gebaut |
| SN-WEB-004 | Wiederholte Zugriffe auf sensible Pfade | nginx access log | 5 / 10 min je IP | gebaut |
| SN-AUTH-001 | Authentifizierungsfehler | journald `sudo`/`su`/`login`, Fallback `auth.log` | 5 / 10 min je Nutzer | gebaut |
| SN-MAIL-001 | Ungewöhnliche Mailserver-Logins | Postfix/Dovecot-Log (`SENTINEL_MAIL_LOGS`) | 10 / 10 min je IP | gebaut; ohne Pfad `not_configured` |
| SN-NET-001 | SYN_RECV-Spitzen | `ss` live | ≥ 80 in 2 Proben in Folge | gebaut, nur beobachten (Shield bleibt zuständig) |
| SN-NET-002 | Zu viele Verbindungen einer Quelle | `ss` live | ≥ 100 je IP | gebaut; **nie** Website-/Port-Sperre |
| SN-NET-003 | Ungewöhnliche Egress-Verbindungen | `collectors.egress()` vs. Baseline | neues Ziel | gebaut; ohne Baseline `not_configured` |
| SN-WEB-005 | Fehlgeschlagene TLS-/Webchecks | bestehende Availability-Checks | 2 Fehlschläge in Folge | gebaut; ohne Ziel `not_configured`; Takt 5 min |
| SN-CFG-001 | Verdächtige Konfigurationsänderungen | Baseline-Drift (Nutzer, SSH-Keys, Dienste, Ports) | jede Abweichung | gebaut; ohne Baseline `not_configured`; Datei-Hashes `planned` |
| SN-SVC-001 | Veraltete oder fehlerhafte Dienste | `systemctl --failed` | jeder fehlgeschlagene Dienst | gebaut für „fehlerhaft"; „veraltet" `planned` |

### 6.6 Konfidenzmodell

```
confidence = min(0.95, baseConfidence × strength × sourceQuality)
strength      = min(1, 0.7 + 0.3 × (count / threshold − 1))   → 0,70 an der Schwelle, 1,00 ab 2× Schwelle
sourceQuality = 1.00 vollständige Quelle · 0.85 Fallback/übersprungene Zeilen · 0.90 Live-Stichprobe
```

Obergrenze 0,95: Regeln liefern Indizien, keine Gewissheit. Jeder Incident enthält
die Aufschlüsselung aller Faktoren. Schweregrad steigt ab 4 × Schwelle um eine Stufe
(bis zur im Scenario erlaubten Maximalstufe).

### 6.7 Deduplizierung und Cooldown

- Dedup-Schlüssel je Scenario (z. B. `SN-SSH-001|203.0.113.9`); höchstens **ein** offener Incident je Schlüssel, weitere Läufe aktualisieren ihn.
- Gleitendes Fenster ohne Doppelzählung: jeder Lauf zählt neu im Fenster; keine kumulativen Zähler über Logzeilen.
- Cooldown nach `resolved`/`false_positive`: neuer Incident erst nach `cooldownSec`; Treffer im Cooldown werden als `suppressed` gezählt.
- Audit nur bei Öffnen, Eskalation und manueller Statusänderung – keine Audit-Flut.
- „Aktiv" wird berechnet (Treffer im letzten Fenster); nichts wird automatisch „gelöst".

### 6.8 Sicherheitsgrenzen

1. Empfehlungen immer `auto: false`, `requiresApproval: true`; kein Aufruf von `actions.apply`, `blockIp`, `nft`, Firewall-Script (statischer Test).
2. Keine Empfehlung betrifft Port 22/SSH-Port, Dashboard-Port, 80/443 oder Mail-Ports.
3. Keine Sperr-Empfehlung für Allowlist-, Admin- oder private LAN-IPs (dort: „prüfen").
4. Nie Emergency-Lockdown.
5. Untrusted input: Steuerzeichen/ANSI entfernt, 512 Zeichen je Zeile, 20 000 Zeilen je Quelle und Lauf, Secrets geschwärzt (Passwörter, Bearer-Tokens, API-Keys, `token=`/`key=`/`secret=`, private Schlüssel).
6. Ressourcen: 60-s-Takt, Überlappungsschutz, Zeitlimits je Quelle; Fehler einer Quelle stoppen weder den Lauf noch den Agenten.

### 6.9 Konfiguration

Umgesetzter Stand (maßgeblich ist `.env.example`):

```dotenv
SENTINEL_ENABLED=true                    # false = Sentinel aus, Rest läuft weiter
SENTINEL_INTERVAL_SECONDS=60             # Untergrenze 15
SENTINEL_MAX_LINES_PER_SOURCE=20000
SENTINEL_NGINX_ACCESS_LOGS=              # leer = /var/log/nginx/access.log, falls vorhanden
SENTINEL_AUTH_LOGS=                      # Fallback, wenn journald nicht lesbar
SENTINEL_MAIL_LOGS=                      # leer = Mail-Scenario "not_configured"
SENTINEL_DRIFT_INTERVAL_SECONDS=600
SENTINEL_WEBCHECK_INTERVAL_SECONDS=300   # Ziel: AVAILABILITY_URL, sonst SCAN_TARGET_URL (localhost = not_configured)
# Schwellen/Fenster je Scenario: SENTINEL_{SSH,DASHBOARD,AUTH,MAIL}_MAX_FAILURES,
# SENTINEL_PORTSCAN_MAX_PORTS, SENTINEL_TARGET_PORTS_MAX, SENTINEL_WEB_{404,METHOD,UA,SENSITIVE}_MAX,
# SENTINEL_SYN_RECV_THRESHOLD, SENTINEL_CONN_PER_SOURCE_MAX, SENTINEL_WEBCHECK_FAILURES,
# SENTINEL_*_WINDOW_MINUTES – SSH/Portscan/Dashboard/SYN fallen auf GUARD_*/DASHBOARD_*/SHIELD_* zurück.
# Intern: SERVNIX_DB_READONLY=1 (strikt lesende Datenbank, setzt die CLI selbst)
```

### 6.10 API

| Methode | Pfad | Wirkung |
|---|---|---|
| GET | `/api/v1/intelligence/status` | Sentinel an/aus, letzter Lauf, Quellenstatus, Modus `rules-only` |
| GET | `/api/v1/intelligence/scenarios` | Katalog mit ehrlichem Status |
| GET | `/api/v1/intelligence/scenarios/:id` | Detail |
| GET | `/api/v1/intelligence/incidents` | Liste (`?status=`, `?scenarioId=`, `?limit=`) |
| GET | `/api/v1/intelligence/incidents/:id` | Detail mit Beweisen, Konfidenz, Empfehlung, Scenario |
| GET | `/api/v1/intelligence/runs` | letzte Analyseläufe |
| ~~POST~~ | ~~`/api/v1/intelligence/incidents/:id/status`~~ | **zurückgestellt** – nach Vorgabe in dieser Phase keine Schreibaktionen; Triage kommt mit Etappe 4 |

Kein Endpunkt führt eine Empfehlung aus. `POST/PUT/PATCH/DELETE` liefern `404`.

### 6.11 Tests

`sentinel-redact`, `sentinel-parsers`, `sentinel-sources`, `sentinel-scenarios`,
`sentinel-incidents`, `sentinel-store`, `sentinel-engine`, `sentinel-safety` –
u. a.: rules-only ohne Key/Internet, keine Fake-Daten, ehrliche Empty States,
Dedup, Cooldown, deterministische Konfidenz, no-auto-action, Website und
Management geschützt, Prompt-Injection-Text bleibt wirkungslos, Migration
idempotent, Agent läuft bei Sentinel-Fehlern weiter, Korrelation wird nicht ausgelöst.

Umgesetzt als: `sentinel-redact`, `sentinel-parsers`, `sentinel-sources`,
`sentinel-scenarios`, `sentinel-incidents` (inkl. Engine und Sicherheitsfilter),
`sentinel-persistence` (Migration + Store-Vertrag), `sentinel-runonce` (Ende-zu-Ende,
Fehlerisolierung, Redaction, Laufzeit-Spione, Agent-Job), `sentinel-readonly`
(echte CLI, keine Daten-/Schemaänderung) und `intelligence-api` (echter Server:
401, Readonly, Empty States, keine Schreibwege). Zusätzlich `verify:readonly`
Abschnitte 8 und 9.

### 6.12 Umsetzungsstand und Abweichungen vom Plan

**Commits auf `servnix-intelligence`:** `7aa2bfa` 1a · `df0ad66` 1b · `a06151a` 1c ·
`dbac6ca` 1d · `e931b97` 1e Persistenz/Orchestrierung/Agent-Job/CLI ·
`2614854` Tests + Read-only-Modus · `4865ee9` lesende API · *dieser Commit* Doku.

**Prüfstand:** `npm test` 360/360 · `npm run verify:readonly` 39/39.

**Abweichungen gegenüber dem ursprünglichen Plan (bewusst, dokumentiert):**

| Bereich | Plan | Umgesetzt | Grund |
|---|---|---|---|
| Triage-Endpunkt | `POST …/incidents/:id/status` | nicht gebaut | Vorgabe: in dieser Phase keine Schreibaktionen |
| `package.json`-Script `sentinel` | geplant | nicht angelegt | Aufruf direkt über `node server/cli-sentinel.js` |
| Datenmodell | Spalten laut 6.4 | zusätzlich `lastDetectedAt`, `threshold`, `windowSec`, `details`, `reopenedFrom`; `sentinel_runs.scenarios` | Nachvollziehbarkeit je Incident/Lauf |
| SN-SCAN-002 | `SENTINEL_MANY_PORTS_MIN` | `SENTINEL_TARGET_PORTS_MAX` (+ `…_WINDOW_MINUTES`) | Benennung im Code |
| Drift-Takt | 300 s | 600 s (`SENTINEL_DRIFT_INTERVAL_SECONDS`) | geringere Last |
| Webcheck-Ziel | eigene `SENTINEL_WEBCHECK_URL` | `AVAILABILITY_URL`, sonst `SCAN_TARGET_URL`; localhost → `not_configured` | eine Quelle der Wahrheit, kein Fehlalarm gegen localhost |
| Lesende CLI | „nichts speichern" | **echter Read-only-Modus** der Datenbank (`SERVNIX_DB_READONLY`) | Befund: Lesender Lauf hatte DB angelegt/migriert – behoben und getestet |
| `docs/SECURITY.md` | Teil der Etappen-Pflicht | noch nicht ergänzt | folgt mit Etappe 2 (dann inkl. Datenflüsse der KI) |

**Read-only-Snapshot (Hardening):** Anfangs legte SQLite beim lesenden Öffnen einer
WAL-Datenbank ohne laufenden Agenten leere Hilfsdateien `-wal`/`-shm` an. Behoben: Im
Read-only-Modus öffnet SQLite die Datenbank im Datenordner nie mehr; Datenbank und WAL
werden nur gelesen, in einen privaten Temp-Ordner kopiert, dort per `quick_check`
geprüft (bis zu 3 Versuche) und beim Beenden gelöscht. Im Datenordner entsteht keine
Datei, und keine Datei ändert Inhalt, Größe, mtime oder ctime – auch bei laufendem
Agenten (Test + `verify:readonly`).

**Nach Etappe 1 nicht betroffen** (Pflicht-Checkliste, Abschnitt 5): Dashboard, Navigation,
Logo/Branding, öffentliche Landingpage und Installationsseite – Etappe 1 hat keine
Oberfläche. Die Landingpage liegt außerhalb des Repositories und wird bei der
Dashboard-/Website-Etappe nachgezogen.

**Arbeitsweise-Lehre:** Zwischenzeitlich haben zwei Sitzungen parallel im selben
Arbeitsverzeichnis gearbeitet. Seitdem gilt: nur eine Sitzung je Repository; vor jeder
Änderung Branch, `git status` und letzten Commit prüfen.

---

## 7. Etappe 2 – KI-Provider-Gateway und sichere Provider-Konfiguration

**Ziel:** Ein serverseitiges Gateway, über das jede Installation optional ihren
**eigenen** Anbieter verbindet. Ohne Konfiguration bleibt `rules-only` aktiv.

**Provider-Interface** (`server/lib/ai/providers/*.js`):

```js
{ id, label, kind: 'cloud'|'local'|'none',
  configured(cfg) → boolean,
  async health(cfg) → 'available'|'unavailable',
  async complete({ system, input, schema, maxTokens, timeoutMs }) → { json, usage } }
```

Adapter: `rules-only` (Standard, kein Netz) · `openai` · `anthropic` (Claude) ·
`google-gemini` (offizielle Gemini-API) ·
`openai-compatible` (eigene Base-URL, z. B. selbst gehostete oder andere Anbieter) ·
`ollama` (lokal, `http://127.0.0.1:11434`). Fehlt Ollama, meldet der Adapter
`unavailable` – Servnix startet und läuft normal.

**Gateway-Regeln:**

- Anfragen **nur serverseitig**; das Frontend spricht nie mit einem Anbieter.
- Standard: `AI_ENABLED=false`, `AI_MODE=rules-only`. Fehlt der Key, ist der Provider unerreichbar, läuft ein Timeout ab oder ist die Antwort ungültig → automatisch rules-only, mit ehrlichem Hinweis.
- Limits: `AI_MAX_REQUESTS_PER_HOUR`, `AI_MAX_TOKENS_PER_REQUEST`, `AI_DAILY_TOKEN_LIMIT`, `AI_MONTHLY_COST_LIMIT` (Schätzung je Modell, konfigurierbar), `AI_TIMEOUT_SECONDS`. Erreichte Limits → rules-only bis zum nächsten Zeitraum.
- KI wird **nicht** pro Logzeile aufgerufen: nur zeitgesteuert (`AI_ANALYSIS_INTERVAL_MINUTES`) oder für Incidents ab einem Schweregrad (`AI_MIN_SEVERITY`); deduplizierte, zusammengefasste Incidents statt Rohlogs.
- Datenschutz-Modus `AI_PRIVACY_MODE=strict` (Standard): IPs/Hostnamen/Benutzernamen pseudonymisiert, Secrets geschwärzt, Eingabelänge begrenzt; `AI_DATA_RETENTION_DAYS` für gespeicherte Analysen.

**SSRF-Schutz für Provider-URLs (harte Anforderung, Freigabe-Bedingung für Etappe 2):**

- Benutzerdefinierte Provider-URLs (`openai-compatible`) werden vor **jeder** Verbindung
  geprüft (`server/lib/ai/urlGuard.js`): nur `https://`, keine Zugangsdaten in der URL,
  keine ungewöhnlichen Ports ohne ausdrückliche Konfiguration.
- **Cloud-Provider** dürfen nie interne Ziele erreichen: Loopback (`127.0.0.0/8`, `::1`),
  private/LAN-Netze (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), Link-Local
  (`169.254/16`, `fe80::/10`), Metadata-Adressen (`169.254.169.254`, `fd00:ec2::254`,
  `metadata.google.internal`), CGNAT (`100.64/10`), Multicast, `0.0.0.0`/`::`,
  reservierte Bereiche, IPv4-mapped/NAT64-Schreibweisen davon, sowie Proxmox- und eigene
  Infrastruktur-Adressen (eigene Server-IPs, Management-Allowlist, konfigurierbare
  Sperrliste z. B. `AI_BLOCKED_HOSTS`).
- Geprüft wird die **aufgelöste** IP (alle A/AAAA-Einträge); verbunden wird nur mit der
  geprüften IP (feste Lookup-Funktion, Schutz gegen DNS-Rebinding). HTTP-Weiterleitungen
  werden nicht verfolgt. Antwortgröße und Zeit sind begrenzt.
- **TLS-Zertifikatsprüfung ist nicht abschaltbar:** kein `rejectUnauthorized:false`, keine
  Option dafür; ein gesetztes `NODE_TLS_REJECT_UNAUTHORIZED=0` führt zur Ablehnung aller
  Provider-Anfragen (rules-only + Warnung).
- **Ollama** ausschließlich als ausdrücklich erlaubter lokaler Provider auf
  `http://127.0.0.1:<port>` – nicht `localhost`-Auflösung, kein LAN-Host, kein anderer
  lokaler Dienst über einen anderen Provider-Typ.
- **Nur ein authentifizierter Admin** darf Provider oder Provider-URL ändern (Rolle
  `admin`, Session + CSRF bzw. CLI als Betreiber); jede Änderung wird ohne Key im Audit
  protokolliert. `readonly` sieht nur den Status.
- **Tests:** jede verbotene Adressklasse (IPv4/IPv6, Dezimal-/Oktal-/Hex-Schreibweisen,
  mapped), DNS-Rebinding (erst öffentlich, dann intern), Weiterleitung auf interne
  Ziele, `http://` für Cloud, Ollama außerhalb von 127.0.0.1, Versuch der
  TLS-Deaktivierung, Änderung durch `readonly`/unauthentifiziert → abgelehnt.

**Eigene API-Keys pro Installation (sicher):**

- Jede Installation hinterlegt **ihren eigenen** Key; es gibt keinen gemeinsamen oder zentralen Servnix-Key, und kein Key wird je an das Servnix-Projekt übertragen.
- Eingabe primär über CLI mit verdeckter Eingabe: `node server/cli-ai.js set-key <provider>` → Datei `server/data/ai-secrets.json` mit Rechten **0600** (alternativ Environment-Variable). Keys nie als Argument (Shell-History/`ps`).
- Optional verschlüsselt im Ruhezustand (lokaler Schlüssel, 0600). Ehrlicher Hinweis: das schützt vor versehentlichem Kopieren/Backup-Leaks, nicht vor einem kompromittierten Root.
- Dashboard zeigt **nur** `configured` / `not configured` / `available` / `unavailable` – nie den Key, auch nicht teilweise. Ein optionales Write-only-Feld im Dashboard kommt nur mit deiner Freigabe.
- Redaction-Schicht vor jedem Log, Audit-Event und jeder Fehlermeldung; Tests prüfen, dass ein bekannter Test-Key nirgends auftaucht. `.gitignore` deckt die Secrets-Datei ab.

**Tests:** jeder Adapter mit Mock (Erfolg, Timeout, Ausfall, ungültige Antwort, fehlende Credentials), Rate-/Token-/Kostenlimit, Fallback, Key-Redaction, kein Key im Frontend-Bundle, SSRF-Schutz (s. o.).

---

### 7.1 Umsetzungsstand Etappe 2 und Abweichungen vom Plan

Umgesetzt in den Commits `1b97829` (2a SSRF/HTTP), `5c50aef` (2b Rechte/Privacy),
`6df10fa` (2c Gateway), `25e2c89` (Fix `/api/live`), `422ef8a` (2d Dashboard/CLI) und
dem Doku-Commit.

- **Keys:** statt `server/data/ai-secrets.json` liegen sie im Agent-Secret-Store
  (`/var/lib/servnix/agent-secrets`, `0700`/`0600`). Grund: Dashboard (nicht-root) und
  Agent (root) teilen den Datenordner; ein Key dort wäre für das Dashboard lesbar.
  Übergabe write-only über `server/data/ai-handoff` (`01730`). Verschlüsselung im
  Ruhezustand wurde **nicht** umgesetzt: mit lokal gespeichertem Schlüssel schützt sie
  nicht vor root und nicht mehr als die Dateirechte.
- **Offene Entscheidung 5 (Write-only-Key-Feld im Dashboard) ist entschieden:** ja, auf
  deine Anforderung – nur Admin, Session-Modus, Re-Auth/MFA, CSRF/Origin.
- **Verbindungstest und Modellabruf laufen im Agenten** (nur er kennt die Keys); das
  Dashboard stößt sie über die Übergabe an und fragt das Ergebnis ab.
- **Lokale OpenAI-kompatible Server** (LM Studio, vLLM) zusätzlich zu Ollama, ebenfalls
  nur `127.0.0.1` und nur per Server-Umgebung. LAN-Ziele bleiben gesperrt.
- **Health/Status:** kein automatischer Hintergrund-Healthcheck (würde ohne Opt-in
  Anfragen senden und Kosten verursachen); „Verbindung testen" ist der Healthcheck.
- **`complete()`** ist vorhanden und getestet, wird aber von keiner Funktion genutzt,
  bis der Copilot (Etappe 3) freigegeben ist.
- **Proxy-IP-Einschränkung bleibt unverändert** und ist als harte Voraussetzung für
  spätere automatische Login-Sperren dokumentiert (zentraler, getesteter
  clientIp-Resolver mit Trusted Proxies, eigene Freigabe).
- **Parallele Sitzung:** `configStore.js`, `usage.js`, Migration `m007` und die lokale
  OpenAI-kompatible Ausnahme stammen aus einer zweiten Sitzung (16:47–16:54), wurden
  übernommen, angepasst und getestet; Backups unter `/home/claude/ai-parallel-backup-*`.

## 8. Etappe 3 – Servnix Copilot (Erklärungen, Empfehlungen, Zusammenfassungen)

**Dashboard-Bereich „Servnix Copilot"** mit Incident-Erklärung, „Ask Servnix",
Sicherheitszusammenfassung für Administratoren und dauerhaftem Hinweis
**„AI suggestions require approval"**. Ist keine KI verfügbar, erscheint eine
deutliche Warnung und die rules-only-Empfehlung bleibt sichtbar.

**Strukturierte Antwort** (JSON-Schema, serverseitig validiert; ungültig → verworfen):
`summary`, `severity`, `confidence`, `evidence[]` (nur Verweise auf echte lokale
Beweise), `affectedService`, `possibleImpact`, `recommendedNextStep`,
`canTakeWebsiteOffline`, `requiresApproval` (immer `true` bei schreibenden Schritten),
`rollbackAvailable`, `expiration`, `dataSources[]`, `uncertainty`, und je Aussage
`basis: measured | suspected | not_verifiable`. Bei zu wenig Beweisen:
**„Insufficient evidence — manual investigation required."**

**Prompt-Injection-Schutz:** feste Trennung Systemprompt ↔ Daten (Logdaten nur als
JSON-Datenfeld, ausdrücklich als untrusted markiert), maximale Eingabelänge,
Secret-/Token-Redaction, Schema-Validierung, keine Ausführung von Text aus Logs,
keine Übernahme KI-generierter Shell-Befehle (werden entfernt/abgelehnt),
Audit-Eintrag für jede Analyse (ohne Key, ohne Rohprompt-Secrets).

**Grenzen:** Copilot erzeugt nur Empfehlungen. Er kann eine Empfehlung höchstens als
*Entscheidungsvorschlag* an Etappe 4 übergeben – nie selbst ausführen und nie einen
Emergency-Lockdown vorschlagen.

**Tests:** Schema-Validierung, Injection-Fixtures in Logs, „Insufficient evidence"-Pfad,
keine Fakten ohne Beweis, no-auto-action, Agent/Sentinel laufen ohne KI weiter.

---

### 8.1 Umsetzungsstand Etappe 3 und Abweichungen

- Copilot auf **Admin-Anforderung** (Dashboard, API, CLI) und – seit 2026-12-31 –
  optional **geplant** (`copilotSchedule.js`, Standard aus): nur mit `AI_ENABLED=true` in
  der Agent-Umgebung, aktivierter KI, Zeitplan-Schalter und getestetem Modell; nur neue
  relevante Incidents (Deduplizierung per Revision), Obergrenze je Lauf, Limits beenden den
  Lauf, Fehler stoppen den Agenten nicht.
- Je Anforderung genau **ein** Incident (keine Sammelanfragen), höchstens 5 Belege.
- Das Modell sieht Pseudonyme (strict); Belege werden im Ergebnis mit dem Originaltext
  angezeigt (aus der Sentinel-DB, dort bereits geschwärzt). `block_ip` nimmt deshalb
  immer das Regel-Ziel.
- Die Copilot-Ansicht ist schlicht im bisherigen Dashboard-Design; die Integration in das
  neue Dashboard gehört zu Etappe 5.

## 9. Etappe 4 – Decisions & Remediation mit manueller Freigabe

> **Stand: umgesetzt** (`server/lib/decisions.js`, `decisionsApi.js`, `protectedTargets.js`,
> `reachability.js`, `agentFwQueue.js`, Migration m009, Dashboard „Entscheidungen“).
> Freigebbar ist bewusst nur `block_ip` mit Ablaufzeit. **Abweichungen vom Plan:**
> `tighten_ratelimit` wird nicht angeboten (wirkt erst nach Neustart, per Healthcheck nicht
> prüfbar); nginx-/fail2ban-/OPNsense-Adapter und die lokale Threat Intelligence sind
> **nicht** umgesetzt und bleiben offen. Die Erreichbarkeitsprüfung ist lokal (siehe
> SECURITY.md, Bekannte Einschränkungen).

**Entscheidungsvorschau** für jede Empfehlung über `actions.preview()`: genaue
Änderung, betroffener Dienst, erwartete Wirkung, Offline-Risiko, Ablaufzeit, Rollback.

**Freigabe-Kette für jede schreibende Aktion:**
1 Dry-Run · 2 genaue Vorschau · 3 betroffener Dienst · 4 erwartete Auswirkungen ·
5 Offline-Risiken · 6 Backup · 7 Healthcheck · 8 manuelle Admin-Freigabe ·
9 RBAC-Prüfung · 10 MFA (falls aktiviert) · 11 Rollback · 12 Erreichbarkeitsprüfung danach.

**Harte Sperren (nicht konfigurierbar):** keine Aktion gegen Port 22/SSH-Port,
Dashboard-Zugang, 80/443, ungeprüfte Mail-Ports; keine Benutzer löschen, Passwörter
ändern, Dienste stoppen, beliebige Skripte/Dateien; kein Emergency-Lockdown durch
Sentinel oder Copilot. Remediation-Adapter nur für bestehende Aktionsarten
(`block_ip` mit TTL, `tighten_ratelimit`, später nginx-/fail2ban-/OPNsense-Adapter mit
eigenem Dry-Run). Ausführung über die bestehende Firewall-Warteschlange des Agenten.

**Lokale Threat Intelligence:** beobachtete und gesperrte Quellen, Wiederholungstäter,
Herkunft (nur lokal berechnet, keine fremde Cloud).

**Tests:** RBAC/MFA bei schreibenden Aktionen, readonly abgewiesen, Dry-Run ändert
nichts, Rollback, Healthcheck-Fehler → Auto-Rollback, geschützte Ports/IPs.

---

## 10. Etappe 5 – Dashboard- und Website-Überarbeitung, Logo und Branding

**Neues einheitliches Servnix-Logo und Branding** (eigene Identität, nichts von CrowdSec):

- Logo-System: Bildmarke, Wortmarke, Kombination, Favicon, Monochrom-Varianten, App-Icon; als optimierte SVGs.
- Design-Tokens als **eine** Quelle für Dashboard und Website: Farben (tiefes Navy/Black, Cyan, Emerald, sehr dezentes Violett), Typografie, Abstände, Radien, Schatten, Status-Farben.
- Markenleitfaden `docs/BRANDING.md` (Verwendung, Schutzzonen, Do/Don't).

**Dashboard:** Navigation Overview · Protection · Incidents · Detection · Decisions ·
Firewall · Availability · Intelligence · AI Providers · Audit Log · Settings.
Intelligence-Seite mit Agent-Status, letzter lokaler/KI-Analyse, aktiven Scenarios,
offenen Incidents, Empfehlungen, gesperrten/beobachteten Quellen, Provider-, rules-only-
und Lokalmodell-Status, KI-Anfragen, Kosten-/Tokenlimit, Privacy-Modus, Aufbewahrung.
Dazu Incident-Timeline, Scenario-Detail, Beweisansicht, Entscheidungsvorschau,
Provider-Einstellungen, „Ask Servnix". Ehrliche Lade-, Fehler-, Leer- und
Nicht-verfügbar-Zustände, keine falschen grünen Zustände, Mobile/Tablet/Desktop,
ruhige Animationen, CSP-konform.

**Interne Dashboard-Adresse:** `DASHBOARD_BIND_ADDRESS`, `DASHBOARD_PORT`,
`DASHBOARD_ALLOWED_NETWORKS`, `DASHBOARD_PUBLIC_ACCESS=false`; keine IP im Code;
bei `0.0.0.0` deutliche Warnung („Listening on all interfaces can expose the
dashboard to the internet. Restrict access with a firewall, VPN or reverse proxy.");
bestehendes `HOST`/`PORT` bleibt kompatibel; Auth, MFA, RBAC, CSRF/Origin, Sessions unverändert.

**Öffentliche Landingpage:** neues Branding, Intelligence-Bereich mit ehrlichen
Status-Badges, kein hart verlinkter privater Dashboard-Link (konfigurierbar).

---

### 10.1 Etappe 5 – verbindlicher Umfang und Definition of Done (Stand 2026-12-31)

**Ist-Stand (31.12.2026, Master-Auftrag Etappen 5/6):**
- **Umgesetzt – Dashboard (Etappe 5):** Navigation mit allen Bereichen (Übersicht,
  Verfügbarkeit, Incidents, Intelligence, Erkennung, Schutz, Firewall, Netzwerk,
  Maßnahmen, Copilot, Entscheidungen, KI-Provider, Audit-Log, Einstellungen) in
  Seitenreihenfolge, einzeilig/wischbar, `aria-current`; neue Bereiche Intelligence
  (Sentinel-Status, Quellen, Incidents mit Filter), Erkennung (Szenarien, Läufe), Audit-Log
  (Filter, Hash-Ketten-Prüfung); Cyan-Akzent statt Neon-Grün, Emerald nur für echte
  OK-Zustände, keine Deko-Emojis/Glows, Nebentext-Kontrast ≥ 4,5:1, Skip-Link,
  reduzierte Bewegung, Checkboxen 18 px, Login DE/EN (Recovery-Codes eingebbar),
  Schutzmodus übersetzt. Browser-Audit 1440/1024/768/390, DE/EN, Leerzustand, langsame API,
  KI-Ausfall, lange IPv6-/Provider-Namen: keine Console-Fehler, kein Überlauf, keine
  doppelten IDs. Echte Screenshots unter `docs/screenshots/` im README.
- **Umgesetzt – Logo und Branding (Etappe 6):** siehe `docs/BRANDING.md`.
- **Umgesetzt – Dashboard-Zugriff im Heimnetz (Etappe 8 des Master-Auftrags):**
  `server/lib/dashboardAccess.js`, `DASHBOARD_BIND_ADDRESS/_PORT/_ALLOWED_NETWORKS/_PUBLIC_ACCESS`,
  siehe `docs/DASHBOARD-ACCESS.md`.
- **Umgesetzt – Installation (Etappe 9):** `docs/INSTALLATION.md`, `website/install.html`,
  `server/cli-backup.js`, Frische-Installationstest (Grenzen: kein systemd-Boot, Paketquellen
  in der Testumgebung gesperrt).
- **Umgesetzt – DDoS-Lage (Etappe 10, nur beobachten):** `server/lib/ddosPosture.js`,
  `GET /api/v1/availability/ddos`, Panel „DDoS-Lage“. Keine automatische Aktion; Einzel-IP-Sperre
  nur über Entscheidungen. Nicht umgesetzt: CDN-/WAF-Adapter, Ausführung von Rate-Limits.
- **Umgesetzt – Patch-Stand (Etappe 11, nur beobachten):** `server/lib/patchStatus.js` im Agenten
  (alle 6 h), `GET /api/v1/patches`, Panel „Updates & Patches“. Nicht umgesetzt: automatische
  Updates (bleiben optional und brauchen vorher Backup, Wartungsfenster, Healthcheck, Rollback,
  kein ungefragter Kernel-Reboot).
- **Umgesetzt – Abschlusstests (Etappe 12):** DB-Upgrade von jedem früheren Stand,
  Secret-Scan (Dateien und Branch-Historie), Browser-Läufe inkl. MFA-Login. Offener Punkt:
  der IPv6-Login-Test wird in der Testumgebung übersprungen (kein `::1`).
- **Umgesetzt – Dokumentation (Etappe 13):** `docs/PRODUCTION-READINESS.md`; alle
  Dokumente auf den Stand der Etappen 1–12 gebracht.
- **Umgesetzt – Release-Vorbereitung:** Test-Attrappen und Branch-Historie bereinigt, neue
  Screenshots, Agent-Zustände, erweiterte Übersicht, Backups/Doku im Dashboard, DNS geschützt,
  Installations-Skripte mit getesteter frischer Installation, Doku-Satz (CONFIGURATION,
  OPERATIONS, UPGRADES, RECOVERY, ARCHITECTURE, THREAT-MODEL).
- **Umgesetzt – Landingpage (Etappe 7):** `website/index.html` (Englisch, statisch, echte Screenshots).
- **Offen:** Komplett-Neubau der
  älteren Panels (Firewall-, Netzwerk-, Guard-Karten) im neuen Kartenraster – sie nutzen die
  neuen Farben/Zustände, ihr Aufbau ist unverändert.

Umfang (Reihenfolge: erst nach den Sicherheits- und Copilot-Etappen):
- bestehendes Dashboard visuell auf Production-UI-Niveau überarbeiten, alle bisherigen
  Funktionen erhalten
- Servnix-Logo und Branding erneuern, `docs/BRANDING.md`
- Intelligence-, Copilot-, KI-Provider- und Decision-Bereiche integrieren
- alte Beispielbilder durch echte Servnix-Screenshots ersetzen; keine Fake-Daten oder
  erfundenen Werte
- Lade-, Fehler-, Leer- und „nicht konfiguriert"-Zustände
- Desktop-, Tablet- und Mobile-Ansicht prüfen; visuelle Prüfung ohne Console-Fehler
- README.md und README.en.md mit neuen Screenshots und Funktionen
- öffentliche Landingpage aktualisieren, Installationsseite ergänzen, Dashboard-Link –
  **Einschränkung aus Etappe 7:** die öffentliche Website verlinkt nie automatisch auf
  eine private Dashboard-IP; der Link führt zur Anleitung (SSH-Tunnel bzw. eigene,
  bewusst konfigurierte Adresse)
- alle neuen UI-Texte in Deutsch und Englisch dokumentieren

**Erst danach** gilt der Branch als „visuell fertig". Dann: Branch pushen und einen Pull
Request gegen `main` erstellen – **nicht direkt mergen**.

## 11. Etappe 6 – Installation und Dokumentation

Konsolidierte, geprüfte Fassung von: Installationsanleitung (`docs/INSTALLATION.md`
+ Installationsseite der Website), `README.md`, `README.en.md`, `docs/API.md`,
`docs/SECURITY.md` (inkl. Datenschutz/Aufbewahrung), `.env.example`, `CHANGELOG.md`.
Pflichtsatz in beiden READMEs:

> *Servnix is not a guarantee of complete security. It improves visibility, detection
> and controlled response, but secure updates, backups, correct network configuration
> and responsible administration remain necessary.*

Nur Befehle, die im Repository tatsächlich funktionieren; jeder Befehl wird vor der
Veröffentlichung in einer frischen Testumgebung ausgeführt.

---

## 12. Etappe 7 – Tests, Sicherheitsreview, Rollback-Prüfung

- Vollständiger Testlauf (`npm test`, `npm run verify:readonly`), Testmatrix aller Anforderungen.
- Unabhängiges Sicherheitsreview (Secrets, Injection, RBAC/MFA, geschützte Ports, Datenflüsse) durch einen separaten Prüfdurchlauf, der den Code nicht selbst geschrieben hat.
- Rollback-Probe: Branch-Stand → Merge → Revert in Testumgebung; Migrationen idempotent; Abschalten über `SENTINEL_ENABLED=false` / `AI_ENABLED=false`.
- Freigabe zum Merge in `main` **nur durch dich**.

---

## 13. Änderungsprotokoll dieses Plans

| Datum | Änderung |
|---|---|
| 2026-12-31 | Gesamtplan erstellt; Etappe 1 detailliert; Etappen 2–7 skizziert |
| 2026-12-31 | Plan freigegeben; Etappe 1 umgesetzt (1a–1e, Tests, Read-only-Modus, lesende API, Doku); Abweichungen in 6.12; offene Punkte 6–8 ergänzt |
| 2026-12-31 | Härtung: Read-only-Snapshot (Punkt 7), Login-Protokoll mit Quell-IP (Punkt 1), `docs/SECURITY.md` |
| 2026-12-31 | Etappe 2: harte SSRF-Anforderung für Provider-URLs ergänzt; DDoS-Schutz (8) und automatische OS-Patches (9) als spätere Etappen aufgenommen |
| 2026-12-31 | Etappe 2 umgesetzt (7.1); Nummerierung nach Roadmap 2–12 (DDoS = 10, Sicherheitsupdates = 11); offene Punkte 9–12 ergänzt |
| 2026-12-31 | Etappe 5 verbindlich festgelegt (10.1): Dashboard, Branding, Landingpage, Screenshots – ausdrücklich noch nicht umgesetzt; Push + PR erst danach |
| 2026-12-31 | Vorbereitungen: Hotfix `/api/live` (PR #38), `settings.js`-Priorität, MFA-Replay-Schutz; Etappe 3 (Copilot, nur lesend) umgesetzt (8.1) |
| 2026-12-31 | Fix doppelte `renderFirewall` + Leerzustand; geplante Copilot-Analysen (Standard aus); offener Punkt 13 |

---

## 14. Später notwendige Änderungen an Dashboard, Logo, Website, README und Installation

**Dashboard** (Etappen 2–5)
- Neue Navigation (11 Punkte, s. Etappe 5) unter Beibehaltung aller bisherigen Ansichten.
- Intelligence-Seite, Incident-Timeline, Scenario-Detail, Beweisansicht.
- AI-Providers-Seite (nur Status, Test-Knopf, kein Key-Klartext).
- Copilot-Bereich mit „AI suggestions require approval" und KI-nicht-verfügbar-Warnung.
- Decisions-Seite mit Entscheidungsvorschau und Freigabe-Dialog (RBAC/MFA).
- Entscheidung, ob Sentinel-Incidents in den großen Statusbereich einfließen.
- i18n DE/EN für alle neuen Texte.

**Logo und Branding** (Etappe 5)
- Neues Logo-System + Favicon + App-Icon, Design-Tokens, `docs/BRANDING.md`.
- Austausch in Dashboard, Login-Seite, Landingpage, README-Kopf, Social-/OG-Bild (PNG).

**Öffentliche Website** (laufend, Schwerpunkt Etappe 5)
- Landingpage ins Repository übernehmen (eigener Ordner, z. B. `website/`, getrennt vom Dashboard – Entscheidung offen).
- Feature-Liste: Sentinel (Available, nach Etappe 1), Copilot/Provider (Optional), Decisions (Available mit Freigabe) – Status ehrlich je Etappe.
- Installationsseite mit den echten Befehlen; konfigurierbarer Dashboard-Link.

**README.md / README.en.md** (je Etappe)
- Abschnitte Sentinel, Scenarios, Incidents, Decisions, Remediation, Copilot, rules-only, Provider (OpenAI, Anthropic, Google Gemini, OpenAI-kompatibel, Ollama), API-Key-Sicherheit, Datenschutz, lokale Datenhaltung, interne Dashboard-Adresse, Firewall-Freigaben, Kosten-/Token-/Rate-Limits, Fallback, KI deaktivieren, Backup/Rollback, Sicherheitsgrenzen, keine 100-%-Garantie, keine automatische Notfallblockierung.

**Installation** (je Etappe)
- Etappe 1: optional `npm run sentinel` (lesender Testlauf), neue `SENTINEL_*`-Variablen.
- Etappe 2: `node server/cli-ai.js set-key …`, Ollama-Hinweise, Rechte 0600.
- Etappe 5: Bind-Adresse/LAN-Zugriff, Firewall-Freigabe für das Heimnetz.

---

## 15. Offene Entscheidungen

1. ~~**IP bei fehlgeschlagenen Dashboard-Logins**~~ – **entschieden und umgesetzt:** eigenes, zeitlich begrenztes Login-Protokoll (`auth_failures`, m006) mit normalisierter Quell-IP, Trusted Proxies nur ausdrücklich konfiguriert; nicht in der Hash-Kette, weil Kettenglieder nicht gelöscht werden können (Aufbewahrungsregel). Siehe `docs/SECURITY.md`.
2. **Mailcow-Logs** liegen im Docker-Container. SN-MAIL-001 braucht eine Logdatei oder später einen Docker-Log-Adapter.
3. **Sentinel im Gesamtstatus** (große Statusanzeige) – Entscheidung in Etappe 5.
4. **Ort der Landingpage** im Repository (`website/`?) – Entscheidung vor Etappe 8 (Website).
5. ~~**Write-only-Key-Feld im Dashboard**~~ – **entschieden und umgesetzt** (Etappe 2, s. 7.1).
6. **Triage-Endpunkt** (Incident bestätigen/lösen/Fehlalarm) – zurückgestellt; Vorschlag: zusammen mit dem Freigabe-Workflow in Etappe 4.
7. ~~**SQLite-Hilfsdateien beim lesenden Öffnen**~~ – **entschieden und umgesetzt:** privater Read-only-Snapshot statt direkter Öffnung (s. 6.12).
8. **Landingpage**: Sentinel ist jetzt „Available (rules-only)" – die Status-Badges der Landingpage (außerhalb des Repos) bei der nächsten Website-Etappe nachziehen.
9. **Fix `/api/live` auf `main`:** separater Hotfix-Branch `hotfix/live-stream-close` aus `main`, PR #38 offen – Merge und Live-Server nur mit deiner Freigabe.
10. ~~**Bestehende Console-Fehler** ohne Scan-Daten~~ – **behoben:** Ursache war eine doppelte Funktion `renderFirewall` (die Firewall-Ansicht wurde nie gerendert); Leerzustand, `GET /api/scan/status`, Regressionstest.
13. ~~**`server/index.js` speichert Scans immer in `server/data`** (unabhängig von `SERVNIX_DATA_DIR`)~~ – **behoben:** eine zentrale Auflösung `server/lib/dataDir.js` für alle Module (Scans, Datenbank, Settings, KI, Identität, Blockliste/Ereignisse, Firewall-Status/-Queue, Shield, Honeypot, USB, Heartbeat); CLIs laden `.env` vorher; `servnix-services.sh`/`servnix-firewall.sh` lösen identisch auf (Umgebung > `.env` > `server/data`, relativ zum Repository). `test/data-dir.test.js` prüft Standard- und eigenen Pfad, einen echten Scan und dass `server/data` unverändert bleibt. Umzug eines bestehenden Datenordners bleibt Etappe 9.
11. ~~**`settings.js` ignoriert `SERVNIX_DATA_DIR`** und überschreibt Umgebungswerte~~ – **behoben:** Umgebung > `settings.json` > Standard, gesperrte Schlüssel im Dashboard, Datenordner beachtet (`docs/SECURITY.md`).
12. ~~**TOTP-Wiederverwendung**~~ – **behoben:** Replay-Schutz pro Benutzer (zuletzt akzeptierter Zeitschritt), gilt für Login, Re-Auth, Einrichtung und Abschaltung.
