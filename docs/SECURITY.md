# Security Policy

Dieses Dokument beschreibt, was Servnix prüft, wie die Sicherheitsgrenzen im Code
umgesetzt sind und was Servnix ausdrücklich **nicht** leistet.

**Inhalt:** Was Servnix prüft · Was Servnix NICHT ist · Datenfluss · Rollen und
Berechtigungen · Agent-/Dashboard-Trennung · Read-only-Verhalten · Login-Protokoll und
Quell-IP · Secret-Redaction · Firewall- und Management-Schutz · Backup, Healthcheck und
Rollback · Vorrang der Einstellungen · KI-Provider: Dateien, Rechte und Bedrohungsmodell · KI-Sicherheitsgrenzen · Geplant, noch nicht vorhanden · Bekannte
Einschränkungen · Schwachstellen melden · Best Practices für den Betrieb

## Was Servnix prüft

Servnix führt bei jedem Scan echte, live ausgeführte Checks aus (siehe `server/lib/*.js`):

- Firewall-Status (eigene nftables-Firewall und/oder ufw), offene Ports
- DDoS-relevante Kernel-Härtung (SYN-Cookies, rp_filter, ICMP-Redirects)
- fail2ban-Status und aktive Jails
- TLS/SSL-Zertifikat, Protokollversion, Cipher, Ablaufdatum
- HTTP-Security-Header (HSTS, CSP, X-Frame-Options, ...)
- npm-/Python-Dependency-Vulnerabilities
- Kernel-/OS-Version, UID-0-Accounts
- **Website-Schwachstellen** (`server/lib/webVulnScan.js`): öffentlich erreichbare sensible
  Dateien (`.env`, `.git/config`, Backups, ...), gefährliche erlaubte HTTP-Methoden
  (`TRACE`/`PUT`/`DELETE`), CORS-Fehlkonfiguration (`*` + Credentials), Directory-Listing,
  preisgegebene Server-/Versionsbanner – echte aktive Checks gegen den konfigurierten
  `SCAN_TARGET_URL`, keine geratenen Werte.

Zusätzlich läuft optional der **Servnix Guard** (`server/guard.js`) als eigener Dauerprozess und
wertet echte Logs kontinuierlich aus:

- SSH-Login-Fehlversuche (`journalctl`/`auth.log`) pro Quell-IP
- Portscan-Muster im nftables-Kernel-Log (verschiedene angefragte Ports pro Quell-IP)
- Veränderungen am USB-Geräte-Bestand (`lsusb`-Diff)
- **Web-Angriffsmuster** (`server/lib/webAttackDetection.js`) im echten nginx-/apache-Access-Log:
  Exploit-Sondierung sensibler Pfade (`.env`, `.git`, `wp-login.php`, `phpMyAdmin`, ...),
  SQL-Injection-/XSS-/Path-Traversal-Muster in der Request-Zeile, bekannte Scanner-Tool-User-Agents
  (`sqlmap`, `nikto`, `nmap`, ...)

Bei Überschreiten der konfigurierten Schwellenwerte wird die IP automatisch in die
nftables-Menge `blackhole_v4` bzw. `blackhole_v6` eingetragen – das betrifft sofort den **gesamten** Server-Traffic
dieser IP (Dashboard, SSH, Webserver auf 80/443, alles), nicht nur das Dashboard oder die
betroffene Webseite selbst. Wer also versucht, eine Website auf dem Server anzugreifen, verliert
den Zugriff auf den kompletten Server, nicht nur auf die Website.

Zusätzlich ist die Dashboard-App selbst gehärtet (App-Ebene, unabhängig von nftables/OPNsense):

- Echte Security-Header per Helmet (CSP, `X-Frame-Options`, `X-Content-Type-Options`, kein
  `X-Powered-By`)
- Login-Bruteforce-Schutz (`DASHBOARD_MAX_LOGIN_FAILURES`/`DASHBOARD_LOGIN_WINDOW_MINUTES`) –
  sperrt die IP wie bei SSH-Bruteforce (Socket-Adresse, siehe „Bekannte Einschränkungen")
- Login-Protokoll mit normalisierter Quell-IP für jeden fehlgeschlagenen Login (siehe unten)
- App-Ebene-Rate-Limiting (`RATE_LIMIT_*`) mit automatischer Sperrung bei wiederholtem Missbrauch
- Slowloris-Härtung (kurze HTTP-Header-/Request-Timeouts)
- Begrenzte Request-Body-Größe (64 KB)
- Timing-sicherer Passwort-/Benutzername-Vergleich (`crypto.timingSafeEqual`)
- Log-Rotation für `security-events.log` gegen Disk-Exhaustion durch massenhaft ausgelöste Events

Jeder Check kann fehlschlagen oder ein Tool kann fehlen – in dem Fall wird das als
"nicht verfügbar" bzw. mit der echten Fehlermeldung angezeigt, niemals als grüner Haken.

## Was Servnix NICHT ist

- **Kein Ersatz für ein professionelles Pentest** – Servnix findet keine komplexen,
  anwendungsspezifischen Schwachstellen (z. B. Business-Logic-Fehler).
- **Kein Enterprise-DDoS-Schutz auf Netzwerkebene.** Die eigene Firewall schützt vor
  einfachen SYN-Floods und Portscans auf Host-Ebene, aber nicht vor volumetrischen
  Angriffen, die die Anbindung des Servers selbst sättigen. Dafür braucht es einen
  Anbieter mit ausreichend Netzwerkkapazität (z. B. vorgeschaltetes OPNsense-Cluster,
  Cloudflare, oder den DDoS-Schutz deines Hosters).
- **Der Servnix Guard ist keine "KI"** im Sinne von Machine Learning oder Anomalieerkennung
  ohne feste Regeln. Es sind einfache, im Code sichtbare Schwellenwert-Regeln auf echten
  Log-Daten (X Fehlversuche/Ports in Y Minuten). Das ist bewusst so gebaut, damit jede
  Sperrung nachvollziehbar und keine Blackbox-Entscheidung ist.
- **Der USB-Monitor blockiert nichts physisch.** Er erkennt und protokolliert neu
  angeschlossene Geräte. Ein tatsächliches Sperren von USB-Ports braucht zusätzliche
  Betriebssystem-Mechanismen (z. B. `usbguard`), die Servnix nicht mitbringt.
- **Der Login-Bruteforce-Schutz des Dashboards sieht im empfohlenen Standard-Setup (nur
  `127.0.0.1` + SSH-Tunnel) jeden Zugriff als `127.0.0.1`** – die echte Angreifer-IP ist durch
  den Tunnel maskiert, und Loopback-Adressen werden aus Selbstaussperr-Schutz nie gesperrt.
  Dieser Schutz greift also vor allem bei einer bewussten `HOST`-Änderung (z. B. eigener
  Reverse-Proxy mit echten Client-IPs). Für den SSH-Zugang selbst sorgt weiterhin der Servnix
  Guard bzw. `fail2ban` für den eigentlichen Bruteforce-Schutz.
- **Die Web-Angriffserkennung findet nur, was im Access-Log als Angriffsmuster auftaucht.**
  Sie erkennt bekannte, sich wiederholende Sondierungs-/Exploit-Versuche (Regex-Muster,
  keine ML-Anomalieerkennung) – ein einzelner, gezielter Angriff ohne wiederholte Muster
  oder ein komplett neues, unbekanntes Angriffsmuster fällt nicht automatisch auf. Die
  Erkennung braucht außerdem ein Standard-"combined"-Access-Log (siehe
  `templates/nginx-hardened.conf.example`) – ohne konfiguriertes `WEBGUARD_ACCESS_LOGS` läuft
  sie leer.
- **`server/lib/webVulnScan.js` prüft eine feste Liste bekannter Fehlkonfigurationen**, keine
  beliebige Anwendungslogik. Eigene, anwendungsspezifische Schwachstellen (z. B. eine falsch
  programmierte Login-Funktion) findet dieser Check nicht – dafür braucht es einen echten
  Pentest oder ein spezialisiertes Tool wie OWASP ZAP/Burp Suite.
- **Es gibt keine Software, die "100% sicher gegen alle Cyberangriffe" macht** – das ist als
  Versprechen technisch nicht haltbar (Zero-Day-Lücken in Betriebssystem/Kernel/eingesetzter
  Software lassen sich durch keine Konfiguration ausschließen). Servnix reduziert real und
  nachvollziehbar die häufigsten Angriffsvektoren (offene Ports, schwache TLS-Konfiguration,
  fehlende Security-Header, Bruteforce, Portscans, bekannte Dependency-CVEs, bekannte
  Web-Exploit-Sondierung) – das ist der ehrliche Anspruch, nicht mehr und nicht weniger. Jeder,
  der "Schutz gegen jeden Cyberangriff, der jemals existieren wird" verspricht, lügt – auch
  Servnix nicht.
- **Keine Zertifizierung** für CIS/HIPAA/GDPR/PCI-DSS. Die Checks orientieren sich an
  gängigen Best Practices, ersetzen aber keinen formalen Audit.

## Datenfluss

```
 Logs (journald, auth.log, nginx, Mail)   nftables / fail2ban / systemd / ss
                 │                                      │
                 ▼                                      ▼
        ┌──────────────────────── Agent (root) ────────────────────────┐
        │ Guard-Regeln · Sentinel (rules-only) · Firewall-Status-Snapshot │
        │ führt NUR fest zugelassene Firewall-Kommandos aus              │
        └──────────────┬───────────────────────────────▲───────────────┘
                       │ schreibt                       │ validiert erneut
                       ▼                                │
         SQLite-Datenbank (Datenordner, 0660/0600) Kommando-Warteschlange
         Audit-Kette · Incidents · Login-Protokoll   (fwCommandQueue, 0660)
                       │ liest                          ▲ legt ab (nur Admin)
                       ▼                                │
        ┌───────────────── Dashboard (nicht root) ─────────────────────┐
        │ Auth (Basic oder Session+MFA) · RBAC · CSRF/Origin · Rate-Limit │
        └──────────────────────────────┬──────────────────────────────┘
                                       ▼
                     Browser (nur 127.0.0.1 / SSH-Tunnel, Standard)
```

- **Untrusted Input:** alles aus Logs, HTTP-Pfaden, User-Agents, Mailheadern und Headern
  wird vor der Speicherung begrenzt, von Steuerzeichen befreit und geschwärzt
  (`server/lib/sentinel/redact.js`). Text aus Logs wird nie interpretiert oder ausgeführt.
- **Keine externen Verbindungen** durch den Sentinel: er arbeitet ohne Internet, ohne KI
  und ohne API-Key. Konfigurierte Funktionen fragen ihre Ziele ab (OPNsense-/Sophos-API,
  `SCAN_TARGET_URL`, `AVAILABILITY_URL`, KI-Provider nach Opt-in).
- **Geo-IP (Standard aus):** Ohne `GEO_LOOKUP=true` gibt es keine Geo-Anfrage. Eingeschaltet
  werden **öffentliche IP-Adressen von Gegenstellen an einen Drittanbieter übertragen**
  (Vorgabe `ipwho.is`, eigene `GEO_LOOKUP_URL` möglich) – nur per HTTPS über den gehärteten
  Client (TLS-Prüfung, DNS-Pinning, keine Redirects, nur öffentliche Ziele, Port 443, keine
  Zugangsdaten in der URL, keine IP-Literale). Private/LAN-/Loopback-IPs werden nie gesendet.
  Das Dashboard zeigt an der Angriffskarte, ob und an wen übertragen wird. Der Anbieter sieht
  die angefragten IPs und die Server-Adresse; seine Datenschutzbedingungen gelten.
- **Standardmäßig aktive externe Dienste** (abschaltbar): Die Anzeige der öffentlichen Server-IP
  fragt `api.ipify.org`, `ifconfig.me` bzw. `icanhazip.com` (nicht, wenn `SERVER_PUBLIC_IP` gesetzt ist); der Patch-Stand schickt die Liste der
  Servnix-Abhängigkeiten per `npm audit` an die npm-Registry.
- **Hash-Kette:** sicherheitsrelevante Ereignisse landen in einer verketteten
  Audit-Tabelle (`server/lib/events.js`); nachträgliche Änderungen fallen bei der Prüfung auf.

## Rollen und Berechtigungen

- **`AUTH_MODE=basic`** (Standard): ein Benutzer, Passwort als scrypt-Hash
  (`DASHBOARD_PASSWORD_HASH`), Vergleich timing-sicher. Ohne gesetztes Passwort ist das
  Dashboard offen – deshalb ist das Setzen Pflicht (siehe Best Practices).
- **`AUTH_MODE=session`**: eigenes Identitäts-/Session-System mit Rollen und optionaler
  TOTP-MFA (RFC 6238, Recovery-Codes, Sperre nach Fehlversuchen). **Replay-Schutz**
  (RFC 6238, 5.2): pro Benutzer wird der zuletzt akzeptierte Zeitschritt gespeichert; ein
  Code wird nur akzeptiert, wenn sein Zeitschritt größer ist – derselbe Code ist danach
  in keiner Sitzung mehr gültig (auch nach Neustart), ältere Codes aus dem ±30-s-Fenster
  ebenfalls nicht. Wiederverwendete Codes zählen als Fehlversuch und werden als
  `mfa-replay` protokolliert. Recovery-Codes bleiben einmalig und unabhängig davon. Session-Cookie
  Das HttpOnly-Session-Cookie nutzt `SameSite=Lax`, damit der geschützte OAuth-Rückweg
  per Top-Level-GET von OpenAI die Sitzung erhält; das separate CSRF-Cookie bleibt
  `SameSite=Strict`. Bei HTTPS werden beide Cookies `Secure` gesetzt.
- **Rollen** (`server/lib/rbac.js`, fail-closed): `admin` darf lesen und schreiben,
  `readonly` nur `GET`/`HEAD`/`OPTIONS`. Unbekannte Rollen oder Methoden → kein Zugriff.
- **CSRF/Origin** (`server/lib/csrf.js`, Session-Modus): zustandsändernde Anfragen nur
  mit passendem Origin/Referer und CSRF-Token (fail-closed). Im Basic-Modus gibt es diese
  Prüfung nicht – ein Grund mehr für `AUTH_MODE=session` und den SSH-Tunnel.
- **Servnix Intelligence** (`/api/v1/intelligence/*`): ausschließlich lesende Endpunkte,
  für beide Rollen. `POST`/`PUT`/`PATCH`/`DELETE` liefern `404`; es gibt keinen Endpunkt,
  der eine Empfehlung ausführt.

## Netzwerk-Zugriff auf das Dashboard

`server/lib/dashboardAccess.js` prüft jede Anfrage **vor** allem anderen: Loopback immer,
sonst nur Adressen aus `DASHBOARD_ALLOWED_NETWORKS` (Standard: private Netze); öffentliche
Adressen nur mit `DASHBOARD_PUBLIC_ACCESS=true`. Hinter einem Proxy zählt die über
`TRUSTED_PROXIES` ermittelte Client-Adresse. Ungültige Werte oder ein Bind außerhalb von
Loopback ohne konfigurierte Anmeldung verhindern den Start; `0.0.0.0`/`::` erzeugt eine
deutliche Warnung. Anmeldung, MFA, RBAC, CSRF/Origin und Sessions bleiben unverändert aktiv.
Siehe [DASHBOARD-ACCESS.md](DASHBOARD-ACCESS.md).

## Agent-/Dashboard-Trennung

- Der **Agent** läuft als root und ist die einzige Instanz, die nftables-, fail2ban- und
  Kernel-Zustand privilegiert liest. Er veröffentlicht einen kurzlebigen, atomar
  geschriebenen Firewall-Snapshot – das Dashboard braucht dafür weder sudo noch gelockerte
  systemd-Rechte.
- Das **Dashboard** läuft als unprivilegierter Benutzer. Firewall-Änderungen legt es als
  Kommando in die Warteschlange (`server/lib/fwCommandQueue.js`): feste Whitelist, nur
  Portnummern als Argument, UUID + Einmal-Nonce, Ablaufzeit, atomare Beanspruchung,
  Symlink-Schutz, Dateimodus 0660. Der Agent **vertraut der Dashboard-Validierung nie** und
  prüft jedes Kommando beim Ausführen erneut. `lockdown` ist nicht delegierbar.
- **Privilegierte Einzelaktionen** (`server/lib/privilegedHelper.js`): nur fest definierte
  Aktionen, jede mit eigenem Validator, ausschließlich `execFile` ohne Shell.
- Der **Sentinel** läuft im Agenten. Ein Fehler im Sentinel wird abgefangen; der Agent
  und alle anderen Schutzfunktionen laufen weiter. Abschalten: `SENTINEL_ENABLED=false`.

## Read-only-Verhalten

Die Sentinel-CLI (`node server/cli-sentinel.js`) ist ohne `--persist` **strikt read-only**
(`SERVNIX_DB_READONLY=1`, gesetzt vor dem ersten Laden der Datenbank):

- Im Datenordner wird **keine Datei erzeugt oder verändert** – auch keine
  SQLite-Hilfsdateien (`-wal`, `-shm`), kein Ordner, keine Änderung an Inhalt, Größe,
  Änderungs- oder Statuszeit.
- Umsetzung: Datenbank und WAL werden nur **gelesen** und in einen privaten Temp-Ordner
  kopiert (`mkdtemp`, Ordner 0700, Dateien 0600, außerhalb des Datenordners). Geöffnet wird
  nur diese Kopie, schreibgeschützt; `PRAGMA quick_check` prüft sie (bis zu 3 Versuche,
  falls der Agent gerade schreibt). Die Kopie wird beim Beenden gelöscht, auch bei
  `SIGINT`/`SIGTERM`.
- **Keine Migration**, kein Schreiben: schreibende Methoden werfen `SERVNIX_DB_READONLY`;
  Lesen einer noch nicht vorhandenen Tabelle (älteres Schema) liefert leere Ergebnisse.
  Fehlt die Datenbank ganz, wird nichts angelegt.
- **Nachweis:** `test/sentinel-readonly.test.js` vergleicht vor/nach dem Lauf alle Dateien
  (Name, Größe, mtime, ctime, SHA-256, inkl. `-wal`/`-shm`), den Ordner selbst, Schema und
  Daten – auch mit einem parallel schreibenden Prozess, der Daten nur im WAL hält.
  `npm run verify:readonly` prüft dasselbe mit der echten CLI.

## Login-Protokoll und Quell-IP

Jeder fehlgeschlagene Dashboard-Login (falsches Passwort, falscher MFA-Code, MFA-Sperre;
Basic- und Session-Modus) wird in der Tabelle `auth_failures` gespeichert
(`server/lib/authFailures.js`, Migration `m006`).

- **Nur feste Felder** (Whitelist): Zeitpunkt, Quell-IP, IP-Version, Herkunft der IP
  (`socket` oder `x-forwarded-for`), Proxy-Adresse, Grund, Modus und – nur wenn er
  existiert – der Benutzername. **Nie** Passwort, MFA- oder Recovery-Code, Token, Cookie
  oder Header. Ein unbekannter Benutzername wird nicht gespeichert (er könnte ein
  versehentlich eingetipptes Passwort sein); auch das Audit-Event `auth-login-failure`
  schreibt dafür nur `(unbekannt)`.
- **Normalisierung** (`server/lib/clientIp.js`): IPv4, IPv4-mapped IPv6 → IPv4, IPv6
  kanonisch (klein, komprimiert); Port, Klammern und Zonen-ID werden entfernt; Ungültiges
  wird `null` – es wird nie eine IP geraten.
- **Trusted Proxies:** `X-Forwarded-For` wird **nur** ausgewertet, wenn die direkte
  Gegenstelle in `TRUSTED_PROXIES` steht (IP oder CIDR, IPv4/IPv6). Ausgewertet wird von
  rechts nach links bis zur ersten nicht vertrauenswürdigen Adresse; vom Client
  vorangestellte Einträge zählen damit nicht. Überlange Header (> 2048 Zeichen) oder mehr
  als 20 Hops werden verworfen; ein ungültiger Eintrag beendet die Auswertung. Ist
  `TRUSTED_PROXIES` leer (Standard), wird der Header immer ignoriert.
- **Aufbewahrung:** `AUTH_FAILURE_RETENTION_DAYS` (Standard 30, 1–365) und
  `AUTH_FAILURE_MAX_ROWS` (Standard 10 000, 100–100 000, älteste zuerst). Bereinigt wird
  bei jedem neuen Eintrag und alle 6 Stunden im Agenten. Das Protokoll liegt bewusst
  **nicht** in der Hash-Kette, weil Kettenglieder nicht gelöscht werden können.
- Sentinel **SN-DASH-001** wertet dieses Protokoll je Quell-IP aus.

## Secret-Redaction

`server/lib/sentinel/redact.js` schwärzt vor jeder Speicherung von Beweisdaten: private
Schlüssel, `Authorization`-/Bearer-Werte, API-Keys bekannter Formate (OpenAI, Anthropic,
GitHub, AWS, Slack, Google), JWTs sowie `password=`/`token=`/`api_key=`-artige
Schlüssel-Wert-Paare in Text und JSON. Die Muster sind linear (keine verschachtelten
Quantoren), Eingaben werden vorher längenbegrenzt. Tests prüfen, dass bekannte
Test-Secrets weder in der Datenbank noch in der Audit-Kette auftauchen. Redaction ist ein
Sicherheitsnetz, kein Ersatz dafür, Secrets gar nicht erst in Logs zu schreiben.

## Vorrang der Einstellungen

`server/lib/settings.js` legt eine eindeutige Reihenfolge fest (höchste zuerst):

1. **Server-Umgebung** beim Start – systemd `Environment=`, Shell und `.env`. Ein so
   gesetzter Schlüssel ist gesperrt: `settings.json` wird für ihn ignoriert, das
   Dashboard (und das Aktions-Framework) können ihn nicht ändern. Widerspricht
   `settings.json`, meldet der Start das einmalig – nur Schlüsselnamen, keine Werte.
   `.env` zählt auch dann als Umgebung, wenn ein Prozess `settings.js` vor `dotenv` lädt.
2. **`settings.json`** im Datenordner (`SERVNIX_DATA_DIR`, sonst `server/data`) – nur für
   Schlüssel, die die Umgebung nicht setzt.
3. **Standardwerte** der Module.

Nur die Schlüssel der festen Liste (`SCHEMA`) werden je angewendet. KI-Provider-, Auth-,
Proxy-, Read-only- und Secret-Variablen stehen bewusst nicht darin und lassen sich über
`settings.json` weder setzen noch überschreiben (getestet in
`test/settings-priority.test.js`).

## Firewall- und Management-Schutz

- **Sentinel empfiehlt nur** (`server/lib/sentinel/safety.js`): jede Empfehlung hat
  `auto:false`; erlaubt sind nur `observe`, `review`, `check_service` und `block_ip`
  (einzelne IP). Port schließen, Webports sperren, SSH/Dashboard/Mail sperren,
  Emergency-Lockdown, Dienste stoppen oder Benutzer ändern werden hart auf `observe`
  zurückgestuft. Der Filter kann nur abschwächen, nie verstärken.
- **Nie Ziel einer Empfehlung:** Management-Allowlist, Admin-IP, private/LAN-/Loopback-
  Adressen, eigene Server-IPs und geschützte Ports (22 bzw. `SSH_PORT`, Dashboard-Port,
  80, 443, Mail-Ports, DNS 53/853).
- **Automatische Sperren** gibt es nur durch die bestehenden Guard-Regeln (SSH-Bruteforce,
  Portscan, Web-Angriffsmuster, Dashboard-Bruteforce, Rate-Limit-Missbrauch) und nur für
  einzelne IPs. Allowlist-Einträge (`GUARD_ALLOWLIST`) und Loopback werden nie gesperrt.
- Container-/Docker-Weiterleitungen werden von der eigenen Firewall nicht blockiert.
- **Vorprüfung vor jeder Firewall-Aktivierung** ([FIREWALL.md](FIREWALL.md)): Der Agent erkennt
  lauschende TCP-/UDP-Dienste, Docker-/Mailcow-Veröffentlichungen, WireGuard, DNS, Website, SSH und
  Dashboard. Würde ein aktiver Dienst unerreichbar, wird nichts angewendet und kein Port
  geschlossen. Die Meldung nennt Dienst, Port und fehlende Regel. Der Vorschlag wird nur per Hash
  (CLI) oder nach Passwort/MFA (Dashboard) übernommen.
- **Immer geschützt** im Regelwerk: SSH, Dashboard (falls nicht nur lokal), TCP 80/443, UDP 443,
  Mailports, Loopback, LAN-Bereiche und die Allowlist (vor der Blockliste). Lokaler DNS über
  Loopback funktioniert weiterhin; DNS 53 TCP/UDP und 853 werden öffentlich nur bei ausdrücklich
  konfiguriertem DNS-Dienst freigegeben. Nicht konfigurierte DNS-Ports öffnet Servnix nicht.
- **Anwenden** als eine nft-Transaktion mit Sicherung, Nachprüfung und automatischem Rollback,
  optional mit Bestätigungsfrist.
- **Lockdown:** nur die Allowlist erhält Zugriff; Website, Mail, DNS und andere öffentliche Dienste
  fallen für alle anderen aus. Vorher zeigt das Dashboard das mit den betroffenen Diensten an und
  verlangt eine ausdrückliche Bestätigung (die API antwortet sonst mit 428). Automatisch nur bei
  `SHIELD_AUTO=true` **und** `full_auto`/`emergency`, im Standard nie.

## Backup, Healthcheck und Rollback

Riskante Aktionen laufen über das Aktions-Framework (`server/lib/actions.js`):

1. **Vorschau/Dry-Run** – zeigt Änderung, Ziel und Wirkung, ohne etwas zu tun.
2. **Prüfung** von Allowlist und Schutzmodus, dann **Backup** des Vorzustands.
3. **Ausführung** und anschließend **Healthcheck** (`server/lib/healthcheck.js`): der
   Management-Zugang (SSH + Dashboard-Allowlist) muss intakt sein.
4. Schlägt der Healthcheck fehl, wird die Änderung **automatisch zurückgerollt**.
5. Jede Aktion hat eine **Ablaufzeit** und lässt sich jederzeit über ihr Backup
   **manuell zurückrollen**; abgelaufene Aktionen werden automatisch zurückgenommen.

## Manueller Freigabe-Workflow (Entscheidungen)

Sentinel, Copilot und der Copilot-Zeitplan führen **nie** eine Aktion aus; ihre
Empfehlungen bleiben `auto:false`. Der einzige Weg von einer Empfehlung zu einer
Änderung ist der Freigabe-Workflow (`server/lib/decisions.js`,
`server/lib/decisionsApi.js`), und der braucht immer einen ausdrücklichen Admin-Klick.

1. **Dry-Run/Vorschau** (`POST /api/v1/decisions/preview`): Änderung, betroffener Dienst,
   Risiko, Offline-Auswirkung (Website/Dashboard/SSH/Mail), Ablaufzeit, Rollback, Backup
   und die folgenden Healthchecks. Die Vorschau ändert **nichts** – sie legt nur einen
   Entscheidungssatz an und schreibt ein Audit-Event.
2. **Pre-Apply-Guard** (`server/lib/protectedTargets.js`) schon in der Vorschau und erneut
   bei der Freigabe: nie Management-Allowlist, Admin-IP (Quell- und Socket-IP der
   Anfrage), `TRUSTED_PROXIES`, eigene Server-IPs, private/LAN-/Loopback-/Link-Local-/
   CGNAT-/ULA-/Multicast-Adressen. Geschützte Ports (22/`SSH_PORT`, Dashboard-Port,
   80/443, alle Mail-Ports, DNS 53/853) werden nie verändert; Port schließen wird nicht angeboten.
3. **Freigabe** (`POST /api/v1/decisions/:id/approve`) nur: `AUTH_MODE=session`,
   Rolle `admin`, CSRF-Token + Origin-Prüfung, kein Readonly-Modus, `approve:true`,
   der Hash **genau dieser** Vorschau, innerhalb von 10 Minuten, sowie **Re-Auth im
   selben Klick**: Passwort und – falls aktiv – MFA-Code mit Replay-Schutz. Fehlende MFA
   → 403, falsches Passwort/Code → 401, 5 Fehlversuche je Sitzung → 15 min Sperre.
4. **Backup vor der Änderung**: der Vorzustand (z. B. war die IP schon gesperrt?) wird
   gespeichert, bevor etwas passiert. Ohne Backup keine Änderung.
5. **Ausführung** über das Aktions-Framework (`actions.apply`) und die bestehende
   Firewall-Warteschlange: das nicht-root-Dashboard legt einen Auftrag ab, nur der Agent
   (root) setzt nftables. Keine Shell- und keine sudo-Aufrufe aus dem Dashboard.
6. **Healthchecks danach**: Management-Allowlist intakt, Admin-IP nicht gesperrt,
   Agent-Ergebnis (nftables), **Erreichbarkeit vorher/nachher** von Website
   (`AVAILABILITY_URL`/`SCAN_TARGET_URL`), Dashboard, SSH und erreichbaren Mail-Ports
   (`server/lib/reachability.js`). Fällt etwas aus, das vorher lief, oder meldet der
   Agent einen Fehler → **automatisches Rollback**.
7. **Ablauf**: jede Freigabe hat eine Ablaufzeit (5 min–24 h); der Agent nimmt
   abgelaufene Aktionen automatisch zurück (`sweepExpired`). Ein fehlschlagendes Rollback
   blockiert die übrigen nicht. **Manuelles Rollback** jederzeit mit erneuter Re-Auth.
8. **Audit** (`source=decisions`): Vorschau, Abweisung, Freigabe, Ausführung,
   automatisches/manuelles Rollback, Verwerfen und fehlgeschlagene Re-Auth – mit
   Entscheidungs-ID, Art, Ziel, Benutzer und Ergebnis. **Nie** Passwörter, MFA-Codes,
   Recovery-Codes, Session-IDs, Cookies, CSRF-Token oder API-Keys; ein Begründungstext
   wird geschwärzt gespeichert und nie ins Audit übernommen.

Freigebbar ist ausschließlich `block_ip` (einzelne IP, mit Ablaufzeit). Nicht angeboten:
Emergency-Lockdown, Port schließen, Dienste stoppen, Container isolieren, SSH-Schlüssel,
Dateien, Egress-Sperren und `tighten_ratelimit` (wirkt erst nach einem Neustart und ist
per Healthcheck nicht prüfbar). Die alte Direkt-Route `POST /api/v1/actions/apply`
führt ausführbare Aktionen nicht mehr aus (409 `approval-required`). Im Readonly-Modus
(`SERVNIX_DB_READONLY=1`) liefert jede Schreibroute unter `/api/v1/actions` und
`/api/v1/decisions` 403.

## KI-Provider: Dateien, Rechte und Bedrohungsmodell

Dashboard (nicht-root) und Agent (root) teilen sich **keine** Secrets. Grundlage ist der
vom Installer angelegte Datenordner (`server/data`, Eigentümer Dashboard-Benutzer, Gruppe =
dessen Gruppe, `2775` setgid, Dienste mit `UMask=0002`). Es gibt keine world-readable oder
world-writable Datei und keinen solchen Ordner.

| Pfad | Eigentümer · Gruppe | Rechte | Schreibt | Liest | Inhalt |
|---|---|---|---|---|---|
| `server/data/ai-config.json` | Schreiber · Datenordner-Gruppe | `0640` | Dashboard (Admin), Recovery-CLI | Dashboard, Agent | Provider, Modell, Base-URL, Limits, Privacy-Mode – **kein Key** |
| `server/data/ai-state.json` | Agent · Datenordner-Gruppe | `0640` | nur Agent | Dashboard, Agent | Key-Status (configured/Quelle/Zufalls-Version), letzter Test, Modell-Liste – **kein Key** |
| `server/data/ai-handoff/` | Agent · Datenordner-Gruppe | `01730` | Dashboard legt `<id>.req` an (`0600`), Agent schreibt `<id>.res` (`0640`) | Agent liest Aufträge; Dashboard liest nur Ergebnisse über die bekannte ID | Aufträge, Ergebnis-Codes |
| `/var/lib/servnix/agent-secrets/` (root) bzw. `server/data/agent-secrets/` (Ein-Benutzer-Betrieb) | Agent | Ordner `0700`, Datei `0600` | nur Agent | nur Agent | API-Keys |

Bei einer älteren Installation kann `servnix-services.sh prepare` den bereits
vorhandenen Übergabeordner noch dem Dashboard-Benutzer zugeordnet haben. Der
Agent übernimmt deshalb beim Start genau diesen erwarteten Datenordner-Eigentümer
einmalig und setzt danach wieder Eigentümer `root`/Agent sowie `01730`. Ein
Ordner mit einem anderen Eigentümer wird weiterhin abgelehnt (`foreign-owner`).

**Ablauf beim Speichern eines Keys:** Das Dashboard schreibt den Auftrag in eine
`O_EXCL`-Tempdatei (`0600`) im Übergabe-Ordner und benennt sie erst vollständig um. Der
Ordner erlaubt der Gruppe nur Anlegen (`-wx`), nicht Auflisten oder Lesen; das Sticky-Bit
verhindert, dass jemand fremde Dateien löscht oder umbenennt. Der Agent öffnet jeden
Auftrag mit `O_NOFOLLOW`, prüft regulär/kein Hardlink/`0600`/erlaubter Eigentümer/Größe/
Alter (5 min), liest ihn, **überschreibt und löscht ihn sofort** und speichert erst dann den
Key atomar (`O_EXCL`-Tempdatei → `fsync` → `rename` → `fsync` Ordner) in seinem
Secret-Store. Die alte Secrets-Datei wird vorher mit Zufallsdaten und Nullen
überschrieben. Ergebnis und Status enthalten nur Codes. Das Dashboard bindet das
Secret-Store-Modul nie ein (Test prüft das) und kann den Ordner `0700` weder lesen noch
auflisten.

**ChatGPT-Abo-Verbindung:** Der Dashboard-Login verwendet den offiziellen OpenAI-
OAuth/PKCE-Flow. Das Dashboard erzeugt nur die Autorisierungs-URL, prüft die einmalige
Rückleitung (State, Nonce, PKCE und ID-Token-Signatur) und übergibt die Credentials
write-only an den Root-Agenten. Die Datei ai-oauth.json ist ausschließlich für den
Agenten lesbar (0600). Passwort, Browser-Cookies, Access-Token und Refresh-Token
erscheinen weder im Dashboard-Status noch in Audit-Einträgen oder Fehlermeldungen.
Die angeforderte Berechtigung ist auf die offizielle ChatGPT-Plan-Nutzung begrenzt;
ohne diese Berechtigung bleibt Servnix bei rules-only. Ein normales Claude- oder
Google-Abo wird nicht als API-Zugang angenommen. Einzelheiten und die Loopback-
Anforderung stehen in docs/AI-CONNECTIONS.md.

**Prüfungen beim Lesen (fail-closed):** kein Symlink (`O_NOFOLLOW` + `fstat` auf den
geöffneten Deskriptor), nur reguläre Dateien, Größenlimit; geteilte Dateien nie
Gruppen-schreibbar und nie für „andere" lesbar, Eigentümer nur Prozess/root/Eigentümer
des Datenordners, Gruppe nur die des Datenordners; Secrets nur `0600` im eigenen
`0700`-Ordner des Agenten. Verstöße → die Datei gilt als nicht vorhanden (Standards bzw.
rules-only). Der Agent härtet seinen Übergabe- und Secrets-Ordner beim Start bzw. beim
Schreiben wieder auf `01730`/`0700`.

**Bedrohungsmodell:**
- *Fremde lokale Benutzer* (nicht in der Datenordner-Gruppe): können nichts davon lesen
  und nichts einreichen (getestet).
- *Kompromittierter Dashboard-Prozess:* kann Konfiguration ändern und neue Keys
  einreichen – das ist genau seine Aufgabe nach Admin-Anmeldung –, aber **gespeicherte
  Keys nie zurücklesen**. Jede Provider-Anfrage prüft der Agent erneut gegen SSRF-,
  TLS- und Limit-Regeln; lokale Ziele (Ollama, lokaler OpenAI-kompatibler Server) lassen
  sich nur über die Umgebung des Agenten freischalten.
- *root:* kann alles lesen. Dagegen schützt keine Dateiberechtigung; Verschlüsselung im
  Ruhezustand mit einem lokal gespeicherten Schlüssel würde daran nichts ändern.
- *Grenzen:* Überschreiben beim Löschen ist „best effort" – auf SSDs, Copy-on-Write- und
  Journaling-Dateisystemen garantiert es nicht, dass keine Kopie bleibt. Backups des
  Secrets-Ordners enthalten die Keys im Klartext.

Getestet in `test/ai-permissions.test.js` mit echten Prozessen unter anderer uid/gid
(Dashboard schreibt/Agent liest, root und nicht-root, Ein-Benutzer-Betrieb, fremde
Benutzer, Symlink/Hardlink/zu offene Rechte, paralleles Schreiben und Einreichen,
Überschreiben/Löschen, Neustart, keine Secrets in Logs/Audit).

## KI-Sicherheitsgrenzen

**Stand dieser Version:** Das KI-Provider-Gateway (Etappe 2) ist umgesetzt, aber
**standardmäßig aus** (`AI_ENABLED=false`, `AI_MODE=rules-only`). Genutzt wird es nur auf
ausdrücklichen Admin-Auftrag: für Verbindungstests, Modellabrufe und die **lesende**
Analyse des Servnix Copilot (Etappe 3). Jede automatische Aktion bleibt **deaktiviert**.

**Servnix Copilot – Grenzen:**
- Nur lesend: das Ergebnis ist Text; `auto`/`executable` sind immer `false`,
  `requiresApproval` immer `true`. Die Copilot-Module binden keine Shell, Firewall oder
  Aktion ein (Test prüft das); eine Ausführung gibt es erst in Etappe 4 über das
  Aktions-Framework mit manueller Freigabe.
- Belegpflicht: Belege erhalten IDs (`E1` …); die Antwort darf nur darauf verweisen, sonst
  wird sie verworfen. Ohne Belege keine Anfrage, sondern „Insufficient evidence — manual
  investigation required.“
- Leitplanken werden deterministisch gesetzt, nicht vom Modell übernommen: Konfidenz ≤
  Regel-Konfidenz, Empfehlung nie stärker als die sicherheitsgefilterte
  Sentinel-Empfehlung (kein Lockdown, kein Port-/Dienst-Eingriff), `block_ip` nur für das
  Ziel der Regel (das Modell sieht nur Pseudonyme), `canTakeWebsiteOffline`/`rollbackAvailable`
  berechnet, Ablauf ≤ 24 h, Datenquellen nur aus verfügbaren Quellen.
- Prompt-Injection: Logtext steht ausschließlich im als UNTRUSTED markierten Datenblock;
  Servnix-Anweisungen stehen getrennt davor. Erkannte Anweisungsversuche werden markiert und
  angezeigt; die Antwort muss ein festes Schema ohne Zusatzfelder erfüllen; Text in der
  Antwort wird geschwärzt; befehlsartiger Text wird markiert und nie ausgeführt.
- **Geplante Analysen** (`ai/copilotSchedule.js`, Standard aus) senden nur dann eine
  Anfrage, wenn `AI_ENABLED=true` in der **Server-Umgebung des Agenten** steht (ein
  Dashboard-Schalter allein genügt nicht), KI aktiviert ist, der Zeitplan eingeschaltet ist,
  ein Modell erfolgreich getestet wurde, das Intervall abgelaufen ist **und** ein neuer
  relevanter Incident vorliegt (offen, Schwere ≥ `AI_COPILOT_MIN_SEVERITY`, Revision noch
  nicht analysiert). Höchstens `AI_COPILOT_MAX_PER_RUN` je Lauf; jedes Limit beendet den
  Lauf; Fehler stoppen den Agenten nie. Ergebnis sind ausschließlich gespeicherte
  Analysen – keine Aktion, keine Firewall-Änderung.
- Gespeichert wird nur das validierte Ergebnis (Migration `m008`, `copilot_analyses`), nie
  Prompt, Rohantwort oder Key; Aufbewahrung `AI_DATA_RETENTION_DAYS` (Standard 30).

- KI darf nur **analysieren, erklären und empfehlen** – nie Firewall, SSH, Webports,
  Dienste, Benutzer oder Passwörter ändern. Die KI-Module binden weder Shell
  (`child_process`) noch Firewall-, Sperr- oder Aktionsmodule ein (Test prüft das).
- **Keine Anfrage ohne Opt-in:** Analysen nur bei `enabled`, aktivem Provider und
  **erfolgreich getestetem** Modell; Test und Modellabruf nur auf Admin-Klick bzw. per CLI.
  `AI_FORCE_DISABLED=true` (nur Umgebung) sperrt alles.
- **Ehrlicher Status:** Ein Modell gilt erst als „verfügbar", wenn ein echter Test mit
  genau dieser Kombination aus Provider, Modell, Base-URL und Key-Version erfolgreich war.
  Jede Änderung setzt den Status auf „ungetestet"; ohne gültigen Test bleibt rules-only.
- **Ausfall, Timeout, Limit oder ungültige Antwort** → automatisch rules-only; das
  Gateway wirft nie und stoppt den Agenten nicht.
- **Limits vor jedem Versuch:** Anfragen pro Stunde, Tokens je Anfrage und pro Tag,
  Kostenlimit pro Monat (Schätzung aus hinterlegten Preisen; ohne Preise sperrt das
  Limit Cloud-Anfragen – fail-closed). Wiederholungen nur bei vorübergehenden Fehlern
  (Timeout, Netz, 5xx, 429), höchstens `maxRetries`, jede zählt.
- **Nur zusammengefasste Incidents:** Analysen akzeptieren ausschließlich Eingaben aus
  `incidentPayload.build()` (höchstens 20 Incidents, 5 gekürzte Belege) – nie einzelne
  Logzeilen. Vor jedem Versand bereinigt `ai/privacy.js` (Secrets, Passwörter, Tokens,
  private Schlüssel, konfigurierte Keys; im Standard `strict` zusätzlich PII-Pseudonyme).
  Logtext wird als untrusted Daten markiert; Antworten werden gegen ein festes
  JSON-Schema geprüft und sonst verworfen.
- **API-Keys:** eigener Key pro Installation, nur beim Agenten gespeichert (siehe oben),
  nie im Frontend, in Logs, Audit-Events, Fehlermeldungen, Nutzungsdaten oder im
  Repository. Das Dashboard zeigt nur konfiguriert/nicht konfiguriert.
- **Verwaltung nur durch authentifizierte Admins:** `AUTH_MODE=session`, Rolle `admin`,
  CSRF-/Origin-Prüfung, Re-Auth mit Passwort und – falls aktiv – MFA (gültig 5 Minuten,
  nur für diese Sitzung; 5 Fehlversuche → 15 Minuten Sperre, protokolliert ohne Passwort).
  Im Basic-Modus ist die Seite nur lesbar; `AI_MANAGEMENT_LOCKED=true` sperrt sie ganz.
  Recovery: `node server/cli-ai.js` auf dem Server.
- **SSRF-Schutz** (`ai/urlGuard.js`, `ai/httpClient.js`), beim Speichern **und** vor jeder
  Verbindung im Agenten:
  - Cloud-Provider nur `https://`, keine Zugangsdaten/Query in der URL, Port 443
    (weitere nur per `AI_ALLOWED_PORTS`, `8006` nie).
  - Verboten: Loopback, private/LAN-Netze (RFC 1918, IPv6 ULA `fc00::/7`), Link-Local
    (`169.254.0.0/16`, `fe80::/10`), Metadata-Adressen (z. B. `169.254.169.254`,
    `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`), CGNAT, Multicast,
    unspezifizierte/reservierte/Dokumentations-Netze, IPv4-mapped/compat/NAT64/6to4/
    Teredo, interne Namen (`localhost`, `*.local`, `*.internal`, `*.lan`, …), eigene
    Interface-Adressen, Management-Allowlist und `AI_BLOCKED_HOSTS` (z. B. Proxmox).
    Alle Schreibweisen (dezimal, oktal, hex) werden normalisiert.
  - Geprüft wird **jede** aufgelöste Adresse (A/AAAA); verbunden wird nur mit der
    geprüften IP (kein zweiter Lookup → Schutz gegen DNS-Rebinding).
  - **Weiterleitungen werden nie verfolgt** (3xx = Fehler).
  - **TLS-Zertifikatsprüfung ist nicht abschaltbar** (immer `rejectUnauthorized`,
    TLS ≥ 1.2); ist `NODE_TLS_REJECT_UNAUTHORIZED=0` gesetzt, wird jede Cloud-Anfrage
    verweigert.
  - **Ollama** nur mit `AI_OLLAMA_ALLOWED=true`, exakt `http://127.0.0.1:<AI_OLLAMA_PORT>`;
    ein lokaler OpenAI-kompatibler Server (LM Studio, vLLM) nur mit
    `AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED=true` und festem Port, ebenfalls nur `127.0.0.1`.
    Beide Freigaben gibt es nur über die Server-Umgebung, nie über das Dashboard. Ein
    Server im LAN wird per SSH-Tunnel auf `127.0.0.1` angebunden.
  - Getestet: IPv4, IPv6, DNS (alle Adressen, Rebinding, Fehler, Timeout), Redirects,
    eigene Test-CA (gültig/unbekannt/selbstsigniert/falscher Name), SSRF-Versuche über
    Dashboard, CLI und Gateway.

## Dienste, Dateirechte und Installation

- **Dashboard-Unit** (`servnix-services.sh`): eigener Benutzer, `NoNewPrivileges`,
  `PrivateTmp`, `UMask=0002`, leeres `CapabilityBoundingSet`, `ProtectKernelTunables`,
  `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`,
  `RestrictSUIDSGID`, `RestrictRealtime`, `LockPersonality`, `SystemCallArchitectures=native`.
  Pfad-Einschränkungen (`ProtectSystem`, `ProtectHome`) sind bewusst nicht gesetzt, weil sie vom
  Installationsort abhängen und ohne echten systemd-Boot nicht getestet werden konnten.
- **Agent-Unit:** root ohne zusätzliche Einschränkung – er braucht nftables (inkl. automatischem
  Laden von Kernel-Modulen), Logs und `/proc`. Das ist die größte Vertrauensstelle.
- **Rechte:** `.env` 0600, Datenordner 2775 (setgid, Gruppe des Dashboard-Benutzers), Datenbank
  0660 dort (sonst 0600), Konten/Sitzungen 0600, Agent-Secrets 0700/0600 – auch nach `restore.sh`.
- **`.env`** wird relativ zum Repository geladen (`server/lib/loadEnv.js`). Vorher galt das
  Arbeitsverzeichnis: Ein Start von woanders lief ohne Konfiguration (Basic-Modus ohne Passwort,
  nur durch die Netzwerkprüfung auf 127.0.0.1 begrenzt).
- **`install.sh`** erzeugt ein zufälliges `SESSION_SECRET` und gibt es nie aus, überschreibt eine
  vorhandene `.env` nicht und sichert eine bestehende Installation vorher.
- **`doctor`** (`./scripts/doctor.sh`) meldet zu offene Rechte, Platzhalter-Secrets, öffentliche
  Bindung, fehlende Admin-Konten/MFA und den Agent-Heartbeat; es ändert nichts und gibt keine
  Secret-Werte aus.

## Schutzmodus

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

Tests: `test/protection-mode.test.js` (alle Modi, echter Sperrpfad als unprivilegierter Benutzer).

## Agent-Zustand

Das Dashboard leitet den Agent-Zustand nur aus dem Heartbeat im Datenordner ab und prüft per
Datei, ob `servnix-agent.service` eingerichtet ist (kein `systemctl`-Aufruf). Nur ein frischer
Heartbeat ergibt „aktiv“; gestoppt, veraltet, nicht installiert, nicht lesbar oder ungültig sind
nie grün. Beim sauberen Beenden markiert der Agent seinen Heartbeat als gestoppt; ein
abgestürzter Agent erscheint zunächst als „Heartbeat veraltet“ und nach 10 Minuten als
„ausgefallen“. `test/agent-state.test.js` prüft das mit dem echten Agentenprozess
(abgeschottet per `unshare --net`).

## DDoS-Lage (nur beobachten)

`server/lib/ddosPosture.js` liest ausschließlich `/proc` und `/etc/nginx` und fragt die
vom Administrator gesetzte Website-URL (`AVAILABILITY_URL`, sonst `SCAN_TARGET_URL`) einmal
per `HEAD` ab (TLS-Prüfung an, keine Weiterleitung, 5 s Timeout; Loopback- und private
IP-Literale werden übersprungen), um einen vorgelagerten Anbieter an Headern zu erkennen.
Die URL kommt nur aus der Server-Konfiguration, nie aus einer Anfrage. Das Modul
startet keine Befehle, ändert keine Firewall und setzt keine Sperre (statischer Test in
`test/ddos-posture.test.js`). Empfehlungen tragen `auto:false`; nginx-Rate-Limits sind
als `websiteOfflineRisk` markiert. Header-Erkennung belegt nur, dass ein Anbieter
**davor** steht – nicht, dass sein DDoS-Schutz greift oder richtig eingestellt ist.

## Patch-Stand (nur beobachten)

`server/lib/patchStatus.js` läuft im Agenten (root) alle 6 Stunden und schreibt
`patch-status.json` (0640, atomar) in den Datenordner; das Dashboard liest nur die Datei und
startet selbst keinen Befehl. Aufgerufen werden ohne Shell nur lesende oder simulierende
Befehle: `apt-get -s dist-upgrade`, `dpkg-query -W`, `git -C <MAILCOW_DIR> log -1`,
`npm audit --omit=dev --json`, optional `trivy fs`, `needrestart -b`,
`systemctl list-units --state=failed`. Kein `apt update`, keine Installation, kein
Neustart, kein Reboot, keine Änderung an Paketquellen oder Signaturprüfung (statischer
Test in `test/patch-status.test.js`).

**Netzwerk:** `npm audit` schickt die Liste der Servnix-Abhängigkeiten (Namen und Versionen)
an die npm-Registry; `trivy` lädt beim ersten Lauf seine Schwachstellen-Datenbank. Alle
anderen Punkte arbeiten lokal. Weil kein `apt update` läuft, sind die Ergebnisse nur so
aktuell wie die Paketlisten – deren Alter wird angezeigt.

## Geplant, noch nicht vorhanden

Die folgenden Funktionen sind **nicht** Bestandteil dieser Version und werden als
eigene, spätere Etappen geplant. Sie dürfen nicht als vorhanden dargestellt werden:

- **DDoS-Abwehr gegen volumetrische Angriffe:** gibt es nicht und wird es in Servnix nicht
  geben – das ist Aufgabe des Providers, eines CDN oder Scrubbing-Dienstes. Vorhanden ist die
  **DDoS-Lage** (nur Anzeige, siehe unten). CDN-/WAF-Adapter, die dort Regeln setzen, sind
  nicht umgesetzt.
- **Automatische Betriebssystem-Patches:** Servnix installiert keine Betriebssystem-Updates;
  es **zeigt** nur den Patch-Stand (siehe oben).
  Der vorhandene Updater (`server/lib/updater.js`) aktualisiert nur Servnix selbst
  (`git pull --ff-only` + `npm install`, automatisch nur mit `AUTO_UPDATE=true`). Manuelles
  Update mit Backup und Rollback: siehe [INSTALLATION.md](INSTALLATION.md).
  OS-Patches bleiben Aufgabe des Administrators (siehe Best Practices).

## Bekannte Einschränkungen

- **Bruteforce-Sperre und Rate-Limit nutzen die Socket-Adresse**, nicht die über
  `TRUSTED_PROXIES` ermittelte Client-IP. Hinter einem Reverse-Proxy sieht diese Sperre
  daher die Proxy-Adresse (meist Loopback, die nie gesperrt wird). Das Login-Protokoll und
  SN-DASH-001 zeigen trotzdem die echte Client-IP. Das bleibt **bewusst unverändert**.
  **Harte Voraussetzung für jede spätere automatische Login-Sperre:** Vorher müssen
  Bruteforce-Sperre, Rate-Limit und Blockliste auf **einen zentralen, getesteten
  clientIp-Resolver** mit ausdrücklich konfigurierten Trusted Proxies umgestellt werden
  (`server/lib/clientIp.js` ist die Grundlage; Umstellung nur mit eigener Freigabe, mit
  Tests für Fälschung, IPv4/IPv6, Proxy-Ketten und Selbstaussperrung). Ohne diese
  Umstellung darf keine neue Funktion automatisch nach Login-Fehlversuchen sperren.

- **Freigabe-Workflow:** Die Erreichbarkeitsprüfung läuft lokal (Website-URL, Dashboard,
  SSH- und Mail-Port auf 127.0.0.1). Ob ein entfernter Client die Dienste erreicht,
  beweist sie nicht; dagegen schützt der Pre-Apply-Guard (Admin-/Allowlist-/LAN-IPs
  werden nie gesperrt). Antwortet der Agent nicht innerhalb von `DECISIONS_AGENT_WAIT_MS`,
  ist die App-Sperre aktiv und die nftables-Bestätigung wird ehrlich als „ausstehend“
  angezeigt. Freigaben gibt es nur im Session-Modus.
- **Automatische Sperren nur per Opt-in:** Standard ist `recommend`. Erst mit
  `PROTECTION_MODE=safe_auto` (oder höher) sperren Guard-Regeln, Rate-Limiter, Honeypot und
  Dashboard-Bruteforce einzelne IPs automatisch; geschützte IPs und Ports gelten immer.
  Bestehende Installationen ohne Eintrag wechseln mit dem Update von `safe_auto` auf `recommend`.
- **Sitzungen:** Inaktivitäts-Timeout (Standard 30 min, `SESSION_IDLE_TIMEOUT_MINUTES` 5–720) und
  absolute Höchstdauer 12 h. Als Aktivität zählen nur schreibende Anfragen und Anfragen mit
  `X-Servnix-Activity: 1`, den das Dashboard nur nach einer Eingabe in der letzten Minute sendet;
  Hintergrund-Abfragen verlängern nicht. Kritische Aktionen (Freigabe, Rücknahme, KI-Keys)
  verlangen unabhängig davon Passwort und MFA. Widerruf bei Logout,
  Passwortwechsel und Deaktivierung (`cli-user.js`).
- **Sitzungsspeicher:** `sessions.json` (0600) speichert Session-IDs ungehasht. Er ist kein
  Log und nur für den Dashboard-Benutzer lesbar; Hashing ist eine geplante Härtung.
- Im Standard-Setup (SSH-Tunnel) ist jede Quell-IP `127.0.0.1`.
- Im Basic-Modus zählt der Bruteforce-Zähler auch die erste Browser-Anfrage ohne
  Zugangsdaten (Passwort-Dialog); im Login-Protokoll erscheint sie nicht.
- Der Read-only-Snapshot braucht kurzzeitig Platz in `/tmp` in Größe von Datenbank + WAL.
- Redaction erkennt bekannte Muster; unbekannte Secret-Formate können durchrutschen.
- Ohne Root-Rechte sind Kernel- und Auth-Logs oft nicht lesbar; der Sentinel zeigt diese
  Quellen dann als „nicht verfügbar".

## Secret-Scan

`test/secret-scan.test.js` läuft mit jedem `npm test` und prüft alle versionierten und neuen
Dateien auf API-Keys (OpenAI, Anthropic, AWS, GitHub, Slack, Google), private Schlüssel,
WireGuard-Private-Keys und Passwort-Hashes. Test-Attrappen sind nur unter `test/` erlaubt und
müssen erkennbar unecht sein; ein Treffer zeigt nur die ersten Zeichen, nie den Wert.
Versionierte `.env`-, Schlüssel-, Sitzungs- und Datenbankdateien lassen den Test scheitern.

### Bereinigte Test-Attrappen (Stand der Historie)

Während der Entwicklung von Servnix Intelligence (PR #39) standen in Tests tokenähnliche
**Attrappen**: erkennbar unechte Zeichenfolgen und abgeschnittene PEM-Fragmente ohne gültigen
Schlüssel. Ein echter API-Key, ein echtes Passwort oder ein echter privater Schlüssel war nie
darunter. Vor dem ersten Push wurde der Feature-Branch neu geschrieben. Die Testwerte werden seitdem
zur Laufzeit aus unechten Teilen zusammengesetzt.

Genauer Stand:

- **Veröffentlicht (GitHub, `main` und der gemergte Feature-Branch):** keine tokenähnlichen
  Werte. Geprüft wurden alle Commits von `origin/main` mit denselben Mustern wie im Secret-Scan.
- **`main` vor PR #39:** wurde durch die Bereinigung nicht verändert. Neu geschrieben wurden nur die
  noch nicht veröffentlichten Commits des Feature-Branches.
- **Lokaler Sicherungs-Branch `backup/servnix-intelligence-vor-bereinigung`:** enthält die alte,
  unbereinigte Historie mitsamt den Attrappen. Er existiert nur in der Entwicklungs-Arbeitskopie und
  wurde **nie gepusht** (`git ls-remote origin` zeigt ihn nicht). Er darf nicht gepusht werden. Ob
  und wann er gelöscht wird, entscheidet der Maintainer.
- Es wird deshalb **nicht** behauptet, dass alle lokalen Branches frei von Attrappen sind.
- **Älterer GitHub-Branch `implementation/core-setup`:** Sein erster Commit enthielt in
  `.env.example` einen Platzhalter im GitHub-Token-Format, der nur aus `x` bestand (kein Token, nie in
  `main`). Am 01.01.2027 wurden die 4 eigenen Commits dieses Branches umgeschrieben: Die Zeile lautet
  jetzt `GITHUB_TOKEN=` (leer), alles andere ist unverändert. Kein PR hing vom Branch ab. Der volle
  Historien-Scan aller GitHub-Refs findet seitdem **0 Treffer**. Der alte Commit `4287e85` hängt
  an keinem Branch mehr, ist aber über seine exakte SHA noch aus dem GitHub-Cache abrufbar, bis
  GitHub ihn entfernt. Endgültig löschen kann nur der GitHub-Support.
- **CI:** `scripts/ci/secret-scan-history.cjs` prüft in GitHub Actions jede hinzugefügte Zeile aller
  Commits des geprüften Stands und schlägt bei jedem Treffer fehl, auch bei einer Attrappe. Die
  Ausgabe nennt nur Commit, Datei und Muster, nie den Wert.

## Schwachstellen melden

Wenn du eine Sicherheitslücke in Servnix selbst findest (nicht: ein Finding, das der Scanner
korrekt auf deinem Server gemeldet hat), erstelle bitte **kein öffentliches Issue**, sondern
kontaktiere den Maintainer direkt über die im Profil hinterlegten Kanäle.

## Best Practices für den Betrieb

- Dashboard-Passwort setzen (`node server/cli-hash-password.js`), sonst ist es offen.
- `.env` niemals committen (steht in `.gitignore`).
- Server bindet standardmäßig nur an `127.0.0.1` – Zugriff von außen per SSH-Tunnel, nicht per
  öffentlicher IP/Domain. `HOST=0.0.0.0` nur setzen, wenn ein eigener, abgesicherter
  Reverse-Proxy mit TLS + Auth davor steht.
- OPNsense-API-Zugangsdaten wie jedes andere Admin-Passwort behandeln und rotieren.
- Regelmäßig `./scripts/security-scan.sh` laufen lassen und die "Offenen Punkte" abarbeiten.
- Vor dem Aktivieren des Servnix Guards **immer** die eigene IP in `GUARD_ALLOWLIST` eintragen,
  sonst droht Selbstaussperrung bei zu vielen eigenen Fehlversuchen.
- Für eigene Webseiten/Webanwendungen die gehärtete Vorlage `templates/nginx-hardened.conf.example`
  als Basis für die nginx-Konfiguration nutzen (Security-Header, gesperrte Exploit-Pfade,
  Rate-Limiting, kein Directory-Listing) – und `WEBGUARD_ACCESS_LOGS` auf das jeweilige
  Access-Log zeigen lassen, damit der Servnix Guard Angriffe darauf tatsächlich erkennt.
- Node.js-Prozess nach Möglichkeit als eigener, unprivilegierter Systemuser laufen lassen (nicht
  als root) – nur der Servnix Guard und die Firewall-Scripts selbst brauchen root/sudo, nicht
  das Dashboard.
- Server regelmäßig mit Sicherheitsupdates versorgen (`apt update && apt upgrade`, `npm audit
  fix`) – kein Tool kann fehlende Betriebssystem-Patches ersetzen.
