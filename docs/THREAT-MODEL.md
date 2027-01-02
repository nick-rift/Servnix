# Servnix – Bedrohungsmodell

Kurzfassung; Einzelheiten zu jeder Schutzmaßnahme in [SECURITY.md](SECURITY.md).

## Was geschützt werden soll

Erreichbarkeit der Website und Dienste, die Kontrolle über den Server (kein Aussperren des
Admins), die Integrität von Firewall-Änderungen, Zugangsdaten (Konten, Sitzungen, KI-Keys) und
die Nachvollziehbarkeit (Audit-Log).

## Angreifer und Wege

| Bedrohung | Weg | Gegenmaßnahme in Servnix | Grenze |
|---|---|---|---|
| Bruteforce auf SSH/Dashboard | Netzwerk | Erkennung, Sperre einzelner IPs, Login-Rate-Limit, MFA | hinter Proxy nutzt die Sperre die Socket-Adresse |
| Portscans, Web-Angriffsmuster | Netzwerk | Sentinel-Szenarien, Incidents mit Belegen | nur, was in Logs sichtbar ist |
| Zugriff auf das Dashboard aus dem Internet | Netzwerk | Bindung an 127.0.0.1, Netzfilter, `DASHBOARD_PUBLIC_ACCESS=false` | Fehlkonfiguration (doctor warnt) |
| Sitzungsdiebstahl, CSRF | Browser | HttpOnly-Session-Cookie mit SameSite=Lax nur für den geschützten OAuth-Top-Level-GET, separates SameSite=Strict-CSRF-Cookie, Secure, Origin-Prüfung, Inaktivitäts-Timeout 30 min | Session-IDs ungehasht gespeichert (0600) |
| Fehlbedienung / falsche Sperre | Admin | Vorschau, Schutzziele, Backup, Healthcheck, Rollback, Ablaufzeit | Erreichbarkeit nur lokal geprüft |
| Prompt-Injection über Logs | Logs → KI | Daten bleiben Text, Antwortschema, keine Aktionen der KI | Erkennung nach bekannten Mustern |
| SSRF über KI-Provider-URLs | Konfiguration | nur HTTPS zu öffentlichen Zielen, DNS-Pinning, keine Redirects | lokale Modelle nur 127.0.0.1 |
| Diebstahl von Zugangsdaten | Dateien | 0600/0700, Keys nie im Frontend/Log/Audit, Redaction | root auf dem Server sieht alles |
| Manipulation des Audit-Logs | Datenbank | Hash-Kette, Prüfung im Dashboard | root kann neu schreiben |
| Volumetrischer DDoS | Netzwerk | nur Anzeige der Lage | **nicht abwehrbar** von einem Server aus |
| Kompromittierte Abhängigkeit | Lieferkette | `npm ci` mit Lockfile, npm audit, optional Trivy | keine Signaturprüfung von npm-Paketen |

## Vertrauensgrenzen

Browser ↔ Dashboard (Netzfilter, Auth) · Dashboard ↔ Agent (Warteschlange, erneute Prüfung) ·
Agent ↔ System (root) · Servnix ↔ KI-Provider (Opt-in, Redaction, nur Lesen) ·
Logs → Servnix (immer untrusted).

## Bewusst nicht abgedeckt

Ein Angreifer mit root-Rechten auf dem Server, physischer Zugriff, Schwachstellen in anderen
Anwendungen, überlastete Internetleitungen. Servnix bietet **keine 100-prozentige Sicherheit**.
