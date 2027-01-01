# Servnix – Betrieb

## Täglich / wöchentlich

| Wann | Was | Wie |
|---|---|---|
| täglich | Übersicht ansehen: Agent-Zustand, kritische Incidents, Score-Abdeckung | Dashboard → Übersicht |
| bei Incidents | Belege prüfen, bei Bedarf Vorschau erstellen und freigeben (Passwort + MFA) | Incidents → Entscheidungen |
| wöchentlich | Patch-Stand (Sicherheitsupdates, Kernel-Neustart, Zertifikate) | Dashboard → Updates; Updates selbst mit `apt` einspielen |
| wöchentlich | Backup anlegen und außerhalb des Servers aufbewahren | `./scripts/backup.sh` |
| monatlich | Audit-Log prüfen (Hash-Kette), Konten und MFA prüfen | Dashboard → Audit-Log; `node server/cli-user.js list` |
| nach Änderungen | Installation prüfen | `./scripts/doctor.sh` |

## Dienste

```bash
sudo systemctl status servnix-agent servnix-dashboard
sudo systemctl restart servnix-agent servnix-dashboard
sudo journalctl -u servnix-agent -f          # Heartbeat, Sentinel-Läufe, Freigaben
```

Der Agent läuft als root (Firewall, Logs), das Dashboard als normaler Benutzer ohne
Capabilities. Beim sauberen Stopp meldet das Dashboard sofort „Agent ausgefallen“; nach einem
Absturz zunächst „Heartbeat veraltet“, nach 10 Minuten „ausgefallen“.

## Konten

```bash
node server/cli-user.js create <name> --role admin|readonly
node server/cli-user.js mfa-setup <name>    &&   node server/cli-user.js mfa-confirm <name>
node server/cli-user.js passwd <name>       # widerruft bestehende Sitzungen
node server/cli-user.js disable <name>
```

Sitzungen enden nach 30 Minuten ohne Eingabe (`SESSION_IDLE_TIMEOUT_MINUTES`, 5–720) und spätestens
nach 12 Stunden; Hintergrund-Abfragen des Dashboards zählen nicht als Aktivität. Freigaben verlangen Passwort und – falls
eingerichtet – MFA im selben Klick.

## Sperren und Freigaben

Jede Änderung beginnt als Vorschau. Geschützt sind immer SSH, Dashboard, 80/443, Mail-Ports,
DNS (53/853), Allowlist-, Admin-, LAN-, Loopback-, Proxy- und eigene Server-IPs. Sperren laufen
nach ihrer Dauer ab (der Agent hebt sie auf) oder werden im Dashboard zurückgenommen. Alle
Servnix-Sperren auf einmal entfernen: `sudo ./scripts/servnix-firewall.sh disable`.

## Kapazität

Der Sentinel liest höchstens `SENTINEL_MAX_LINES_PER_SOURCE` Zeilen je Quelle und Lauf; der
Patch-Stand läuft alle 6 Stunden; die Datenbank wächst mit Ereignissen (Aufbewahrung siehe
`.env.example`). Speicherplatz zeigt die Übersicht und `doctor`.
