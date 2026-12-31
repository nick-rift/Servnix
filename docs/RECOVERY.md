# Servnix – Wiederherstellung und Notfälle

Zuerst immer: `./scripts/doctor.sh` (mit `sudo` vollständiger). Es ändert nichts und zeigt,
was nicht stimmt.

| Lage | Vorgehen |
|---|---|
| Dashboard nicht erreichbar | `sudo systemctl status servnix-dashboard`, `journalctl -u servnix-dashboard -n 50`; bei „keine Anmeldung konfiguriert“ oder „keine IP-Adresse“ `.env` prüfen ([CONFIGURATION.md](CONFIGURATION.md)) |
| „Agent ausgefallen“ / „Heartbeat veraltet“ | `sudo systemctl restart servnix-agent`, `journalctl -u servnix-agent -n 50` |
| „Agent nicht erreichbar“ | Heartbeat-Datei nicht lesbar: Rechte des Datenordners (2775, Gruppe des Dashboard-Benutzers) – `sudo ./scripts/servnix-services.sh prepare` setzt sie neu |
| Passwort vergessen | auf dem Server: `node server/cli-user.js passwd <name>` |
| MFA-Gerät verloren | Wiederherstellungscode beim Login; sonst `node server/cli-user.js mfa-disable <name>` und neu einrichten |
| Selbst ausgesperrt (Sperre der eigenen IP) | per Konsole/zweitem Zugang: Dashboard „Entscheidungen“ → „Zurücknehmen“, oder alle Servnix-Sperren sofort entfernen: `sudo ./scripts/servnix-firewall.sh disable` (andere nftables-Regeln bleiben) |
| KI soll sofort aus | `AI_FORCE_DISABLED=true` in `.env`, Dienste neu starten |
| Datenbank beschädigt / falscher Stand | `sudo ./scripts/restore.sh backups/<archiv>.tar.gz` (sichert vorher den aktuellen Stand) |
| Update hat etwas kaputt gemacht | Rückweg aus [UPGRADES.md](UPGRADES.md) |
| Server neu aufsetzen | Servnix neu installieren, dann `restore.sh` mit dem letzten Backup (mit `--with-secrets` gesichert: auch KI-Keys) |

## Backup wiederherstellen

```bash
sudo ./scripts/restore.sh backups/servnix-backup-<zeit>.tar.gz
```

Prüft alle Prüfsummen, verweigert manipulierte Archive und fremde Pfade, stoppt die Dienste,
sichert den aktuellen Stand nach `backups/before-restore/`, behält die bisherige `.env` als
`.env.before-restore-<zeit>` (0600), setzt die Rechte (Konten/Sitzungen 0600, Datenbank 0660 im
gemeinsamen Ordner), startet die Dienste und ruft `doctor` auf.

## Was ein Backup nicht enthält

Das Repository selbst (neu klonen), Logs der Systemdienste, Anwendungsdaten anderer Programme
und – ohne `--with-secrets` – die KI-Keys. Backups auf einen anderen Rechner kopieren.
