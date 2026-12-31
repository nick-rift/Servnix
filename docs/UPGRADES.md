# Servnix – Updates

Servnix aktualisiert **nur sich selbst**. Betriebssystem-Pakete zeigt es im Bereich
„Updates & Patches“ an, installiert sie aber nie (siehe [PRODUCTION-READINESS.md](PRODUCTION-READINESS.md)).

## Normales Update

```bash
cd /pfad/zu/Servnix
sudo ./scripts/update.sh          # oder --yes (ohne Rueckfrage), --no-restart
```

`update.sh` macht der Reihe nach:

1. bricht ab, wenn versionierte Dateien lokal geändert sind (zeigt sie an, verwirft nichts)
2. `git fetch`, zeigt die neuen Commits; ohne Neues: „Bereits aktuell“ (kein Backup nötig)
3. verlangt, dass die neue Version ein Fast-Forward ist, und fragt nach
4. legt ein Backup an und prüft es – schlägt das fehl, wird nichts eingespielt
5. `git merge --ff-only`, `npm ci --omit=dev`
6. startet `servnix-agent` und `servnix-dashboard` neu und ruft `doctor` auf
7. gibt den Rückweg mit dem konkreten Commit und Backup aus

Vor dem Update lohnt ein Blick in [CHANGELOG.md](../CHANGELOG.md). Datenbank-Migrationen laufen
beim ersten Start automatisch und nur vorwärts; ältere Versionen kennen neuere Migrationen nicht.

## Rückweg

```bash
sudo systemctl stop servnix-dashboard servnix-agent
git checkout <commit-vor-dem-update> && npm ci --omit=dev
sudo ./scripts/restore.sh backups/<backup-vor-dem-update>.tar.gz
```

Danach auf dem alten Stand bleiben, bis das Problem geklärt ist; zurück zum aktuellen Stand mit
`git checkout main` und erneutem `update.sh`.

## Automatische Updates

`AUTO_UPDATE=true` lässt den Agenten Servnix selbst per `git pull --ff-only` + `npm install`
aktualisieren – **ohne** Backup, Test und Rückweg. Nicht empfohlen; Standard ist `false`.
`SERVNIX_UPDATE_CHECK=false` schaltet sogar die Prüfung (`git fetch`) ab.

## Nach jedem Update prüfen

`./scripts/doctor.sh` (Agent-Heartbeat, Dashboard, Rechte, Datenbank) und im Dashboard die
Übersicht. Bei „Agent ausgefallen“: `sudo journalctl -u servnix-agent -n 50`.
