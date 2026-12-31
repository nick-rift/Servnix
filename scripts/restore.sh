#!/usr/bin/env bash
# Servnix – Backup wiederherstellen.
#   sudo ./scripts/restore.sh <archiv.tar.gz> [--no-restart]
# Prueft das Archiv, stoppt die Dienste, stellt wieder her (der aktuelle Stand wird
# vorher unter backups/before-restore/ gesichert), startet die Dienste und prueft.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
FILE="${1:-}"; RESTART=1; [ "${2:-}" = "--no-restart" ] && RESTART=0
[ -n "$FILE" ] && [ -f "$FILE" ] || { echo "Verwendung: sudo ./scripts/restore.sh <archiv.tar.gz> [--no-restart]" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "Bitte mit sudo ausfuehren." >&2; exit 1; }
node server/cli-backup.js verify "$FILE"
SYSTEMD=0; [ -d /run/systemd/system ] && SYSTEMD=1
[ "$SYSTEMD" -eq 1 ] && systemctl stop servnix-dashboard servnix-agent 2>/dev/null || true
if [ "$SYSTEMD" -eq 1 ]; then node server/cli-backup.js restore "$FILE"; else node server/cli-backup.js restore "$FILE" --force; fi
if [ "$RESTART" -eq 1 ] && [ "$SYSTEMD" -eq 1 ]; then systemctl start servnix-agent servnix-dashboard; sleep 6; fi
RUN_USER="${SUDO_USER:-root}"
runuser -u "$RUN_USER" -- env HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)" node server/cli-doctor.js || true
