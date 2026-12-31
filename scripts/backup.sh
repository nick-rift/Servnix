#!/usr/bin/env bash
# Servnix – Backup anlegen und sofort pruefen.
#   ./scripts/backup.sh [--out ORDNER]          Datenordner + .env (Archiv 0600)
#   sudo ./scripts/backup.sh --with-secrets      zusaetzlich KI-Keys – Archiv wie ein Passwort schuetzen
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
case " $* " in *" --with-secrets "*) [ "$(id -u)" -eq 0 ] || { echo "--with-secrets braucht sudo (KI-Keys gehoeren root)." >&2; exit 1; } ;; esac
OUT="$(node server/cli-backup.js create "$@")"
echo "$OUT"
FILE="$(printf '%s\n' "$OUT" | sed -n 's/^✓ Backup: //p')"
[ -n "$FILE" ] && node server/cli-backup.js verify "$FILE"
