#!/usr/bin/env bash
###############################################################################
# Servnix – Deinstallation
#
#   sudo ./scripts/uninstall.sh [--purge] [--firewall] [--yes]
#
#   (ohne Option)  Dienste stoppen und entfernen; Daten, .env und Keys bleiben
#   --purge        vorher Backup, dann zusaetzlich Datenordner und KI-Keys loeschen
#   --firewall     Servnix-nftables-Tabelle deaktivieren (andere Regeln bleiben)
###############################################################################
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
PURGE=0; FW=0; YES=0
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1 ;; --firewall) FW=1 ;; --yes) YES=1 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
  shift
done
[ "$(id -u)" -eq 0 ] || { echo "Bitte mit sudo ausfuehren." >&2; exit 1; }
MSG="Servnix-Dienste entfernen"; [ "$PURGE" -eq 1 ] && MSG="$MSG UND Datenordner + KI-Keys loeschen (vorher Backup)"
[ "$FW" -eq 1 ] && MSG="$MSG, Servnix-Firewall-Tabelle deaktivieren"
if [ "$YES" -ne 1 ]; then read -r -p "$MSG? [j/N] " A; case "$A" in j|J|y|Y) ;; *) echo "Abgebrochen."; exit 0 ;; esac; fi
if [ "$PURGE" -eq 1 ]; then
  node server/cli-backup.js create || { echo "✖ Backup fehlgeschlagen – nichts geloescht." >&2; exit 1; }
  "$REPO/scripts/servnix-services.sh" uninstall --purge
else
  "$REPO/scripts/servnix-services.sh" uninstall
fi
[ "$FW" -eq 1 ] && "$REPO/scripts/servnix-firewall.sh" disable
echo "✓ Fertig. Das Repository-Verzeichnis kannst du anschliessend selbst loeschen (Backups liegen in backups/)."
