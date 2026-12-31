#!/usr/bin/env bash
###############################################################################
# Servnix – Update mit Backup und Rueckweg
#
#   sudo ./scripts/update.sh [--yes] [--no-restart]
#
# Ablauf: lokale Aenderungen? -> Abbruch · git fetch · Aenderungen anzeigen ·
# Bestaetigung · Backup (geprueft) · git merge --ff-only · npm ci · Dienste neu starten ·
# doctor. Gibt immer den Rollback-Befehl aus. Aktualisiert nur Servnix selbst,
# keine Betriebssystem-Pakete.
###############################################################################
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
RUN_USER="${SUDO_USER:-}"
YES=0; RESTART=1
while [ $# -gt 0 ]; do
  case "$1" in
    --yes) YES=1 ;;
    --no-restart) RESTART=0 ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
  esac
  shift
done
die() { echo "✖ $*" >&2; exit 1; }
# HOME des Benutzers setzen (sonst nutzen git/npm unter sudo /root)
as_user() { runuser -u "$RUN_USER" -- env HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)" USER="$RUN_USER" LOGNAME="$RUN_USER" "$@"; }

[ "$(id -u)" -eq 0 ] || die "Bitte mit sudo ausfuehren: sudo ./scripts/update.sh"
[ -n "$RUN_USER" ] && [ "$RUN_USER" != "root" ] || die "Bitte per sudo aus dem normalen Benutzerkonto starten."
as_user git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "Kein Git-Checkout – Update nur fuer git-Installationen (sonst neue Version manuell einspielen)."
CHANGED="$(as_user git status --porcelain --untracked-files=no)"
if [ -n "$CHANGED" ]; then
  echo "$CHANGED" | head -10 >&2
  die "Lokale Aenderungen im Repository (siehe oben) – erst sichern/committen (es wird nichts verworfen)."
fi

OLD="$(as_user git rev-parse HEAD)"
echo "==> Neue Version suchen"
as_user git fetch --quiet
UP="$(as_user git rev-parse '@{u}' 2>/dev/null)" || die "Kein Upstream-Branch eingerichtet."
if [ "$OLD" = "$UP" ]; then echo "✓ Bereits aktuell ($(git rev-parse --short HEAD))."; exit 0; fi
as_user git merge-base --is-ancestor "$OLD" "$UP" || die "Die neue Version ist kein Fast-Forward – bitte manuell pruefen."
echo "Neu seit $(git rev-parse --short "$OLD"):"
as_user git log --oneline "$OLD..$UP" | head -30
if [ "$YES" -ne 1 ]; then
  read -r -p "Update einspielen? [j/N] " A
  case "$A" in j|J|y|Y) ;; *) echo "Abgebrochen – nichts geaendert (Backup bleibt)."; exit 0 ;; esac
fi

echo "==> Backup vor dem Update"
BACKUP="$(node server/cli-backup.js create | sed -n 's/^✓ Backup: //p')"
[ -n "$BACKUP" ] && [ -f "$BACKUP" ] || die "Backup fehlgeschlagen – Update abgebrochen."
node server/cli-backup.js verify "$BACKUP" >/dev/null || die "Backup nicht pruefbar – Update abgebrochen."
echo "✓ $BACKUP"

echo "==> Einspielen"
as_user git merge --ff-only --quiet "$UP"
as_user npm ci --omit=dev --no-audit --no-fund
if [ "$RESTART" -eq 1 ] && [ -d /run/systemd/system ]; then
  systemctl restart servnix-agent servnix-dashboard
  sleep 8
else
  echo "! Dienste nicht neu gestartet (--no-restart oder kein systemd)."
fi

echo "==> Pruefung (doctor)"
set +e; as_user node server/cli-doctor.js; DOC=$?; set -e
echo
echo "Rueckweg (falls noetig):"
echo "  sudo systemctl stop servnix-dashboard servnix-agent"
echo "  git checkout $OLD && npm ci --omit=dev"
echo "  sudo ./scripts/restore.sh $BACKUP"
[ "$DOC" -eq 0 ] || { echo "! doctor meldet Probleme – Rueckweg siehe oben." >&2; exit 1; }
echo "✓ Update auf $(git rev-parse --short HEAD) abgeschlossen."
