#!/usr/bin/env bash
###############################################################################
# Servnix – Installation auf Ubuntu/Debian
#
#   sudo ./scripts/install.sh [Optionen]
#
#   --with-deps     Node.js 22 (NodeSource, signiert), nftables usw. installieren
#   --fail2ban      zusaetzlich fail2ban (nur mit --with-deps)
#   --admin NAME    Admin-Konto NAME anlegen, falls noch keins existiert (Passwort verdeckt)
#   --no-services   keine systemd-Dienste anlegen (z. B. Container ohne systemd)
#   --force-os      auch auf nicht getesteten Systemen fortfahren
#
# Sichere Vorgaben: Dashboard nur lokal (127.0.0.1), AUTH_MODE=session, KI aus,
# .env 0600, Agent-Secrets 0700, Dashboard nicht als root. Eine bestehende
# Installation wird vorher gesichert. Bei jedem Fehler bricht das Skript ab.
###############################################################################
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
RUN_USER="${SUDO_USER:-}"
WITH_DEPS=0; FAIL2BAN=0; ADMIN=""; NO_SERVICES=0; FORCE_OS=0
CURRENT="Start"

usage() { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; }
while [ $# -gt 0 ]; do
  case "$1" in
    --with-deps) WITH_DEPS=1 ;;
    --fail2ban) FAIL2BAN=1 ;;
    --admin) ADMIN="${2:-}"; shift ;;
    --no-services) NO_SERVICES=1 ;;
    --force-os) FORCE_OS=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

step() { CURRENT="$*"; echo; echo "==> $*"; }
die() { echo "✖ $*" >&2; exit 1; }
trap 'echo "✖ Installation abgebrochen im Schritt \"${CURRENT}\". Bis hierhin Erledigtes bleibt bestehen; nichts wurde verworfen." >&2' ERR
# HOME des Benutzers setzen (sonst nutzen git/npm unter sudo /root)
as_user() { runuser -u "$RUN_USER" -- env HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)" USER="$RUN_USER" LOGNAME="$RUN_USER" "$@"; }

step "Voraussetzungen pruefen"
[ "$(id -u)" -eq 0 ] || die "Bitte mit sudo als normaler Benutzer ausfuehren: sudo ./scripts/install.sh"
[ -n "$RUN_USER" ] && [ "$RUN_USER" != "root" ] || die "Bitte per sudo aus einem normalen Benutzerkonto starten – das Dashboard laeuft als dieser Benutzer, nie als root."
[ -f /etc/os-release ] || die "/etc/os-release fehlt – unbekanntes System."
# shellcheck disable=SC1091
. /etc/os-release
OS_OK=0
case "${ID:-}" in
  ubuntu) [ "${VERSION_ID%%.*}" -ge 22 ] 2>/dev/null && OS_OK=1 ;;
  debian) [ "${VERSION_ID%%.*}" -ge 12 ] 2>/dev/null && OS_OK=1 ;;
esac
if [ "$OS_OK" -ne 1 ]; then
  [ "$FORCE_OS" -eq 1 ] || die "Vorgesehen fuer Ubuntu >= 22.04 und Debian >= 12, vollstaendig getestet nur Ubuntu 24.04 (gefunden: ${PRETTY_NAME:-unbekannt}). Mit --force-os trotzdem fortfahren."
  echo "! Nicht getestetes System (${PRETTY_NAME:-?}) – fortfahren auf eigene Verantwortung."
fi
echo "✓ System: ${PRETTY_NAME:-?} · Benutzer fuer das Dashboard: ${RUN_USER}"
OWNER="$(stat -c %U "$REPO")"
[ "$OWNER" = "$RUN_USER" ] || die "Das Repository gehoert ${OWNER}, nicht ${RUN_USER}. Bitte als Eigentuemer klonen/ausfuehren."

if [ "$WITH_DEPS" -eq 1 ]; then
  step "Abhaengigkeiten installieren"
  if [ "$FAIL2BAN" -eq 1 ]; then "$REPO/scripts/install-dependencies.sh" --fail2ban; else "$REPO/scripts/install-dependencies.sh"; fi
fi

step "Node.js pruefen"
command -v node >/dev/null || die "node fehlt – mit --with-deps installieren oder Node.js >= 22.5 bereitstellen."
command -v npm >/dev/null || die "npm fehlt – mit --with-deps installieren."
node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=5)?0:1)' \
  || die "Node.js $(node -v) ist zu alt – Servnix braucht >= 22.5 (node:sqlite). Mit --with-deps installieren."
echo "✓ Node.js $(node -v)"
command -v nft >/dev/null && echo "✓ nftables vorhanden" || echo "! nftables fehlt – Sperren ueber die Servnix-Firewall sind dann nicht moeglich."

DATA_DIR="$(bash -c 'source <(sed -n "/^servnix_data_dir()/,/^}/p" "$1/scripts/servnix-services.sh"); servnix_data_dir "$1"' _ "$REPO")"
if [ -f "$DATA_DIR/servnix.db" ]; then
  step "Bestehende Installation sichern"
  node "$REPO/server/cli-backup.js" create
fi

step ".env einrichten"
if [ ! -f "$REPO/.env" ]; then
  cp "$REPO/.env.example" "$REPO/.env"
  SECRET="$(node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))')"
  sed -i "s|^SESSION_SECRET=.*|SESSION_SECRET=${SECRET}|" "$REPO/.env"
  unset SECRET
  echo "✓ .env aus .env.example angelegt, SESSION_SECRET zufaellig erzeugt (wird nicht angezeigt)"
else
  echo "✓ .env vorhanden – wird nicht veraendert"
fi
chown "$RUN_USER:$RUN_USER" "$REPO/.env"
chmod 600 "$REPO/.env"

step "Node-Abhaengigkeiten installieren (npm ci)"
as_user npm ci --omit=dev --no-audit --no-fund

step "Datenordner und Rechte"
"$REPO/scripts/servnix-services.sh" prepare

step "Admin-Konto"
ADMINS="$(as_user node -e '
  const fs=require("fs"),p=require("path");
  const d=require(p.join(process.argv[1],"server/lib/dataDir")).resolveDataDir(process.env);
  try{const u=JSON.parse(fs.readFileSync(p.join(d,"identity.json"),"utf8"));process.stdout.write(String(Object.values(u).filter(x=>x&&x.role==="admin"&&!x.disabled).length))}catch{process.stdout.write("0")}' "$REPO")"
if [ "$ADMINS" != "0" ]; then
  echo "✓ ${ADMINS} Admin-Konto/-Konten vorhanden"
elif [ -n "$ADMIN" ]; then
  as_user node "$REPO/server/cli-user.js" create "$ADMIN" --role admin
elif [ -t 0 ]; then
  read -r -p "Name fuer das erste Admin-Konto [admin]: " ADMIN
  as_user node "$REPO/server/cli-user.js" create "${ADMIN:-admin}" --role admin
else
  echo "! Kein Admin-Konto und kein Terminal: spaeter anlegen mit  node server/cli-user.js create admin --role admin"
fi

if [ "$NO_SERVICES" -eq 1 ]; then
  step "systemd-Dienste (uebersprungen: --no-services)"
  echo "  Units ansehen: ./scripts/servnix-services.sh print-units"
else
  step "systemd-Dienste einrichten und starten"
  "$REPO/scripts/servnix-services.sh" install
  sleep 5
fi

step "Pruefung (doctor)"
set +e
as_user node "$REPO/server/cli-doctor.js"
DOC=$?
set -e

echo
echo "Fertig. Naechste Schritte:"
echo "  • Dashboard (Standard nur lokal): ssh -L 3000:localhost:3000 ${RUN_USER}@<server>  →  http://localhost:3000"
echo "  • MFA einrichten:  node server/cli-user.js mfa-setup <name>  und  mfa-confirm <name>"
echo "  • Backup:          ./scripts/backup.sh   ·   Pruefung: ./scripts/doctor.sh"
[ "$DOC" -eq 0 ] || { echo "! doctor meldet Probleme (siehe oben)." >&2; exit 1; }
