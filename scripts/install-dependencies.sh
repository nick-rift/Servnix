#!/bin/bash
###############################################################################
# Servnix – Abhaengigkeiten installieren (Ubuntu/Debian, getestet: Ubuntu 24.04)
#
#   ./scripts/install-dependencies.sh               # Pflicht: Node.js 22, git, nftables …
#   ./scripts/install-dependencies.sh --fail2ban    # zusaetzlich fail2ban
#
# Quellen: nur Ubuntu/Debian-Paketquellen und – falls Node.js fehlt oder aelter
# als 22.5 ist – das offizielle NodeSource-Repository fuer Node.js 22
# (Signaturpruefung bleibt aktiv). Keine globalen npm-Pakete, kein pip, kein Docker.
# Danach im Repository: npm ci --omit=dev
###############################################################################
set -euo pipefail

WITH_FAIL2BAN=0
for a in "$@"; do
  case "$a" in
    --fail2ban) WITH_FAIL2BAN=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "Unbekannte Option: $a" >&2; exit 2 ;;
  esac
done

if [ ! -f /etc/debian_version ]; then
  echo "Dieses Script unterstuetzt Ubuntu/Debian. Auf anderen Systemen: Node.js >= 22.5, git, nftables manuell installieren." >&2
  exit 1
fi
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

node_ok() {
  command -v node >/dev/null 2>&1 || return 1
  node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=5)?0:1)'
}

echo "→ Paketquellen aktualisieren"
$SUDO apt-get update -qq
echo "→ Basispakete: ca-certificates curl git jq openssl nftables"
$SUDO apt-get install -y -qq ca-certificates curl git jq openssl nftables

if node_ok; then
  echo "✓ Node.js $(node -v) ist aktuell genug (>= 22.5)"
else
  echo "→ Node.js 22 aus dem NodeSource-Repository installieren"
  # erst herunterladen, dann ausfuehren (kein curl | bash; als root ohne sudo)
  NS_SETUP="$(mktemp)"
  curl -fsSL https://deb.nodesource.com/setup_22.x -o "$NS_SETUP"
  if [ -n "$SUDO" ]; then $SUDO -E bash "$NS_SETUP"; else bash "$NS_SETUP"; fi
  rm -f "$NS_SETUP"
  $SUDO apt-get install -y -qq nodejs
  node_ok || { echo "✖ Node.js >= 22.5 konnte nicht installiert werden (gefunden: $(node -v 2>/dev/null || echo keins))" >&2; exit 1; }
  echo "✓ Node.js $(node -v)"
fi

if [ "$WITH_FAIL2BAN" = 1 ]; then
  echo "→ fail2ban"
  $SUDO apt-get install -y -qq fail2ban
  $SUDO systemctl enable --now fail2ban >/dev/null 2>&1 || echo "  (fail2ban konnte nicht gestartet werden – systemd pruefen)"
fi

chmod +x "$(dirname "$0")"/*.sh
echo
echo "✓ Fertig. Weiter im Repository:  npm ci --omit=dev"
