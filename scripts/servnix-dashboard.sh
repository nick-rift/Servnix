#!/bin/bash
###############################################################################
# Servnix Dashboard - Installer fuer den Dashboard-Dienst (systemd)
#
# Macht das Servnix-Dashboard (server/index.js) zu einem dauerhaften Dienst,
# der SSH-Trennung und Reboots uebersteht - statt es manuell per `npm start`
# in der SSH-Sitzung zu starten (wo es beim Schliessen des Terminals stirbt).
#
# WICHTIG - Sicherheitsvorgabe: Das Dashboard laeuft NICHT als root, sondern
# als der Benutzer, der dieses Script per sudo aufruft (SUDO_USER). Privilegierte
# Aktionen laufen weiterhin nur ueber den stark begrenzten Helper / den Guard.
#
# Das Dashboard bindet weiterhin nur an 127.0.0.1 (siehe HOST in .env) - der
# Zugriff erfolgt per SSH-Tunnel. Der Dienst aendert daran nichts.
#
# Nutzung:
#   sudo ./scripts/servnix-dashboard.sh install   # systemd-Service anlegen + starten
#   sudo ./scripts/servnix-dashboard.sh status    # Dienststatus + letzte Logzeilen
#   sudo ./scripts/servnix-dashboard.sh disable   # Dienst stoppen + deaktivieren
###############################################################################

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_BIN="$(command -v node || true)"
RUN_USER="${SUDO_USER:-$(id -un)}"

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "Dieses Script braucht Root-Rechte (systemd-Service anlegen). Bitte mit sudo ausfuehren." >&2
    exit 1
  fi
}

require_node() {
  if [ -z "${NODE_BIN}" ]; then
    echo "node wurde nicht im PATH gefunden. Node.js installieren, bevor das Dashboard laeuft." >&2
    exit 1
  fi
}

cmd_install() {
  require_root
  require_node

  if [ "${RUN_USER}" = "root" ]; then
    echo "⚠️  Dieses Script per 'sudo' als normaler Benutzer ausfuehren (nicht direkt als root)," >&2
    echo "    damit das Dashboard NICHT als root laeuft (Sicherheitsvorgabe)." >&2
    exit 1
  fi
  if [ ! -f "${SCRIPT_DIR}/.env" ]; then
    echo "⚠️  Keine .env gefunden unter ${SCRIPT_DIR}/.env - bitte zuerst anlegen (DASHBOARD_PASSWORD_HASH setzen)." >&2
  fi

  cat > /etc/systemd/system/servnix-dashboard.service <<UNIT
[Unit]
Description=Servnix Dashboard (Security Operations Center)
After=network.target

[Service]
Type=simple
WorkingDirectory=${SCRIPT_DIR}
ExecStart=${NODE_BIN} ${SCRIPT_DIR}/server/index.js
Restart=on-failure
RestartSec=5
# Sicherheitsvorgabe: Dashboard laeuft als normaler Benutzer, NICHT als root.
User=${RUN_USER}
# Zusaetzliche Haertung des Dienstes.
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT

  systemctl daemon-reload
  systemctl enable servnix-dashboard.service > /dev/null 2>&1 || true
  systemctl restart servnix-dashboard.service
  echo "✅ Servnix Dashboard laeuft jetzt als systemd-Dienst 'servnix-dashboard' (Benutzer: ${RUN_USER})."
  echo "   Es startet automatisch bei jedem Reboot und ueberlebt SSH-Trennung."
  echo "   Zugriff weiterhin per SSH-Tunnel: ssh -L 3000:localhost:3000 ${RUN_USER}@<server-ip>"
  echo "   Status: sudo systemctl status servnix-dashboard | Logs: sudo journalctl -u servnix-dashboard -f"
}

cmd_disable() {
  require_root
  systemctl disable --now servnix-dashboard.service > /dev/null 2>&1 || true
  echo "⚠️  Servnix Dashboard-Dienst gestoppt und deaktiviert."
}

cmd_status() {
  systemctl status servnix-dashboard.service --no-pager 2> /dev/null || echo "Servnix Dashboard-Dienst ist nicht installiert. Installieren mit: sudo $0 install"
}

case "${1:-}" in
  install) cmd_install ;;
  disable) cmd_disable ;;
  status) cmd_status ;;
  *)
    echo "Verwendung: $0 {install|disable|status}" >&2
    exit 1
    ;;
esac
