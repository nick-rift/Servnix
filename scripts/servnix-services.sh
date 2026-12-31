#!/bin/bash
###############################################################################
# Servnix Services - installiert die Produktions-Dienststruktur:
#
#   servnix-agent.service      -> dauerhafter Schutzdienst (Guard, Shield,
#                                 Korrelation, Ablaufaktionen/Rollbacks, DDNS,
#                                 Honeypot, Updates, Heartbeat). Laeuft als root
#                                 (nur der Agent braucht nft-Rechte).
#   servnix-dashboard.service  -> nur Oberflaeche/API, LIEST den Zustand des
#                                 Agenten. Laeuft als normaler Benutzer (NICHT root).
#
# Der Schutz haengt damit NIE am geoeffneten Dashboard/Browser: ist das
# Dashboard aus, schuetzt der Agent weiter.
#
# Beide Dienste: Start beim Boot, Restart=always mit Backoff, nach
# network-online.target, sauberer Shutdown, Logs via journalctl.
#
# Nutzung:
#   sudo ./scripts/servnix-services.sh install   # beide Dienste anlegen + starten
#   sudo ./scripts/servnix-services.sh status    # Status beider Dienste
#   sudo ./scripts/servnix-services.sh disable    # beide Dienste stoppen + deaktivieren
###############################################################################

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_BIN="$(command -v node || true)"
RUN_USER="${SUDO_USER:-$(id -un)}"

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "Dieses Script braucht Root-Rechte (systemd-Services anlegen). Bitte mit sudo ausfuehren." >&2
    exit 1
  fi
}

require_node() {
  if [ -z "${NODE_BIN}" ]; then
    echo "node wurde nicht im PATH gefunden. Node.js installieren." >&2
    exit 1
  fi
}

cmd_install() {
  require_root
  require_node
  if [ "${RUN_USER}" = "root" ]; then
    echo "⚠️  Bitte per 'sudo' als normaler Benutzer ausfuehren (nicht direkt als root)," >&2
    echo "    damit das Dashboard NICHT als root laeuft (Sicherheitsvorgabe)." >&2
    exit 1
  fi

  # Gemeinsames Datenverzeichnis: Agent (root) und Dashboard (normaler Benutzer)
  # schreiben beide in dieselbe SQLite-DB. setgid + Gruppe des Benutzers + UMask
  # 0002 sorgen dafuer, dass auch vom root-Agenten erzeugte Dateien (inkl. WAL)
  # fuer den Dashboard-Benutzer schreibbar bleiben - keine Rechte-Konflikte.
  mkdir -p "${SCRIPT_DIR}/server/data"
  chown -R "${RUN_USER}:${RUN_USER}" "${SCRIPT_DIR}/server/data"
  chmod 2775 "${SCRIPT_DIR}/server/data"

  # KI-Provider-Keys: nur der Agent (root) liest/schreibt sie – eigener Ordner
  # ausserhalb des geteilten Datenordners, 0700. Das Dashboard uebergibt Keys
  # write-only ueber server/data/ai-handoff (legt der Agent mit 01730 an).
  install -d -m 0700 -o root -g root /var/lib/servnix/agent-secrets

  # Alten eigenstaendigen Guard-Dienst abloesen - der Agent uebernimmt ihn.
  if systemctl list-unit-files 2>/dev/null | grep -q '^servnix-guard.service'; then
    echo "→ Loese alten Dienst 'servnix-guard' ab (der Agent uebernimmt den Guard)..."
    systemctl disable --now servnix-guard.service > /dev/null 2>&1 || true
  fi

  # ---- Agent (root, Schutz-Hintergrunddienst) ----
  cat > /etc/systemd/system/servnix-agent.service <<UNIT
[Unit]
Description=Servnix Agent (Schutz-Hintergrunddienst: Guard, Shield, Korrelation, Aktionen)
After=network-online.target servnix-firewall.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${SCRIPT_DIR}
ExecStart=${NODE_BIN} ${SCRIPT_DIR}/server/agent.js
# Dauerbetrieb: immer neu starten, mit Backoff; nie wegen zu haeufiger
# Neustarts aufgeben.
Restart=always
RestartSec=5
StartLimitIntervalSec=0
TimeoutStopSec=15
# Gruppen-schreibbare Dateien, damit der Dashboard-Benutzer die DB mitnutzen kann.
UMask=0002
# Der Agent braucht root fuer nft (IP sperren/entsperren, Lockdown).
User=root
# Schreibrechte nur dort, wo noetig (Daten + Logverzeichnis).
ReadWritePaths=${SCRIPT_DIR}/server/data -/var/lib/servnix
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
UNIT

  # ---- Dashboard (normaler Benutzer, nur Oberflaeche/API) ----
  cat > /etc/systemd/system/servnix-dashboard.service <<UNIT
[Unit]
Description=Servnix Dashboard (nur Oberflaeche/API - Schutz laeuft im Agenten)
After=network-online.target servnix-agent.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${SCRIPT_DIR}
ExecStart=${NODE_BIN} ${SCRIPT_DIR}/server/index.js
Restart=always
RestartSec=5
StartLimitIntervalSec=0
# Sicherheitsvorgabe: Dashboard laeuft als normaler Benutzer, NICHT als root.
User=${RUN_USER}
NoNewPrivileges=true
PrivateTmp=true
UMask=0002

[Install]
WantedBy=multi-user.target
UNIT

  systemctl daemon-reload
  systemctl enable servnix-agent.service servnix-dashboard.service > /dev/null 2>&1 || true
  systemctl restart servnix-agent.service
  systemctl restart servnix-dashboard.service
  echo "✅ Servnix-Dienste installiert und gestartet:"
  echo "   • servnix-agent     (Schutz, als root)         -> aktiv, Start beim Boot"
  echo "   • servnix-dashboard (Oberflaeche, als ${RUN_USER}) -> aktiv, Start beim Boot"
  echo
  echo "Nachweis:"
  echo "   sudo systemctl is-enabled servnix-agent servnix-dashboard"
  echo "   sudo systemctl is-active  servnix-agent servnix-dashboard"
  echo "   sudo journalctl -u servnix-agent -f        # laufender Heartbeat/Events"
}

cmd_disable() {
  require_root
  systemctl disable --now servnix-dashboard.service > /dev/null 2>&1 || true
  systemctl disable --now servnix-agent.service > /dev/null 2>&1 || true
  echo "⚠️  Beide Servnix-Dienste gestoppt und deaktiviert. Es laeuft KEIN Hintergrundschutz mehr."
}

cmd_status() {
  for svc in servnix-agent servnix-dashboard; do
    echo "=== ${svc} ==="
    systemctl status "${svc}.service" --no-pager 2> /dev/null || echo "  nicht installiert"
    echo
  done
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
