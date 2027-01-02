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
#   sudo ./scripts/servnix-services.sh prepare   # nur Datenordner + Secrets-Ordner (ohne systemd)
#   sudo ./scripts/servnix-services.sh status    # Status beider Dienste
#   sudo ./scripts/servnix-services.sh disable    # beide Dienste stoppen + deaktivieren
#   ./scripts/servnix-services.sh print-units     # Units anzeigen (aendert nichts)
#   sudo ./scripts/servnix-services.sh uninstall [--purge]  # Dienste entfernen (--purge: auch Daten)
###############################################################################

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_BIN="$(command -v node || true)"
RUN_USER="${SUDO_USER:-$(id -un)}"

# Datenordner wie server/lib/dataDir.js: SERVNIX_DATA_DIR aus der Umgebung, sonst
# aus .env, sonst <Repository>/server/data. Relative Pfade gelten relativ zum
# Repository (Arbeitsverzeichnis der Dienste).
servnix_data_dir() {
  local repo="$1" v="${SERVNIX_DATA_DIR:-}"
  if [ -z "$v" ] && [ -f "$repo/.env" ]; then
    v="$(sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}SERVNIX_DATA_DIR[[:space:]]*=[[:space:]]*//p' "$repo/.env" | tail -n 1 | sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/")"
  fi
  if [ -z "$v" ]; then v="$repo/server/data"; fi
  case "$v" in /*) ;; *) v="$repo/$v" ;; esac
  printf '%s\n' "$v"
}
DATA_DIR="$(servnix_data_dir "$SCRIPT_DIR")"

# systemd-Units (eine Quelle fuer install und print-units)
agent_unit() {
  cat <<UNIT
[Unit]
Description=Servnix Agent (Schutz-Hintergrunddienst: Guard, Shield, Korrelation, Aktionen)
After=network-online.target servnix-firewall.service
Wants=network-online.target
# Nie wegen zu haeufiger Neustarts aufgeben (gehoert in [Unit], nicht [Service]).
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=${SCRIPT_DIR}
ExecStart=${NODE_BIN} ${SCRIPT_DIR}/server/agent.js
# Dauerbetrieb: immer neu starten, mit Backoff; nie wegen zu haeufiger
# Neustarts aufgeben.
Restart=always
RestartSec=5
TimeoutStopSec=15
# Gruppen-schreibbare Dateien, damit der Dashboard-Benutzer die DB mitnutzen kann.
UMask=0002
# Der Agent braucht root fuer nft (IP sperren/entsperren, Lockdown).
User=root
# Schreibrechte nur dort, wo noetig (Daten + Logverzeichnis).
ReadWritePaths=${DATA_DIR} -/var/lib/servnix
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
UNIT
}

dashboard_unit() {
  cat <<UNIT
[Unit]
Description=Servnix Dashboard (nur Oberflaeche/API - Schutz laeuft im Agenten)
After=network-online.target servnix-agent.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=${SCRIPT_DIR}
ExecStart=${NODE_BIN} ${SCRIPT_DIR}/server/index.js
Restart=always
RestartSec=5
# Sicherheitsvorgabe: Dashboard laeuft als normaler Benutzer, NICHT als root.
User=${RUN_USER}
NoNewPrivileges=true
PrivateTmp=true
UMask=0002
# Haertung ohne Pfadannahmen (das Dashboard braucht keine Capabilities, Port > 1024)
CapabilityBoundingSet=
AmbientCapabilities=
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
UNIT
}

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

require_sudo_user() {
  if [ "${RUN_USER}" = "root" ]; then
    echo "⚠️  Bitte per 'sudo' als normaler Benutzer ausfuehren (nicht direkt als root)," >&2
    echo "    damit das Dashboard NICHT als root laeuft (Sicherheitsvorgabe)." >&2
    exit 1
  fi
}

# Nur Ordner und Rechte anlegen (ohne systemd) – auch fuer Umgebungen ohne systemd.
cmd_prepare() {
  require_root
  require_sudo_user
  mkdir -p "${DATA_DIR}"
  # Nur der Datenordner und die normalen, geteilten Eintraege gehoeren dem
  # Dashboard-Benutzer. ai-handoff wird vom Root-Agenten mit 01730 verwaltet;
  # ein rekursives chown wuerde ihn ent-owner'n und den Agenten mit
  # "foreign-owner" abschalten. agent-secrets wird ebenfalls nie umgehangen.
  chown "${RUN_USER}:${RUN_USER}" "${DATA_DIR}"
  find "${DATA_DIR}" -mindepth 1 -maxdepth 1 \
    ! -name ai-handoff ! -name agent-secrets \
    -exec chown -R "${RUN_USER}:${RUN_USER}" {} +
  chmod 2775 "${DATA_DIR}"
  echo "→ Datenordner: ${DATA_DIR} (${RUN_USER}:${RUN_USER}, 2775)"
  install -d -m 0700 -o root -g root /var/lib/servnix/agent-secrets
  echo "→ Agent-Secrets: /var/lib/servnix/agent-secrets (root, 0700)"
}

cmd_install() {
  require_root
  require_node
  require_sudo_user

  # Gemeinsames Datenverzeichnis: Agent (root) und Dashboard (normaler Benutzer)
  # schreiben beide in dieselbe SQLite-DB. setgid sorgt fuer die Gruppe des
  # Benutzers, UMask 0002 fuer gruppenschreibbare Dateien. SQLite selbst legt
  # servnix.db/-wal/-shm mit 0644 an; db.js setzt sie deshalb nach dem Oeffnen
  # auf 0660 (gemeinsamer Ordner), damit beide Dienste schreiben koennen.
  # KI-Provider-Keys: nur der Agent (root) liest/schreibt sie – eigener Ordner
  # ausserhalb des geteilten Datenordners, 0700. Das Dashboard uebergibt Keys
  # write-only ueber <Datenordner>/ai-handoff (legt der Agent mit 01730 an).
  cmd_prepare

  # Alten eigenstaendigen Guard-Dienst abloesen - der Agent uebernimmt ihn.
  if grep -q '^servnix-guard.service' < <(systemctl list-unit-files 2>/dev/null); then
    echo "→ Loese alten Dienst 'servnix-guard' ab (der Agent uebernimmt den Guard)..."
    systemctl disable --now servnix-guard.service > /dev/null 2>&1 || true
  fi

  # ---- Agent (root, Schutz-Hintergrunddienst) ----
  agent_unit > /etc/systemd/system/servnix-agent.service

  # ---- Dashboard (normaler Benutzer, nur Oberflaeche/API) ----
  dashboard_unit > /etc/systemd/system/servnix-dashboard.service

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

cmd_print_units() {
  require_node
  echo "# /etc/systemd/system/servnix-agent.service"; agent_unit
  echo; echo "# /etc/systemd/system/servnix-dashboard.service"; dashboard_unit
}

# Dienste entfernen. Daten, .env und KI-Keys bleiben erhalten – ausser mit --purge.
cmd_uninstall() {
  require_root
  systemctl disable --now servnix-dashboard.service > /dev/null 2>&1 || true
  systemctl disable --now servnix-agent.service > /dev/null 2>&1 || true
  rm -f /etc/systemd/system/servnix-agent.service /etc/systemd/system/servnix-dashboard.service
  systemctl daemon-reload > /dev/null 2>&1 || true
  echo "✓ Dienste servnix-agent und servnix-dashboard entfernt."
  if [ "${2:-}" = "--purge" ]; then
    case "${DATA_DIR}" in /|/etc|/usr|/var|/home|/root|"") echo "✖ Datenordner '${DATA_DIR}' sieht falsch aus – nichts geloescht." >&2; exit 1 ;; esac
    echo "→ --purge: loesche Datenordner ${DATA_DIR} und /var/lib/servnix (KI-Keys)."
    rm -rf -- "${DATA_DIR}" /var/lib/servnix
    echo "✓ Daten entfernt. Repository und .env loeschst du bei Bedarf von Hand."
  else
    echo "  Daten (${DATA_DIR}), .env und /var/lib/servnix bleiben erhalten (endgueltig: uninstall --purge)."
  fi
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
  prepare) cmd_prepare ;;
  print-units) cmd_print_units ;;
  uninstall) cmd_uninstall "$@" ;;
  disable) cmd_disable ;;
  status) cmd_status ;;
  *)
    echo "Verwendung: $0 {install|prepare|print-units|status|disable|uninstall [--purge]}" >&2
    exit 1
    ;;
esac
