#!/bin/bash
###############################################################################
# Servnix Firewall - eigene, minimalistische Firewall auf Basis von nftables
#
# Das ist keine Marketing-Behauptung, sondern ein echtes Regelwerk:
#   - Default-Deny auf INPUT (alles was nicht explizit erlaubt ist, wird verworfen)
#   - Stateful Filtering (nur Antworten auf eigene/etablierte Verbindungen erlaubt)
#   - SYN-Flood-/DDoS-Rate-Limiting auf neue Verbindungen und ICMP
#   - Port-Scan-Erkennung (haeufige TCP-Flag-Kombinationen von Scannern werden verworfen)
#   - Scan-Logging fuer den Servnix-Guard (server/guard.js): alle neuen
#     Verbindungsversuche auf nicht erlaubten Ports werden geloggt, damit
#     Angreifer-IPs automatisch erkannt und in "blackhole_v4"/"blackhole_v6"
#     gesperrt werden
#   - Blockliste (Sets "blackhole_v4" und "blackhole_v6"): IPs, die der Servnix-Guard oder das
#     Dashboard manuell sperrt, landen hier und werden am INPUT sofort verworfen
#   - Vor JEDER Aktivierung/Aenderung: Vorpruefung der laufenden Dienste (TCP, UDP,
#     Docker/Mailcow, WireGuard, DNS, Web, SSH, Dashboard). Wuerde ein aktiver Dienst
#     unerreichbar, wird nichts angewendet (server/lib/fw, server/cli-firewall.js).
#   - Standardmaessig oeffentlich: SSH, 80/443 (TCP, 443 auch UDP) und Mailports.
#     DNS 53 TCP/UDP und 853 kommen nur bei ausdruecklicher DNS-Konfiguration dazu.
#     Dashboard (falls nicht nur lokal gebunden), Loopback, LAN und Allowlist werden
#     separat erkannt und behandelt.
#   - Anwenden als eine nft-Transaktion mit Sicherung, Nachpruefung und Rollback.
#
# Nutzung:
#   sudo ./scripts/servnix-firewall.sh preflight          # nur pruefen, nichts aendern
#   sudo ./scripts/servnix-firewall.sh dry-run            # pruefen + Regelwerk anzeigen
#   sudo ./scripts/servnix-firewall.sh install [--confirm-within 120]   # pruefen, anwenden, persistieren
#   sudo ./scripts/servnix-firewall.sh enable  [--confirm-within 120]   # pruefen, anwenden
#   sudo ./scripts/servnix-firewall.sh confirm <token>    # Aenderung mit Frist bestaetigen
#   sudo ./scripts/servnix-firewall.sh rollback           # letzten Stand wiederherstellen
#   sudo ./scripts/servnix-firewall.sh apply-proposal <hash> [--confirm-within 120]
#   sudo ./scripts/servnix-firewall.sh allow-port|block-port <p>        # TCP
#   sudo ./scripts/servnix-firewall.sh allow-udp-port|block-udp-port <p># UDP
#   sudo ./scripts/servnix-firewall.sh allow-internal|block-internal tcp|udp <p> <netz...>
#   sudo ./scripts/servnix-firewall.sh acknowledge tcp|udp <p>          # bewusst gesperrt lassen
#   sudo ./scripts/servnix-firewall.sh disable            # deaktiviert nur die Servnix-Tabelle
#   sudo ./scripts/servnix-firewall.sh status             # zeigt das aktive Regelwerk
#
# Konfiguration: /etc/nftables.servnix/config.json (siehe docs/FIREWALL.md). Weiterhin
# beruecksichtigt: SERVNIX_ALLOW_TCP_PORTS, SERVNIX_SSH_PORT, SERVNIX_FORWARD_BRIDGES,
# SERVNIX_ALLOW_CONTAINER_FORWARD=0.
###############################################################################

set -euo pipefail

TABLE="servnix_fw"
LOCKDOWN_TABLE="servnix_lockdown"

# Pfad zur State-Datei des Schutzschilds (wird vom Dashboard/Guard gelesen).
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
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
DATA_DIR="$(servnix_data_dir "$(cd "$SCRIPT_DIR/.." && pwd)")"
STATE_FILE="$DATA_DIR/shield-state.json"
FW_DIR="${SERVNIX_FW_DIR:-/etc/nftables.servnix}"
BOOT_FILE="$FW_DIR/servnix_fw.nft"
FW_CLI="$SCRIPT_DIR/../server/cli-firewall.js"

# Alle Regelwerk-Aenderungen laufen ueber die Node-Logik mit Vorpruefung und Rollback.
# Ohne Node wird nichts angewendet (fail-closed).
fw_cli() {
  local node_bin="${SERVNIX_NODE:-$(command -v node || true)}"
  if [ -z "$node_bin" ]; then
    echo "Node.js fehlt – ohne Vorpruefung wendet Servnix keine Firewall-Regeln an." >&2
    exit 1
  fi
  "$node_bin" --no-warnings "$FW_CLI" "$@"
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "Dieses Script braucht Root-Rechte (nft aendert die Kernel-Firewall). Bitte mit sudo ausfuehren." >&2
    exit 1
  fi
}

require_nft() {
  if ! command -v nft &> /dev/null; then
    echo "nft (nftables) ist nicht installiert. Installieren mit: sudo apt-get install nftables" >&2
    exit 1
  fi
}

build_ruleset() {
  fw_cli render
}

cmd_install() {
  require_root
  require_nft
  if [ "${2:-}" = "--dry-run" ]; then fw_cli dry-run; return $?; fi
  echo "→ Vorpruefung und Anwenden des Servnix-Regelwerks (Tabelle: ${TABLE})..."
  local rc=0
  fw_cli apply --reason install "${@:2}" || rc=$?
  if [ "$rc" -ne 0 ]; then
    [ "$rc" -eq 3 ] && echo "✗ Installation abgebrochen: Es wurde nichts angewendet und kein Port geschlossen." >&2
    exit "$rc"
  fi
  if [ -d /etc/systemd/system ]; then
    cat > /etc/systemd/system/servnix-firewall.service <<UNIT
[Unit]
Description=Servnix Firewall (nftables, zuletzt bestaetigter Stand)
After=network-pre.target
Before=network.target
ConditionPathExists=${BOOT_FILE}

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f ${BOOT_FILE}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable servnix-firewall.service > /dev/null 2>&1 || true
    echo "→ systemd-Service 'servnix-firewall' angelegt (laedt beim Boot den zuletzt bestaetigten Stand)."
  fi

  # DDoS-relevante Kernel-Parameter haerten
  cat > /etc/sysctl.d/99-servnix.conf <<'SYSCTL'
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
SYSCTL
  sysctl -p /etc/sysctl.d/99-servnix.conf > /dev/null 2>&1 || true

  echo "✅ Servnix-Firewall installiert. Status pruefen mit: $0 status"
}

cmd_enable() {
  require_root
  require_nft
  if [ "${2:-}" = "--dry-run" ]; then fw_cli dry-run; return $?; fi
  fw_cli apply --reason enable "${@:2}"
}

cmd_disable() {
  require_root
  require_nft
  nft delete table inet "${TABLE}" 2> /dev/null || true
  echo "⚠️  Servnix-Firewall-Tabelle entfernt. Der Server ist damit ohne dieses Regelwerk (Vorsicht!)."
}

cmd_status() {
  require_nft
  if nft list table inet "${TABLE}" 2> /dev/null; then
    :
  else
    echo "Servnix-Firewall ist NICHT aktiv."
    exit 1
  fi
}

###############################################################################
# Servnix Shield - automatischer Lockdown bei DDoS/Ueberlast
#
# Legt eine zweite, HOEHER priorisierte nftables-Tabelle an, die ALLES am
# INPUT verwirft - ausser Loopback, bereits bestehenden Verbindungen und einer
# Management-Allowlist (deine eigene(n) IP(s)). Damit sperrst du im Angriffsfall
# alle fremden IPs sofort aus, bleibst aber selbst erreichbar (kein Self-Lockout).
#
#   sudo ./scripts/servnix-firewall.sh lockdown "1.2.3.4,10.0.0.0/8" [quelle] [grund]
#   sudo ./scripts/servnix-firewall.sh unlock [quelle]
#   ./scripts/servnix-firewall.sh shield-status
###############################################################################

write_state() {
  # $1=active(true/false) $2=source $3=reason
  local active="$1" source="${2:-manual}" reason="${3:-}"
  mkdir -p "$DATA_DIR" 2> /dev/null || true
  printf '{"active":%s,"since":"%s","source":"%s","reason":"%s"}\n' \
    "$active" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${source//\"/}" "${reason//\"/}" \
    > "$STATE_FILE" 2> /dev/null || true
  chmod 644 "$STATE_FILE" 2> /dev/null || true
}

build_lockdown_ruleset() {
  local allow="$1"
  local v4="" v6="" e
  local oldifs="$IFS"
  IFS=','
  for e in $allow; do
    IFS="$oldifs"
    e="$(echo "$e" | tr -d '[:space:]')"
    if [ -n "$e" ] && grep -Eq '^[0-9a-fA-F:.]+(/[0-9]{1,3})?$' <<<"$e"; then
      # Nur sichere IP/CIDR-Zeichen (Schutz gegen Einschleusen ins nft-File)
      if [ "${e#*:}" != "$e" ]; then v6="$v6 $e,"; else v4="$v4 $e,"; fi
    fi
    IFS=','
  done
  IFS="$oldifs"
  v4="${v4%,}"
  v6="${v6%,}"

  local set_v4="    set allow_v4 { type ipv4_addr; flags interval; }"
  local set_v6="    set allow_v6 { type ipv6_addr; flags interval; }"
  if [ -n "$v4" ]; then set_v4="    set allow_v4 { type ipv4_addr; flags interval; elements = {$v4 } }"; fi
  if [ -n "$v6" ]; then set_v6="    set allow_v6 { type ipv6_addr; flags interval; elements = {$v6 } }"; fi

  cat <<EOF
table inet ${LOCKDOWN_TABLE} {
${set_v4}
${set_v6}

    # Hoehere Prioritaet (-150) als die normale Servnix-Tabelle (0): laeuft zuerst.
    chain input {
        type filter hook input priority -150; policy accept;
        iif "lo" accept
        ct state established,related accept
        ip saddr @allow_v4 accept
        ip6 saddr @allow_v6 accept
        counter drop comment "shield-lockdown-drop"
    }
}
EOF
}

cmd_lockdown() {
  require_root
  require_nft
  local allow="${2:-${SHIELD_ALLOW:-${GUARD_ALLOWLIST:-}}}"
  local source="${3:-manual}"
  local reason="${4:-Manuell ausgeloest}"
  build_lockdown_ruleset "$allow" > /tmp/servnix_lockdown.nft
  nft -f /tmp/servnix_lockdown.nft
  rm -f /tmp/servnix_lockdown.nft
  write_state true "$source" "$reason"
  echo "🛡️  LOCKDOWN aktiv - nur Loopback, bestehende Verbindungen und Allowlist (${allow:-<leer>}) kommen durch."
  echo "⚠️  Oeffentliche Dienste (Website, Mail, ggf. DNS, WireGuard, Docker-Ports) sind fuer alle anderen jetzt NICHT erreichbar." >&2
  if [ -z "$allow" ]; then
    echo "⚠️  Keine Allowlist gesetzt! Nur bereits bestehende Verbindungen ueberleben." >&2
    echo "    Setze SHIELD_ALLOW oder GUARD_ALLOWLIST auf deine eigene IP, sonst drohst du dich auszusperren." >&2
  fi
}

cmd_unlock() {
  require_root
  require_nft
  nft delete table inet "${LOCKDOWN_TABLE}" 2> /dev/null || true
  write_state false "${2:-manual}" "Lockdown aufgehoben"
  echo "✅ Lockdown aufgehoben - normales Servnix-Regelwerk ist wieder allein aktiv."
}

cmd_shield_status() {
  require_nft
  if nft list table inet "${LOCKDOWN_TABLE}" > /dev/null 2>&1; then
    echo "LOCKDOWN aktiv"
  else
    echo "normal"
  fi
}

###############################################################################
# Port-Verwaltung - oeffnen/schliessen von TCP-Ports (ueber das Dashboard)
###############################################################################

# Ports aendern: immer mit Vorpruefung. Geschuetzte Standard-Ports (SSH, Dashboard,
# 80/443, Mail) werden nie entfernt; DNS ist nur bei ausdruecklicher Konfiguration
# oeffentlich. Ein Port mit aktivem Dienst wird nicht geschlossen. Ist die
# Firewall nicht aktiv, wird nur die Konfiguration gespeichert (keine Regel angewendet).
cmd_port() {
  require_root
  require_nft
  local op="$1" proto="$2" p="${3:-}"
  if ! grep -Eq '^[0-9]+$' <<<"$p" || [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
    echo "Ungueltiger Port: '$p' (erlaubt: 1-65535)" >&2
    exit 1
  fi
  fw_cli port "$op" "$proto" "$p"
}

cmd_list_ports() {
  fw_cli ports "${1:-tcp}"
}

cmd_internal() {
  require_root
  require_nft
  local op="$1" proto="${2:-}" p="${3:-}"; shift 3 || true
  if [[ "$op" != "add" && "$op" != "remove" ]] || [[ "$proto" != "tcp" && "$proto" != "udp" ]] || \
     ! grep -Eq '^[0-9]+$' <<<"$p" || [ "$p" -lt 1 ] || [ "$p" -gt 65535 ] || [ "$#" -lt 1 ]; then
    echo "Aufruf: allow-internal|block-internal tcp|udp <port> <netz> [weitere Netze]" >&2
    exit 2
  fi
  fw_cli internal "$op" "$proto" "$p" "$@"
}

# IP serverweit in die nftables-Blackhole-Menge sperren/entsperren. Wird vom
# Dashboard/Honeypot per sudo aufgerufen, damit auch ein nicht-root-Prozess
# echte Netzwerk-Sperrungen setzen kann.
valid_ip() {
  grep -Eq '^[0-9a-fA-F:.]+$' <<<"$1"
}
cmd_block_ip() {
  require_root
  require_nft
  local ip="${2:-}"
  valid_ip "$ip" || { echo "Ungueltige IP" >&2; exit 1; }
  local set="blackhole_v4"
  if [[ "$ip" == *:* ]]; then set="blackhole_v6"; fi
  nft add element inet "${TABLE}" "$set" "{ $ip }" 2>&1
  echo "✅ $ip gesperrt (nftables blackhole)"
}
cmd_unblock_ip() {
  require_root
  require_nft
  local ip="${2:-}"
  valid_ip "$ip" || { echo "Ungueltige IP" >&2; exit 1; }
  local set="blackhole_v4"
  if [[ "$ip" == *:* ]]; then set="blackhole_v6"; fi
  nft delete element inet "${TABLE}" "$set" "{ $ip }" 2> /dev/null || true
  echo "✅ $ip entsperrt"
}

# Maschinenlesbarer Firewall-Status (fuer das Dashboard, das selbst kein Root
# hat und darum nft nicht direkt lesen kann). Gibt key=value-Zeilen aus.
cmd_fw_state() {
  require_root
  require_nft
  local out
  if ! out="$(nft list table inet "${TABLE}" 2>/dev/null)"; then
    echo "active=no"
    return 0
  fi
  echo "active=yes"
  grep -q "policy drop" <<<"$out" && echo "defaultDeny=yes" || echo "defaultDeny=no"
  grep -q "limit rate" <<<"$out" && echo "rateLimiting=yes" || echo "rateLimiting=no"
  grep -qE "ct state established,? ?related accept" <<<"$out" && echo "stateful=yes" || echo "stateful=no"
  echo "rules=$(printf '%s\n' "$out" | grep -c .)"
}

case "${1:-}" in
  install) cmd_install "$@" ;;
  enable) cmd_enable "$@" ;;
  disable) cmd_disable ;;
  status) cmd_status ;;
  preflight) fw_cli preflight "${@:2}" ;;
  dry-run) fw_cli dry-run "${@:2}" ;;
  dry-run-proposal) fw_cli dry-run-proposal "${@:2}" ;;
  propose) require_root; fw_cli propose "${@:2}" ;;
  apply-proposal) require_root; require_nft; fw_cli apply-proposal "${@:2}" ;;
  confirm) require_root; fw_cli confirm "${@:2}" ;;
  rollback) require_root; require_nft; fw_cli rollback ;;
  acknowledge) require_root; fw_cli acknowledge "${@:2}" ;;
  lockdown) cmd_lockdown "$@" ;;
  unlock) cmd_unlock "$@" ;;
  shield-status) cmd_shield_status ;;
  allow-port) cmd_port add tcp "${2:-}" ;;
  block-port) cmd_port remove tcp "${2:-}" ;;
  allow-udp-port) cmd_port add udp "${2:-}" ;;
  block-udp-port) cmd_port remove udp "${2:-}" ;;
  allow-internal) cmd_internal add "${2:-}" "${3:-}" "${@:4}" ;;
  block-internal) cmd_internal remove "${2:-}" "${3:-}" "${@:4}" ;;
  list-ports) cmd_list_ports tcp ;;
  list-udp-ports) cmd_list_ports udp ;;
  block-ip) cmd_block_ip "$@" ;;
  unblock-ip) cmd_unblock_ip "$@" ;;
  fw-state) cmd_fw_state ;;
  *)
    echo "Usage: $0 {preflight|dry-run|install|enable|disable|status|confirm <t>|rollback|apply-proposal <hash>|dry-run-proposal|acknowledge tcp|udp <p>|allow-port|block-port|allow-udp-port|block-udp-port <p>|allow-internal|block-internal tcp|udp <p> <netz...>|list-ports|list-udp-ports|lockdown|unlock|shield-status|block-ip <ip>|unblock-ip <ip>|fw-state}"
    exit 1
    ;;
esac
