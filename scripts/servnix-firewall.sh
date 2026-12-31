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
#   - Nur SSH/HTTP/HTTPS standardmaessig offen, alles andere per SERVNIX_ALLOW_PORTS steuerbar
#
# Nutzung:
#   sudo ./scripts/servnix-firewall.sh install   # Regeln einmalig anlegen + persistieren
#   sudo ./scripts/servnix-firewall.sh enable    # aktiviert die Tabelle (nft)
#   sudo ./scripts/servnix-firewall.sh disable   # deaktiviert nur die Servnix-Tabelle
#   sudo ./scripts/servnix-firewall.sh status    # zeigt das aktive Regelwerk
#
# Umgebungsvariablen:
#   SERVNIX_ALLOW_TCP_PORTS="22,80,443"   zusaetzliche/abweichende TCP-Ports
#   SERVNIX_SSH_PORT="22"                 SSH-Port (wird strenger rate-limitiert)
#   SERVNIX_FORWARD_BRIDGES="br-xyz,..."  zusaetzliche Container-Bridges, deren
#                                         Forward-Verkehr erlaubt wird (Default:
#                                         docker0 + alle "br-*", inkl. Mailcow).
#   SERVNIX_ALLOW_CONTAINER_FORWARD=0     Container-Forwarding komplett abschalten
#                                         (nur fuer Hosts OHNE Docker/Container).
###############################################################################

set -euo pipefail

TABLE="servnix_fw"
LOCKDOWN_TABLE="servnix_lockdown"
ALLOW_TCP_PORTS="${SERVNIX_ALLOW_TCP_PORTS:-22,80,443}"
SSH_PORT="${SERVNIX_SSH_PORT:-22}"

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
# Persistente Liste der offenen TCP-Ports (eine Quelle der Wahrheit, ueber das
# Dashboard per allow-port/block-port aenderbar, ueberlebt Reboots).
PORTS_FILE="/etc/nftables.servnix/allowed-tcp-ports"

# Liefert die aktuell offenen Ports als Komma-Liste. Nutzt die persistente
# Datei, faellt sonst auf SERVNIX_ALLOW_TCP_PORTS zurueck.
read_allowed_ports() {
  if [ -s "$PORTS_FILE" ]; then
    grep -E '^[0-9]+$' "$PORTS_FILE" | paste -sd, -
  else
    echo "$ALLOW_TCP_PORTS"
  fi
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
  # Portliste in nft-Set-Syntax { 22, 80, 443 } umwandeln
  local ports_set
  ports_set="{ $(read_allowed_ports | tr ',' ' ' | sed 's/ /, /g') }"

  # Forward-Regeln fuer Container-Bridges (Docker, Mailcow, ...) bauen.
  # Ohne diese verwirft die forward-Kette (policy drop) JEGLICHEN Container-
  # Verkehr. Standard: docker0 + alle "br-*"-Bridges (Docker user-networks,
  # inkl. Mailcow "br-mailcow"). Zusaetzliche per SERVNIX_FORWARD_BRIDGES
  # (Komma-Liste), komplett abschaltbar mit SERVNIX_ALLOW_CONTAINER_FORWARD=0.
  local forward_rules="" _pat
  if [ "${SERVNIX_ALLOW_CONTAINER_FORWARD:-1}" != "0" ]; then
    local _patterns="docker0 br-*"
    if [ -n "${SERVNIX_FORWARD_BRIDGES:-}" ]; then
      _patterns="$_patterns $(echo "$SERVNIX_FORWARD_BRIDGES" | tr ',' ' ')"
    fi
    for _pat in $_patterns; do
      forward_rules="${forward_rules}        iifname \"${_pat}\" accept
        oifname \"${_pat}\" accept
"
    done
  fi

  cat <<EOF
table inet ${TABLE} {
    set blackhole_v4 {
        type ipv4_addr
        flags interval
    }

    set blackhole_v6 {
        type ipv6_addr
        flags interval
    }

    chain input {
        type filter hook input priority 0; policy drop;

        # Loopback immer erlauben
        iif "lo" accept

        # Bereits etablierte/verwandte Verbindungen durchlassen (stateful)
        ct state established,related accept
        ct state invalid drop

        # Servnix-Blockliste (z.B. via Dashboard/OPNsense-Sync befuellt)
        ip saddr @blackhole_v4 drop
        ip6 saddr @blackhole_v6 drop

        # Ungewoehnliche TCP-Flag-Kombinationen sind klassische Portscan-/Crafted-Packet-Muster
        tcp flags & (fin|syn|rst|psh|ack|urg) == 0 drop comment "null-scan"
        tcp flags & (fin|syn) == (fin|syn) drop comment "syn-fin-scan"
        tcp flags & (syn|rst) == (syn|rst) drop comment "syn-rst-scan"

        # ICMP Echo (ping) rate-limitieren statt komplett zu blocken
        icmp type echo-request limit rate 5/second accept
        icmpv6 type echo-request limit rate 5/second accept

        # Neue SSH-Verbindungen strikt rate-limitieren (Brute-Force-/DDoS-Schutz)
        tcp dport ${SSH_PORT} ct state new limit rate 10/minute burst 5 packets accept

        # Neue Verbindungen auf erlaubten Ports, aber global rate-limitiert (SYN-Flood-Schutz)
        tcp dport ${ports_set} ct state new limit rate 200/second burst 50 packets accept

        # Alle uebrigen neuen Verbindungsversuche (auf NICHT erlaubten Ports) mit
        # Quell-/Zielinformationen ins Kernel-Log schreiben, bevor sie verworfen
        # werden. Der Servnix-Guard (server/guard.js) liest genau dieses Log aus,
        # um Portscans zu erkennen: viele verschiedene Zielports von derselben
        # Quell-IP in kurzer Zeit = automatische Sperrung.
        ct state new log prefix "servnix-scan-attempt: " flags all drop comment "logged-scan-attempt"

        counter comment "dropped-by-default-deny"
    }

    chain forward {
        type filter hook forward priority 0; policy drop;

        # Rueckverkehr erlauben (stateful) - sonst sterben alle Antworten.
        ct state established,related accept
        ct state invalid drop

        # Container-/Bridge-Forwarding erlauben (Docker, Mailcow, Podman, ...).
        # OHNE diese Regeln verwirft die Firewall JEGLICHEN Container-Verkehr -
        # z.B. Mailcow auf "br-mailcow" oder per DNAT veroeffentlichte Ports.
        # iifname/oifname werden zur Laufzeit ausgewertet und funktionieren auch,
        # wenn Docker die Bridge erst nach der Firewall startet (Boot-Reihenfolge).
${forward_rules}    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF
}

cmd_install() {
  require_root
  require_nft
  echo "→ Erzeuge Servnix-Firewall-Regelwerk (Tabelle: ${TABLE})..."
  build_ruleset > /tmp/servnix_fw.nft
  nft -f /tmp/servnix_fw.nft
  rm -f /tmp/servnix_fw.nft

  # Persistenz: Regeln beim Boot wiederherstellen
  mkdir -p /etc/nftables.servnix
  # Port-Liste initial befuellen (eine Quelle der Wahrheit fuers Dashboard)
  if [ ! -s "$PORTS_FILE" ]; then
    printf '%s\n' ${ALLOW_TCP_PORTS//,/ } > "$PORTS_FILE"
  fi
  build_ruleset > /etc/nftables.servnix/servnix_fw.nft
  if [ -d /etc/systemd/system ]; then
    cat > /etc/systemd/system/servnix-firewall.service <<'UNIT'
[Unit]
Description=Servnix Firewall (nftables)
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/nftables.servnix/servnix_fw.nft
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable servnix-firewall.service > /dev/null 2>&1 || true
    echo "→ systemd-Service 'servnix-firewall' angelegt und aktiviert (persistiert Reboots)."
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

  echo "✅ Servnix-Firewall installiert und aktiv. Status pruefen mit: $0 status"
}

cmd_enable() {
  require_root
  require_nft
  if [ -f /etc/nftables.servnix/servnix_fw.nft ]; then
    nft -f /etc/nftables.servnix/servnix_fw.nft
  else
    build_ruleset | nft -f -
  fi
  echo "✅ Servnix-Firewall aktiviert."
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
    if [ -n "$e" ] && echo "$e" | grep -Eq '^[0-9a-fA-F:.]+(/[0-9]{1,3})?$'; then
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

rebuild_and_reload() {
  mkdir -p /etc/nftables.servnix
  build_ruleset > /etc/nftables.servnix/servnix_fw.nft
  nft -f /etc/nftables.servnix/servnix_fw.nft
}

valid_port() {
  echo "$1" | grep -Eq '^[0-9]+$' && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

cmd_allow_port() {
  require_root
  require_nft
  local p="${2:-}"
  if ! valid_port "$p"; then
    echo "Ungueltiger Port: '$p' (erlaubt: 1-65535)" >&2
    exit 1
  fi
  mkdir -p /etc/nftables.servnix
  touch "$PORTS_FILE"
  grep -qxF "$p" "$PORTS_FILE" || echo "$p" >> "$PORTS_FILE"
  rebuild_and_reload
  echo "✅ Port $p geoeffnet. Offen: $(read_allowed_ports)"
}

cmd_block_port() {
  require_root
  require_nft
  local p="${2:-}"
  if ! valid_port "$p"; then
    echo "Ungueltiger Port: '$p'" >&2
    exit 1
  fi
  if [ -f "$PORTS_FILE" ]; then
    grep -vxF "$p" "$PORTS_FILE" > "$PORTS_FILE.tmp" || true
    mv "$PORTS_FILE.tmp" "$PORTS_FILE"
  fi
  rebuild_and_reload
  echo "✅ Port $p geschlossen. Offen: $(read_allowed_ports)"
}

cmd_list_ports() {
  read_allowed_ports
}

# IP serverweit in die nftables-Blackhole-Menge sperren/entsperren. Wird vom
# Dashboard/Honeypot per sudo aufgerufen, damit auch ein nicht-root-Prozess
# echte Netzwerk-Sperrungen setzen kann.
valid_ip() {
  echo "$1" | grep -Eq '^[0-9a-fA-F:.]+$'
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
  echo "$out" | grep -q "policy drop" && echo "defaultDeny=yes" || echo "defaultDeny=no"
  echo "$out" | grep -q "limit rate" && echo "rateLimiting=yes" || echo "rateLimiting=no"
  echo "$out" | grep -qE "ct state established,? ?related accept" && echo "stateful=yes" || echo "stateful=no"
  echo "rules=$(printf '%s\n' "$out" | grep -c .)"
}

case "${1:-}" in
  install) cmd_install ;;
  enable) cmd_enable ;;
  disable) cmd_disable ;;
  status) cmd_status ;;
  lockdown) cmd_lockdown "$@" ;;
  unlock) cmd_unlock "$@" ;;
  shield-status) cmd_shield_status ;;
  allow-port) cmd_allow_port "$@" ;;
  block-port) cmd_block_port "$@" ;;
  list-ports) cmd_list_ports ;;
  block-ip) cmd_block_ip "$@" ;;
  unblock-ip) cmd_unblock_ip "$@" ;;
  fw-state) cmd_fw_state ;;
  *)
    echo "Usage: $0 {install|enable|disable|status|lockdown|unlock|shield-status|allow-port <p>|block-port <p>|list-ports|block-ip <ip>|unblock-ip <ip>|fw-state}"
    exit 1
    ;;
esac
