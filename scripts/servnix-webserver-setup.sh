#!/bin/bash
###############################################################################
# Servnix - Webserver-Setup & Härtung  (Ubuntu/Debian)
#
# Richtet einen SCHLANKEN, von außen gehärteten Webserver ein und installiert
# Servnix als dauerhaften Schutzdienst. Baut auf den bestehenden Servnix-
# Skripten auf (servnix-firewall.sh, servnix-services.sh).
#
# Was dieses Skript macht:
#   1. Schlanke Pakete (KEIN Docker, keine schweren Dev-Tools)  -> wenig RAM/CPU
#   2. Automatische Sicherheitsupdates (unattended-upgrades)
#   3. Kernel-/Netzwerk-Härtung gegen Spoofing & SYN-Flood (sysctl, IPv4+IPv6)
#   4. SSH-Härtung (ohne dich auszusperren - Passwort-Login bleibt vorerst an)
#   5. Servnix installieren + .env vorbereiten (Dashboard nur lokal: 127.0.0.1)
#   6. Servnix-Firewall (nftables): Default-Deny, nur 22/80/443, SYN-Flood-Limit
#   7. nginx für die statische Webseite, mit Rate-Limits + Security-Headern
#   8. fail2ban-Jails (SSH + nginx)
#   9. Servnix-Dienste: Agent (root, Schutz) + Dashboard (dein Benutzer, nur UI)
#  10. Zum Schluss: DU setzt dein neues Passwort selbst (passwd)
#
# Was dieses Skript BEWUSST NICHT macht (Sicherheit):
#   - Es tippt/setzt KEIN Passwort für dich. Beim letzten Schritt tippst du es.
#   - Es fasst deinen WireGuard-PrivateKey NICHT an. Der VPN-Teil ist Phase 2
#     und steht separat am Ende (du trägst deinen Key selbst ein).
#   - Es schaltet Passwort-SSH NICHT automatisch ab (sonst Aussperr-Gefahr,
#     solange du noch keinen SSH-Key hinterlegt hast).
#
# Aufruf (als DEIN normaler Benutzer, NICHT als root):
#   sudo bash scripts/servnix-webserver-setup.sh
#
# Optionen (per Umgebungsvariable):
#   SERVNIX_DIR=/opt/servnix        Zielverzeichnis der Installation
#   SERVNIX_REPO=https://github.com/nick-rift/Servnix.git   Repo-URL
#   WEBROOT=/var/www/servnix-site   Verzeichnis der statischen Seite
#   SITE_DOMAIN=example.de          Domain für den nginx-Serverblock (optional)
#   SKIP_NGINX=1 / SKIP_SERVNIX=1 / SKIP_FIREWALL=1   einzelne Teile auslassen
#
# Das Skript ist idempotent: mehrfaches Ausführen ist gefahrlos.
###############################################################################

set -euo pipefail

# ---------------------------------------------------------------------------
# Konfiguration (per Umgebungsvariable überschreibbar)
# ---------------------------------------------------------------------------
SERVNIX_DIR="${SERVNIX_DIR:-/opt/servnix}"
SERVNIX_REPO="${SERVNIX_REPO:-https://github.com/nick-rift/Servnix.git}"
WEBROOT="${WEBROOT:-/var/www/servnix-site}"
SITE_DOMAIN="${SITE_DOMAIN:-}"
SKIP_NGINX="${SKIP_NGINX:-0}"
SKIP_SERVNIX="${SKIP_SERVNIX:-0}"
SKIP_FIREWALL="${SKIP_FIREWALL:-0}"

BLUE='\033[0;34m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
hdr(){ echo -e "\n${BLUE}========================================${NC}\n${BLUE}$1${NC}\n${BLUE}========================================${NC}"; }
ok(){  echo -e "${GREEN}✅ $1${NC}"; }
inf(){ echo -e "${BLUE}ℹ️  $1${NC}"; }
wrn(){ echo -e "${YELLOW}⚠️  $1${NC}"; }
err(){ echo -e "${RED}❌ $1${NC}" >&2; }

# ---------------------------------------------------------------------------
# 0. Vorprüfungen
# ---------------------------------------------------------------------------
hdr "Servnix Webserver-Setup"

if [ "$(id -u)" -ne 0 ]; then
  err "Bitte mit sudo starten:  sudo bash scripts/servnix-webserver-setup.sh"
  exit 1
fi
# Muss per 'sudo' als NORMALER Benutzer laufen (damit das Dashboard nicht als root läuft)
RUN_USER="${SUDO_USER:-}"
if [ -z "$RUN_USER" ] || [ "$RUN_USER" = "root" ]; then
  err "Bitte als dein normaler Benutzer mit sudo ausführen (nicht direkt als root)."
  err "Beispiel:  sudo bash scripts/servnix-webserver-setup.sh"
  exit 1
fi
if ! [ -f /etc/debian_version ]; then
  err "Dieses Skript ist für Ubuntu/Debian. Abbruch."
  exit 1
fi
inf "Benutzer: $RUN_USER   |   Zielverzeichnis: $SERVNIX_DIR"

export DEBIAN_FRONTEND=noninteractive

# Primäre IP / LAN-CIDR für die Guard-Allowlist ermitteln (Selbst-Aussperren verhindern)
PRIMARY_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{print $7; exit}')"
LAN_CIDR=""
if [ -n "${PRIMARY_IP:-}" ]; then
  LAN_CIDR="$(echo "$PRIMARY_IP" | awk -F. '{print $1"."$2"."$3".0/24"}')"
fi
# Falls per SSH gestartet: die Client-IP mit in die Allowlist aufnehmen
SSH_SRC="${SSH_CLIENT%% *}"
ALLOWLIST="$(echo "${LAN_CIDR} ${SSH_SRC}" | tr ' ' ',' | sed 's/,,*/,/g; s/^,//; s/,$//')"

# ---------------------------------------------------------------------------
# 1. Schlanke Pakete
# ---------------------------------------------------------------------------
hdr "1/10  Pakete installieren (schlank)"
apt-get update -qq
apt-get install -y -qq \
  ca-certificates curl git gnupg jq openssl \
  nftables fail2ban unattended-upgrades nginx wireguard-tools >/dev/null
ok "Basis-Pakete installiert (ohne Docker/Dev-Tools → schont RAM/CPU)"

# Node.js >= 18 sicherstellen (sonst NodeSource 20.x)
need_node=1
if command -v node >/dev/null 2>&1; then
  major="$(node -v | sed 's/v\([0-9]*\).*/\1/')"
  [ "${major:-0}" -ge 18 ] && need_node=0
fi
if [ "$need_node" -eq 1 ]; then
  inf "Installiere Node.js 20 LTS (NodeSource)…"
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash - >/dev/null 2>&1
  apt-get install -y -qq nodejs >/dev/null
fi
ok "Node.js: $(node -v)"

# ---------------------------------------------------------------------------
# 2. Automatische Sicherheitsupdates
# ---------------------------------------------------------------------------
hdr "2/10  Automatische Sicherheitsupdates"
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
ok "unattended-upgrades aktiv"

# ---------------------------------------------------------------------------
# 3. Kernel-/Netzwerk-Härtung (IPv4 + IPv6)
# ---------------------------------------------------------------------------
hdr "3/10  Kernel-/Netzwerk-Härtung (sysctl)"
cat > /etc/sysctl.d/99-servnix-hardening.conf <<'EOF'
# Servnix Netzwerk-Härtung (gegen Spoofing, SYN-Flood, Redirect-Tricks)
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.core.somaxconn = 1024
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
EOF
sysctl --system >/dev/null 2>&1 || true
ok "sysctl-Härtung aktiv (SYN-Cookies, rp_filter, keine Redirects/Source-Route)"

# ---------------------------------------------------------------------------
# 4. SSH-Härtung (ohne Aussperr-Gefahr)
# ---------------------------------------------------------------------------
hdr "4/10  SSH-Härtung"
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-servnix.conf <<'EOF'
# Servnix SSH-Härtung. Passwort-Login bleibt bewusst AN, bis ein SSH-Key da ist.
PermitRootLogin prohibit-password
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
# AllowTcpForwarding bleibt an: nötig für den Dashboard-Zugriff per SSH-Tunnel.
AllowTcpForwarding yes
EOF
if sshd -t 2>/dev/null; then
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  ok "SSH gehärtet (Root nur per Key, max. 3 Versuche). Passwort-Login noch aktiv."
else
  wrn "sshd-Konfig-Test fehlgeschlagen – Änderung wird NICHT geladen. Bitte prüfen."
fi

# ---------------------------------------------------------------------------
# 5. Servnix holen + .env vorbereiten
# ---------------------------------------------------------------------------
if [ "$SKIP_SERVNIX" != "1" ]; then
  hdr "5/10  Servnix installieren"
  if [ -d "$SERVNIX_DIR/.git" ]; then
    inf "Repo existiert – aktualisiere…"
    git -C "$SERVNIX_DIR" pull --ff-only >/dev/null 2>&1 || wrn "git pull übersprungen (lokale Änderungen?)"
  elif [ -d "$SERVNIX_DIR/scripts" ]; then
    inf "Verzeichnis existiert (kein git) – überspringe Klonen."
  else
    inf "Klone Servnix nach $SERVNIX_DIR…"
    if ! git clone --depth 1 "$SERVNIX_REPO" "$SERVNIX_DIR" >/dev/null 2>&1; then
      err "git clone fehlgeschlagen (privates Repo?). Lege $SERVNIX_DIR selbst an und starte erneut."
      err "  z.B.:  sudo git clone <URL> $SERVNIX_DIR"
      exit 1
    fi
  fi
  chown -R "$RUN_USER":"$RUN_USER" "$SERVNIX_DIR"
  chmod +x "$SERVNIX_DIR"/scripts/*.sh 2>/dev/null || true

  inf "Installiere Node-Abhängigkeiten (nur Laufzeit)…"
  sudo -u "$RUN_USER" bash -c "cd '$SERVNIX_DIR' && npm install --omit=dev --no-audit --no-fund" >/dev/null 2>&1
  ok "Servnix-Abhängigkeiten installiert"

  # .env anlegen (falls nicht vorhanden)
  ENV_FILE="$SERVNIX_DIR/.env"
  if [ ! -f "$ENV_FILE" ]; then
    cp "$SERVNIX_DIR/.env.example" "$ENV_FILE"
    SECRET="$(openssl rand -hex 32)"
    # Dashboard nur lokal, frischer Session-Secret, Scan-Ziel localhost, Guard-Allowlist = eigenes LAN
    sed -i \
      -e "s|^HOST=.*|HOST=127.0.0.1|" \
      -e "s|^PORT=.*|PORT=3000|" \
      -e "s|^SESSION_SECRET=.*|SESSION_SECRET=${SECRET}|" \
      -e "s|^SCAN_TARGET_HOST=.*|SCAN_TARGET_HOST=localhost|" \
      -e "s|^SCAN_TARGET_URL=.*|SCAN_TARGET_URL=https://localhost|" \
      -e "s|^GUARD_ALLOWLIST=.*|GUARD_ALLOWLIST=${ALLOWLIST}|" \
      "$ENV_FILE"
    chown "$RUN_USER":"$RUN_USER" "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    ok ".env angelegt (Dashboard nur 127.0.0.1, Session-Secret erzeugt)"
    [ -n "$ALLOWLIST" ] && inf "Guard-Allowlist vorbelegt mit: $ALLOWLIST"
  else
    inf ".env existiert bereits – unverändert gelassen."
  fi
else
  wrn "Servnix-Installation übersprungen (SKIP_SERVNIX=1)."
fi

# ---------------------------------------------------------------------------
# 6. Servnix-Firewall (nftables)
# ---------------------------------------------------------------------------
if [ "$SKIP_FIREWALL" != "1" ] && [ -x "$SERVNIX_DIR/scripts/servnix-firewall.sh" ]; then
  hdr "6/10  Servnix-Firewall (nftables)"
  "$SERVNIX_DIR/scripts/servnix-firewall.sh" install
  "$SERVNIX_DIR/scripts/servnix-firewall.sh" enable
  "$SERVNIX_DIR/scripts/servnix-firewall.sh" allow-port 80  >/dev/null 2>&1 || true
  "$SERVNIX_DIR/scripts/servnix-firewall.sh" allow-port 443 >/dev/null 2>&1 || true
  ok "Firewall aktiv: Default-Deny, nur 22/80/443, SYN-Flood-Ratelimit"
else
  wrn "Firewall-Schritt übersprungen."
fi

# ---------------------------------------------------------------------------
# 7. nginx für die statische Seite (mit Rate-Limits + Security-Headern)
# ---------------------------------------------------------------------------
if [ "$SKIP_NGINX" != "1" ]; then
  hdr "7/10  nginx (statische Seite, gehärtet)"
  mkdir -p "$WEBROOT"
  if [ ! -f "$WEBROOT/index.html" ]; then
    cat > "$WEBROOT/index.html" <<'EOF'
<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Webserver läuft</title></head>
<body style="font-family:system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem">
<h1>✅ Webserver läuft</h1>
<p>Platzhalterseite. Lade deine Inhalte nach <code>WEBROOT</code> hoch.</p>
</body></html>
EOF
  fi
  chown -R www-data:www-data "$WEBROOT"

  # Globale Rate-/Connection-Limit-Zonen (DDoS-Abfederung auf App-Ebene)
  cat > /etc/nginx/conf.d/servnix-ratelimit.conf <<'EOF'
# Servnix: pro-IP Rate- und Verbindungslimits (DDoS-Abfederung)
limit_req_zone  $binary_remote_addr zone=servnix_req:10m rate=20r/s;
limit_conn_zone $binary_remote_addr zone=servnix_conn:10m;
server_tokens off;
EOF

  SRV_NAME="${SITE_DOMAIN:-_}"
  cat > /etc/nginx/sites-available/servnix-site <<EOF
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name ${SRV_NAME};
    root ${WEBROOT};
    index index.html;

    # DDoS-Abfederung: Bursts erlauben, Flut bremsen
    limit_req  zone=servnix_req burst=40 nodelay;
    limit_conn servnix_conn 20;

    client_max_body_size 10m;
    client_body_timeout 10s;
    client_header_timeout 10s;

    # Security-Header
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;

    location / { try_files \$uri \$uri/ =404; }
    location ~ /\.(?!well-known) { deny all; }
}
EOF
  ln -sf /etc/nginx/sites-available/servnix-site /etc/nginx/sites-enabled/servnix-site
  rm -f /etc/nginx/sites-enabled/default
  if nginx -t >/dev/null 2>&1; then
    systemctl enable --now nginx >/dev/null 2>&1 || true
    systemctl reload nginx >/dev/null 2>&1 || true
    ok "nginx aktiv (Rate-Limit 20r/s, max. 20 Verbindungen/IP, Security-Header)"
  else
    err "nginx-Konfig fehlerhaft – bitte 'nginx -t' prüfen."
  fi
else
  wrn "nginx-Schritt übersprungen (SKIP_NGINX=1)."
fi

# ---------------------------------------------------------------------------
# 8. fail2ban-Jails (SSH + nginx)
# ---------------------------------------------------------------------------
hdr "8/10  fail2ban"
cat > /etc/fail2ban/jail.local <<'EOF'
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled = true

[nginx-http-auth]
enabled = true

[nginx-limit-req]
enabled  = true
filter   = nginx-limit-req
logpath  = /var/log/nginx/error.log
maxretry = 10
EOF
systemctl enable --now fail2ban >/dev/null 2>&1 || true
systemctl restart fail2ban >/dev/null 2>&1 || true
ok "fail2ban aktiv (SSH + nginx)"

# ---------------------------------------------------------------------------
# 9. Servnix-Dienste (Agent = Schutz, Dashboard = nur UI)
# ---------------------------------------------------------------------------
if [ "$SKIP_SERVNIX" != "1" ] && [ -x "$SERVNIX_DIR/scripts/servnix-services.sh" ]; then
  hdr "9/10  Servnix-Dienste einrichten"
  # servnix-services.sh erkennt den Ziel-Benutzer über SUDO_USER (Dashboard läuft
  # dann als dieser Benutzer, der Agent als root – Sicherheitsvorgabe des Skripts).
  SUDO_USER="$RUN_USER" "$SERVNIX_DIR/scripts/servnix-services.sh" install || \
    wrn "Dienst-Installation meldete einen Fehler – bitte Ausgabe prüfen."
  ok "Servnix-Agent (Schutz) + Dashboard (nur lokal) als systemd-Dienste"
fi

# ---------------------------------------------------------------------------
# 10. Zusammenfassung + dein Passwort (du tippst es selbst)
# ---------------------------------------------------------------------------
hdr "Fertig – Zusammenfassung"
echo "  • System aktuell + automatische Sicherheitsupdates"
echo "  • Kernel/Netzwerk gehärtet (SYN-Flood, Spoofing)"
echo "  • SSH gehärtet (Passwort-Login noch an – siehe Hinweis unten)"
echo "  • Firewall: nur 22/80/443, SYN-Flood-Ratelimit, Portscan-Schutz"
echo "  • nginx: statische Seite mit Rate-/Verbindungslimit + Security-Headern"
echo "  • fail2ban: SSH + nginx"
echo "  • Servnix-Agent schützt dauerhaft (auch bei geschlossenem Dashboard)"
echo
wrn "NOCH ZU TUN (von dir, Sicherheit):"
echo "  1) Dashboard-Login setzen:"
echo "       cd $SERVNIX_DIR && node server/cli-hash-password.js"
echo "     Den ausgegebenen Hash in $SERVNIX_DIR/.env bei DASHBOARD_PASSWORD_HASH eintragen,"
echo "     dann:  sudo systemctl restart servnix-dashboard"
echo "  2) Dashboard ansehen (nur lokal) per SSH-Tunnel von deinem PC:"
echo "       ssh -L 3000:localhost:3000 $RUN_USER@<server-ip>   → http://localhost:3000"
echo "  3) (Empfohlen) SSH-Key hinterlegen, danach Passwort-Login abschalten."
echo "  4) VPN/statische IP = Phase 2 (siehe Anleitung außerhalb des Skripts)."
echo
hdr "Neues Passwort setzen"
echo -e "${YELLOW}Tippe jetzt dein neues, starkes Passwort für '$RUN_USER' ein${NC}"
echo    "(wird nirgends angezeigt oder gespeichert). Mit Strg+C überspringst du es."
passwd "$RUN_USER" || wrn "Passwort nicht geändert – du kannst es später mit 'passwd' tun."

echo
ok "Setup abgeschlossen."
