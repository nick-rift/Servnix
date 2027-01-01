#!/usr/bin/env bash
# Teil von systemd-container-test.sh – laeuft IM Container (systemd als PID 1).
set -uo pipefail
. /root/env.sh 2>/dev/null; update-ca-certificates >/dev/null 2>&1
ok() { echo "RESULT ok   $*"; }; bad() { echo "RESULT FAIL $*"; }
H=/home/svtest; R=$H/servnix; PW='CtTest-Pass-2026!'
as() { runuser -u svtest -- env HOME=$H "$@"; }
G="-c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false"
st() { curl -s -b /tmp/cj -H 'X-Servnix-Activity: 1' http://127.0.0.1:3000/api/v1/agent/status | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const j=JSON.parse(s);process.stdout.write(j.agentState+" "+j.protectionMode)}catch{process.stdout.write("? ?")}})'; }
login() { rm -f /tmp/cj; curl -s -o /dev/null -w '%{http_code}' -c /tmp/cj -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PW\"}" http://127.0.0.1:3000/api/auth/login; }
active2() { [ "$(systemctl is-active servnix-agent servnix-dashboard | sort -u)" = "active" ]; }

if [ "$1" = "phase1" ]; then
  systemctl is-system-running --wait >/dev/null 2>&1; [ -d /run/systemd/system ] && ok "systemd als PID 1" || bad "kein systemd"
  useradd -m -s /bin/bash svtest; mkdir -p $R; cp -a /root/src/. $R/; chown -R svtest:svtest $R
  as git -C $R init -q -b main; as git -C $R add -A; as git $G -C $R commit -qm "Version A"
  as git clone -q --bare $R $H/origin.git; as git -C $R remote add origin $H/origin.git; as git -C $R fetch -q origin; as git -C $R branch -q -u origin/main
  as git clone -q $H/origin.git $H/work; echo "- Testeintrag Version B" | as tee -a $H/work/CHANGELOG.md >/dev/null
  as git $G -C $H/work commit -qam "Version B"; as git -C $H/work push -q origin main
  cd $R || exit 1
  printf '%s\n%s\n' "$PW" "$PW" | SUDO_USER=svtest bash scripts/install.sh --with-deps --admin admin >/tmp/install.log 2>&1 && ok "install.sh --with-deps mit systemd-Diensten" || { bad "install.sh"; tail -5 /tmp/install.log; exit 1; }
  systemd-analyze verify /etc/systemd/system/servnix-agent.service /etc/systemd/system/servnix-dashboard.service >/dev/null 2>&1 && ok "systemd-analyze verify" || bad "verify"
  [ "$(systemctl is-enabled servnix-agent servnix-dashboard | sort -u)" = "enabled" ] && ok "Dienste enabled" || bad "nicht enabled"
  DP=$(systemctl show -p MainPID --value servnix-dashboard); AP=$(systemctl show -p MainPID --value servnix-agent)
  [ "$(ps -o user= -p "$DP")" = "svtest" ] && [ "$(ps -o user= -p "$AP")" = "root" ] && ok "Dashboard als svtest, Agent als root" || bad "Benutzer der Dienste"
  grep -q "CapEff:\s*0000000000000000" /proc/$DP/status && grep -q "NoNewPrivs:\s*1" /proc/$DP/status && ok "Dashboard ohne Capabilities, NoNewPrivileges" || bad "Haertung"
  kill -9 "$AP"; sleep 9; [ "$(systemctl show -p MainPID --value servnix-agent)" != "$AP" ] && systemctl is-active -q servnix-agent && ok "Neustart nach Absturz" || bad "kein Neustart"
  [ "$(login)" = "200" ] && ok "Login" || bad "Login"
  sleep 3; S=$(st); [ "$S" = "active recommend" ] && ok "Agent aktiv, Modus recommend" || bad "Status $S"
  systemctl stop servnix-agent; sleep 2; [ "$(st | cut -d' ' -f1)" = "down" ] && ok "Stop -> down" || bad "Stop"; systemctl start servnix-agent; sleep 8
  BK=$(as ./scripts/backup.sh | sed -n 's/^✓ Backup: //p'); [ -f "$BK" ] && ok "backup.sh" || bad "backup.sh"
  printf 'Zweit-Pass-2026!\nZweit-Pass-2026!\n' | as node server/cli-user.js create zweiter --role readonly >/dev/null 2>&1
  SUDO_USER=svtest bash scripts/restore.sh "$BK" >/dev/null 2>&1 && ! grep -q '"zweiter"' server/data/identity.json && [ "$(stat -c %a server/data/identity.json)" = 600 ] && active2 && ok "restore.sh: alter Stand, 0600, Dienste aktiv" || bad "restore.sh"
  OLD=$(as git rev-parse --short HEAD); SUDO_USER=svtest bash scripts/update.sh --yes >/tmp/update.log 2>&1 && [ "$(as git rev-parse --short HEAD)" != "$OLD" ] && active2 && ok "update.sh mit Neustart" || bad "update.sh"
  RB=$(sed -n 's#^  sudo ./scripts/restore.sh ##p' /tmp/update.log | head -1)
  systemctl stop servnix-dashboard servnix-agent; as git checkout -q "$OLD" && as npm ci --omit=dev --no-audit --no-fund >/dev/null 2>&1 && SUDO_USER=svtest bash scripts/restore.sh "$RB" >/dev/null 2>&1
  [ "$(as git rev-parse --short HEAD)" = "$OLD" ] && active2 && ok "Rollback nach Anleitung" || bad "Rollback"
else
  systemctl is-system-running --wait >/dev/null 2>&1; sleep 5; cd $R || exit 1
  active2 && ok "nach Neustart des Containers: Dienste automatisch aktiv" || bad "kein Autostart"
  as node server/cli-doctor.js >/dev/null && ok "doctor ohne Fehler nach Neustart" || bad "doctor"
  SUDO_USER=svtest bash scripts/uninstall.sh --yes >/dev/null 2>&1 && [ -f server/data/servnix.db ] && ! systemctl is-active -q servnix-agent && ok "uninstall.sh: Dienste weg, Daten bleiben" || bad "uninstall"
  SUDO_USER=svtest bash scripts/servnix-services.sh install >/dev/null 2>&1; sleep 4
  SUDO_USER=svtest bash scripts/uninstall.sh --purge --yes >/dev/null 2>&1 && [ ! -d server/data ] && [ ! -d /var/lib/servnix ] && ok "uninstall.sh --purge (vorher Backup)" || bad "purge"
fi
