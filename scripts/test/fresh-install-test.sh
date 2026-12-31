#!/usr/bin/env bash
# Servnix – Test einer frischen Installation. NUR in einer Wegwerf-VM/-Testumgebung als root
# ausfuehren, nie auf einem Produktionsserver: legt den Benutzer svtest an (und loescht ihn am
# Ende), startet Dashboard und Agent (Agent abgeschottet per `unshare --net`), prueft
# Installation, Login, doctor, Backup/Restore, Neustart, Update A->B, erneute Installation,
# Reverse-Proxy, reinen LAN-Betrieb und Deinstallation. Benoetigt: git, curl, python3, unshare.
#   sudo bash scripts/test/fresh-install-test.sh
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
U=svtest; H=/home/$U; R=$H/servnix
PW='FreshTest-Pass-2026!'
LOG=/tmp/fresh-install.log; : > "$LOG"
PORT=3311; PPORT=3312
SECRETS_EXISTED=0; [ -d /var/lib/servnix/agent-secrets ] && SECRETS_EXISTED=1
NFT_BEFORE="$(nft list ruleset 2>/dev/null | sha256sum)"
PIDS=()
ok() { echo "RESULT ok   $*"; }
bad() { echo "RESULT FAIL $*"; FAILS=$((FAILS+1)); }
FAILS=0
as() { runuser -u "$U" -- env HOME="$H" USER="$U" "$@"; }
cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done
  sleep 1
  pkill -u "$U" 2>/dev/null; sleep 1
  userdel -r "$U" >/dev/null 2>&1
  [ "$SECRETS_EXISTED" -eq 0 ] && rm -rf /var/lib/servnix/agent-secrets
  rm -f /etc/systemd/system/servnix-agent.service /etc/systemd/system/servnix-dashboard.service
  [ "$(nft list ruleset 2>/dev/null | sha256sum)" = "$NFT_BEFORE" ] && echo "RESULT ok   nftables des Hosts unveraendert" || echo "RESULT FAIL nftables veraendert"
}
trap cleanup EXIT

start_dash() { as env DASHBOARD_PORT=$PORT "$@" node --no-warnings "$R/server/index.js" >>"$LOG" 2>&1 & PIDS+=($!); for _ in $(seq 1 100); do curl -s -o /dev/null "http://127.0.0.1:$PORT/api/health" && return 0; sleep 0.2; done; return 1; }
start_agent() { (cd "$R" && env SERVNIX_UPDATE_CHECK=false PROTECTION_MODE=recommend SERVER_PUBLIC_IP=203.0.113.5 GEO_LOOKUP=false unshare --net -- node --no-warnings server/agent.js >>"$LOG" 2>&1) & PIDS+=($!); }
stop_all() { for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; pkill -f "$R/server/index.js" 2>/dev/null; pkill -f "node --no-warnings server/agent.js" 2>/dev/null; sleep 2; PIDS=(); }

# --- 1. frischer Benutzer + Kopie des Arbeitsstands, Version A/B fuer das Update ---
useradd -m -s /bin/bash "$U"
mkdir -p "$R"
tar -C "$SRC" --exclude=./node_modules --exclude=./.git --exclude=./server/data --exclude=./backups --exclude=./review -cf - . | tar -C "$R" -xf -
chown -R "$U:$U" "$R"
as git -C "$R" init -q -b main && as git -C "$R" -c user.email=t@example.invalid -c user.name=t add -A && as git -C "$R" -c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false commit -qm "Version A"
as git clone -q --bare "$R" "$H/origin.git"
as git -C "$R" remote add origin "$H/origin.git" && as git -C "$R" fetch -q origin && as git -C "$R" branch -q -u origin/main
as git clone -q "$H/origin.git" "$H/work" && echo "- Testeintrag Version B" | as tee -a "$H/work/CHANGELOG.md" >/dev/null
as git -C "$H/work" -c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false commit -qam "Version B" && as git -C "$H/work" push -q origin main
[ ! -d "$R/server/data" ] && ok "Ausgangslage: kein Datenordner" || bad "Datenordner existierte schon"

# --- 2. Installation (fehlender Datenordner) ---
if printf '%s\n%s\n' "$PW" "$PW" | env SUDO_USER=$U bash "$R/scripts/install.sh" --no-services --admin admin >>"$LOG" 2>&1; then ok "install.sh (frisch)"; else bad "install.sh (frisch), Exit $? – siehe $LOG"; fi
m() { stat -c '%a %U' "$1" 2>/dev/null; }
[ "$(m "$R/.env")" = "600 $U" ] && ok ".env 600 $U" || bad ".env Rechte: $(m "$R/.env")"
grep -q '^SESSION_SECRET=change-me' "$R/.env" && bad "SESSION_SECRET Platzhalter" || ok "SESSION_SECRET zufaellig"
grep -q '^AUTH_MODE=session' "$R/.env" && ok "AUTH_MODE=session" || bad "AUTH_MODE nicht session"
[ "$(m "$R/server/data")" = "2775 $U" ] && ok "Datenordner 2775 $U" || bad "Datenordner: $(m "$R/server/data")"
[ "$(stat -c '%a %U' /var/lib/servnix/agent-secrets)" = "700 root" ] && ok "Agent-Secrets 700 root" || bad "Secrets-Ordner falsch"
echo "DASHBOARD_PORT=$PORT" | as tee -a "$R/.env" >/dev/null

# --- 3. Start (Dashboard als Benutzer, echter Agent abgeschottet), Login, Doctor ---
start_dash && ok "Dashboard laeuft als $U" || bad "Dashboard startet nicht"
start_agent
for _ in $(seq 1 60); do curl -s "http://127.0.0.1:$PORT/api/health" >/dev/null; [ -f "$R/server/data/guard-heartbeat.json" ] && break; sleep 0.5; done
CJ=/tmp/fresh-cookies.txt; rm -f "$CJ"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -c "$CJ" -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PW\"}" "http://127.0.0.1:$PORT/api/auth/login")
[ "$CODE" = "200" ] && ok "Login 200" || bad "Login $CODE"
sleep 2
STATE=$(curl -s -b "$CJ" "http://127.0.0.1:$PORT/api/v1/agent/status" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{process.stdout.write(JSON.parse(s).agentState||"?")}catch{process.stdout.write("?")}})')
[ "$STATE" = "active" ] && ok "Agent aktiv (echter Heartbeat)" || bad "Agent-Zustand: $STATE"
as node "$R/server/cli-doctor.js" --json > /tmp/fresh-doctor.json; DOC=$?
[ "$DOC" -eq 0 ] && ok "doctor ohne Fehler" || bad "doctor Exit $DOC"
node -e 'const r=require("/tmp/fresh-doctor.json");for(const x of r.results)console.log(`DOCTOR ${x.status.padEnd(4)} ${x.id}: ${x.detail}`)'
grep -q '"installs":false' <<<"$(curl -s -b "$CJ" "http://127.0.0.1:$PORT/api/v1/patches")" && ok "Patch-Stand: installiert nichts" || bad "Patch-Endpunkt"
AI=$(curl -s -b "$CJ" "http://127.0.0.1:$PORT/api/v1/ai/status" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{process.stdout.write(JSON.parse(s).mode)}catch{process.stdout.write("?")}})')
[ "$AI" = "rules-only" ] && ok "ohne KI: rules-only" || bad "KI-Modus: $AI"

# --- 4. Backup -> Aenderung -> Restore ---
BK=$(cd "$R" && as ./scripts/backup.sh | sed -n 's/^✓ Backup: //p')
[ -n "$BK" ] && [ -f "$BK" ] && [ "$(stat -c %a "$BK")" = "600" ] && ok "backup.sh: $(basename "$BK") (0600, geprueft)" || bad "backup.sh"
printf '%s\n%s\n' "Zweit-Pass-2026!" "Zweit-Pass-2026!" | as node "$R/server/cli-user.js" create zweiter --role readonly >>"$LOG" 2>&1
grep -q '"zweiter"' "$R/server/data/identity.json" && ok "Testaenderung: Konto 'zweiter' angelegt" || bad "Testaenderung"
stop_all
if env SUDO_USER=$U bash "$R/scripts/restore.sh" "$BK" --no-restart >>"$LOG" 2>&1; then ok "restore.sh"; else bad "restore.sh"; fi
grep -q '"zweiter"' "$R/server/data/identity.json" && bad "Restore: Konto noch da" || ok "Restore: Stand vor der Aenderung wiederhergestellt"
ls "$R/backups/before-restore/"*.tar.gz >/dev/null 2>&1 && ok "Sicherung vor Restore angelegt" || bad "keine before-restore-Sicherung"

# --- 5. Neustart ---
start_dash && start_agent && sleep 6
grep -q 200 <<<"$(curl -s -o /dev/null -w '%{http_code}' -c "$CJ" -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PW\"}" "http://127.0.0.1:$PORT/api/auth/login")" && ok "Neustart: Login nach Restore" || bad "Login nach Restore"

# --- 6. Update A -> B ---
OLD=$(as git -C "$R" rev-parse --short HEAD)
if env SUDO_USER=$U bash "$R/scripts/update.sh" --yes --no-restart >>"$LOG" 2>&1; then ok "update.sh"; else bad "update.sh – siehe $LOG"; fi
NEW=$(as git -C "$R" rev-parse --short HEAD)
[ "$OLD" != "$NEW" ] && grep -q "Testeintrag Version B" "$R/CHANGELOG.md" && ok "Update $OLD -> $NEW" || bad "Update nicht eingespielt"
grep -q "Rueckweg" "$LOG" && ok "Rollback-Befehl ausgegeben" || bad "kein Rollback-Hinweis"
grep -q "Bereits aktuell" <<<"$(env SUDO_USER=$U bash "$R/scripts/update.sh" --yes --no-restart 2>&1)" && ok "zweites Update: bereits aktuell" || bad "zweites Update"

# --- 7. erneute Installation ueber bestehende ---
H1=$(sha256sum < "$R/.env")
NB=$(ls "$R/backups/"servnix-backup-*.tar.gz | wc -l)
if env SUDO_USER=$U bash "$R/scripts/install.sh" --no-services </dev/null >>"$LOG" 2>&1; then ok "install.sh ueber bestehende Installation"; else bad "install.sh erneut"; fi
[ "$(sha256sum < "$R/.env")" = "$H1" ] && ok ".env unveraendert" || bad ".env veraendert"
[ "$(ls "$R/backups/"servnix-backup-*.tar.gz | wc -l)" -gt "$NB" ] && ok "vorher automatisch gesichert" || bad "kein Backup vor Neuinstallation"
stop_all

# --- 8. Reverse-Proxy (TRUSTED_PROXIES) ---
start_dash TRUSTED_PROXIES=127.0.0.1
node -e '
const http=require("http");http.createServer((q,r)=>{const p=http.request({host:"127.0.0.1",port:+process.argv[1],path:q.url,method:q.method,headers:{...q.headers,"x-forwarded-for":q.headers["x-test-client"]||"192.168.50.23"}},(x)=>{r.writeHead(x.statusCode,x.headers);x.pipe(r)});q.pipe(p)}).listen(+process.argv[2],"127.0.0.1")' $PORT $PPORT >>"$LOG" 2>&1 & PIDS+=($!)
sleep 1
C1=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PPORT/api/health")
[ "$C1" = "200" ] && ok "hinter Reverse-Proxy: LAN-Client 200" || bad "Proxy LAN-Client: $C1"
C2=$(curl -s -o /dev/null -w '%{http_code}' -H 'x-test-client: 198.51.100.23' "http://127.0.0.1:$PPORT/api/health")
[ "$C2" = "403" ] && ok "hinter Reverse-Proxy: oeffentlicher Client 403 (DASHBOARD_PUBLIC_ACCESS=false)" || bad "Proxy oeffentlich: $C2"
curl -s -o /dev/null -H 'Content-Type: application/json' -d '{"username":"admin","password":"falsch"}' "http://127.0.0.1:$PPORT/api/auth/login"
sleep 1
grep -rq "192.168.50.23" "$R/server/data/" 2>/dev/null || node -e 'process.env.SERVNIX_DATA_DIR=process.argv[1]+"/server/data";const d=require(process.argv[1]+"/server/lib/db").get();const t=JSON.stringify(d._raw.prepare("SELECT * FROM auth_failures").all());process.exit(t.includes("192.168.50.23")?0:1)' "$R" 2>/dev/null
[ $? -eq 0 ] && ok "Login-Protokoll zeigt die echte Client-IP hinter dem Proxy" || bad "Client-IP hinter Proxy nicht protokolliert"
stop_all

# --- 9. nur LAN (eigener Netzwerk-Namespace, interne und oeffentliche Testadresse) ---
cat > /tmp/fresh-lan.sh <<EOS
python3 /tmp/netns-addr.py 10.77.0.1 203.0.113.9 >/dev/null
runuser -u $U -- env DASHBOARD_BIND_ADDRESS=10.77.0.1 DASHBOARD_PORT=$PORT DASHBOARD_ALLOWED_NETWORKS=10.77.0.0/24 DASHBOARD_PUBLIC_ACCESS=false node --no-warnings $R/server/index.js >>$LOG 2>&1 &
P=\$!; for i in \$(seq 1 100); do curl -s -o /dev/null --interface 10.77.0.1 http://10.77.0.1:$PORT/api/health && break; sleep 0.2; done
echo "LAN \$(curl -s -o /dev/null -w '%{http_code}' --interface 10.77.0.1 http://10.77.0.1:$PORT/api/health)"
echo "PUB \$(curl -s -o /dev/null -w '%{http_code}' --interface 203.0.113.9 http://10.77.0.1:$PORT/api/health)"
kill \$P
EOS
cp "$SRC/scripts/test/netns-addr.py" /tmp/netns-addr.py
OUT=$(unshare --net bash /tmp/fresh-lan.sh 2>>"$LOG")
grep -q "LAN 200" <<<"$OUT" && ok "nur LAN: interne Adresse 200" || bad "LAN: $OUT"
grep -q "PUB 403" <<<"$OUT" && ok "nur LAN: oeffentliche Adresse 403" || bad "oeffentlich: $OUT"

# --- 10. Deinstallation (ohne --purge: Daten bleiben) ---
if env SUDO_USER=$U bash "$R/scripts/uninstall.sh" --yes >>"$LOG" 2>&1; then ok "uninstall.sh"; else bad "uninstall.sh"; fi
[ -f "$R/server/data/servnix.db" ] && ok "Daten nach Deinstallation erhalten" || bad "Daten weg"

echo "RESULT summary fails=$FAILS"
