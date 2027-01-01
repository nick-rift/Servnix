'use strict';
// Firewall-Vorpruefung mit ECHTEM nftables und echten Sockets – in einem eigenen
// Netzwerk-Namespace (unshare --net). Die Firewall des Rechners bleibt unberuehrt.
// Braucht root, unshare und nft; sonst uebersprungen (z. B. in GitHub Actions).
const { test } = require('node:test');
const assert = require('node:assert');
const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const SCRIPT = path.join(ROOT, 'scripts', 'servnix-firewall.sh');
const canRun = (() => {
  if (!process.getuid || process.getuid() !== 0) return 'braucht root';
  const u = spawnSync('unshare', ['--net', 'nft', 'list', 'ruleset'], { encoding: 'utf8' });
  return u.status === 0 ? true : 'unshare/nft nicht verfuegbar';
})();

/** Fuehrt ein Bash-Skript in einem frischen Netz-Namespace aus. Listener laufen darin. */
function inNetns(script, { timeout = 120000 } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-fwns-'));
  const env = { ...process.env, SERVNIX_FW_DIR: path.join(dir, 'fw'), SERVNIX_DATA_DIR: path.join(dir, 'data'), SERVNIX_ENV_FILES: '/nonexistent.env', S: SCRIPT, ROOT };
  const r = spawnSync('unshare', ['--net', 'bash', '-c', `set -u\n${script}`], { env, encoding: 'utf8', timeout });
  fs.rmSync(dir, { recursive: true, force: true });
  return { out: `${r.stdout}\n${r.stderr}`, status: r.status };
}

const LISTEN = `python3 -c '
import socket,time,sys
for spec in sys.argv[1:]:
    proto,port=spec.split("/"); port=int(port)
    s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM if proto=="udp" else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0",port))
    if proto=="tcp": s.listen()
    globals().setdefault("keep",[]).append(s)
time.sleep(120)' `;

const hostBefore = canRun === true ? spawnSync('nft', ['list', 'ruleset'], { encoding: 'utf8' }).stdout : null;

test('Namespace: aktiver UDP-Dienst ohne Regel -> Aktivierung verweigert, keine Tabelle, Vorschlag', { skip: canRun === true ? false : canRun }, () => {
  const r = inNetns(`${LISTEN} udp/51820 tcp/443 & sleep 1
bash "$S" enable; echo "EXIT=$?"
echo "TABELLEN=$(nft list tables | grep -c servnix_fw)"
ls "$SERVNIX_FW_DIR"; kill %1`);
  assert.match(r.out, /Aktivierung verweigert/);
  assert.match(r.out, /UDP 51820\) waere nach der Aktivierung von aussen nicht mehr erreichbar/);
  assert.match(r.out, /allow-udp-port 51820/);
  assert.match(r.out, /EXIT=3/);
  assert.match(r.out, /TABELLEN=0/);
  assert.match(r.out, /proposal\.json/);
});

test('Namespace: Dry-Run aendert nichts', { skip: canRun === true ? false : canRun }, () => {
  const r = inNetns(`bash "$S" dry-run | grep -c "udp dport @udp_public"; echo "TABELLEN=$(nft list tables | grep -c servnix_fw)"`);
  assert.match(r.out, /^1$/m);
  assert.match(r.out, /TABELLEN=0/);
});

test('Namespace: Freigabe, Aktivierung, Neu-Laden ohne doppelte Regeln, Blockliste bleibt, geschuetzte Ports bleiben', { skip: canRun === true ? false : canRun }, () => {
  const r = inNetns(`${LISTEN} udp/51820 udp/7777 & sleep 1
bash "$S" allow-udp-port 51820 >/dev/null; bash "$S" acknowledge udp 7777 >/dev/null
bash "$S" enable >/dev/null; echo "ENABLE=$?"
nft add element inet servnix_fw blackhole_v4 '{ 203.0.113.9 }'
bash "$S" allow-port 8443 >/dev/null; bash "$S" block-port 8443 >/dev/null
echo "REGELN=$(nft -a list chain inet servnix_fw input | grep -c '# handle [0-9]*$')"
echo "BLOCKLISTE=$(nft list set inet servnix_fw blackhole_v4 | grep -c 203.0.113.9)"
echo "UDP=$(nft list set inet servnix_fw udp_public | grep -o 'elements = {[^}]*}')"
bash "$S" block-port 443; echo "BLOCK443=$?"
bash "$S" block-udp-port 53; echo "BLOCK53=$?"
bash "$S" block-udp-port 51820 >/dev/null; echo "BLOCKWG=$?"
echo "WG_NOCH_DA=$(nft list set inet servnix_fw udp_public | grep -c 51820)"
kill %1`);
  assert.match(r.out, /ENABLE=0/);
  // nft -a zeigt auch den Kettenkopf mit Handle: 18 Regeln + 1 Kopfzeile
  assert.match(r.out, /REGELN=19/, 'feste 18 Regeln, keine Duplikate nach zweimal Neu-Laden');
  assert.match(r.out, /BLOCKLISTE=1/);
  assert.match(r.out, /UDP=elements = \{ 53, 443, 51820 \}/);
  assert.match(r.out, /immer geschuetzt/);
  assert.match(r.out, /BLOCK443=3/);
  assert.match(r.out, /BLOCK53=3/);
  assert.match(r.out, /BLOCKWG=3/, 'WireGuard laeuft: Port wird nicht geschlossen');
  assert.match(r.out, /WG_NOCH_DA=1/);
});

test('Namespace: Rollback und Bestaetigungsfrist (automatischer Rollback ohne Bestaetigung)', { skip: canRun === true ? false : canRun }, () => {
  const r = inNetns(`bash "$S" enable >/dev/null
bash "$S" allow-udp-port 1194 >/dev/null
bash "$S" rollback >/dev/null; echo "NACH_ROLLBACK=$(nft list set inet servnix_fw udp_public | grep -o 'elements = {[^}]*}')"
node -e '
const svc=require(process.env.ROOT+"/server/lib/fw/apply").create();
svc.apply({config:{udpPorts:[5000]},confirmWithinSeconds:2}).then(r=>console.log("PENDING="+!!r.pendingConfirm))'
echo "VOR_ABLAUF=$(nft list set inet servnix_fw udp_public | grep -c 5000)"
sleep 6
echo "NACH_ABLAUF=$(nft list set inet servnix_fw udp_public | grep -c 5000)"`);
  assert.match(r.out, /NACH_ROLLBACK=elements = \{ 53, 443 \}/);
  assert.match(r.out, /PENDING=true/);
  assert.match(r.out, /VOR_ABLAUF=1/);
  assert.match(r.out, /NACH_ABLAUF=0/);
});

test('Firewall des Rechners durch die Tests unveraendert', { skip: canRun === true ? false : canRun }, () => {
  assert.strictEqual(spawnSync('nft', ['list', 'ruleset'], { encoding: 'utf8' }).stdout, hostBefore);
});
