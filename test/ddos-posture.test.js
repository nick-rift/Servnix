'use strict';

/**
 * Etappe 10 (DDoS-Lage): nur lesend, ehrlich, keine Aktionen.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');
const ddos = require('../server/lib/ddosPosture');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ddos-'));
const procs = [];
after(() => { for (const p of procs) { try { p.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(TMP, { recursive: true, force: true }); });

// Mini-Dateisystem fuer /proc und /etc/nginx
function fakeFs(files) {
  return {
    readFileSync: (f) => { if (f in files) return files[f]; const e = new Error('ENOENT'); e.code = 'ENOENT'; throw e; },
    readdirSync: (d, o) => {
      const names = [...new Set(Object.keys(files).filter((f) => f.startsWith(d + '/')).map((f) => f.slice(d.length + 1).split('/')[0]))];
      if (!o) return names;
      return names.map((n) => ({ name: n, isDirectory: () => Object.keys(files).some((f) => f.startsWith(`${d}/${n}/`)), isFile: () => `${d}/${n}` in files }));
    },
    existsSync: (f) => f in files,
    statSync: () => ({ mtimeMs: Date.now() }),
  };
}
const TCP_HDR = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n';
const line = (rem, st) => `   0: 0100007F:0050 ${rem} ${st} 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n`;

test('/proc/net/tcp: SYN_RECV zaehlen, Verbindungen je IP, IPv4/IPv6-Umrechnung', () => {
  assert.strictEqual(ddos.hexToIp('0100007F', false), '127.0.0.1');
  assert.strictEqual(ddos.hexToIp('0A0110AC', false), '172.16.1.10');
  assert.strictEqual(ddos.hexToIp('0000000000000000FFFF00000A0110AC', true), '172.16.1.10');
  const t = TCP_HDR + line('0A0110AC:D431', '01') + line('0A0110AC:D432', '01') + line('0B0110AC:D433', '03') + line('0100007F:D434', '01');
  const r = ddos.parseTcp(t);
  assert.strictEqual(r.synRecv, 1);
  assert.strictEqual(r.perIp.get('172.16.1.10'), 2);
  assert.ok(!r.perIp.has('127.0.0.1'), 'Loopback zaehlt nicht');
});
test('DDoS-Lage: Warnungen, Empfehlungen (auto:false), ehrliche Upstream-Anzeige', async () => {
  const heavy = Array.from({ length: 120 }, (_, i) => line(`0A0110AC:${(1000 + i).toString(16).toUpperCase().padStart(4, '0')}`, '01')).join('');
  const files = {
    '/proc/sys/net/ipv4/tcp_syncookies': '0\n', '/proc/sys/net/ipv4/tcp_max_syn_backlog': '512', '/proc/sys/net/core/somaxconn': '4096',
    '/proc/net/tcp': TCP_HDR + heavy + line('0B0110AC:1', '03'),
    '/proc/sys/net/netfilter/nf_conntrack_count': '95000', '/proc/sys/net/netfilter/nf_conntrack_max': '100000',
    '/etc/nginx/nginx.conf': 'http { server { listen 80; } }  # limit_req nur als Kommentar',
  };
  const fetchCdn = async () => ({ headers: new Map([['server', 'nginx']]) });
  const r = await ddos.assess({ fs: fakeFs(files), env: { AVAILABILITY_URL: 'https://www.example.net/' }, processes: new Set(['nginx']), nginxDir: '/etc/nginx', opnsense: { isConfigured: () => false }, fetch: fetchCdn });
  const c = Object.fromEntries(r.checks.map((x) => [x.id, x]));
  assert.strictEqual(c.syncookies.status, 'warn');
  assert.strictEqual(c.synRecv.value, 1);
  assert.strictEqual(c.conntrack.status, 'crit'); assert.strictEqual(c.conntrack.value, 95);
  assert.strictEqual(c.connPerIp.status, 'warn'); assert.strictEqual(c.connPerIp.value[0].ip, '172.16.1.10');
  assert.strictEqual(c.reverseProxy.status, 'warn', 'limit_req im Kommentar zaehlt nicht');
  assert.strictEqual(c.opnsense.status, 'not_configured');
  assert.strictEqual(c.externalProbe.status, 'not_configured');
  assert.strictEqual(c.upstream.status, 'warn'); assert.match(c.upstream.detail, /Kein vorgelagerter/);
  const ids = r.recommendations.map((x) => x.id);
  for (const id of ['enable-syncookies', 'conntrack-max', 'connection-limit', 'nginx-rate-limit', 'external-probe', 'upstream-ddos']) assert.ok(ids.includes(id), id);
  assert.ok(r.recommendations.every((x) => x.auto === false));
  assert.strictEqual(r.recommendations.find((x) => x.id === 'nginx-rate-limit').websiteOfflineRisk, true);
  assert.deepStrictEqual(r.recommendations.find((x) => x.id === 'connection-limit').targets, ['172.16.1.10']);
  assert.match(r.limitation, /nicht abfangen/); assert.strictEqual(r.auto, false);
});
test('Upstream-Erkennung: Cloudflare an Headern, lokale URL und fehlende URL ehrlich', async () => {
  const cf = await ddos.detectUpstream('https://www.example.net/', async () => ({ headers: new Map([['cf-ray', 'abc-FRA'], ['server', 'cloudflare']]) }));
  assert.strictEqual(cf.status, 'ok'); assert.strictEqual(cf.provider, 'Cloudflare'); assert.match(cf.detail, /nicht pruefen/);
  assert.strictEqual((await ddos.detectUpstream('http://127.0.0.1:8080/', async () => { throw new Error('nie aufrufen'); })).status, 'unavailable');
  assert.strictEqual((await ddos.detectUpstream('', null)).status, 'not_configured');
  assert.strictEqual((await ddos.detectUpstream('https://down.example.net/', async () => { throw new Error('ECONNREFUSED'); })).status, 'unavailable');
});

test('DDoS-Modul fuehrt nichts aus: keine Befehle, keine Firewall', () => {
  const d = fs.readFileSync(path.join(ROOT, 'server/lib/ddosPosture.js'), 'utf8');
  assert.ok(!/require\('\.\/(exec|blocklist|actions|fwCommandQueue|firewall)'\)|child_process/.test(d));
});

test('API: /api/v1/availability/ddos liefert echte lokale Werte', async () => {
  const port = 32900 + (process.pid % 40); const base = `http://127.0.0.1:${port}`;
  const c = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: 'ignore',
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '', SERVNIX_DATA_DIR: path.join(TMP, 'api'), SERVNIX_ENV_FILES: path.join(TMP, 'none.env') } });
  procs.push(c);
  for (let i = 0; i < 150; i++) { try { await fetch(`${base}/api/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const d = await (await fetch(`${base}/api/v1/availability/ddos`)).json();
  assert.ok(Array.isArray(d.checks) && d.checks.length >= 7); assert.strictEqual(d.auto, false);
});
