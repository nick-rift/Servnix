'use strict';
// Firewall-Vorpruefung: echte Erkennung (Parser fuer /proc/net, docker, docker-proxy, systemd,
// wg) mit festen Beispieldaten, dann Vergleich mit dem geplanten Regelwerk. Kein nft, kein Netz.
const { test } = require('node:test');
const assert = require('node:assert');
const { detect, hexToIPv6, parseDockerPorts } = require('../server/lib/fw/detect');
const fwPlan = require('../server/lib/fw/plan');
const fwConfig = require('../server/lib/fw/config');
const { render } = require('../server/lib/fw/render');

/* ---------------------------------------------------------- Beispieldaten */

const hex4 = (ip) => ip.split('.').map((o) => Number(o).toString(16).padStart(2, '0').toUpperCase()).reverse().join('');
function hex6(ip) {
  if (ip === '::') return '0'.repeat(32);
  if (ip === '::1') return '00000000000000000000000001000000';
  throw new Error('nur :: und ::1 im Test');
}
const HEAD = '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n';

/** sockets: [{ proto, addr, port, inode, comm?, pid?, uid? }] */
function fixture({ sockets = [], docker = null, proxies = [], units = [], wg = null, wgConf = {}, wgIfaces = [], mailcowDir = false, env = {}, procNet = true } = {}) {
  const files = {}; const dirs = { '/proc': [] }; const links = {};
  const tables = { tcp: [], tcp6: [], udp: [], udp6: [] };
  sockets.forEach((s, i) => {
    const v6 = s.addr.includes(':');
    const local = `${v6 ? hex6(s.addr) : hex4(s.addr)}:${s.port.toString(16).toUpperCase().padStart(4, '0')}`;
    const remote = `${v6 ? '0'.repeat(32) : '00000000'}:0000`;
    const st = s.proto === 'tcp' ? '0A' : '07';
    tables[s.proto + (v6 ? '6' : '')].push(`   ${i}: ${local} ${remote} ${st} 00000000:00000000 00:00000000 00000000 ${String(s.uid || 0).padStart(5)} 0 ${s.inode} 1`);
    if (s.comm && s.inode) {
      const pid = String(s.pid || 1000 + i);
      if (!dirs['/proc'].includes(pid)) { dirs['/proc'].push(pid); dirs[`/proc/${pid}/fd`] = []; files[`/proc/${pid}/comm`] = `${s.comm}\n`; files[`/proc/${pid}/cmdline`] = `${s.comm}\0`; }
      const fd = String(dirs[`/proc/${pid}/fd`].length + 3);
      dirs[`/proc/${pid}/fd`].push(fd);
      links[`/proc/${pid}/fd/${fd}`] = `socket:[${s.inode}]`;
    }
  });
  proxies.forEach((p, i) => {
    const pid = String(5000 + i);
    dirs['/proc'].push(pid); dirs[`/proc/${pid}/fd`] = [];
    files[`/proc/${pid}/comm`] = 'docker-proxy\n';
    files[`/proc/${pid}/cmdline`] = ['/usr/bin/docker-proxy', '-proto', p.proto, '-host-ip', p.hostIp || '0.0.0.0', '-host-port', String(p.port), '-container-ip', '172.22.1.5', '-container-port', String(p.port)].join('\0');
  });
  if (procNet) {
    files['/proc/net/tcp'] = HEAD + tables.tcp.join('\n'); files['/proc/net/tcp6'] = HEAD + tables.tcp6.join('\n');
    files['/proc/net/udp'] = HEAD + tables.udp.join('\n'); files['/proc/net/udp6'] = HEAD + tables.udp6.join('\n');
  }
  dirs['/etc/wireguard'] = Object.keys(wgConf);
  for (const [f, c] of Object.entries(wgConf)) files[`/etc/wireguard/${f}`] = c;
  dirs['/sys/class/net'] = ['lo', 'eth0', ...wgIfaces];
  for (const i of wgIfaces) files[`/sys/class/net/${i}/uevent`] = `DEVTYPE=wireguard\nINTERFACE=${i}\n`;
  const run = async (cmd) => {
    if (cmd === 'docker') return docker ? { ok: true, stdout: docker.map((c) => JSON.stringify(c)).join('\n') } : { ok: false, available: false, error: 'docker ist nicht installiert' };
    if (cmd === 'systemctl') return { ok: true, stdout: units.map((u) => `${u} loaded active running x`).join('\n') };
    if (cmd === 'wg') return wg ? { ok: true, stdout: wg } : { ok: false, error: 'wg fehlt' };
    return { ok: false };
  };
  return {
    readFile: (p) => (p in files ? files[p] : null),
    readdir: (p) => dirs[p] || [],
    readlink: (p) => links[p] || null,
    exists: (p) => mailcowDir && p === '/opt/mailcow-dockerized/mailcow.conf',
    run, getuid: () => 0, env, now: () => new Date('2027-01-01T10:00:00Z'),
  };
}

const cfg = (c = {}) => fwConfig.validate(c);
async function checkWith(fx, config = {}, env = {}) {
  const d = await detect(fixture(fx));
  return fwPlan.check(d, cfg(config), env);
}
const ep = (r, proto, port) => r.endpoints.find((e) => e.proto === proto && e.port === port);

/* ---------------------------------------------------------- Parser */

test('Parser: IPv6-Adressen und Docker-Portangaben', () => {
  assert.strictEqual(hexToIPv6('0'.repeat(32)), '::');
  assert.strictEqual(hexToIPv6('00000000000000000000000001000000'), '::1');
  assert.deepStrictEqual(parseDockerPorts('0.0.0.0:25->25/tcp, [::]:25->25/tcp, 127.0.0.1:8081->80/tcp, 3306/tcp').map((p) => `${p.hostIp}:${p.hostPort}/${p.proto}`),
    ['0.0.0.0:25/tcp', ':::25/tcp', '127.0.0.1:8081/tcp']);
  assert.strictEqual(parseDockerPorts('0.0.0.0:10000-10002->10000-10002/udp').length, 3);
});

/* ---------------------------------------------------------- Szenarien */

test('Website mit 80/443 (IPv4 und IPv6): erreichbar, kein Blocker', async () => {
  const r = await checkWith({ sockets: [
    { proto: 'tcp', addr: '0.0.0.0', port: 80, inode: 11, comm: 'nginx', pid: 10 }, { proto: 'tcp', addr: '0.0.0.0', port: 443, inode: 12, comm: 'nginx', pid: 10 },
    { proto: 'tcp', addr: '::', port: 80, inode: 13, comm: 'nginx', pid: 10 }, { proto: 'tcp', addr: '::', port: 443, inode: 14, comm: 'nginx', pid: 10 },
  ], units: ['nginx.service'] });
  assert.strictEqual(r.ok, true);
  assert.strictEqual(ep(r, 'tcp', 80).status, 'open');
  assert.strictEqual(ep(r, 'tcp', 443).status, 'open');
  assert.match(ep(r, 'tcp', 443).label, /HTTPS.*nginx/);
});

test('Mailcow mit allen Mailports (Docker + docker-proxy): erkannt, alle erreichbar', async () => {
  const ports = [25, 465, 587, 110, 995, 143, 993, 4190, 80, 443];
  const r = await checkWith({
    docker: [
      { Names: 'mailcowdockerized-postfix-mailcow-1', Image: 'mailcow/postfix', Labels: 'com.docker.compose.project=mailcowdockerized,com.docker.compose.service=postfix-mailcow', Ports: '0.0.0.0:25->25/tcp, :::25->25/tcp, 0.0.0.0:465->465/tcp, 0.0.0.0:587->587/tcp' },
      { Names: 'mailcowdockerized-dovecot-mailcow-1', Image: 'mailcow/dovecot', Labels: 'com.docker.compose.project=mailcowdockerized', Ports: '0.0.0.0:110->110/tcp, 0.0.0.0:995->995/tcp, 0.0.0.0:143->143/tcp, 0.0.0.0:993->993/tcp, 0.0.0.0:4190->4190/tcp' },
      { Names: 'mailcowdockerized-nginx-mailcow-1', Image: 'mailcow/nginx', Labels: 'com.docker.compose.project=mailcowdockerized', Ports: '0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp' },
    ],
    proxies: ports.map((port) => ({ proto: 'tcp', port })),
    units: ['docker.service'], mailcowDir: true,
  });
  assert.strictEqual(r.ok, true, JSON.stringify(r.blockers));
  for (const p of ports) {
    const e = ep(r, 'tcp', p);
    assert.ok(e, `TCP ${p} erkannt`);
    assert.strictEqual(e.status, 'open', `TCP ${p}`);
    assert.ok(e.via.includes('docker'));
  }
  assert.match(ep(r, 'tcp', 25).label, /Mailcow/);
  assert.ok(!r.warnings.some((w) => w.code === 'mailcow-ports'));
});

test('Mailcow erkannt, aber ein Port fehlt: Hinweis (kein Blocker)', async () => {
  const r = await checkWith({ docker: [{ Names: 'mailcowdockerized-postfix-mailcow-1', Labels: 'com.docker.compose.project=mailcowdockerized', Ports: '0.0.0.0:25->25/tcp' }], mailcowDir: true });
  assert.strictEqual(r.ok, true);
  assert.ok(r.warnings.some((w) => w.code === 'mailcow-ports' && /TCP 993/.test(w.message)));
});

test('Loopback-DNS bleibt lokal; oeffentlicher DNS braucht ausdrueckliche Konfiguration', async () => {
  const local = await checkWith({ sockets: [
    { proto: 'tcp', addr: '127.0.0.53', port: 53, inode: 21, comm: 'systemd-resolve', pid: 20 },
    { proto: 'udp', addr: '127.0.0.53', port: 53, inode: 22, comm: 'systemd-resolve', pid: 20 },
  ], units: ['systemd-resolved.service'] });
  assert.strictEqual(local.ok, true, JSON.stringify(local.blockers));
  assert.strictEqual(ep(local, 'tcp', 53).status, 'local');
  assert.strictEqual(ep(local, 'udp', 53).status, 'local');

  const fx = { sockets: [
    { proto: 'tcp', addr: '0.0.0.0', port: 53, inode: 31, comm: 'named', pid: 30 },
    { proto: 'udp', addr: '0.0.0.0', port: 53, inode: 32, comm: 'named', pid: 30 },
    { proto: 'udp', addr: '::', port: 53, inode: 33, comm: 'named', pid: 30 },
    { proto: 'udp', addr: '0.0.0.0', port: 45123, inode: 34, comm: 'named', pid: 30 },
  ], units: ['named.service'] };
  const r = await checkWith(fx);
  assert.strictEqual(r.ok, false);
  assert.strictEqual(ep(r, 'udp', 53).status, 'blocked');
  assert.strictEqual(ep(r, 'tcp', 53).status, 'blocked');
  assert.ok(r.blockers.every((b) => b.reason === 'public-dns-not-configured'));
  assert.ok(r.warnings.some((w) => w.code === 'public-service-not-configured' && w.port === 53));
  assert.ok(!ep(r, 'udp', 45123));
  assert.ok(r.skipped.some((s) => s.port === 45123 && s.reason === 'client-socket'));
  assert.ok(r.proposal.config.services.includes('dns'));

  const explicit = await checkWith(fx, { services: ['dns'] });
  assert.strictEqual(explicit.ok, true, JSON.stringify(explicit.blockers));
  assert.strictEqual(ep(explicit, 'udp', 53).status, 'open');
  assert.strictEqual(ep(explicit, 'tcp', 53).status, 'open');
});

test('WireGuard UDP 51820 ohne Regel: Blocker mit fehlender Regel; mit udpPorts oder Dienst "wireguard": ok', async () => {
  const fx = { sockets: [{ proto: 'udp', addr: '0.0.0.0', port: 51820, inode: 0 }, { proto: 'udp', addr: '::', port: 51820, inode: 0 }], wg: 'wg0\t51820\n', wgIfaces: ['wg0'], units: ['wg-quick@wg0.service'] };
  const r = await checkWith(fx);
  assert.strictEqual(r.ok, false);
  const b = r.blockers.find((x) => x.port === 51820);
  assert.strictEqual(b.proto, 'udp');
  assert.deepStrictEqual(b.suggestion, { udpPorts: [51820] });
  assert.strictEqual(b.command, 'sudo ./scripts/servnix-firewall.sh allow-udp-port 51820');
  assert.match(b.service, /WireGuard/);
  assert.deepStrictEqual(r.proposal.config.udpPorts, [51820]);
  assert.strictEqual((await checkWith(fx, { udpPorts: [51820] })).ok, true);
  assert.strictEqual((await checkWith(fx, { services: ['wireguard'] })).ok, true);
});

test('WireGuard nur per Konfigurationsdatei bekannt (ohne wg-Werkzeug): trotzdem geprueft', async () => {
  const r = await checkWith({ wgConf: { 'wg1.conf': '[Interface]\nListenPort = 51821\nPrivateKey = (nicht gelesen)\n' } });
  assert.ok(r.blockers.some((b) => b.proto === 'udp' && b.port === 51821));
});


test('Node64-UDP-Ports werden nur bei echten Node64-Sockets vorgeschlagen', async () => {
  const absent = await checkWith({ sockets: [] });
  assert.ok(!absent.blockers.some((b) => b.port === 33083 || b.port === 43027));
  assert.ok(!absent.plan.udpPublic.includes(33083));
  assert.ok(!absent.plan.udpPublic.includes(43027));

  const active = await checkWith({ sockets: [
    { proto: 'udp', addr: '0.0.0.0', port: 33083, inode: 41, comm: 'node64', pid: 40 },
    { proto: 'udp', addr: '::', port: 43027, inode: 42, comm: 'node64', pid: 40 },
  ] });
  assert.strictEqual(active.ok, false);
  assert.ok(active.blockers.some((b) => b.port === 33083 && /node64/i.test(b.service)));
  assert.ok(active.blockers.some((b) => b.port === 43027 && /node64/i.test(b.service)));
  assert.ok(active.warnings.some((w) => w.code === 'public-service-not-configured' && w.port === 33083));
  assert.strictEqual((await checkWith({ sockets: [
    { proto: 'udp', addr: '0.0.0.0', port: 33083, inode: 41, comm: 'node64', pid: 40 },
    { proto: 'udp', addr: '::', port: 43027, inode: 42, comm: 'node64', pid: 40 },
  ] }, { udpPorts: [33083, 43027] })).ok, true);
});

test('Mailcow-HTTPS auf TCP 8443 wird nicht automatisch freigegeben', async () => {
  const fx = { proxies: [{ proto: 'tcp', port: 8443 }], docker: [
    { Names: 'mailcowdockerized-nginx-mailcow-1', Labels: 'com.docker.compose.project=mailcowdockerized', Ports: '0.0.0.0:8443->443/tcp' },
  ], units: ['docker.service'], mailcowDir: true };
  const r = await checkWith(fx);
  const b = r.blockers.find((x) => x.proto === 'tcp' && x.port === 8443);
  assert.ok(b);
  assert.strictEqual(b.reason, 'port-not-allowed');
  assert.ok(r.warnings.some((w) => w.code === 'public-service-not-configured' && w.port === 8443));
  assert.strictEqual((await checkWith(fx, { tcpPorts: [8443] })).ok, true);
});
test('Docker-Portfreigabe 8080: Blocker, bis sie erlaubt ist; Container-Weiterleitung aus: Blocker', async () => {
  const fx = { docker: [{ Names: 'app-web-1', Labels: 'com.docker.compose.project=app', Ports: '0.0.0.0:8080->80/tcp, 127.0.0.1:9000->9000/tcp' }], proxies: [{ proto: 'tcp', port: 8080 }] };
  const r = await checkWith(fx);
  const b = r.blockers.find((x) => x.port === 8080);
  assert.ok(b);
  assert.deepStrictEqual(b.suggestion, { tcpPorts: [8080] });
  assert.strictEqual(ep(r, 'tcp', 9000).status, 'local');
  assert.strictEqual((await checkWith(fx, { tcpPorts: [8080] })).ok, true);
  const off = await checkWith(fx, { tcpPorts: [8080], containerForward: false });
  assert.strictEqual(off.ok, false);
  assert.strictEqual(off.blockers[0].reason, 'container-forward-off');
  assert.strictEqual(off.proposal.config.containerForward, true);
});

test('SSH auf Port 2222 (sshd): automatisch geschuetzt, eigene SSH-Regel im Regelwerk', async () => {
  const d = await detect(fixture({ sockets: [{ proto: 'tcp', addr: '0.0.0.0', port: 2222, inode: 31, comm: 'sshd', pid: 30 }], units: ['ssh.service'] }));
  const r = fwPlan.check(d, cfg(), {});
  assert.strictEqual(r.ok, true);
  assert.deepStrictEqual(r.plan.sshPorts, [22, 2222]);
  assert.strictEqual(ep(r, 'tcp', 2222).status, 'open');
  assert.match(render(r.plan), /tcp dport \{ 22, 2222 \} ct state new limit rate 10\/minute/);
});

test('Dashboard: nur lokal gebunden -> keine Regel noetig; oeffentlich gebunden -> immer erlaubt', async () => {
  const sock = [{ proto: 'tcp', addr: '127.0.0.1', port: 3000, inode: 41, comm: 'node', pid: 40 }];
  const local = await checkWith({ sockets: sock, env: { PORT: '3000', DASHBOARD_BIND_ADDRESS: '127.0.0.1' } });
  assert.strictEqual(ep(local, 'tcp', 3000).status, 'local');
  assert.ok(!local.plan.tcpPublic.includes(3000));
  const pub = await checkWith({ sockets: [{ proto: 'tcp', addr: '0.0.0.0', port: 3000, inode: 41, comm: 'node', pid: 40 }], env: { PORT: '3000', DASHBOARD_BIND_ADDRESS: '0.0.0.0' } });
  assert.strictEqual(pub.ok, true);
  assert.strictEqual(ep(pub, 'tcp', 3000).status, 'open');
  assert.ok(pub.plan.protected.tcp.includes(3000));
});

test('Weiterer UDP-Dienst (z. B. "node64" auf 7777): Blocker mit Vorschlag; bewusst gesperrt: ok', async () => {
  const fx = { sockets: [{ proto: 'udp', addr: '0.0.0.0', port: 7777, inode: 51, comm: 'node64', pid: 50 }] };
  const r = await checkWith(fx);
  const b = r.blockers.find((x) => x.port === 7777);
  assert.ok(b);
  assert.match(b.message, /node64.*UDP 7777/);
  assert.deepStrictEqual(b.suggestion, { udpPorts: [7777] });
  const ack = await checkWith(fx, { acknowledged: [{ proto: 'udp', port: 7777, note: 'nur intern' }] });
  assert.strictEqual(ack.ok, true);
  assert.strictEqual(ep(ack, 'udp', 7777).status, 'acknowledged');
});

test('Fehlende Allow-Regel: klare Meldung mit Dienst, Port, Regel und Befehl', async () => {
  const r = await checkWith({ sockets: [{ proto: 'tcp', addr: '0.0.0.0', port: 25565, inode: 61, comm: 'java', pid: 60 }] });
  const b = r.blockers[0];
  assert.match(b.message, /Minecraft.*java.*TCP 25565.*nicht mehr erreichbar/);
  assert.strictEqual(b.command, 'sudo ./scripts/servnix-firewall.sh allow-port 25565');
  assert.ok(r.proposal && /^[0-9a-f]{16}$/.test(r.proposal.hash));
  // Vorschlag loest alle Blocker
  assert.strictEqual((await checkWith({ sockets: [{ proto: 'tcp', addr: '0.0.0.0', port: 25565, inode: 61, comm: 'java', pid: 60 }] }, r.proposal.config)).ok, true);
});

test('LAN-Dienst: mit Standard-LAN erreichbar; bei eingeschraenkten Netzen Blocker mit internem Vorschlag', async () => {
  const fx = { sockets: [{ proto: 'tcp', addr: '192.168.1.10', port: 5000, inode: 71, comm: 'synology', pid: 70 }] };
  assert.strictEqual(ep(await checkWith(fx), 'tcp', 5000).status, 'lan');
  const r = await checkWith(fx, { trustedNetworks: ['10.8.0.0/24'] });
  const b = r.blockers[0];
  assert.strictEqual(b.reason, 'lan-not-trusted');
  assert.deepStrictEqual(b.suggestion.internal, { proto: 'tcp', port: 5000, from: ['192.168.1.0/24'] });
  const fixed = await checkWith(fx, r.proposal.config);
  assert.strictEqual(fixed.ok, true);
  assert.strictEqual(ep(fixed, 'tcp', 5000).status, 'internal');
});

test('Ohne /proc/net: Aktivierung verweigert, kein Vorschlag', async () => {
  const r = await checkWith({ procNet: false });
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.blockers[0].reason, 'detection-unavailable');
  assert.strictEqual(r.proposal, null);
});

test('Standardfreigaben oeffnen DNS nicht; DNS nur per expliziter Konfiguration', () => {
  const plan = fwPlan.buildPlan(cfg(), null, {});
  for (const p of [80, 443, 25, 110, 143, 465, 587, 993, 995, 4190]) {
    assert.ok(plan.tcpPublic.includes(p), `TCP ${p}`);
    assert.ok(plan.protected.tcp.includes(p), `protected TCP ${p}`);
  }
  for (const p of [53, 853]) {
    assert.ok(!plan.tcpPublic.includes(p), `TCP DNS ${p} darf nicht Standard sein`);
    assert.ok(!plan.protected.tcp.includes(p), `TCP DNS ${p} darf nicht geschuetzt sein`);
  }
  assert.ok(plan.udpPublic.includes(443));
  assert.ok(!plan.udpPublic.includes(53));
  assert.ok(!plan.protected.udp.includes(53));

  const dns = fwPlan.buildPlan(cfg({ services: ['dns'] }), null, {});
  for (const p of [53, 853]) assert.ok(dns.tcpPublic.includes(p), `TCP DNS ${p}`);
  assert.ok(dns.udpPublic.includes(53));

  // LAN und Loopback immer zugelassen, Allowlist kommt dazu
  const withAllow = fwPlan.buildPlan(cfg(), null, {}, { allowlist: ['203.0.113.7'] });
  for (const n of ['10.0.0.0/8', '192.168.0.0/16', 'fc00::/7', '203.0.113.7']) assert.ok(withAllow.trusted.includes(n), n);
  assert.match(render(withAllow), /iif "lo" accept/);
});

test('Konfiguration: zu breite Netze, unbekannte Felder und ungueltige Ports werden abgelehnt', () => {
  assert.throws(() => cfg({ trustedNetworks: ['0.0.0.0/0'] }), /zu breit/);
  assert.throws(() => cfg({ internal: [{ proto: 'tcp', port: 22, from: ['::/0'] }] }), /zu breit/);
  assert.throws(() => cfg({ openAll: true }), /Unbekannte Felder/);
  assert.throws(() => cfg({ udpPorts: [70000] }), /ungueltiger Port/);
  assert.throws(() => cfg({ services: ['alles'] }), /unbekannter Dienst/);
  assert.deepStrictEqual(cfg({ udpPorts: ['51820', 51820] }).udpPorts, [51820]);
});


test('Alte Portliste macht keine ungenutzten DNS- oder 8443-Ports oeffentlich', () => {
  const env = { SERVNIX_FW_DIR: '/tmp/servnix-fw-test' };
  const fsImpl = {
    lstatSync: () => { throw new Error('nicht vorhanden'); },
    readFileSync: (file) => file.endsWith('/allowed-tcp-ports') ? '53\n853\n8443\n8080\n' : '',
  };
  const loaded = fwConfig.load({ env, fsImpl });
  assert.strictEqual(loaded.source, 'legacy');
  assert.deepStrictEqual(loaded.config.tcpPorts, [8080]);
  const noSocket = fwPlan.buildPlan(loaded.config, { sockets: [], docker: { proxies: [], containers: [] }, wireguard: [], dashboard: { port: 3000, bind: '127.0.0.1' }, ephemeralRange: [32768, 60999], systemd: { units: [] }, mailcow: { detected: false }, sources: { processes: 'ok' } }, env, { configSource: loaded.source });
  assert.ok(!noSocket.tcpPublic.includes(8080));
});
test('Vorschlags-Hash ist stabil und aendert sich mit dem Inhalt', () => {
  const a = fwPlan.configHash(cfg({ udpPorts: [51820] }));
  assert.strictEqual(a, fwPlan.configHash(cfg({ udpPorts: [51820] })));
  assert.notStrictEqual(a, fwPlan.configHash(cfg({ udpPorts: [51821] })));
});
