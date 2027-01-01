'use strict';
// Sicheres Anwenden: verweigerte Aktivierung, Dry-Run, Rollback (Anwenden/Nachpruefung
// fehlgeschlagen), Bestaetigungsfrist, Vorschlag nur mit Hash, Ports mit Vorpruefung.
// nft wird nachgebildet – am Rechner wird nichts veraendert.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const fwApply = require('../server/lib/fw/apply');

/** Nachgebildetes nft: merkt sich das angewendete Regelwerk und beantwortet Abfragen daraus. */
function fakeNft({ failApply = false, failVerify = false, initial = null } = {}) {
  const st = { table: initial, calls: [], blackhole: [] };
  const parse = (text) => {
    const body = text.slice(text.indexOf('chain input {'), text.indexOf('chain forward'));
    const rules = body.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('type filter') && !l.startsWith('chain input') && l !== '}' && !l.startsWith('#'));
    const setEls = (name) => { const m = text.match(new RegExp(`set ${name} \\{[^}]*?elements = \\{ ([^}]*) \\}`)); return m ? m[1].split(',').map((x) => x.trim()) : []; };
    return { rules: rules.length, tcp: setEls('tcp_public'), udp: setEls('udp_public'), bh: setEls('blackhole_v4') };
  };
  const nft = async (args) => {
    st.calls.push(args.join(' '));
    const a = args.join(' ');
    if (a === 'list table inet servnix_fw') return st.table ? { ok: true, stdout: st.table } : { ok: false, stderr: 'Error: No such file or directory' };
    if (a.startsWith('-j list set inet servnix_fw blackhole_v4')) return st.table ? { ok: true, stdout: JSON.stringify({ nftables: [{ set: { name: 'blackhole_v4', elem: st.blackhole } }] }) } : { ok: false, stderr: 'no table' };
    if (a.startsWith('-j list set')) return { ok: false, stderr: 'no' };
    if (args[0] === '-c') return { ok: true, stdout: '' };
    if (args[0] === '-f') {
      if (failApply) return { ok: false, stderr: 'Error: simuliert' };
      const text = fs.readFileSync(args[1], 'utf8');
      st.table = text; st.parsed = parse(text);
      return { ok: true, stdout: '' };
    }
    if (a === '-j list table inet servnix_fw') {
      if (!st.parsed) return { ok: false };
      const p = st.parsed;
      const items = [];
      for (let i = 0; i < p.rules + (failVerify ? 1 : 0); i++) items.push({ rule: { chain: 'input' } });
      items.push({ set: { name: 'tcp_public', elem: p.tcp.map(Number) } }, { set: { name: 'udp_public', elem: p.udp.map(Number) } });
      return { ok: true, stdout: JSON.stringify({ nftables: items }) };
    }
    if (a === 'delete table inet servnix_fw') { st.table = null; st.parsed = null; return { ok: true }; }
    return { ok: false, stderr: `unbekannt: ${a}` };
  };
  return { st, nft };
}

/** Erkennung mit festen Sockets (bereits in der Form von detect()). */
function detection(sockets = []) {
  return {
    collectedAt: new Date().toISOString(), root: true,
    sources: { proc: 'ok', processes: 'ok', docker: 'unavailable', systemd: 'ok' },
    sockets: sockets.map((s, i) => ({ family: 4, uid: 0, inode: 100 + i, kernel: false, process: { pid: 1, comm: s.comm || 'daemon' }, ...s })),
    docker: { available: false, containers: [], proxies: [] }, systemd: { available: true, units: [] },
    wireguard: [], mailcow: { detected: false }, sshPorts: [], dashboard: { port: 3000, bind: '127.0.0.1' }, ephemeralRange: [32768, 60999],
  };
}

function setup({ sockets = [], nftOpts = {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-fwapply-'));
  const env = { SERVNIX_FW_DIR: dir };
  const fake = fakeNft(nftOpts);
  const spawned = [];
  let now = Date.parse('2027-01-01T10:00:00Z');
  const state = { sockets };
  const svc = fwApply.create({
    env, nft: fake.nft, detect: async () => detection(state.sockets), allowlist: () => [],
    spawnDetached: (cmd, args) => spawned.push(args), now: () => now, log: () => {},
  });
  return { dir, env, fake, svc, spawned, state, advance: (ms) => { now += ms; }, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
const applied = (fake) => fake.st.calls.filter((c) => c.startsWith('-f '));
const WG = [{ proto: 'udp', address: '0.0.0.0', port: 51820, comm: 'wireguard-go' }];

test('Verweigerte Aktivierung: aktiver Dienst ohne Regel -> keine nft-Aenderung, Vorschlag gespeichert', async () => {
  const t = setup({ sockets: WG });
  try {
    const r = await t.svc.apply({ reason: 'enable' });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.refused, true);
    assert.strictEqual(r.changed, false);
    assert.strictEqual(applied(t.fake).length, 0, 'nft -f darf nicht aufgerufen werden');
    assert.strictEqual(t.fake.st.table, null);
    assert.ok(!fs.existsSync(path.join(t.dir, 'servnix_fw.nft')));
    const p = await t.svc.propose();
    assert.deepStrictEqual(p.proposal.config.udpPorts, [51820]);
    assert.ok(fs.existsSync(path.join(t.dir, 'proposal.json')));
    assert.strictEqual(applied(t.fake).length, 0);
  } finally { t.cleanup(); }
});

test('Dry-Run: zeigt Vorpruefung und Regelwerk, wendet nichts an', async () => {
  const t = setup({ sockets: WG });
  try {
    const r = await t.svc.dryRun();
    assert.strictEqual(r.changed, false);
    assert.strictEqual(r.ok, false);
    assert.match(r.ruleset, /set udp_public/);
    assert.match(r.ruleset, /delete table inet servnix_fw/);
    assert.strictEqual(applied(t.fake).length, 0);
    assert.ok(!t.fake.st.calls.some((c) => c.startsWith('-c ')), 'nicht einmal eine nft-Pruefung noetig');
  } finally { t.cleanup(); }
});

test('Erfolgreiches Anwenden: pruefen (-c), anwenden, nachpruefen, Konfiguration und Boot-Datei speichern', async () => {
  const t = setup({ sockets: [{ proto: 'tcp', address: '0.0.0.0', port: 443, comm: 'nginx' }] });
  try {
    const r = await t.svc.apply({ reason: 'enable' });
    assert.strictEqual(r.ok, true, JSON.stringify(r));
    const i = t.fake.st.calls.findIndex((c) => c.startsWith('-c -f'));
    const j = t.fake.st.calls.findIndex((c) => c.startsWith('-f '));
    assert.ok(i >= 0 && j > i, 'erst pruefen, dann anwenden');
    assert.ok(fs.existsSync(path.join(t.dir, 'servnix_fw.nft')));
    assert.strictEqual(fs.statSync(path.join(t.dir, 'config.json')).mode & 0o777, 0o600);
  } finally { t.cleanup(); }
});

test('Rollback: Nachpruefung schlaegt fehl -> vorheriger Stand wiederhergestellt', async () => {
  const prev = 'table inet servnix_fw { chain input { type filter hook input priority 0; policy drop; } }';
  const t = setup({ nftOpts: { failVerify: true, initial: prev } });
  try {
    fs.writeFileSync(path.join(t.dir, 'config.json'), JSON.stringify({ udpPorts: [1194] }), { mode: 0o600 });
    const r = await t.svc.apply({ config: { udpPorts: [1194, 51820] } });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.rolledBack, true);
    assert.match(r.error, /Nachpruefung fehlgeschlagen/);
    // Rollback hat die gesicherte Tabelle geladen und die alte Konfiguration zurueckgelegt
    assert.ok(t.fake.st.calls.some((c) => c.startsWith('-f ') && c.includes(`${path.sep}rollback${path.sep}table.nft`)));
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(path.join(t.dir, 'config.json'), 'utf8')).udpPorts, [1194]);
    assert.match(t.fake.st.table, /policy drop/);
  } finally { t.cleanup(); }
});

test('Rollback: Anwenden schlaegt fehl und es gab vorher keine Servnix-Firewall -> bleibt aus', async () => {
  const t = setup({ nftOpts: { failApply: true } });
  try {
    const r = await t.svc.apply({});
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.rolledBack, true);
    assert.strictEqual(t.fake.st.table, null);
    assert.ok(!fs.existsSync(path.join(t.dir, 'config.json')));
  } finally { t.cleanup(); }
});

test('Manueller Rollback stellt den Stand vor der letzten Aenderung wieder her', async () => {
  const t = setup();
  try {
    assert.strictEqual((await t.svc.apply({ config: { udpPorts: [1194] } })).ok, true);
    assert.strictEqual((await t.svc.apply({ config: { udpPorts: [1194, 51820] } })).ok, true);
    const rb = await t.svc.rollback();
    assert.strictEqual(rb.ok, true);
    assert.match(t.fake.st.table, /elements = \{ 443, 1194 \}/);
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(path.join(t.dir, 'config.json'), 'utf8')).udpPorts, [1194]);
  } finally { t.cleanup(); }
});

test('Bestaetigungsfrist: Boot-Datei erst nach confirm; ohne Bestaetigung automatischer Rollback', async () => {
  const t = setup();
  try {
    const r = await t.svc.apply({ config: { udpPorts: [51820] }, confirmWithinSeconds: 120 });
    assert.strictEqual(r.ok, true);
    assert.ok(r.pendingConfirm && /^[0-9a-f]{16}$/.test(r.pendingConfirm.token));
    assert.strictEqual(t.spawned.length, 1);
    assert.deepStrictEqual(t.spawned[0].slice(1), ['auto-rollback', r.pendingConfirm.token, '120']);
    assert.ok(!fs.existsSync(path.join(t.dir, 'servnix_fw.nft')), 'Boot-Datei erst nach Bestaetigung');
    assert.strictEqual((await t.svc.autoRollback('0000000000000000')).skipped, true, 'fremdes Token rollt nicht zurueck');
    const rb = await t.svc.autoRollback(r.pendingConfirm.token);
    assert.strictEqual(rb.ok, true);
    assert.strictEqual(t.fake.st.table, null, 'vorher war keine Firewall aktiv');

    const r2 = await t.svc.apply({ config: { udpPorts: [51820] }, confirmWithinSeconds: 120 });
    assert.strictEqual(t.svc.confirm('ffffffffffffffff').ok, false);
    assert.strictEqual(t.svc.confirm(r2.pendingConfirm.token).ok, true);
    assert.ok(fs.existsSync(path.join(t.dir, 'servnix_fw.nft')));
    assert.strictEqual((await t.svc.autoRollback(r2.pendingConfirm.token)).skipped, true, 'nach Bestaetigung kein Rollback');
  } finally { t.cleanup(); }
});

test('Agent-Neustart: abgelaufene, unbestaetigte Aenderung wird zurueckgerollt; laufende Frist bleibt', async () => {
  const t = setup();
  try {
    await t.svc.apply({ config: { udpPorts: [51820] }, confirmWithinSeconds: 120 });
    assert.strictEqual((await t.svc.recoverPending()).action, 'waiting');
    t.advance(121 * 1000);
    const rec = await t.svc.recoverPending();
    assert.strictEqual(rec.action, 'rolled-back');
    assert.strictEqual(t.fake.st.table, null);
    assert.strictEqual((await t.svc.recoverPending()).action, 'none');
  } finally { t.cleanup(); }
});

test('Vorschlag nur mit passendem Hash; geaenderter Vorschlag wird abgelehnt', async () => {
  const t = setup({ sockets: WG });
  try {
    const p = await t.svc.propose();
    assert.strictEqual((await t.svc.applyProposal('0000000000000000')).ok, false);
    assert.strictEqual((await t.svc.applyProposal('kein-hash')).ok, false);
    assert.strictEqual(applied(t.fake).length, 0);
    // Manipulation der gespeicherten Datei
    const file = path.join(t.dir, 'proposal.json');
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    fs.writeFileSync(file, JSON.stringify({ ...doc, config: { ...doc.config, udpPorts: [1, 51820] } }));
    assert.match((await t.svc.applyProposal(p.proposal.hash)).error, /geaendert/);
    fs.writeFileSync(file, JSON.stringify(doc));
    const ok = await t.svc.applyProposal(p.proposal.hash);
    assert.strictEqual(ok.ok, true, JSON.stringify(ok));
    assert.ok(!fs.existsSync(file), 'Vorschlag nach Uebernahme entfernt');
  } finally { t.cleanup(); }
});

test('Ports: geschuetzte nie entfernbar; Port mit aktivem Dienst nicht schliessbar; Firewall aus -> nur speichern', async () => {
  const t = setup({ sockets: WG });
  try {
    const add = await t.svc.changePort('add', 'udp', 51820);
    assert.strictEqual(add.savedOnly, true, 'Firewall nicht aktiv: keine Regel angewendet');
    const other = setup({ sockets: [...WG, { proto: 'udp', address: '0.0.0.0', port: 7777, comm: 'node64' }] });
    try {
      const a = await other.svc.changePort('add', 'udp', 51820);
      assert.strictEqual(a.ok, true, 'Hinzufuegen trotz anderem Blocker erlaubt');
      assert.deepStrictEqual(a.remainingBlockers.map((b) => b.port), [7777]);
      assert.strictEqual((await other.svc.apply({})).refused, true, 'Aktivieren bleibt verweigert');
    } finally { other.cleanup(); }
    assert.strictEqual(applied(t.fake).length, 0);
    for (const [proto, port] of [['tcp', 443], ['tcp', 80], ['tcp', 22], ['tcp', 25], ['tcp', 993]]) {
      const r = await t.svc.changePort('remove', proto, port);
      assert.strictEqual(r.protected, true, `${proto} ${port}`);
    }
    for (const [proto, port] of [['udp', 53], ['tcp', 53], ['tcp', 853]]) {
      const r = await t.svc.changePort('remove', proto, port);
      assert.notStrictEqual(r.protected, true, `DNS darf ohne DNS-Konfiguration entfernt werden: ${proto} ${port}`);
      assert.strictEqual(r.ok, true, `DNS-Port ${proto} ${port} darf nicht als Standardfreigabe geschützt sein`);
    }
    assert.strictEqual((await t.svc.apply({})).ok, true);
    const rm = await t.svc.changePort('remove', 'udp', 51820);
    assert.strictEqual(rm.refused, true, 'WireGuard laeuft noch');
    assert.match(t.fake.st.table, /51820/);
    t.state.sockets = [];
    assert.strictEqual((await t.svc.changePort('remove', 'udp', 51820)).ok, true, 'Dienst gestoppt: entfernen erlaubt');
  } finally { t.cleanup(); }
});

test('Gesperrte IPs (Blockliste) bleiben beim Neu-Laden erhalten', async () => {
  const t = setup();
  try {
    await t.svc.apply({});
    t.fake.st.blackhole = ['203.0.113.9', { prefix: { addr: '198.51.100.0', len: 24 } }];
    await t.svc.changePort('add', 'tcp', 8443);
    assert.match(t.fake.st.table, /set blackhole_v4 \{[^}]*elements = \{ 203\.0\.113\.9, 198\.51\.100\.0\/24 \}/);
  } finally { t.cleanup(); }
});

test('Kaputte oder fuer andere schreibbare config.json: nichts wird angewendet', async () => {
  const t = setup();
  try {
    fs.writeFileSync(path.join(t.dir, 'config.json'), '{ kaputt', { mode: 0o600 });
    await assert.rejects(() => t.svc.apply({}), /kein gueltiges JSON/);
    fs.writeFileSync(path.join(t.dir, 'config.json'), '{}');
    fs.chmodSync(path.join(t.dir, 'config.json'), 0o666);
    await assert.rejects(() => t.svc.apply({}), /schreibbar/);
    assert.strictEqual(applied(t.fake).length, 0);
  } finally { t.cleanup(); }
});
