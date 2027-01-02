'use strict';

/**
 * Rechtemodell Dashboard (nicht-root) <-> Agent (root) fuer KI-Provider:
 *   - Dashboard schreibt Provider-Konfiguration, Agent liest sie (und umgekehrt)
 *   - Keys gehen write-only per Uebergabe an den Agenten; das Dashboard kann sie
 *     nie zuruecklesen; fremde Benutzer koennen nichts lesen oder einreichen
 *   - atomare und parallele Schreibvorgaenge, Loeschen/Ueberschreiben (Wipe),
 *     Rechte nach Neustart, fail-closed bei manipulierten Dateien
 *   - keine Secrets in Logs, Ergebnissen, Status oder Audit-Events
 *
 * Echte Prozesse mit anderer uid/gid (spawn) – es werden KEINE Systembenutzer
 * angelegt. Ohne root werden die Mehrbenutzer-Tests uebersprungen; die
 * Ein-Benutzer-Tests laufen immer.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const IS_ROOT = typeof process.getuid === 'function' && process.getuid() === 0;
const DASH = 4242; const OTHER = 4343;
const KEY = ['sk-proj', 'SERVNIXTESTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-');
const KEY2 = ['sk-proj', 'SERVNIXTESTKEY', 'ZWEI', 'NOT', 'A', 'REAL', 'KEY'].join('-');

const BASE = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ai-perm-'));
fs.chmodSync(BASE, 0o755);
// Module in einen fuer alle lesbaren Ort kopieren (das Repo liegt evtl. in einem 0700-Ordner).
const LIB = path.join(BASE, 'lib');
fs.mkdirSync(path.join(LIB, 'ai'), { recursive: true });
fs.mkdirSync(path.join(LIB, 'sentinel'), { recursive: true });
for (const f of fs.readdirSync(path.join(ROOT, 'server', 'lib', 'ai'))) fs.copyFileSync(path.join(ROOT, 'server', 'lib', 'ai', f), path.join(LIB, 'ai', f));
fs.copyFileSync(path.join(ROOT, 'server', 'lib', 'sentinel', 'redact.js'), path.join(LIB, 'sentinel', 'redact.js'));
// zentrale Datenordner-Aufloesung (von ai/fsSecure.js und ai/configStore.js benutzt)
fs.copyFileSync(path.join(ROOT, 'server', 'lib', 'dataDir.js'), path.join(LIB, 'dataDir.js'));
for (const d of [LIB, path.join(LIB, 'ai'), path.join(LIB, 'sentinel')]) fs.chmodSync(d, 0o755);

after(() => fs.rmSync(BASE, { recursive: true, force: true }));

const mod = (name) => require(path.join(LIB, 'ai', name));
const cfgStore = mod('configStore.js');
const secretStore = mod('secretStore.js');
const stateStore = mod('stateStore.js');
const handoff = mod('handoff.js');
const worker = mod('agentWorker.js');

/** Neue Umgebung: Datenordner wie vom Installer (Eigentuemer Dashboard, 2775). */
function setup(name, { owner = IS_ROOT ? DASH : process.getuid() } = {}) {
  const dir = path.join(BASE, name);
  const data = path.join(dir, 'data');
  fs.mkdirSync(data, { recursive: true });
  fs.chmodSync(dir, 0o755);
  if (IS_ROOT) fs.chownSync(data, owner, owner);
  fs.chmodSync(data, 0o2775);
  const env = { SERVNIX_DATA_DIR: data, SERVNIX_AGENT_SECRETS_DIR: path.join(dir, 'agent-secrets'), PATH: process.env.PATH };
  return { dir, data, env };
}

/** Code als anderer Benutzer ausfuehren; liefert JSON von stdout. */
function runAs(uid, code, env) {
  const r = spawnSync(process.execPath, ['--no-warnings', '-e', `const L=${JSON.stringify(LIB)};const m=(n)=>require(L+'/ai/'+n);(async()=>{${code}})().catch((e)=>{process.stdout.write(JSON.stringify({error:e.code||e.message}));});`],
    { uid, gid: uid, env, encoding: 'utf8', cwd: BASE });
  if (r.status !== 0) throw new Error(`Kindprozess ${uid} fehlgeschlagen: ${r.stderr}`);
  return JSON.parse(r.stdout || 'null');
}

const mode = (p) => fs.lstatSync(p).mode & 0o7777;
const audits = [];
const logs = [];
const proc = (env, extra = {}) => handoff.processOnce({ env, handlers: worker.keyHandlers({ env }), audit: (e) => audits.push(e), log: (l) => logs.push(l), ...extra });

const rootOnly = { skip: IS_ROOT ? false : 'Mehrbenutzer-Test braucht root (setuid fuer Kindprozesse)' };

/* ------------------------------------------------------------------ Konfiguration */

test('Dashboard-Benutzer schreibt Provider-Konfiguration (0640, Gruppe des Datenordners); Agent (root) liest sie', rootOnly, () => {
  const { data, env } = setup('cfg');
  const r = runAs(DASH, `const c=m('configStore.js');
    c.upsertProvider('openai',{model:'gpt-x-test',priceInputPerMTok:1,priceOutputPerMTok:2},{env:process.env});
    const o=c.applySettings({activeProvider:'openai',enabled:true,monthlyCostLimit:3},{env:process.env});
    process.stdout.write(JSON.stringify({rev:o.revision,src:o.source}));`, env);
  assert.deepStrictEqual(r, { rev: 2, src: 'file' });
  const file = path.join(data, 'ai-config.json');
  const st = fs.statSync(file);
  assert.deepStrictEqual([st.uid, st.gid, st.mode & 0o7777], [DASH, DASH, 0o640]);
  const cfg = cfgStore.load({ env });
  assert.deepStrictEqual([cfg.source, cfg.activeProvider, cfg.enabled, cfg.providers.openai.model, cfg.monthlyCostLimit], ['file', 'openai', true, 'gpt-x-test', 3]);
  assert.ok(!fs.readFileSync(file, 'utf8').includes('sk-'), 'kein Key in der Konfiguration');
});

test('root schreibt Konfiguration (Recovery-CLI) -> Dashboard kann sie lesen und atomar ersetzen', rootOnly, () => {
  const { data, env } = setup('cfg-root');
  cfgStore.upsertProvider('anthropic', { model: 'claude-test-model' }, { env });
  const file = path.join(data, 'ai-config.json');
  let st = fs.statSync(file);
  assert.deepStrictEqual([st.uid, st.gid, st.mode & 0o7777], [0, DASH, 0o640]);
  const r = runAs(DASH, `const c=m('configStore.js'); const a=c.load({env:process.env}).providers.anthropic.model;
    c.applySettings({privacyMode:'standard'},{env:process.env}); process.stdout.write(JSON.stringify({a}));`, env);
  assert.deepStrictEqual(r, { a: 'claude-test-model' });
  st = fs.statSync(file);
  assert.deepStrictEqual([st.uid, st.mode & 0o7777], [DASH, 0o640]);
  assert.strictEqual(cfgStore.load({ env }).privacyMode, 'standard');
});

test('Manipulierte Konfiguration wird ignoriert (fail-closed): zu offen, Gruppe-schreibbar, Symlink, fremder Eigentuemer', rootOnly, () => {
  const { data, env } = setup('cfg-bad');
  cfgStore.applySettings({ enabled: true, activeProvider: 'openai' }, { env });
  const file = path.join(data, 'ai-config.json');
  for (const m of [0o644, 0o660, 0o666]) {
    fs.chmodSync(file, m);
    const c = cfgStore.load({ env });
    assert.deepStrictEqual([c.source, c.enabled, c.fileProblem], ['env', false, 'insecure-permissions'], m.toString(8));
  }
  fs.chmodSync(file, 0o640);
  fs.chownSync(file, OTHER, DASH);
  assert.strictEqual(cfgStore.load({ env }).fileProblem, 'foreign-owner');
  fs.chownSync(file, 0, OTHER);
  assert.strictEqual(cfgStore.load({ env }).fileProblem, 'foreign-group');
  fs.rmSync(file);
  const decoy = path.join(data, 'decoy.json'); fs.writeFileSync(decoy, '{"enabled":true}', { mode: 0o640 });
  fs.symlinkSync(decoy, file);
  assert.strictEqual(cfgStore.load({ env }).fileProblem, 'symlink');
});

test('Paralleles Schreiben: 8 Dashboard-Prozesse x 15 Aenderungen -> keine verlorene Aenderung, nie halbe Datei, keine Reste', rootOnly, async () => {
  const { data, env } = setup('cfg-par');
  const code = (i) => `const c=m('configStore.js'); for(let j=0;j<15;j++) c.upsertProvider('openai-compatible',{model:'m-${i}-'+j,baseUrl:'https://llm.example.net/v1'},{env:process.env}); process.stdout.write('1');`;
  let invalid = 0; let reads = 0; let stop = false;
  const reader = (async () => { while (!stop) { const c = cfgStore.load({ env }); reads++; if (c.fileProblem === 'invalid-json') invalid++; await new Promise((r) => setImmediate(r)); } })();
  await Promise.all(Array.from({ length: 8 }, (_, i) => new Promise((resolve, reject) => {
    const ch = spawn(process.execPath, ['--no-warnings', '-e', `const L=${JSON.stringify(LIB)};const m=(n)=>require(L+'/ai/'+n);${code(i)}`], { uid: DASH, gid: DASH, env, cwd: BASE, stdio: ['ignore', 'pipe', 'pipe'] });
    let err = ''; ch.stderr.on('data', (d) => { err += d; });
    ch.on('exit', (c) => (c === 0 ? resolve() : reject(new Error(err))));
  })));
  stop = true; await reader;
  const cfg = cfgStore.load({ env });
  assert.strictEqual(cfg.revision, 120, 'jede Aenderung zaehlt genau einmal');
  assert.strictEqual(invalid, 0, `nie eine halbe Datei gelesen (${reads} Lesevorgaenge)`);
  assert.deepStrictEqual(fs.readdirSync(data).filter((n) => /\.tmp$|\.lock$/.test(n)), [], 'keine Temp-/Lock-Reste');
  assert.strictEqual(mode(path.join(data, 'ai-config.json')), 0o640);
});

/* ------------------------------------------------------------------ Secrets und Uebergabe */

test('Key-Uebergabe: Dashboard reicht write-only ein, Agent speichert 0700/0600, Dashboard kann den Key nie zuruecklesen', rootOnly, async () => {
  const { data, dir, env } = setup('handoff');
  assert.strictEqual(handoff.ensureDir(env), null);
  const hd = path.join(data, 'ai-handoff');
  const st = fs.statSync(hd);
  assert.deepStrictEqual([st.uid, st.gid, st.mode & 0o7777], [0, DASH, 0o1730]);

  const sub = runAs(DASH, `const h=m('handoff.js'); const r=h.submit({action:'set-key',provider:'openai',key:${JSON.stringify(KEY)},requestedBy:'admin'},{env:process.env});
    let list='ok'; try{require('fs').readdirSync(${JSON.stringify(hd)}); list='LISTED';}catch(e){list=e.code;}
    process.stdout.write(JSON.stringify({id:r.id,list}));`, env);
  assert.match(sub.id, /^[a-f0-9]{32}$/);
  assert.strictEqual(sub.list, 'EACCES', 'Dashboard kann den Uebergabe-Ordner nicht auflisten');

  const r = await proc(env);
  assert.strictEqual(r.processed, 1);
  assert.deepStrictEqual(fs.readdirSync(hd), [`${sub.id}.res`], 'Auftrag verbraucht, nur Ergebnis bleibt');
  const sd = path.join(dir, 'agent-secrets');
  assert.deepStrictEqual([fs.statSync(sd).uid, mode(sd)], [0, 0o700]);
  assert.deepStrictEqual([fs.statSync(path.join(sd, 'ai-secrets.json')).uid, mode(path.join(sd, 'ai-secrets.json'))], [0, 0o600]);
  assert.strictEqual(secretStore.getKey('openai', { env }), KEY, 'Agent liest den Key');

  const back = runAs(DASH, `const fs=require('fs'); const out={};
    try{fs.readFileSync(${JSON.stringify(path.join(sd, 'ai-secrets.json'))}); out.read='READ';}catch(e){out.read=e.code;}
    try{fs.readdirSync(${JSON.stringify(sd)}); out.list='LISTED';}catch(e){out.list=e.code;}
    out.getKey=m('secretStore.js').getKey('openai',{env:process.env});
    out.res=m('handoff.js').result(${JSON.stringify(sub.id)},{env:process.env});
    out.state=m('stateStore.js').read({env:process.env}).keys.openai;
    process.stdout.write(JSON.stringify(out));`, env);
  assert.strictEqual(back.read, 'EACCES');
  assert.strictEqual(back.list, 'EACCES');
  assert.strictEqual(back.getKey, null);
  assert.strictEqual(back.res.state, 'done');
  assert.strictEqual(back.res.result.ok, true);
  assert.deepStrictEqual([back.state.configured, back.state.source], [true, 'agent-store']);
  const everywhere = JSON.stringify(back) + fs.readFileSync(path.join(data, 'ai-state.json'), 'utf8') + fs.readFileSync(path.join(hd, `${sub.id}.res`), 'utf8');
  assert.ok(!everywhere.includes('SERVNIXTESTKEY'), 'kein Key in Ergebnis, Status oder Antwort');
});

test('Agent uebernimmt einen alten handoff-Ordner des Dashboard-Benutzers und startet danach die Uebergabe', rootOnly, async () => {
  const { data, env } = setup('handoff-repair');
  const hd = path.join(data, 'ai-handoff');
  fs.mkdirSync(hd, { mode: 0o1730 });
  fs.chownSync(hd, DASH, DASH);

  assert.strictEqual(handoff.ensureDir(env), null, 'erwarteter Altbestand wird repariert');
  assert.deepStrictEqual([fs.statSync(hd).uid, mode(hd)], [0, 0o1730]);

  const sub = runAs(DASH, `const h=m('handoff.js');
    process.stdout.write(JSON.stringify(h.submit({action:'set-key',provider:'openai',key:${JSON.stringify(KEY)}},{env:process.env})));`, env);
  await proc(env);
  assert.strictEqual(handoff.result(sub.id, { env }).result.ok, true);
  assert.strictEqual(secretStore.getKey('openai', { env }), KEY);
});

test('Fremde Benutzer koennen weder Konfiguration, Status, Ergebnisse noch Secrets lesen und nichts einreichen', rootOnly, async () => {
  const { data, dir, env } = setup('foreign');
  handoff.ensureDir(env);
  cfgStore.applySettings({ enabled: false }, { env });
  const id = runAs(DASH, `process.stdout.write(JSON.stringify(m('handoff.js').submit({action:'set-key',provider:'anthropic',key:${JSON.stringify(KEY)}},{env:process.env}).id));`, env);
  await proc(env);
  const files = [path.join(data, 'ai-config.json'), path.join(data, 'ai-state.json'), path.join(data, 'ai-handoff', `${id}.res`), path.join(dir, 'agent-secrets', 'ai-secrets.json')];
  const out = runAs(OTHER, `const fs=require('fs'); const o={};
    for (const f of ${JSON.stringify(files)}) { try { fs.readFileSync(f); o[f]='READ'; } catch (e) { o[f]=e.code; } }
    try { m('handoff.js').submit({action:'set-key',provider:'openai',key:'evil-key-12345678'},{env:process.env}); o.submit='SUBMITTED'; } catch (e) { o.submit=e.code; }
    process.stdout.write(JSON.stringify(o));`, env);
  for (const f of files) assert.strictEqual(out[f], 'EACCES', f);
  assert.notStrictEqual(out.submit, 'SUBMITTED');
  assert.strictEqual(secretStore.getKey('openai', { env }), null);
});

test('Manipulierte Auftraege werden abgelehnt, ueberschrieben und geloescht (Symlink, Hardlink, 0644, fremder Eigentuemer, alt, kaputt)', rootOnly, async () => {
  const { data, env } = setup('evil');
  handoff.ensureDir(env);
  const hd = path.join(data, 'ai-handoff');
  const id = (n) => n.toString(16).padStart(32, '0');
  const body = (i) => JSON.stringify({ v: 1, id: id(i), action: 'set-key', provider: 'openai', key: KEY });
  const target = path.join(BASE, 'evil-target.txt'); fs.writeFileSync(target, body(1), { mode: 0o600 });
  fs.symlinkSync(target, path.join(hd, `${id(1)}.req`));
  fs.writeFileSync(path.join(hd, `${id(2)}.req`), body(2), { mode: 0o600 }); fs.linkSync(path.join(hd, `${id(2)}.req`), path.join(BASE, 'evil-hardlink'));
  fs.writeFileSync(path.join(hd, `${id(3)}.req`), body(3), { mode: 0o644 }); fs.chmodSync(path.join(hd, `${id(3)}.req`), 0o644);
  fs.writeFileSync(path.join(hd, `${id(4)}.req`), body(4), { mode: 0o600 }); fs.chownSync(path.join(hd, `${id(4)}.req`), OTHER, OTHER);
  fs.writeFileSync(path.join(hd, `${id(5)}.req`), body(5), { mode: 0o600 }); const old = new Date(Date.now() - 3600e3); fs.utimesSync(path.join(hd, `${id(5)}.req`), old, old);
  fs.writeFileSync(path.join(hd, `${id(6)}.req`), '{kaputt', { mode: 0o600 });
  fs.writeFileSync(path.join(hd, `${id(7)}.req`), JSON.stringify({ v: 1, id: id(99), action: 'set-key', provider: 'openai', key: KEY }), { mode: 0o600 });
  fs.writeFileSync(path.join(hd, 'nicht-erlaubt.txt'), 'x', { mode: 0o600 });
  await proc(env);
  assert.strictEqual(secretStore.getKey('openai', { env }), null, 'kein manipulierter Auftrag wurde ausgefuehrt');
  const left = fs.readdirSync(hd).sort();
  assert.deepStrictEqual(left.filter((n) => !n.endsWith('.res')), [], 'alle Auftraege und Fremddateien entfernt');
  const reasons = Object.fromEntries(left.map((n) => [n.slice(0, 32), JSON.parse(fs.readFileSync(path.join(hd, n), 'utf8')).reason]));
  assert.deepStrictEqual([reasons[id(1)], reasons[id(2)], reasons[id(3)], reasons[id(4)], reasons[id(5)], reasons[id(6)], reasons[id(7)]],
    ['symlink', 'hardlinked', 'insecure-permissions', 'foreign-owner', 'expired', 'invalid-json', 'invalid-request']);
  assert.strictEqual(fs.readFileSync(target, 'utf8'), body(1), 'Symlink-Ziel unangetastet');
  assert.ok(!fs.readFileSync(path.join(BASE, 'evil-hardlink'), 'utf8').includes('SERVNIX'), 'Hardlink-Inhalt ueberschrieben');
});

test('Paralleles Einreichen: 12 Auftraege gleichzeitig -> jeder genau einmal verarbeitet', rootOnly, async () => {
  const { data, env } = setup('handoff-par');
  handoff.ensureDir(env);
  const providers = ['openai', 'anthropic', 'openai-compatible'];
  const ids = await Promise.all(Array.from({ length: 12 }, (_, i) => new Promise((resolve, reject) => {
    const code = `const h=require(${JSON.stringify(path.join(LIB, 'ai', 'handoff.js'))}); process.stdout.write(h.submit({action:'set-key',provider:'${providers[i % 3]}',key:'sk-proj-PARALLEL-${i}-NOT-A-REAL-KEY'},{env:process.env}).id);`;
    const ch = spawn(process.execPath, ['--no-warnings', '-e', code], { uid: DASH, gid: DASH, env, cwd: BASE });
    let out = ''; ch.stdout.on('data', (d) => { out += d; }); ch.on('exit', (c) => (c === 0 ? resolve(out) : reject(new Error('submit'))));
  })));
  const [a, b] = await Promise.all([proc(env), proc(env)]);
  assert.strictEqual(a.processed + b.processed >= 12, true);
  const results = ids.map((id) => handoff.result(id, { env }));
  assert.ok(results.every((r) => r.state === 'done' && r.result.ok === true), JSON.stringify(results.filter((r) => r.state !== 'done' || !r.result.ok)));
  for (const p of providers) assert.match(secretStore.getKey(p, { env }), /^sk-proj-PARALLEL-\d+-NOT-A-REAL-KEY$/);
  assert.strictEqual(fs.readdirSync(path.join(data, 'ai-handoff')).filter((n) => n.endsWith('.req')).length, 0);
});

test('Ueberschreiben und Loeschen: alter Inhalt wird vor dem Ersetzen ueberschrieben; Rechte bleiben 0600/0700', rootOnly, () => {
  const { dir, env } = setup('wipe');
  secretStore.setKey('openai', KEY, { env });
  const file = path.join(dir, 'agent-secrets', 'ai-secrets.json');
  const v1 = secretStore.status('openai', { env }).version;
  const fdOld = fs.openSync(file, 'r'); // haelt die alte Datei (Inode) offen
  secretStore.setKey('openai', KEY2, { env });
  const oldContent = fs.readFileSync(fdOld); fs.closeSync(fdOld);
  assert.ok(oldContent.length > 0 && oldContent.every((b) => b === 0), 'alter Key-Inhalt mit Nullen ueberschrieben');
  assert.strictEqual(secretStore.getKey('openai', { env }), KEY2);
  assert.notStrictEqual(secretStore.status('openai', { env }).version, v1, 'neue keyVersion');
  assert.strictEqual(mode(file), 0o600);
  const fdCur = fs.openSync(file, 'r');
  assert.deepStrictEqual(secretStore.removeKey('openai', { env }), { removed: true });
  const removedContent = fs.readFileSync(fdCur); fs.closeSync(fdCur);
  assert.ok(removedContent.every((b) => b === 0), 'geloeschter Inhalt ueberschrieben');
  assert.ok(!fs.existsSync(file), 'leere Datei geloescht');
  assert.strictEqual(mode(path.join(dir, 'agent-secrets')), 0o700);
  assert.deepStrictEqual(fs.readdirSync(path.join(dir, 'agent-secrets')).filter((n) => n !== '.lock'), []);
});

test('Neustart: neue Prozesse lesen dieselben Dateien mit unveraenderten Rechten; zu offene Ordner werden fail-closed behandelt bzw. gehaertet', rootOnly, () => {
  const { data, dir, env } = setup('restart');
  handoff.ensureDir(env);
  cfgStore.applySettings({ activeProvider: 'openai' }, { env });
  secretStore.setKey('openai', KEY, { env });
  worker.publish(env);
  const before = ['ai-config.json', 'ai-state.json'].map((f) => mode(path.join(data, f)));
  // "Neustart" Agent (root) und Dashboard: frische Prozesse
  const agent = runAs(0, `const s=m('secretStore.js').status('openai',{env:process.env}); const h=m('handoff.js').ensureDir(process.env);
    process.stdout.write(JSON.stringify({configured:s.configured,h}));`, env);
  const dash = runAs(DASH, `process.stdout.write(JSON.stringify({p:m('configStore.js').load({env:process.env}).activeProvider,k:m('stateStore.js').read({env:process.env}).keys.openai.configured}));`, env);
  assert.deepStrictEqual(agent, { configured: true, h: null });
  assert.deepStrictEqual(dash, { p: 'openai', k: true });
  assert.deepStrictEqual(['ai-config.json', 'ai-state.json'].map((f) => mode(path.join(data, f))), before);
  assert.strictEqual(mode(path.join(data, 'ai-handoff')), 0o1730);
  // Jemand oeffnet die Ordner zu weit:
  fs.chmodSync(path.join(data, 'ai-handoff'), 0o777);
  assert.strictEqual(handoff.checkDirForClient(env), 'insecure-handoff-dir', 'Dashboard reicht in unsicheren Ordner nichts ein');
  assert.strictEqual(handoff.ensureDir(env), null);
  assert.strictEqual(mode(path.join(data, 'ai-handoff')), 0o1730, 'Agent haertet beim Start');
  fs.chmodSync(path.join(dir, 'agent-secrets'), 0o755);
  assert.strictEqual(secretStore.getKey('openai', { env }), null, 'zu offener Secrets-Ordner -> Key gilt als nicht vorhanden');
  assert.strictEqual(secretStore.status('openai', { env }).problem, 'insecure-dir');
  secretStore.setKey('openai', KEY, { env });
  assert.strictEqual(mode(path.join(dir, 'agent-secrets')), 0o700, 'Schreiben haertet den eigenen Ordner');
  // Ein vom Dashboard-Benutzer angelegter "Secrets-Ordner" wird nie benutzt
  const { dir: dir2, env: env2 } = setup('planted');
  fs.mkdirSync(path.join(dir2, 'agent-secrets'), { mode: 0o700 }); fs.chownSync(path.join(dir2, 'agent-secrets'), DASH, DASH);
  fs.writeFileSync(path.join(dir2, 'agent-secrets', 'ai-secrets.json'), JSON.stringify({ keys: { openai: { key: ['sk', 'planted', 'NOT', 'A', 'REAL', 'KEY'].join('-') } } }), { mode: 0o600 });
  fs.chownSync(path.join(dir2, 'agent-secrets', 'ai-secrets.json'), DASH, DASH);
  assert.strictEqual(secretStore.getKey('openai', { env: env2 }), null);
  assert.strictEqual(secretStore.status('openai', { env: env2 }).problem, 'foreign-owner');
});

test('Keine Secrets in Logs, Audit-Events, Ergebnissen oder Statusdateien (auch bei Fehlern)', rootOnly, async () => {
  const { data, env } = setup('nolog');
  handoff.ensureDir(env);
  audits.length = 0; logs.length = 0;
  const captured = [];
  const orig = { log: console.log, error: console.error, warn: console.warn };
  for (const k of Object.keys(orig)) console[k] = (...a) => captured.push(a.join(' '));
  try {
    for (const k of [KEY, 'zu kurz', 'mit leerzeichen drin 123456']) {
      runAs(DASH, `m('handoff.js').submit({action:'set-key',provider:'openai',key:${JSON.stringify(k)}},{env:process.env});`, env);
    }
    runAs(DASH, `m('handoff.js').submit({action:'set-key',provider:'unbekannt',key:${JSON.stringify(KEY)}},{env:process.env});`, env);
    runAs(DASH, `m('handoff.js').submit({action:'remove-key',provider:'openai'},{env:process.env});`, env);
    await proc(env);
  } finally { Object.assign(console, orig); }
  const all = JSON.stringify({ audits, logs, captured }) + fs.readdirSync(path.join(data, 'ai-handoff')).map((n) => fs.readFileSync(path.join(data, 'ai-handoff', n), 'utf8')).join('') + fs.readFileSync(path.join(data, 'ai-state.json'), 'utf8');
  for (const s of ['SERVNIXTESTKEY', 'zu kurz', 'leerzeichen']) assert.ok(!all.includes(s), s);
  for (const a of audits) {
    assert.deepStrictEqual(Object.keys(a).sort(), ['evidence', 'type']);
    assert.ok(a.evidence.every((e) => /^(provider|action|reason)=[a-z0-9:._-]+$/.test(e)), JSON.stringify(a));
  }
  assert.ok(audits.some((a) => a.type === 'ai-set-key') && audits.some((a) => a.type === 'ai-remove-key'));
});

test('Ein-Benutzer-Betrieb (Agent und Dashboard als derselbe nicht-root Benutzer) funktioniert gleich', async () => {
  const uidUse = IS_ROOT ? DASH : process.getuid();
  const { data, env: full } = setup('single', { owner: uidUse });
  const { SERVNIX_AGENT_SECRETS_DIR: _ignored, ...env } = full; // Standard: <Datenordner>/agent-secrets
  const code = `const h=m('handoff.js'), w=m('agentWorker.js'), s=m('secretStore.js');
    const p=h.ensureDir(process.env);
    const {id}=h.submit({action:'set-key',provider:'anthropic',key:${JSON.stringify(KEY)}},{env:process.env});
    await h.processOnce({env:process.env,handlers:w.keyHandlers({env:process.env}),audit:()=>{},log:()=>{}});
    const fs=require('fs'); const sd=${JSON.stringify(path.join(data, 'agent-secrets'))};
    process.stdout.write(JSON.stringify({p,res:h.result(id,{env:process.env}).result.ok,key:s.getKey('anthropic',{env:process.env})===${JSON.stringify(KEY)},
      dirMode:(fs.statSync(sd).mode&0o7777).toString(8),fileMode:(fs.statSync(sd+'/ai-secrets.json').mode&0o7777).toString(8),uid:fs.statSync(sd).uid}));`;
  const r = IS_ROOT ? runAs(DASH, code, env) : JSON.parse(spawnSync(process.execPath, ['-e', `const L=${JSON.stringify(LIB)};const m=(n)=>require(L+'/ai/'+n);(async()=>{${code}})();`], { env, encoding: 'utf8' }).stdout);
  assert.deepStrictEqual(r, { p: null, res: true, key: true, dirMode: '700', fileMode: '600', uid: uidUse });
});

test('Read-only-Modus: weder Konfiguration noch Secrets noch Uebergaben werden geschrieben', () => {
  const { data, env } = setup('ro', { owner: process.getuid() });
  const ro = { ...env, SERVNIX_DB_READONLY: '1' };
  assert.throws(() => cfgStore.applySettings({ enabled: true }, { env: ro }), (e) => e.code === 'read-only');
  assert.throws(() => secretStore.setKey('openai', KEY, { env: ro }), (e) => e.code === 'read-only');
  assert.strictEqual(handoff.ensureDir(ro), 'read-only');
  assert.throws(() => handoff.submit({ action: 'set-key', provider: 'openai', key: KEY }, { env: ro }), (e) => e.code === 'read-only');
  assert.deepStrictEqual(fs.readdirSync(data), []);
});

test('Das Dashboard laedt Secret-Store, Gateway und Agent-Worker nie (transitiver require-Graph ab server/index.js)', () => {
  const seen = new Set();
  const visit = (file) => {
    if (seen.has(file) || !fs.existsSync(file)) return;
    seen.add(file);
    const src = fs.readFileSync(file, 'utf8');
    for (const m of src.matchAll(/require\(\s*['"](\.{1,2}\/[^'"]+)['"]\s*\)/g)) {
      let target = path.resolve(path.dirname(file), m[1]);
      if (!target.endsWith('.js')) target = fs.existsSync(target + '.js') ? target + '.js' : path.join(target, 'index.js');
      visit(target);
    }
  };
  const entry = path.join(ROOT, 'server', 'index.js');
  if (!fs.existsSync(entry)) return;
  visit(entry);
  const rel = [...seen].map((f) => path.relative(ROOT, f));
  for (const forbidden of ['server/lib/ai/secretStore.js', 'server/lib/ai/gateway.js', 'server/lib/ai/agentWorker.js']) {
    assert.ok(!rel.includes(forbidden), `${forbidden} ist vom Dashboard aus erreichbar`);
  }
  assert.ok(rel.length > 10, 'Graph wurde wirklich aufgebaut');
});
