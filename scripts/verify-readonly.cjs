#!/usr/bin/env node
'use strict';

/**
 * verify-readonly.cjs – Produktionsprüfung im REINEN READ-ONLY-MODUS.
 *
 * Beweist, dass der Verfuegbarkeits-Monitor und die Empfehlungen NICHTS
 * veraendern: Firewall/Blockliste/Dienste/Website-Erreichbarkeit bleiben gleich.
 * Nutzt eine isolierte Testumgebung (eigenes SERVNIX_DATA_DIR) und Test-Fixtures
 * fuer Fehlerfaelle – KEINE Last gegen echte Server.
 *
 * Aufruf:  node scripts/verify-readonly.cjs
 * Exit 0 = alle Pruefungen bestanden.
 */

const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const PORT = 3999;
const BASE = `http://127.0.0.1:${PORT}`;
let pass = 0, fail = 0;
function ok(name) { pass++; console.log('  ✅ ' + name); }
function bad(name, extra) { fail++; console.log('  ❌ ' + name + (extra ? ' – ' + extra : '')); }
function assert(cond, name, extra) { cond ? ok(name) : bad(name, extra); }

async function jget(p, cookie) {
  const res = await fetch(BASE + p, { headers: cookie ? { Cookie: cookie } : {} });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}
async function jpost(p, body, headers = {}) {
  const res = await fetch(BASE + p, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
  const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [res.headers.get('set-cookie')].filter(Boolean);
  return { status: res.status, body: await res.json().catch(() => ({})), setCookies };
}
// Baut den Cookie-Header + zieht das CSRF-Token aus getSetCookie()-Array.
function cookieFrom(setCookies) {
  const jar = (setCookies || []).map((c) => c.split(';')[0]);
  const csrf = (jar.find((c) => c.startsWith('sv_csrf=')) || '').split('=')[1] || '';
  return { cookie: jar.join('; '), csrf };
}
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

(async () => {
  console.log('\n=== Servnix Read-only-Produktionsprüfung ===\n');

  // --- 0) Statische Prüfung: Advisor/Monitor ändern nichts im Code ---
  console.log('0) Statische Code-Prüfung');
  const advisorSrc = fs.readFileSync(path.join(ROOT, 'server/lib/availabilityAdvisor.js'), 'utf8');
  const monitorSrc = fs.readFileSync(path.join(ROOT, 'server/lib/availabilityMonitor.js'), 'utf8');
  assert(!/blockIp|unblock|require\('\.\/blocklist'\)|servnix-firewall|nft |\.apply\(/.test(advisorSrc), 'Advisor enthält keine Sperr-/Firewall-/Apply-Aufrufe');
  assert(!/blockIp|unblockIp|writeFileSync|servnix-firewall\.sh|nft add|nft delete/.test(monitorSrc), 'Monitor enthält keine schreibenden Firewall-/Blocklist-Aufrufe');
  // Monitor darf nur lesende Shell-Kommandos nutzen
  const shellCmds = [...monitorSrc.matchAll(/run\('([a-z]+)'/g)].map((m) => m[1]);
  const readonlyCmds = new Set(['df', 'ss', 'systemctl']);
  assert(shellCmds.every((c) => readonlyCmds.has(c)), 'Monitor nutzt nur lesende Kommandos', 'gefunden: ' + shellCmds.join(','));
  // Servnix Sentinel: erkennt und empfiehlt nur - kein Sperr-/Firewall-/Apply-Code.
  const sentinelDir = path.join(ROOT, 'server/lib/sentinel');
  const sentinelSrc = fs.readdirSync(sentinelDir).filter((f) => f.endsWith('.js'))
    .map((f) => fs.readFileSync(path.join(sentinelDir, f), 'utf8')).join('\n')
    + fs.readFileSync(path.join(ROOT, 'server/cli-sentinel.js'), 'utf8');
  assert(!/\bblockIp\b|\bunblockIp\b|actions\.apply|\.engage\(|servnix-firewall|\bnft\s|child_process|fwCommandQueue/.test(sentinelSrc),
    'Sentinel enthält keine Sperr-/Firewall-/Apply-Aufrufe');
  const sentinelCmds = [...sentinelSrc.matchAll(/run\('([a-z]+)'/g)].map((m) => m[1]);
  assert(sentinelCmds.every((c) => ['journalctl', 'dmesg', 'systemctl'].includes(c)), 'Sentinel nutzt nur lesende Kommandos', 'gefunden: ' + sentinelCmds.join(','));

  // --- 1) Isolierte Umgebung + Benutzer ---
  const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-verify-'));
  process.env.SERVNIX_DATA_DIR = DATA;   // VOR dem require: Modul liest DATA_DIR beim Laden
  const identity = require(path.join(ROOT, 'server/lib/identity'));
  identity.createUser({ username: 'admin', password: 'adminPass123', role: 'admin' });
  identity.createUser({ username: 'viewer', password: 'viewerPass123', role: 'readonly' });

  const srv = spawn('node', ['server/index.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(PORT), AUTH_MODE: 'session', SERVNIX_DATA_DIR: DATA, HOST: '127.0.0.1' },
    stdio: ['ignore', 'ignore', 'ignore'],
  });
  await sleep(3500);

  try {
    // --- 2) Read-only Statusdaten ---
    console.log('\n1) Read-only Verfügbarkeitsstatus');
    // Login admin (nur um geschuetzte Endpunkte zu lesen)
    const login = await jpost('/api/auth/login', { username: 'admin', password: 'adminPass123' }, { Origin: BASE });
    const { cookie: adminCookie, csrf: csrfTok } = cookieFrom(login.setCookies);

    const av = await jget('/api/v1/availability', adminCookie);
    const a = av.body;
    assert(av.status === 200 && a.monitorOnly === true, 'Verfügbarkeits-Endpunkt ist read-only (monitorOnly)');
    console.log(`     Agent: ${a.agent.status} (aktiv=${a.agent.active}) · Website: ${a.website.reachable} (${a.website.label}) · overall: ${a.overall}`);
    const names = (a.checks || []).map((c) => c.name + '=' + c.status).join(', ');
    console.log('     Checks: ' + names);
    assert(a.agent.active === true || a.agent.status !== 'ok', 'Agent-Heartbeat ehrlich (stale/fehlend nie als aktiv)');
    assert(a.website.reachable !== true || a.externalConfigured, 'Website nur „erreichbar" wenn extern bestätigt');
    assert(['ok', 'critical', 'not_installed', 'unavailable'].includes((a.checks.find((c) => c.name.startsWith('systemd')) || {}).status), 'Dienststatus vorhanden (systemd)');

    // --- 3) Ruhiger Betrieb erzeugt keine Empfehlung ---
    console.log('\n2) Empfehlungen im Ruhebetrieb');
    const reco = await jget('/api/v1/availability/recommendations', adminCookie);
    assert(reco.status === 200 && reco.body.monitorOnly === true, 'Empfehlungs-Endpunkt ist read-only');
    assert(Array.isArray(reco.body.recommendations) && reco.body.recommendations.length === 0, 'Ruhiger Betrieb erzeugt KEINE Empfehlung', 'recs=' + (reco.body.recommendations || []).length);
    assert(reco.body.autoEmergencyBlocked === true, 'Emergency-Lockdown bleibt automatisch gesperrt');

    // --- 4) Vorher/Nachher: Blockliste unverändert ---
    console.log('\n3) Vorher/Nachher – Blockliste unverändert');
    const beforeBl = await jget('/api/v1/blocklist', adminCookie);
    const beforeHash = crypto.createHash('sha256').update(JSON.stringify(beforeBl.body)).digest('hex');
    for (let i = 0; i < 3; i++) { await jget('/api/v1/availability', adminCookie); await jget('/api/v1/availability/recommendations', adminCookie); }
    // Dry-Run ebenfalls mehrfach aufrufen – darf NICHTS ausfuehren
    const dr = await jget('/api/v1/availability/dry-run', adminCookie);
    assert(dr.status === 200 && dr.body.wouldExecute === false, 'Dry-Run ist read-only (wouldExecute=false)');
    for (let i = 0; i < 3; i++) { await jget('/api/v1/availability/dry-run', adminCookie); }
    const afterBl = await jget('/api/v1/blocklist', adminCookie);
    const afterHash = crypto.createHash('sha256').update(JSON.stringify(afterBl.body)).digest('hex');
    assert(beforeHash === afterHash, 'Blockliste nach 3x Status+Empfehlungen identisch', `vorher=${beforeHash.slice(0, 8)} nachher=${afterHash.slice(0, 8)}`);
    console.log('     Blocklist-Hash: ' + beforeHash.slice(0, 16) + ' (unverändert)');

    // --- 5) Kein Ausführen-Endpunkt für Empfehlungen ---
    console.log('\n4) Keine Ausführung möglich');
    const execTry = await jpost('/api/v1/availability/recommendations/execute', { id: 'rec-1' }, { Origin: BASE, 'X-CSRF-Token': csrfTok, Cookie: adminCookie });
    assert(execTry.status === 404 || execTry.status === 403, 'Kein Ausführen-Endpunkt für Empfehlungen', 'status=' + execTry.status);

    // --- 6) Readonly-Benutzer kann nichts ausführen ---
    console.log('\n5) Readonly-Benutzer kann nichts ausführen');
    const roLogin = await jpost('/api/auth/login', { username: 'viewer', password: 'viewerPass123' }, { Origin: BASE });
    const { cookie: roCookie, csrf: roCsrfTok } = cookieFrom(roLogin.setCookies);
    const roWrite = await jpost('/api/v1/actions/apply', { kind: 'block_ip', params: { ip: '5.5.5.5' } }, { Origin: BASE, 'X-CSRF-Token': roCsrfTok, Cookie: roCookie });
    assert(roWrite.status === 403, 'Readonly-Schreibzugriff abgewiesen (403)', 'status=' + roWrite.status);
    const roReadReco = await jget('/api/v1/availability/recommendations', roCookie);
    assert(roReadReco.status === 200, 'Readonly darf Empfehlungen LESEN');

    // --- 7) Fehlerfall-Fixtures: Angriff -> nur Empfehlungen, nie Block/Emergency ---
    console.log('\n6) Fehlerfall-Fixtures (isoliert, kein echter Angriff)');
    const advisor = require(path.join(ROOT, 'server/lib/availabilityAdvisor'));
    const availabilityMode = require(path.join(ROOT, 'server/lib/availabilityMode'));
    const attack = advisor.recommend({
      confirmedAttack: true, synRecv: 5000, newConnRatePerSec: 3000, cpuPct: 95, diskPct: 97,
      suspiciousSources: [{ ip: '203.0.113.9', hits: 900, confidence: 0.97 }],
      failedServices: [{ unit: 'nginx', public: true }],
    });
    assert(attack.recommendations.length > 0, 'Angriffs-Fixture erzeugt Empfehlungen');
    assert(attack.recommendations.every((r) => r.auto === false), 'Alle Empfehlungen auto:false (keine automatische Ausführung)');
    assert(!attack.recommendations.some((r) => /block-website|emergency/.test(r.action)), 'Nie Website-Block / Emergency empfohlen');
    assert(attack.recommendations.every((r) => r.couldTakeWebsiteOffline === false), 'Keine Empfehlung nimmt die Website offline');
    assert(availabilityMode.canAutoApply('emergency') === false, 'Emergency darf NIE automatisch angewandt werden');

    // --- 8) Dienste/Website unverändert (read-only Bestätigung) ---
    console.log('\n7) Dienste & Website-Status unverändert');
    const av2 = await jget('/api/v1/availability', adminCookie);
    assert(av2.body.website.reachable === a.website.reachable, 'Website-Erreichbarkeit unverändert');
    const svc1 = (a.checks || []).filter((c) => c.name.startsWith('systemd')).map((c) => c.name + '=' + c.status).join(',');
    const svc2 = (av2.body.checks || []).filter((c) => c.name.startsWith('systemd')).map((c) => c.name + '=' + c.status).join(',');
    assert(svc1 === svc2, 'Dienststatus unverändert');

    // --- 9) Servnix Intelligence (Sentinel): nur lesend ---
    console.log('\n8) Servnix Intelligence – Sentinel-API nur lesend');
    const anon = await jget('/api/v1/intelligence/status');
    assert(anon.status === 401, 'Ohne Anmeldung: 401', 'status=' + anon.status);
    const blBefore = crypto.createHash('sha256').update(JSON.stringify((await jget('/api/v1/blocklist', adminCookie)).body)).digest('hex');
    const st = await jget('/api/v1/intelligence/status', adminCookie);
    assert(st.status === 200 && st.body.mode === 'rules-only', 'Status-Endpunkt: rules-only');
    assert(st.body.autoActions === false && st.body.recommendationsRequireApproval === true, 'Keine Auto-Aktionen, Empfehlungen nur mit Freigabe');
    assert(st.body.ai && st.body.ai.status === 'not_implemented', 'Keine KI-Anbindung in dieser Etappe');
    assert(st.body.lastRun === null || typeof st.body.lastRun === 'object', 'Ehrlicher Laufstatus (null ohne Lauf)');
    const sc = await jget('/api/v1/intelligence/scenarios', adminCookie);
    assert(sc.status === 200 && Array.isArray(sc.body.scenarios) && sc.body.scenarios.length === 16, '16 Detection Scenarios im Katalog');
    assert(sc.body.scenarios.every((s) => s.status !== 'active' || st.body.lastRun), 'Ohne Lauf wird kein Scenario als aktiv ausgegeben');
    for (const p of ['/api/v1/intelligence/incidents', '/api/v1/intelligence/runs']) await jget(p, adminCookie);
    const write = await jpost('/api/v1/intelligence/incidents', { status: 'resolved' }, { Origin: BASE, 'X-CSRF-Token': csrfTok, Cookie: adminCookie });
    assert(write.status === 404, 'Kein Schreibendpunkt (POST -> 404, auch als Admin)', 'status=' + write.status);
    const roIntel = await jget('/api/v1/intelligence/status', roCookie);
    assert(roIntel.status === 200, 'Readonly darf den Sentinel-Status lesen');
    const blAfter = crypto.createHash('sha256').update(JSON.stringify((await jget('/api/v1/blocklist', adminCookie)).body)).digest('hex');
    assert(blBefore === blAfter, 'Blockliste nach Sentinel-Abfragen identisch');
  } finally {
    srv.kill('SIGTERM');
    await sleep(500);
    try { fs.rmSync(DATA, { recursive: true, force: true }); } catch { /* egal */ }
  }

  // --- 10) Sentinel-CLI ohne --persist ist strikt read-only ---
  console.log('\n9) Sentinel-CLI read-only (eigene Testdatenbank)');
  let sqlite = null;
  try { sqlite = require('node:sqlite'); } catch { sqlite = null; }
  if (!sqlite) {
    console.log('     node:sqlite nicht verfügbar – Prüfung übersprungen');
  } else {
    const { execFileSync, spawnSync } = require('child_process');
    const CLI = path.join(ROOT, 'server/cli-sentinel.js');
    const fixDir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-verify-ro-'));
    const accessLog = path.join(fixDir, 'access.log');
    const mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const clf = (t) => { const d = new Date(t); const p = (n) => String(n).padStart(2, '0'); return `${p(d.getUTCDate())}/${mon[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} +0000`; };
    fs.writeFileSync(accessLog, Array.from({ length: 25 }, (_, i) => `203.0.113.77 - - [${clf(Date.now() - i * 4000)}] "GET /.env HTTP/1.1" 404 1 "-" "nikto"`).join('\n') + '\n');
    const roEnv = (dir) => { const e = { ...process.env, SERVNIX_DATA_DIR: dir, SENTINEL_NGINX_ACCESS_LOGS: accessLog, AUTH_MODE: 'basic' }; delete e.SERVNIX_DB_READONLY; return e; };
    // Fingerabdruck liest den Datenordner NUR ueber das Dateisystem (Groesse,
    // mtime, ctime, Hash jeder Datei inkl. -wal/-shm); Schema/Daten aus einer Kopie.
    const fp = (dir) => {
      if (!fs.existsSync(dir)) return { exists: false };
      const files = {};
      for (const n of fs.readdirSync(dir).sort()) {
        const p = path.join(dir, n); const st = fs.statSync(p);
        files[n] = [st.size, st.mtimeMs, st.ctimeMs, crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex')];
      }
      const f = path.join(dir, 'servnix.db');
      if (!fs.existsSync(f)) return { exists: true, files };
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-verify-inspect-'));
      try {
        if (fs.existsSync(f + '-wal')) fs.copyFileSync(f + '-wal', path.join(tmp, 'c.db-wal'));
        fs.copyFileSync(f, path.join(tmp, 'c.db'));
        const d = new sqlite.DatabaseSync(path.join(tmp, 'c.db'), { readOnly: true });
        try {
          const tables = d.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map((r) => r.name);
          return {
            exists: true, files,
            schema: d.prepare('SELECT type, name, sql FROM sqlite_master ORDER BY type, name').all(),
            migrations: d.prepare('SELECT id FROM schema_migrations ORDER BY id').all().map((r) => r.id),
            rows: Object.fromEntries(tables.map((t) => [t, d.prepare(`SELECT count(*) AS n FROM ${t}`).get().n])),
          };
        } finally { d.close(); }
      } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
    };
    // a) vorbereitete Datenbank (wie nach Agent/Dashboard-Start), danach geschlossen
    const dbDir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-verify-rodb-'));
    execFileSync(process.execPath, ['--no-warnings', '-e',
      `const d=require(${JSON.stringify(path.join(ROOT, 'server/lib/db.js'))}).get(); d._raw.exec('PRAGMA wal_checkpoint(TRUNCATE)'); d._raw.close();`],
    { env: { ...process.env, SERVNIX_DATA_DIR: dbDir, SERVNIX_DB_READONLY: '' } });
    for (const n of ['servnix.db-wal', 'servnix.db-shm']) fs.rmSync(path.join(dbDir, n), { force: true }); // "Agent laeuft nicht"
    const before = fp(dbDir);
    const r1 = spawnSync(process.execPath, ['--no-warnings', CLI, '--json'], { env: roEnv(dbDir), encoding: 'utf8', timeout: 60000 });
    let out = {};
    try { out = JSON.parse(r1.stdout); } catch { out = {}; }
    assert(r1.status === 0, 'Sentinel-CLI läuft (Exit 0)', 'exit=' + r1.status);
    assert(out.database && out.database.readOnly === true, 'CLI öffnet die Datenbank read-only');
    assert(Array.isArray(out.detections) && out.detections.length > 0, 'Testangriff wird erkannt (es gäbe etwas zu speichern)');
    const after = fp(dbDir);
    assert(out.database && out.database.snapshot === true, 'CLI liest über einen privaten Snapshot (Datenordner wird nicht geöffnet)');
    assert(JSON.stringify(Object.keys(after.files)) === JSON.stringify(['servnix.db']), 'Keine neue Datei im Datenordner (auch kein -wal/-shm)', 'Dateien: ' + Object.keys(after.files).join(','));
    assert(JSON.stringify(after) === JSON.stringify(before), 'Datenordner unverändert (Inhalt, Größe, mtime, ctime, Schema, Migrationen, Zeilen)');
    // b) ohne Datenbank wird nichts angelegt
    const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-verify-roempty-'));
    spawnSync(process.execPath, ['--no-warnings', CLI, '--json'], { env: roEnv(emptyDir), encoding: 'utf8', timeout: 60000 });
    assert(fs.readdirSync(emptyDir).length === 0, 'Ohne Datenbank legt die CLI nichts an');
    for (const d of [fixDir, dbDir, emptyDir]) { try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* egal */ } }
  }

  console.log(`\n=== Ergebnis: ${pass} bestanden, ${fail} fehlgeschlagen ===\n`);
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('Fehler:', e); process.exit(1); });
