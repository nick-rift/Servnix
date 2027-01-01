'use strict';

/**
 * Schutzmodus: Standard recommend (keine Automatik), Auto-Modi nur per ausdruecklichem
 * Opt-in, manuelle Sperren und freigegebene Entscheidungen in jedem Modus.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');
const pm = require('../server/lib/protectionMode');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-pmode-'));
after(() => fs.rmSync(TMP, { recursive: true, force: true }));

test('Standard ist recommend – auch bei fehlendem oder ungueltigem Wert; nie ein Auto-Modus', () => {
  assert.strictEqual(pm.DEFAULT_MODE, 'recommend');
  assert.strictEqual(pm.current({}), 'recommend');
  for (const v of ['', 'quatsch', 'auto', 'safe-auto', 'true']) assert.strictEqual(pm.current({ PROTECTION_MODE: v }), 'recommend', v);
  assert.strictEqual(pm.current({ PROTECTION_MODE: ' Safe_Auto ' }), 'safe_auto');
  assert.strictEqual(pm.isAuto(pm.current({})), false);
});

test('Alle Modi: was automatisch laufen darf', () => {
  const want = {
    monitor: [false, false], recommend: [false, false], safe_auto: [true, false], full_auto: [true, true], emergency: [true, true],
  };
  for (const [mode, [safe, intrusive]] of Object.entries(want)) {
    assert.strictEqual(pm.shouldAutoApply('safe', mode), safe, `${mode} safe`);
    assert.strictEqual(pm.shouldAutoApply('intrusive', mode), intrusive, `${mode} intrusive`);
    assert.strictEqual(pm.isAuto(mode), safe, `${mode} isAuto`);
    assert.deepStrictEqual([pm.CAPABILITIES[mode].autoSafe, pm.CAPABILITIES[mode].autoIntrusive, pm.CAPABILITIES[mode].manual], [safe, intrusive, true], mode);
  }
  assert.strictEqual(pm.shouldAutoApply('safe', 'unbekannt'), false);
  assert.deepStrictEqual(Object.keys(pm.CAPABILITIES).sort(), [...pm.MODES].sort());
});

// Echter Sperrpfad in eigenem Prozess (eigener Datenordner). Laeuft NIE als root: als root
// wuerde blocklist.blockIp nftables des Testrechners anfassen – dann als Benutzer nobody.
const AS_ROOT = process.getuid && process.getuid() === 0;
const NOBODY = 65534;
if (AS_ROOT) fs.chmodSync(TMP, 0o711);
function blockRun(mode, source) {
  const data = fs.mkdtempSync(path.join(TMP, 'd-'));
  if (AS_ROOT) fs.chownSync(data, NOBODY, NOBODY);
  const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(PROTECTION_MODE|GUARD_|SERVNIX_)/.test(k))),
    SERVNIX_DATA_DIR: data, SERVNIX_ENV_FILES: path.join(TMP, 'none.env') };
  if (mode) env.PROTECTION_MODE = mode;
  const code = `require(${JSON.stringify(path.join(ROOT, 'server/lib/blocklist.js'))}).blockIp('198.51.100.77', 'Test', ${JSON.stringify(source)}).then((r) => {
    const bl = require(${JSON.stringify(path.join(ROOT, 'server/lib/blocklist.js'))}).listBlocked();
    process.stdout.write(JSON.stringify({ ok: !!r.ok, suppressed: !!r.suppressed, mode: r.mode || null, listed: Object.keys(bl).includes('198.51.100.77') }));
  });`;
  const opts = { env: { ...env, HOME: data }, cwd: ROOT, encoding: 'utf8', timeout: 30000, ...(AS_ROOT ? { uid: NOBODY, gid: NOBODY } : {}) };
  return JSON.parse(execFileSync(process.execPath, ['--no-warnings', '-e', code], opts));
}

test('Standardmodus: automatische Quellen (Guard, Rate-Limiter, Honeypot, Dashboard-Bruteforce) sperren NICHT', () => {
  for (const source of ['guard-ssh', 'rate-limiter', 'honeypot', 'dashboard-auth', 'engine']) {
    const r = blockRun(null, source);
    assert.deepStrictEqual([r.ok, r.suppressed, r.mode, r.listed], [false, true, 'recommend', false], source);
  }
  const m = blockRun('monitor', 'guard-ssh');
  assert.deepStrictEqual([m.suppressed, m.listed], [true, false], 'monitor');
});

test('Auto-Modus nur per Opt-in: safe_auto sperrt automatisch', () => {
  const r = blockRun('safe_auto', 'guard-ssh');
  assert.deepStrictEqual([r.suppressed, r.listed], [false, true]);
});

test('Manuelle Sperren und freigegebene Entscheidungen (source dashboard) funktionieren auch im Standardmodus', () => {
  for (const source of ['manual', 'dashboard', 'api']) {
    const r = blockRun(null, source);
    assert.deepStrictEqual([r.suppressed, r.listed], [false, true], source);
  }
  const dec = fs.readFileSync(path.join(ROOT, 'server/lib/decisions.js'), 'utf8');
  assert.match(dec, /source: 'dashboard' \}, \{\s*manual: true/, 'Freigaben laufen als manuelle Aktion');
});

test('Keine Vorlage und kein Installationsschritt setzt einen Auto-Modus', () => {
  const ex = fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8');
  assert.ok(!/^PROTECTION_MODE=(safe_auto|full_auto|emergency)/m.test(ex));
  for (const f of ['scripts/install.sh', 'scripts/servnix-services.sh', 'scripts/update.sh']) {
    assert.ok(!/PROTECTION_MODE=(safe_auto|full_auto|emergency)/.test(fs.readFileSync(path.join(ROOT, f), 'utf8')), f);
  }
  const app = fs.readFileSync(path.join(ROOT, 'public/app.js'), 'utf8');
  for (const k of ['modeWarn_safe_auto', 'modeWarn_full_auto', 'modeWarn_emergency']) assert.strictEqual((app.match(new RegExp(`${k}:`, 'g')) || []).length, 2, `${k} DE/EN`);
  assert.match(fs.readFileSync(path.join(ROOT, 'public/index.html'), 'utf8'), /id="shModeWarn" role="alert"/);
});
