'use strict';

/**
 * Installations-Skripte und doctor. Die vollstaendige frische Installation (neuer Benutzer,
 * Backup/Restore, Update, Proxy, LAN) laeuft als eigener Testlauf in einer Wegwerf-Umgebung
 * (siehe docs/INSTALLATION.md, Abschnitt Test); hier die Teile, die ueberall laufen.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-inst-'));
after(() => fs.rmSync(TMP, { recursive: true, force: true }));
const SCRIPTS = ['install.sh', 'update.sh', 'uninstall.sh', 'backup.sh', 'restore.sh', 'doctor.sh', 'servnix-services.sh', 'install-dependencies.sh', 'validate-system.sh'];

test('Skripte: vorhanden, ausfuehrbar, Bash-Syntax gueltig, strikter Modus', () => {
  for (const s of SCRIPTS) {
    const f = path.join(ROOT, 'scripts', s);
    assert.ok(fs.existsSync(f), s);
    assert.ok(fs.statSync(f).mode & 0o100, `${s} nicht ausfuehrbar`);
    const r = spawnSync('bash', ['-n', f]); assert.strictEqual(r.status, 0, `${s}: ${r.stderr}`);
    if (!/install-dependencies|validate-system/.test(s)) assert.match(fs.readFileSync(f, 'utf8'), /set -euo pipefail/, `${s} ohne strikten Modus`);
  }
});

test('install.sh/update.sh: brechen ohne sudo aus normalem Konto ab, aendern nichts', () => {
  for (const s of ['install.sh', 'update.sh']) {
    const env = { ...process.env }; delete env.SUDO_USER;
    const r = spawnSync('bash', [path.join(ROOT, 'scripts', s)], { env, encoding: 'utf8', input: '' });
    assert.notStrictEqual(r.status, 0, `${s} muss abbrechen`);
    assert.match(r.stderr, /sudo/, `${s}: ${r.stderr}`);
  }
});

test('install-dependencies.sh: funktioniert als root (ohne sudo) und leitet nichts direkt in die Shell', () => {
  const s = fs.readFileSync(path.join(ROOT, 'scripts', 'install-dependencies.sh'), 'utf8').split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
  assert.ok(!/\$SUDO -E bash -/.test(s), 'leeres $SUDO als root ergab den Befehl "-E"');
  assert.ok(!/curl[^\n|]*\|\s*(\$SUDO\s+)?(-E\s+)?bash/.test(s), 'kein curl | bash');
  assert.match(s, /if \[ -n "\$SUDO" \]; then \$SUDO -E bash "\$NS_SETUP"; else bash "\$NS_SETUP"; fi/);
});

test('install.sh --help und unbekannte Optionen', () => {
  const h = spawnSync('bash', [path.join(ROOT, 'scripts', 'install.sh'), '--help'], { encoding: 'utf8' });
  assert.strictEqual(h.status, 0); assert.match(h.stdout, /--with-deps/); assert.match(h.stdout, /--no-services/);
  const u = spawnSync('bash', [path.join(ROOT, 'scripts', 'install.sh'), '--gibts-nicht'], { encoding: 'utf8' });
  assert.strictEqual(u.status, 2);
});

test('servnix-services: prepare darf den Root-eigenen KI-Uebergabeordner nicht rekursiv umhaengen', () => {
  const src = fs.readFileSync(path.join(ROOT, 'scripts', 'servnix-services.sh'), 'utf8');
  assert.doesNotMatch(src, /chown -R [^\n]*\$\{DATA_DIR\}/, 'kein rekursives chown auf dem gesamten Datenordner');
  assert.match(src, /! -name ai-handoff/, 'ai-handoff bleibt vom Dashboard-chown ausgenommen');
});

function doctor(envFile, data, extra = {}) {
  const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(AUTH_MODE|SESSION_SECRET|DASHBOARD_|SERVNIX_|AI_)/.test(k))),
    SERVNIX_DOCTOR_ENV_FILE: envFile, SERVNIX_DATA_DIR: data, SERVNIX_AGENT_SECRETS_DIR: path.join(TMP, 'no-secrets'), DASHBOARD_PORT: '1', ...extra };
  const r = spawnSync(process.execPath, ['--no-warnings', path.join(ROOT, 'server', 'cli-doctor.js'), '--json'], { env, encoding: 'utf8' });
  return { status: r.status, out: JSON.parse(r.stdout), by: (id) => JSON.parse(r.stdout).results.find((x) => x.id === id) };
}

test('doctor: saubere Installation ohne Fehler, gibt keine Secret-Werte aus', () => {
  const data = path.join(TMP, 'good'); fs.mkdirSync(data, { mode: 0o2775 }); fs.chmodSync(data, 0o2775);
  fs.writeFileSync(path.join(data, 'identity.json'), JSON.stringify({ admin: { username: 'admin', role: 'admin', mfaEnabled: true } }), { mode: 0o600 });
  const envFile = path.join(TMP, 'good.env');
  const secret = 'a'.repeat(16) + 'GEHEIM-NIE-AUSGEBEN' + 'b'.repeat(16);
  fs.writeFileSync(envFile, `AUTH_MODE=session\nSESSION_SECRET=${secret}\n`, { mode: 0o600 });
  const d = doctor(envFile, data);
  assert.strictEqual(d.status, 0, JSON.stringify(d.out.results.filter((x) => x.status === 'fail')));
  assert.strictEqual(d.by('env-permissions').status, 'ok');
  assert.strictEqual(d.by('session-secret').status, 'ok');
  assert.strictEqual(d.by('admin-user').status, 'ok');
  assert.strictEqual(d.by('ai-default').status, 'ok');
  assert.ok(!JSON.stringify(d.out).includes('GEHEIM-NIE-AUSGEBEN'));
});

test('doctor: zu offene Rechte sind Fehler, Platzhalter-Secret und oeffentliche Bindung Warnungen', () => {
  const data = path.join(TMP, 'bad'); fs.mkdirSync(data); fs.chmodSync(data, 0o777);
  fs.writeFileSync(path.join(data, 'identity.json'), '{}'); fs.chmodSync(path.join(data, 'identity.json'), 0o644);
  fs.writeFileSync(path.join(data, 'servnix.db'), ''); fs.chmodSync(path.join(data, 'servnix.db'), 0o644);
  const envFile = path.join(TMP, 'bad.env');
  fs.writeFileSync(envFile, 'AUTH_MODE=session\nSESSION_SECRET=change-me-to-a-long-random-string\nDASHBOARD_BIND_ADDRESS=0.0.0.0\n'); fs.chmodSync(envFile, 0o644);
  const d = doctor(envFile, data);
  assert.strictEqual(d.status, 1);
  assert.strictEqual(d.by('data-dir').status, 'fail', 'weltbeschreibbarer Datenordner');
  assert.strictEqual(d.by('perm-identity.json').status, 'fail');
  assert.strictEqual(d.by('perm-servnix.db').status, 'fail');
  assert.strictEqual(d.by('env-permissions').status, 'fail', '.env weltlesbar');
  assert.strictEqual(d.by('session-secret').status, 'warn');
  assert.strictEqual(d.by('dashboard-access').status, 'warn');
  assert.match(d.by('dashboard-access').detail, /Listening on all interfaces/);
  assert.strictEqual(d.by('admin-user').status, 'warn');
});

test('doctor: ungueltige Dashboard-Konfiguration ist ein Fehler', () => {
  const data = path.join(TMP, 'cfg'); fs.mkdirSync(data);
  const envFile = path.join(TMP, 'cfg.env'); fs.writeFileSync(envFile, 'DASHBOARD_BIND_ADDRESS=kein-ip\n', { mode: 0o600 });
  const d = doctor(envFile, data, { DASHBOARD_PORT: '3000' });
  assert.strictEqual(d.by('dashboard-access').status, 'fail');
});
