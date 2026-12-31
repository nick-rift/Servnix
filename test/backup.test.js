'use strict';

/**
 * Etappe 9 – Backup/Restore (server/cli-backup.js) und Dienst-Skript
 * (print-units, uninstall-Schutz). Laeuft in temporaeren Ordnern, beruehrt
 * weder systemd noch die echte Installation.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-backup-test-'));
const DATA = path.join(TMP, 'data'); const OUT = path.join(TMP, 'backups'); const SECRETS = path.join(TMP, 'secrets');
after(() => fs.rmSync(TMP, { recursive: true, force: true }));

function node(code, extraEnv = {}) {
  return execFileSync(process.execPath, ['--no-warnings', '-e', code], { cwd: ROOT, encoding: 'utf8',
    env: { ...process.env, SERVNIX_DATA_DIR: DATA, SERVNIX_ENV_FILES: path.join(TMP, 'none.env'), SERVNIX_AGENT_SECRETS_DIR: SECRETS, DOTENV_CONFIG_PATH: path.join(TMP, 'none.env'), ...extraEnv } });
}
const cli = (...a) => spawnSync(process.execPath, ['--no-warnings', 'server/cli-backup.js', ...a], { cwd: ROOT, encoding: 'utf8',
  env: { ...process.env, SERVNIX_DATA_DIR: DATA, SERVNIX_AGENT_SECRETS_DIR: SECRETS } });

test('Backup: konsistente DB-Kopie, Manifest mit Pruefsummen, 0600, ohne KI-Keys per Standard', () => {
  fs.mkdirSync(SECRETS, { recursive: true }); fs.writeFileSync(path.join(SECRETS, 'openai.key'), ['sk-proj', 'BACKUPTESTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-'));
  node(`const db=require('./server/lib/db').get(); db.insertEvent({eventId:'bk-1',timestamp:new Date().toISOString(),serverId:'t',source:'test',type:'vorher',severity:'low',confidence:1,evidence:'[]',recommendedActions:'[]',prevHash:null,hash:'h'});
    require('./server/lib/blocklist').logEvent({type:'backup-test'});`);
  const r = cli('create', '--out', OUT);
  assert.strictEqual(r.status, 0, r.stderr);
  const file = /Backup: (\S+)/.exec(r.stdout)[1];
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
  const list = execFileSync('tar', ['-tzf', file], { encoding: 'utf8' });
  assert.match(list, /servnix-backup\/data\/servnix\.db/); assert.match(list, /servnix-backup\/manifest\.json/);
  assert.ok(!/secrets\//.test(list), 'KI-Keys nur mit --with-secrets');
  assert.ok(!/servnix\.db-wal|\.lock/.test(list));
  const v = cli('verify', file); assert.strictEqual(v.status, 0, v.stdout); assert.match(v.stdout, /intakt/);
  fs.writeFileSync(path.join(TMP, 'last'), file);
});

test('Restore: stellt den Stand wieder her und sichert vorher den aktuellen Stand', () => {
  const file = fs.readFileSync(path.join(TMP, 'last'), 'utf8');
  node(`const db=require('./server/lib/db').get(); db._raw.prepare("DELETE FROM events WHERE eventId='bk-1'").run();`);
  assert.strictEqual(node(`process.stdout.write(String(require('./server/lib/db').get()._raw.prepare("SELECT COUNT(*) n FROM events WHERE eventId='bk-1'").get().n))`), '0');
  const r = cli('restore', file, '--force');
  assert.strictEqual(r.status, 0, r.stderr);
  assert.match(r.stdout, /Vorheriger Stand gesichert/);
  assert.strictEqual(node(`process.stdout.write(String(require('./server/lib/db').get()._raw.prepare("SELECT COUNT(*) n FROM events WHERE eventId='bk-1'").get().n))`), '1');
  assert.ok(fs.readdirSync(path.join(OUT, 'before-restore')).length >= 1);
});

test('Restore: Konten/Sitzungen 0600, Datenbank wie db.js, keine weltlesbaren Dateien', () => {
  fs.writeFileSync(path.join(DATA, 'identity.json'), '{}', { mode: 0o600 });
  fs.writeFileSync(path.join(DATA, 'sessions.json'), '{}', { mode: 0o600 });
  const r = cli('create', '--out', OUT); assert.strictEqual(r.status, 0, r.stderr);
  const file = /Backup: (\S+)/.exec(r.stdout)[1];
  fs.chmodSync(path.join(DATA, 'identity.json'), 0o644); // absichtlich falsch, Restore muss korrigieren
  const rr = cli('restore', file, '--force'); assert.strictEqual(rr.status, 0, rr.stderr);
  for (const f of ['identity.json', 'sessions.json']) assert.strictEqual(fs.statSync(path.join(DATA, f)).mode & 0o777, 0o600, f);
  const dbMode = fs.statSync(path.join(DATA, 'servnix.db')).mode & 0o777;
  assert.strictEqual(dbMode & 0o007, 0, `servnix.db weltlesbar (${dbMode.toString(8)})`);
  const { dataMode } = require('../server/cli-backup');
  assert.strictEqual(dataMode('servnix.db', 0o42775), 0o660, 'gemeinsamer setgid-Ordner');
  assert.strictEqual(dataMode('servnix.db', 0o40700), 0o600);
  assert.strictEqual(dataMode('identity.json', 0o42775), 0o600);
  assert.strictEqual(dataMode('settings.json', 0o42775), 0o640);
});

test('Zwei Backups in derselben Sekunde ueberschreiben sich nicht', () => {
  const a = cli('create', '--out', path.join(OUT, 'same')); const b = cli('create', '--out', path.join(OUT, 'same'));
  assert.strictEqual(a.status, 0, a.stderr); assert.strictEqual(b.status, 0, b.stderr);
  const fa = /Backup: (\S+)/.exec(a.stdout)[1]; const fb = /Backup: (\S+)/.exec(b.stdout)[1];
  assert.notStrictEqual(fa, fb); assert.ok(fs.existsSync(fa) && fs.existsSync(fb));
});

test('Restore verweigert manipulierte Archive und fremde Pfade', () => {
  const file = fs.readFileSync(path.join(TMP, 'last'), 'utf8');
  const work = path.join(TMP, 'tamper'); fs.mkdirSync(work);
  execFileSync('tar', ['-xzf', file, '-C', work]);
  fs.appendFileSync(path.join(work, 'servnix-backup', 'data', 'security-events.log'), 'manipuliert\n');
  const bad = path.join(TMP, 'bad.tar.gz'); execFileSync('tar', ['-czf', bad, '-C', work, 'servnix-backup']);
  const r = cli('restore', bad, '--force');
  assert.strictEqual(r.status, 1); assert.match(r.stderr, /Pruefsumme falsch/);
  const evil = path.join(TMP, 'evil'); fs.mkdirSync(path.join(evil, 'x'), { recursive: true }); fs.writeFileSync(path.join(evil, 'x', 'a'), 'a');
  const evilTar = path.join(TMP, 'evil.tar.gz'); execFileSync('tar', ['-czf', evilTar, '-C', evil, 'x']);
  const r2 = cli('verify', evilTar);
  assert.strictEqual(r2.status, 1); assert.match(r2.stderr, /Unerwarteter Pfad/);
});

test('Backup mit --with-secrets enthaelt die KI-Keys (0600) und ist gekennzeichnet', () => {
  const r = cli('create', '--out', OUT, '--with-secrets');
  assert.strictEqual(r.status, 0, r.stderr);
  assert.match(r.stdout, /ENTHAELT KI-KEYS/);
  const file = /Backup: (\S+)/.exec(r.stdout)[1];
  assert.match(file, /-with-secrets\.tar\.gz$/);
  assert.match(execFileSync('tar', ['-tzf', file], { encoding: 'utf8' }), /secrets\/openai\.key/);
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
});

test('Dienst-Skript: print-units aendert nichts, Units sind gueltig aufgebaut; uninstall braucht root', () => {
  const r = spawnSync('bash', [path.join(ROOT, 'scripts', 'servnix-services.sh'), 'print-units'], { encoding: 'utf8', env: { ...process.env, SUDO_USER: 'servnix', SERVNIX_DATA_DIR: DATA } });
  assert.strictEqual(r.status, 0, r.stderr);
  const agent = r.stdout.split('# /etc/systemd/system/servnix-dashboard.service')[0];
  const dash = r.stdout.split('# /etc/systemd/system/servnix-dashboard.service')[1];
  for (const u of [agent, dash]) for (const k of ['[Unit]', '[Service]', '[Install]', 'ExecStart=', 'Restart=always', 'WorkingDirectory=']) assert.ok(u.includes(k), k);
  assert.match(agent, /User=root/); assert.match(agent, new RegExp(`ReadWritePaths=${DATA.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  assert.match(dash, /User=servnix/); assert.match(dash, /NoNewPrivileges=true/);
  if (process.getuid() !== 0) {
    const u = spawnSync('bash', [path.join(ROOT, 'scripts', 'servnix-services.sh'), 'uninstall'], { encoding: 'utf8' });
    assert.notStrictEqual(u.status, 0);
  }
  const src = fs.readFileSync(path.join(ROOT, 'scripts', 'servnix-services.sh'), 'utf8');
  assert.match(src, /case "\$\{DATA_DIR\}" in \/\|\/etc\|\/usr\|\/var\|\/home\|\/root\|""\)/, '--purge schuetzt Systemordner');
});

test('Installationsvoraussetzung: Node.js >= 22.5 ueberall gleich', () => {
  assert.strictEqual(require('../package.json').engines.node, '>=22.5');
  assert.match(fs.readFileSync(path.join(ROOT, 'scripts', 'install-dependencies.sh'), 'utf8'), /setup_22\.x/);
  assert.ok(!/setup_18\.x|npm install -g|pip3 install/.test(fs.readFileSync(path.join(ROOT, 'scripts', 'install-dependencies.sh'), 'utf8')));
  assert.match(fs.readFileSync(path.join(ROOT, 'scripts', 'validate-system.sh'), 'utf8'), /v22\.5\+/);
});
