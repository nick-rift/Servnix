'use strict';

/**
 * SQLite-Dateirechte: SQLite legt Dateien mit 0644 an. Im gemeinsamen Datenordner
 * (setgid, Agent root + Dashboard-Benutzer) muss der jeweils andere Prozess
 * schreiben koennen (0660), sonst 0600 – nie weltlesbar.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-dbperm-'));
fs.chmodSync(TMP, 0o755); // UID 4242 muss den Ordner betreten koennen
after(() => fs.rmSync(TMP, { recursive: true, force: true }));
const open = (dir, opts = {}) => execFileSync(process.execPath, ['--no-warnings', '-e',
  `const db=require(${JSON.stringify(path.join(ROOT, 'server/lib/db'))}).get();db.insertEvent({eventId:'p-'+process.pid+'-'+Date.now(),timestamp:new Date().toISOString(),serverId:'t',source:'test',type:'perm',severity:'low',confidence:1,evidence:'[]',recommendedActions:'[]',prevHash:null,hash:'h'});process.stdout.write('ok')`],
{ env: { ...process.env, SERVNIX_DATA_DIR: dir }, encoding: 'utf8', ...opts });
const modes = (dir) => ['servnix.db', 'servnix.db-wal', 'servnix.db-shm'].filter((f) => fs.existsSync(path.join(dir, f))).map((f) => (fs.statSync(path.join(dir, f)).mode & 0o777).toString(8));

test('privater Datenordner: DB-Dateien 0600', () => {
  const d = path.join(TMP, 'privat'); fs.mkdirSync(d, { mode: 0o700 });
  assert.strictEqual(open(d), 'ok');
  assert.deepStrictEqual([...new Set(modes(d))], ['600']);
});

test('gemeinsamer Datenordner (setgid): DB von root angelegt, Dashboard-Benutzer kann schreiben', { skip: process.getuid() !== 0 && 'braucht root (Agent-Szenario)' }, () => {
  const d = path.join(TMP, 'shared'); fs.mkdirSync(d); fs.chownSync(d, 4242, 4242); fs.chmodSync(d, 0o2775);
  assert.strictEqual(open(d), 'ok'); // wie der Agent: root legt die DB an
  assert.deepStrictEqual([...new Set(modes(d))], ['660']);
  assert.strictEqual(fs.statSync(path.join(d, 'servnix.db')).gid, 4242, 'Gruppe aus setgid-Ordner');
  assert.strictEqual(open(d, { uid: 4242, gid: 4242 }), 'ok', 'Dashboard-Benutzer schreibt in die vom Agenten angelegte DB');
  assert.strictEqual(open(d), 'ok', 'und der Agent danach weiter');
});
