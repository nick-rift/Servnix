'use strict';

/** Backups (nur Metadaten) und die erweiterten Uebersichts-Kennzahlen. */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-bk-'));
const procs = [];
after(() => { for (const p of procs) { try { p.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(TMP, { recursive: true, force: true }); });

async function start(extra) {
  const port = 33200 + Math.floor(Math.random() * 400);
  const env = { ...process.env, PORT: String(port), HOST: '127.0.0.1', AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '', SERVNIX_DATA_DIR: path.join(TMP, `data-${port}`), SERVNIX_ENV_FILES: path.join(TMP, 'none.env'), ...extra };
  const c = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: 'ignore', env });
  procs.push(c);
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 150; i++) { try { await fetch(`${base}/api/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  return base;
}

test('GET /api/v1/backups: nur passende Archive, nur Metadaten, ohne Inhalt', async () => {
  const dir = path.join(TMP, 'backups'); fs.mkdirSync(path.join(dir, 'before-restore'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'servnix-backup-2026-12-30_10-00-00.tar.gz'), 'A'.repeat(2048));
  fs.writeFileSync(path.join(dir, 'servnix-backup-2026-12-31_10-00-00.tar.gz'), 'GEHEIMER-INHALT');
  fs.writeFileSync(path.join(dir, 'notizen.txt'), 'nicht listen');
  fs.writeFileSync(path.join(dir, 'before-restore', 'servnix-backup-2026-12-29_09-00-00.tar.gz'), 'x');
  const old = new Date('2026-12-30T10:00:00Z'); fs.utimesSync(path.join(dir, 'servnix-backup-2026-12-30_10-00-00.tar.gz'), old, old);
  const base = await start({ SERVNIX_BACKUP_DIR: dir });
  const r = await (await fetch(`${base}/api/v1/backups`)).json();
  assert.strictEqual(r.available, true); assert.strictEqual(r.auto, false);
  assert.deepStrictEqual(r.items.map((i) => i.name), ['servnix-backup-2026-12-31_10-00-00.tar.gz', 'servnix-backup-2026-12-30_10-00-00.tar.gz']);
  assert.strictEqual(r.items[1].size, 2048);
  assert.strictEqual(r.beforeRestore, 1);
  assert.ok(!JSON.stringify(r).includes('GEHEIMER-INHALT'), 'Archivinhalte werden nie gelesen');
  for (const m of ['POST', 'PUT', 'DELETE']) assert.notStrictEqual((await fetch(`${base}/api/v1/backups`, { method: m })).status, 200, `${m} erstellt/aendert nichts`);
});

test('GET /api/v1/backups ohne Ordner: ehrlich leer mit Hinweis auf die CLI', async () => {
  const base = await start({ SERVNIX_BACKUP_DIR: path.join(TMP, 'gibt-es-nicht') });
  const r = await (await fetch(`${base}/api/v1/backups`)).json();
  assert.deepStrictEqual([r.available, r.items.length, r.reason], [true, 0, 'no-backup-dir']);
  assert.match(r.create, /cli-backup\.js create/);
});

test('Uebersicht: alle geforderten Kennzahlen vorhanden, Leerzustandstext DE/EN', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  for (const id of ['shAgent', 'shHeartbeat', 'shIncidents', 'shBlocked', 'shLastAction', 'ofCritical', 'ofCoverage', 'ofPorts', 'ofUnexpected', 'ofFirewall', 'ofTls', 'ofLoad', 'ofDisk', 'ofNet', 'ofAi', 'ofNext', 'scoreSummary', 'backupPanel', 'docsPanel']) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
  const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  assert.ok(js.includes('Noch keine Daten vorhanden. Starte einen Scan, um den Sicherheitsstatus zu ermitteln.'));
  assert.ok(js.includes('No data yet. Run a scan to determine the security status.'));
});
