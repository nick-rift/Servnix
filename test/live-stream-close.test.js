'use strict';

/**
 * /api/live: Schliesst der Browser die Verbindung, bevor der erste Durchlauf
 * fertig ist, darf das Dashboard weder abstuerzen noch ein Intervall
 * zuruecklassen (vorher: ReferenceError "Cannot access 'timer' before
 * initialization" -> Prozess beendet).
 */

const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const { spawn } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-live-'));
const PORT = 49500 + (process.pid % 400);
let child; let out = '';
after(() => { try { child.kill('SIGTERM'); } catch { /* egal */ } fs.rmSync(DATA, { recursive: true, force: true }); });

test('Sofort geschlossene /api/live-Verbindungen bringen das Dashboard nicht zum Absturz', async () => {
  child = spawn(process.execPath, ['--no-warnings', 'server/index.js'], {
    cwd: ROOT, env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', SERVNIX_DATA_DIR: DATA, AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '', RATE_LIMIT_MAX_REQUESTS: '100000' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (d) => { out += d; }); child.stderr.on('data', (d) => { out += d; });
  let exited = null; child.on('exit', (c) => { exited = c; });
  for (let i = 0; i < 100; i++) { try { await fetch(`http://127.0.0.1:${PORT}/api/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  for (let i = 0; i < 20; i++) {
    await new Promise((resolve) => {
      const s = net.connect(PORT, '127.0.0.1', () => { s.write(`GET /api/live HTTP/1.1\r\nHost: 127.0.0.1:${PORT}\r\n\r\n`); setTimeout(() => { s.destroy(); resolve(); }, i % 2 ? 1 : 30); });
      s.on('error', resolve);
    });
  }
  await new Promise((r) => setTimeout(r, 1500));
  assert.strictEqual(exited, null, `Dashboard abgestuerzt:\n${out.slice(-1500)}`);
  assert.ok(!/ReferenceError/.test(out), out.slice(-1500));
  const h = await fetch(`http://127.0.0.1:${PORT}/api/health`);
  assert.strictEqual(h.status, 200);
});
