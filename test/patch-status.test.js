'use strict';

/**
 * Etappe 11 (Patch-Stand): nur beobachten – installiert nichts, startet nichts neu.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');
const patch = require('../server/lib/patchStatus');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-patch-'));
const procs = [];
after(() => { for (const p of procs) { try { p.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(TMP, { recursive: true, force: true }); });

// Mini-Dateisystem fuer /proc und /etc/nginx
function fakeFs(files) {
  return {
    readFileSync: (f) => { if (f in files) return files[f]; const e = new Error('ENOENT'); e.code = 'ENOENT'; throw e; },
    readdirSync: (d, o) => {
      const names = [...new Set(Object.keys(files).filter((f) => f.startsWith(d + '/')).map((f) => f.slice(d.length + 1).split('/')[0]))];
      if (!o) return names;
      return names.map((n) => ({ name: n, isDirectory: () => Object.keys(files).some((f) => f.startsWith(`${d}/${n}/`)), isFile: () => `${d}/${n}` in files }));
    },
    existsSync: (f) => f in files,
    statSync: () => ({ mtimeMs: Date.now() }),
  };
}
test('Patch-Stand: Sicherheitsupdates, Kernel/Neustart, Pakete, npm, fehlende Werkzeuge ehrlich', async () => {
  const sim = [
    'Inst openssh-server [1:9.6p1-3ubuntu13.5] (1:9.6p1-3ubuntu13.8 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])',
    'Inst libc6 [2.39-0ubuntu8.3] (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates [amd64])',
    'Inst linux-image-generic [6.8.0.40.40] (6.8.0.45.45 Ubuntu:24.04/noble-security [amd64])',
  ].join('\n');
  const calls = [];
  const run = async (cmd, args) => {
    calls.push([cmd, ...args].join(' '));
    if (cmd === 'apt-get') return { ok: true, available: true, stdout: sim };
    if (cmd === 'dpkg-query') return { ok: true, available: true, stdout: 'openssh-server 1:9.6p1-3ubuntu13.5 installed\nnginx 1.24.0-2ubuntu7 installed\n' };
    if (cmd === 'npm') return { ok: false, available: true, stdout: JSON.stringify({ metadata: { vulnerabilities: { critical: 0, high: 1, moderate: 2, low: 0 } } }) };
    if (cmd === 'systemctl') return { ok: true, available: true, stdout: 'nginx.service loaded failed failed A\n' };
    return { ok: false, available: false, stdout: '' }; // trivy, needrestart, git nicht installiert
  };
  const files = { '/var/run/reboot-required': '', '/var/run/reboot-required.pkgs': 'linux-image-6.8.0-45-generic\n', '/boot/vmlinuz-6.8.0-40-generic': '', '/boot/vmlinuz-6.8.0-45-generic': '' };
  const r = await patch.collect({ run, fs: fakeFs(files), env: { LETSENCRYPT_LIVE_DIR: '/nope' }, kernelRelease: () => '6.8.0-40-generic' });
  const i = Object.fromEntries(r.items.map((x) => [x.id, x]));
  assert.strictEqual(i.apt.status, 'crit'); assert.deepStrictEqual([i.apt.data.total, i.apt.data.security], [3, 2]);
  assert.deepStrictEqual(i.apt.data.securityPackages, ['openssh-server', 'linux-image-generic']);
  assert.strictEqual(i.kernel.status, 'warn'); assert.strictEqual(i.kernel.data.rebootRequired, true); assert.strictEqual(i.kernel.data.newestInstalled, '6.8.0-45-generic');
  assert.match(i.kernel.detail, /rebootet nie selbst/);
  assert.strictEqual(i.openssh.status, 'crit'); assert.strictEqual(i.nginx.status, 'ok'); assert.strictEqual(i.docker.status, 'not_configured');
  assert.strictEqual(i.npm.status, 'warn'); assert.strictEqual(i.trivy.status, 'not_configured');
  assert.strictEqual(i.mailcow.status, 'not_configured'); assert.strictEqual(i.certificates.status, 'not_configured');
  assert.strictEqual(i.services.status, 'crit'); assert.match(i.services.detail, /needrestart nicht installiert/);
  assert.strictEqual(r.auto, false); assert.strictEqual(r.installs, false);
  // nur lesende/simulierende Befehle
  for (const c of calls) assert.match(c, /^(apt-get -s |dpkg-query -W |npm audit |trivy fs |needrestart -b -r l|systemctl list-units |git -C \S+ log )/, c);
});
test('Dienste: systemctl nicht lesbar = unbekannt, nicht "0 fehlgeschlagen"', async () => {
  const run = async () => ({ ok: false, available: false, stdout: '' });
  const r = await patch.collect({ run, fs: fakeFs({}), env: { LETSENCRYPT_LIVE_DIR: '/nope' }, kernelRelease: () => '6.8.0-40-generic' });
  const s = r.items.find((x) => x.id === 'services');
  assert.strictEqual(s.status, 'unavailable'); assert.strictEqual(s.data.failed, null); assert.match(s.detail, /nicht pruefbar/);
});

test('Zertifikatsablauf aus lokalen PEM-Dateien', { skip: !fs.existsSync('/usr/bin/openssl') && 'openssl fehlt' }, async () => {
  const dir = path.join(TMP, 'le', 'example.net'); fs.mkdirSync(dir, { recursive: true });
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '5', '-subj', '/CN=example.net', '-keyout', path.join(TMP, 'k.pem'), '-out', path.join(dir, 'cert.pem')], { stdio: 'ignore' });
  const run = async () => ({ ok: false, available: false, stdout: '' });
  const r = await patch.collect({ run, env: { LETSENCRYPT_LIVE_DIR: path.join(TMP, 'le') } });
  const c = r.items.find((x) => x.id === 'certificates');
  assert.strictEqual(c.status, 'crit'); assert.ok(c.data[0].days <= 5);
});

test('Patch-Modul installiert nichts: kein Paketinstall, kein Reboot', () => {
  const p = fs.readFileSync(path.join(ROOT, 'server/lib/patchStatus.js'), 'utf8');
  assert.ok(!/run\('apt-get', \[(?!'-s')/.test(p), 'apt-get nur mit -s (Simulation)');
  assert.ok(!/\b(apt-get install|apt install|unattended-upgrade |reboot|shutdown|systemctl (restart|start|stop))\b/.test(p.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '').replace(/'[^']*'/g, (m) => (/apt-get|needrestart|systemctl|dpkg|npm|trivy|git/.test(m) ? m : "''"))));
});

test('API: /api/v1/patches ehrlich vor der ersten Pruefung, danach aus der Datei des Agenten', async () => {
  const port = 32950 + (process.pid % 40); const base = `http://127.0.0.1:${port}`;
  const c = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: 'ignore',
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '', SERVNIX_DATA_DIR: path.join(TMP, 'api'), SERVNIX_ENV_FILES: path.join(TMP, 'none.env') } });
  procs.push(c);
  for (let i = 0; i < 150; i++) { try { await fetch(`${base}/api/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const p = await (await fetch(`${base}/api/v1/patches`)).json();
  assert.deepStrictEqual([p.available, p.reason, p.installs], [false, 'not-collected-yet', false]);
  // nach einer Pruefung des Agenten liest das Dashboard die Datei
  fs.writeFileSync(path.join(TMP, 'api', 'patch-status.json'), JSON.stringify({ at: new Date().toISOString(), items: [{ id: 'apt', status: 'ok', detail: 'x', data: { total: 0, security: 0 } }], auto: false, installs: false }));
  const p2 = await (await fetch(`${base}/api/v1/patches`)).json();
  assert.strictEqual(p2.available, true); assert.strictEqual(p2.items[0].id, 'apt');
});
