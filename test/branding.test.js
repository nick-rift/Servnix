'use strict';

/**
 * Etappe 6 – Branding: Markendateien vorhanden und sauber (keine Skripte, keine
 * externen Verweise), Logo/Favicon in Dashboard, Login und Fehlerseiten,
 * Markendateien ohne Anmeldung abrufbar (nur /brand/<name>.svg|png),
 * eigene 404-/500-Behandlung (API -> JSON, Seiten -> Fehlerseite).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { test, before, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const BRAND = path.join(ROOT, 'public', 'brand');
const FILES = ['servnix-logo.svg', 'servnix-logo-light.svg', 'servnix-logo-mono.svg', 'servnix-logo-mono-white.svg',
  'servnix-mark.svg', 'servnix-mark-light.svg', 'servnix-mark-mono.svg', 'servnix-mark-mono-white.svg',
  'servnix-wordmark.svg', 'servnix-wordmark-light.svg', 'servnix-wordmark-mono.svg',
  'favicon.svg', 'favicon-32.png', 'servnix-app-icon.svg', 'servnix-app-icon-512.png', 'servnix-app-icon-192.png',
  'apple-touch-icon.png', 'og-image.svg', 'og-image.png'];

const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-brand-'));
const PORT = 31900 + (process.pid % 40) * 2;
const procs = [];
function start(port, env) {
  const c = spawn(process.execPath, ['--no-warnings', 'server/index.js'], { cwd: ROOT, stdio: 'ignore',
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', SERVNIX_DATA_DIR: path.join(DATA, String(port)), SERVNIX_ENV_FILES: path.join(DATA, 'none.env'), RATE_LIMIT_MAX_REQUESTS: '100000', ...env } });
  procs.push(c);
}
async function up(base) { for (let i = 0; i < 150; i++) { try { await fetch(base + '/api/health'); return; } catch { await new Promise((r) => setTimeout(r, 100)); } } throw new Error('Server nicht erreichbar'); }

before(async () => {
  fs.mkdirSync(path.join(DATA, String(PORT)), { recursive: true }); fs.mkdirSync(path.join(DATA, String(PORT + 1)), { recursive: true });
  start(PORT, { AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: '' });
  start(PORT + 1, { AUTH_MODE: 'session' });
  await Promise.all([up(`http://127.0.0.1:${PORT}`), up(`http://127.0.0.1:${PORT + 1}`)]);
});
after(() => { for (const p of procs) { try { p.kill('SIGTERM'); } catch { /* egal */ } } fs.rmSync(DATA, { recursive: true, force: true }); });

test('Markendateien vollstaendig; SVGs ohne Skripte, Event-Handler oder externe Verweise', () => {
  for (const f of FILES) assert.ok(fs.existsSync(path.join(BRAND, f)), `${f} fehlt`);
  for (const f of FILES.filter((x) => x.endsWith('.svg'))) {
    const s = fs.readFileSync(path.join(BRAND, f), 'utf8');
    assert.match(s, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="[\d. ]+"/, f);
    assert.match(s, /<title>[^<]+<\/title>/, `${f}: Titel fuer Screenreader`);
    assert.ok(!/<script|on[a-z]+=|href=|<image|<foreignObject/i.test(s), `${f}: unerlaubter Inhalt`);
    assert.ok(!/https?:\/\/(?!www\.w3\.org\/2000\/svg)/.test(s), `${f}: externer Verweis`);
  }
  for (const f of FILES.filter((x) => x.endsWith('.png'))) assert.deepStrictEqual([...fs.readFileSync(path.join(BRAND, f)).subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47], f);
});

test('Logo und Favicon in Dashboard, Login und Fehlerseiten; README nutzt das neue Logo', () => {
  for (const f of ['index.html', 'login.html', '404.html', '500.html']) {
    const s = fs.readFileSync(path.join(ROOT, 'public', f), 'utf8');
    assert.ok(s.includes('/brand/servnix-logo.svg'), `${f}: Logo`);
    assert.ok(s.includes('/brand/favicon.svg'), `${f}: Favicon`);
    assert.ok(!/data:image\/svg\+xml/.test(s), `${f}: altes Inline-Icon`);
  }
  for (const f of ['README.md', 'README.en.md']) {
    const s = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.ok(s.includes('public/brand/servnix-logo.svg') && s.includes('public/brand/servnix-logo-light.svg'), f);
  }
  assert.ok(fs.existsSync(path.join(ROOT, 'docs', 'BRANDING.md')));
});

test('Session-Modus: Markenbilder ohne Anmeldung, alles andere weiterhin geschuetzt', async () => {
  const b = `http://127.0.0.1:${PORT + 1}`;
  const logo = await fetch(`${b}/brand/servnix-logo.svg`, { redirect: 'manual' });
  assert.strictEqual(logo.status, 200); assert.match(logo.headers.get('content-type'), /image\/svg\+xml/);
  assert.strictEqual((await fetch(`${b}/brand/favicon-32.png`, { redirect: 'manual' })).status, 200);
  for (const p of ['/brand/../index.html', '/brand/x.js', '/brand/sub/servnix-logo.svg', '/index.html', '/app.js', '/error.css']) {
    const r = await fetch(b + p, { redirect: 'manual' });
    assert.ok([301, 302, 303, 401, 404].includes(r.status) && r.status !== 200, `${p}: ${r.status}`);
  }
  assert.strictEqual((await fetch(`${b}/api/v1/decisions`, { redirect: 'manual' })).status, 401);
  const post = await fetch(`${b}/brand/servnix-logo.svg`, { method: 'POST', redirect: 'manual' });
  assert.notStrictEqual(post.status, 200);
});

test('404 und 500: API -> JSON ohne Details, Seiten -> Servnix-Fehlerseite', async () => {
  const b = `http://127.0.0.1:${PORT}`;
  const page = await fetch(`${b}/gibt-es-nicht`);
  assert.strictEqual(page.status, 404);
  const html = await page.text();
  assert.match(html, /HTTP 404/); assert.match(html, /servnix-logo\.svg/); assert.ok(!/Cannot GET/.test(html));
  const api = await fetch(`${b}/api/gibt-es-nicht`);
  assert.strictEqual(api.status, 404); assert.deepStrictEqual(await api.json(), { error: 'not-found' });
  const bad = await fetch(`${b}/api/v1/actions/preview`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{kaputt' });
  assert.strictEqual(bad.status, 400);
  const body = await bad.text();
  assert.deepStrictEqual(JSON.parse(body), { error: 'invalid-json' });
  assert.ok(!/at .*\.js:\d+/.test(body), 'kein Stacktrace');
});
