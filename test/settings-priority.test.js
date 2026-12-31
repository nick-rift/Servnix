'use strict';

/**
 * settings.js – eindeutige Prioritaet: Umgebung (inkl. .env) > settings.json >
 * Standard. Umgebungswerte werden nie still ueberschrieben, gesperrte
 * Schluessel sind im Dashboard nicht aenderbar, Nicht-SCHEMA-Schluessel
 * (KI, Auth, Secrets) werden nie angewendet, SERVNIX_DATA_DIR wird beachtet.
 * Jeder Fall laeuft in einem eigenen Prozess (Modul wird beim Laden angewendet).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const SETTINGS = path.join(ROOT, 'server', 'lib', 'settings.js');
const BASE = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-settings-'));
after(() => fs.rmSync(BASE, { recursive: true, force: true }));

function scenario(name, { file = null, envFile = null, env = {}, code }) {
  const dir = path.join(BASE, name);
  const data = path.join(dir, 'data');
  fs.mkdirSync(data, { recursive: true });
  if (file) fs.writeFileSync(path.join(data, 'settings.json'), JSON.stringify(file));
  const envPath = path.join(dir, '.env');
  if (envFile) fs.writeFileSync(envPath, envFile);
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^(RATE_LIMIT_|DASHBOARD_|GUARD_|HONEYPOT_|PROTECTION_MODE|SHIELD_|USB_|AUTO_UPDATE|WEBGUARD_|AI_|AUTH_MODE)/.test(k)));
  const r = spawnSync(process.execPath, ['--no-warnings', '-e', `const s=require(${JSON.stringify(SETTINGS)}); ${code}`], {
    cwd: dir, encoding: 'utf8',
    env: { ...clean, SERVNIX_DATA_DIR: data, SERVNIX_ENV_FILES: envPath, ...env },
  });
  if (r.status !== 0) throw new Error(r.stderr);
  return { out: JSON.parse(r.stdout || 'null'), stderr: r.stderr, data };
}

test('Umgebung hat Vorrang: settings.json ueberschreibt eine gesetzte Variable nicht, Start meldet es (ohne Werte)', () => {
  const r = scenario('env-wins', {
    file: { RATE_LIMIT_MAX_REQUESTS: '99999', DASHBOARD_MAX_LOGIN_FAILURES: '77' },
    env: { RATE_LIMIT_MAX_REQUESTS: '120' },
    code: "const e=s.effective(); process.stdout.write(JSON.stringify({env:process.env.RATE_LIMIT_MAX_REQUESTS, rl:e.RATE_LIMIT_MAX_REQUESTS, lf:e.DASHBOARD_MAX_LOGIN_FAILURES, lfEnv:process.env.DASHBOARD_MAX_LOGIN_FAILURES}));",
  });
  assert.strictEqual(r.out.env, '120');
  assert.deepStrictEqual([r.out.rl.value, r.out.rl.source, r.out.rl.locked], ['120', 'environment', true]);
  assert.deepStrictEqual([r.out.lfEnv, r.out.lf.source, r.out.lf.locked], ['77', 'settings', false], 'nicht gesetzte Variable: settings.json gilt');
  assert.match(r.stderr, /RATE_LIMIT_MAX_REQUESTS werden ignoriert – die Server-Umgebung/);
  assert.ok(!r.stderr.includes('99999') && !r.stderr.includes('120'), 'Meldung enthaelt keine Werte');
});

test('.env zaehlt als Umgebung – auch wenn settings.js vor dotenv geladen wird', () => {
  const r = scenario('dotenv', {
    file: { GUARD_ALLOWLIST: '198.51.100.0/24', HONEYPOT_PORT: '2222' },
    envFile: 'GUARD_ALLOWLIST=203.0.113.5\n# Kommentar\nexport HONEYPOT_ENABLE=false\n',
    code: "const before=process.env.GUARD_ALLOWLIST; require(require.resolve('dotenv',{paths:[" + JSON.stringify(ROOT) + "]})).config({path:process.env.SERVNIX_ENV_FILES}); const e=s.effective(); process.stdout.write(JSON.stringify({before, after:process.env.GUARD_ALLOWLIST, src:e.GUARD_ALLOWLIST.source, hp:process.env.HONEYPOT_PORT, hpe:e.HONEYPOT_ENABLE.locked}));",
  });
  assert.strictEqual(r.out.before, undefined, 'settings.json wurde fuer den .env-Schluessel NICHT angewendet');
  assert.strictEqual(r.out.after, '203.0.113.5', 'nach dotenv gilt der .env-Wert');
  assert.strictEqual(r.out.src, 'environment');
  assert.strictEqual(r.out.hp, '2222', 'nicht in .env: settings.json gilt');
  assert.strictEqual(r.out.hpe, true, '"export"-Zeilen zaehlen');
});

test('Dashboard kann gesperrte Schluessel nicht aendern; ungesperrte werden im eigenen Datenordner gespeichert', () => {
  const r = scenario('update', {
    env: { DASHBOARD_LOGIN_WINDOW_MINUTES: '10' },
    code: "const a=s.update({DASHBOARD_LOGIN_WINDOW_MINUTES:'60'}); const b=s.update({HONEYPOT_PORT:'2223'}); process.stdout.write(JSON.stringify({a, b:b.ok, env:process.env.DASHBOARD_LOGIN_WINDOW_MINUTES, hp:process.env.HONEYPOT_PORT, file:s.SETTINGS_FILE}));",
  });
  assert.strictEqual(r.out.a.ok, false);
  assert.match(r.out.a.errors[0], /DASHBOARD_LOGIN_WINDOW_MINUTES: wird von der Server-Umgebung/);
  assert.strictEqual(r.out.env, '10', 'unveraendert');
  assert.deepStrictEqual([r.out.b, r.out.hp], [true, '2223']);
  assert.strictEqual(r.out.file, path.join(r.data, 'settings.json'), 'SERVNIX_DATA_DIR wird beachtet');
  assert.deepStrictEqual(JSON.parse(fs.readFileSync(path.join(r.data, 'settings.json'), 'utf8')), { HONEYPOT_PORT: '2223' });
});

test('Keine KI-, Auth- oder Secret-Variable kann ueber settings.json gesetzt oder ueberschrieben werden', () => {
  const evil = { AI_ENABLED: 'true', AI_FORCE_DISABLED: 'false', AI_MANAGEMENT_LOCKED: 'false', AI_OLLAMA_ALLOWED: 'true', AI_OPENAI_API_KEY: ['sk', 'planted', 'NOT', 'A', 'REAL', 'KEY'].join('-'), AUTH_MODE: 'basic', DASHBOARD_PASSWORD_HASH: 'x', SESSION_SECRET: 'x', TRUSTED_PROXIES: '0.0.0.0/0', SERVNIX_DB_READONLY: '0' };
  const r = scenario('no-foreign', {
    file: evil, env: { AI_FORCE_DISABLED: 'true', AUTH_MODE: 'session' },
    code: `const keys=${JSON.stringify(Object.keys(evil))}; const u=s.update({AI_ENABLED:'true'}); process.stdout.write(JSON.stringify({env:Object.fromEntries(keys.map((k)=>[k,process.env[k]??null])), u, schema:Object.keys(s.SCHEMA)}));`,
  });
  assert.deepStrictEqual(r.out.env, { AI_ENABLED: null, AI_FORCE_DISABLED: 'true', AI_MANAGEMENT_LOCKED: null, AI_OLLAMA_ALLOWED: null, AI_OPENAI_API_KEY: null, AUTH_MODE: 'session', DASHBOARD_PASSWORD_HASH: null, SESSION_SECRET: null, TRUSTED_PROXIES: null, SERVNIX_DB_READONLY: null });
  assert.strictEqual(r.out.u.ok, false);
  assert.ok(r.out.schema.every((k) => !/^AI_|AUTH|PASSWORD|SECRET|TOKEN|KEY|TRUSTED_PROXIES|SERVNIX_/.test(k)), r.out.schema.join(','));
});

test('Ohne Umgebung und ohne Datei: Quelle "default", nichts wird in process.env geschrieben', () => {
  const r = scenario('defaults', { code: "const e=s.effective(); process.stdout.write(JSON.stringify({src:e.RATE_LIMIT_MAX_REQUESTS.source, env:process.env.RATE_LIMIT_MAX_REQUESTS??null}));" });
  assert.deepStrictEqual(r.out, { src: 'default', env: null });
  assert.strictEqual(r.stderr.includes('ignoriert'), false);
});

test('Das Repository-Verzeichnis server/data wird bei gesetztem SERVNIX_DATA_DIR nicht angefasst', () => {
  const repoFile = path.join(ROOT, 'server', 'data', 'settings.json');
  const before = fs.existsSync(repoFile) ? fs.statSync(repoFile).mtimeMs : null;
  scenario('repo-untouched', { code: "s.update({HONEYPOT_PORT:'2224'}); process.stdout.write('null');" });
  const afterM = fs.existsSync(repoFile) ? fs.statSync(repoFile).mtimeMs : null;
  assert.strictEqual(afterM, before);
});
