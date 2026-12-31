'use strict';

/**
 * Recovery-CLI server/cli-ai.js: Keys nur per stdin/verdeckt, nie als
 * Argument; nie in der Ausgabe; SSRF-Pruefung der Base-URL; disable als
 * Notschalter; Status ohne Keys.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-ai-cli-'));
const ENV = { ...process.env, SERVNIX_DATA_DIR: DATA, SERVNIX_AGENT_SECRETS_DIR: path.join(DATA, 'agent-secrets'), SERVNIX_DB_READONLY: '' };
for (const k of Object.keys(ENV)) if (k.startsWith('AI_')) delete ENV[k];
const KEY = ['sk-ant', 'CLITESTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-');
after(() => fs.rmSync(DATA, { recursive: true, force: true }));

const cli = (args, input) => spawnSync(process.execPath, ['--no-warnings', path.join(ROOT, 'server', 'cli-ai.js'), ...args], { env: ENV, input: input ?? '', encoding: 'utf8' });

test('set-key: Key per stdin wird beim Agenten gespeichert und nie ausgegeben', () => {
  const r = cli(['set-key', 'anthropic'], `${KEY}\n`);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.ok(!(r.stdout + r.stderr).includes('CLITESTKEY'));
  const file = path.join(DATA, 'agent-secrets', 'ai-secrets.json');
  assert.strictEqual(fs.statSync(file).mode & 0o777, 0o600);
  assert.ok(fs.readFileSync(file, 'utf8').includes(KEY));
  const s = cli(['status']);
  assert.match(s.stdout, /anthropic\s+Modell: –\s+Key: konfiguriert \(agent-store\)/);
  assert.ok(!s.stdout.includes('CLITESTKEY'));
  const state = JSON.parse(fs.readFileSync(path.join(DATA, 'ai-state.json'), 'utf8'));
  assert.strictEqual(state.keys.anthropic.configured, true, 'Status fuer das Dashboard veroeffentlicht');
});

test('set-key: Key als Argument wird abgelehnt und nicht wiederholt', () => {
  const r = cli(['set-key', 'openai', ['sk-proj', 'ARGUMENTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-')]);
  assert.strictEqual(r.status, 2);
  assert.ok(!(r.stdout + r.stderr).includes('ARGUMENTKEY'));
  const r2 = cli(['set-provider', 'openai', ['sk-proj', 'ARGUMENTKEY', 'NOT', 'A', 'REAL', 'KEY'].join('-')]);
  assert.strictEqual(r2.status, 2);
  assert.ok(!(r2.stdout + r2.stderr).includes('ARGUMENTKEY'));
  assert.ok(!fs.readFileSync(path.join(DATA, 'agent-secrets', 'ai-secrets.json'), 'utf8').includes('ARGUMENTKEY'));
});

test('set-key: ungueltiges Format wird abgelehnt', () => {
  assert.strictEqual(cli(['set-key', 'openai'], 'zu kurz\n').status, 1);
  assert.strictEqual(cli(['set-key', 'ollama'], `${KEY}\n`).status, 2, 'Ollama braucht keinen Key');
});

test('set-provider: Base-URL wird wie im Dashboard gegen SSRF geprueft', () => {
  for (const u of ['https://10.0.0.5/v1', 'https://169.254.169.254/', 'http://127.0.0.1:1234/v1', 'https://pve.local/']) {
    const r = cli(['set-provider', 'openai-compatible', '--model', 'm', '--base-url', u]);
    assert.strictEqual(r.status, 1, u);
    assert.match(r.stderr, /URL nicht erlaubt/);
  }
  assert.strictEqual(cli(['set-provider', 'openai', '--base-url', 'https://93.184.215.14/v1']).status, 2);
  const ok = cli(['set-provider', 'openai-compatible', '--model', 'meta-llama/Llama-3.1-8B', '--base-url', 'https://93.184.215.14/v1']);
  assert.strictEqual(ok.status, 0, ok.stderr);
  assert.match(cli(['status']).stdout, /openai-compatible\s+Modell: meta-llama\/Llama-3\.1-8B\s+URL: https:\/\/93\.184\.215\.14\/v1/);
});

test('enable/disable: Notschalter auf rules-only; remove-key/remove-provider', () => {
  assert.strictEqual(cli(['enable', 'anthropic']).status, 0);
  assert.match(cli(['status']).stdout, /KI: aktiviert/);
  assert.strictEqual(cli(['disable']).status, 0);
  assert.match(cli(['status']).stdout, /KI: deaktiviert \(rules-only\)/);
  assert.match(cli(['remove-key', 'anthropic']).stdout, /entfernt/);
  assert.match(cli(['status']).stdout, /anthropic\s+Modell: –\s+Key: nicht konfiguriert/);
  assert.strictEqual(cli(['remove-provider', 'openai-compatible']).status, 0);
  assert.strictEqual(cli(['unbekannt']).status, 2);
});

test('test ohne Konfiguration: ehrlich "not-configured", keine Anfrage', () => {
  const r = cli(['test', 'openai']);
  assert.strictEqual(r.status, 1);
  assert.match(r.stdout, /not-configured/);
});

test('copilot: ungueltige ID abgelehnt; ohne Incident ehrlicher Fehler', () => {
  assert.strictEqual(cli(['copilot']).status, 2);
  const r = cli(['copilot', '../etc/passwd']);
  assert.strictEqual(r.status, 1);
  assert.match(r.stderr, /invalid-incident-id/);
  assert.match(cli(['copilot', 'gibt-es-nicht']).stderr, /incident-not-found/);
});

test('schedule on/off/run: Standard aus; Lauf ohne AI_ENABLED=true sendet nichts', () => {
  assert.match(cli(['status']).stdout, /KI:/);
  assert.match(cli(['schedule', 'on']).stdout, /Geplante Analysen an/);
  const r = cli(['schedule', 'run']);
  assert.strictEqual(r.status, 0);
  assert.match(r.stdout, /Zeitplan: skipped \(env-not-enabled\)/);
  assert.match(cli(['schedule', 'off']).stdout, /Geplante Analysen aus/);
  assert.strictEqual(cli(['schedule', 'kaputt']).status, 2);
});
