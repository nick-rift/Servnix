'use strict';
// Release-Blocker: Der automatische Shield-Lockdown braucht SHIELD_AUTO=true UND einen
// eingreifenden Auto-Modus (full_auto/emergency). Im Standard nie.
// Netzwerk und Shield werden ersetzt – nftables wird nie angefasst.
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-shield-mode-'));
const saved = {};
const KEYS = ['SERVNIX_DATA_DIR', 'SERVNIX_ENV_FILES', 'SHIELD_AUTO', 'PROTECTION_MODE'];
let guard; let network; let shield; let engaged;

before(() => {
  for (const k of KEYS) saved[k] = process.env[k];
  process.env.SERVNIX_DATA_DIR = TMP;
  process.env.SERVNIX_ENV_FILES = '/nonexistent.env';
  guard = require('../server/guard');
  network = require('../server/lib/network');
  shield = require('../server/lib/shield');
  // Ueberlast simulieren; Shield-Steuerung ersetzen
  network.connections = async () => ({ available: true, total: 5000, states: { synRecv: 500 } });
  shield.getState = () => ({ active: false });
  shield.allowlist = () => ['198.51.100.10'];
  shield.engage = async () => { engaged += 1; return { ok: true }; };
});

after(() => {
  for (const k of KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  fs.rmSync(TMP, { recursive: true, force: true });
});

test('shieldAutoAllowed: nur SHIELD_AUTO=true plus full_auto/emergency', () => {
  const cases = [
    [{}, false],
    [{ SHIELD_AUTO: 'true' }, false], // Standardmodus recommend
    [{ SHIELD_AUTO: 'true', PROTECTION_MODE: 'monitor' }, false],
    [{ SHIELD_AUTO: 'true', PROTECTION_MODE: 'recommend' }, false],
    [{ SHIELD_AUTO: 'true', PROTECTION_MODE: 'safe_auto' }, false],
    [{ SHIELD_AUTO: 'true', PROTECTION_MODE: 'kaputt' }, false],
    [{ SHIELD_AUTO: 'false', PROTECTION_MODE: 'emergency' }, false],
    [{ PROTECTION_MODE: 'full_auto' }, false],
    [{ SHIELD_AUTO: 'true', PROTECTION_MODE: 'full_auto' }, true],
    [{ SHIELD_AUTO: 'true', PROTECTION_MODE: 'emergency' }, true],
  ];
  for (const [env, want] of cases) assert.strictEqual(guard.shieldAutoAllowed(env), want, JSON.stringify(env));
});

for (const [mode, want] of [['', 0], ['recommend', 0], ['safe_auto', 0], ['full_auto', 1]]) {
  test(`Ueberlast bei SHIELD_AUTO=true, Modus ${mode || '(nicht gesetzt)'}: ${want ? 'Lockdown' : 'kein Lockdown'}`, async () => {
    engaged = 0;
    process.env.SHIELD_AUTO = 'true';
    if (mode) process.env.PROTECTION_MODE = mode; else delete process.env.PROTECTION_MODE;
    await guard._shieldTick({ calm: 0 });
    assert.strictEqual(engaged, want);
    if (!want) {
      const log = fs.readFileSync(path.join(TMP, 'security-events.log'), 'utf8');
      assert.match(log, /"type":"shield-suppressed"/);
    }
  });
}
