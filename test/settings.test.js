'use strict';

const test = require('node:test');
const assert = require('node:assert');
const settings = require('../server/lib/settings');

// Regressionstest fuer den „API-Fehler 400" beim Speichern der Einstellungen:
// Ein leeres Zahlenfeld (nicht gesetzte Env-Variable) darf den ganzen Save nicht
// scheitern lassen. Der Vertrag: das Frontend sendet leere int/enum/iplist-Felder
// NICHT; nur gueltige Werte werden uebermittelt.

test('settings.update: nur gültige Werte -> ok', () => {
  const r = settings.update({ PROTECTION_MODE: 'safe_auto', RATE_LIMIT_MAX_REQUESTS: '120', HONEYPOT_ENABLE: true });
  assert.strictEqual(r.ok, true);
});

test('settings.update: leeres Zahlenfeld erzeugt Validierungsfehler (deshalb Frontend-seitig weglassen)', () => {
  const r = settings.update({ GUARD_INVALID_USER_MAX: '' });
  assert.strictEqual(r.ok, false);
  assert.ok(Array.isArray(r.errors) && r.errors.length > 0);
});

test('settings.update: ungültiges Enum nennt erlaubte Werte (sichtbarer Fehler)', () => {
  const r = settings.update({ PROTECTION_MODE: 'kaputt' });
  assert.strictEqual(r.ok, false);
  assert.match(r.errors.join(' '), /erlaubt/);
});

test('settings.update: unbekannter Schlüssel wird abgelehnt', () => {
  const r = settings.update({ NICHT_EXISTENT: 'x' });
  assert.strictEqual(r.ok, false);
  assert.match(r.errors.join(' '), /Unbekannte Einstellung/);
});

test('settings.update: leeres String-Feld ist erlaubt (z.B. USB_ALLOW)', () => {
  const r = settings.update({ USB_ALLOW: '' });
  assert.strictEqual(r.ok, true);
});

test('settings.update: IPv6-Adresse und IPv6-CIDR in Allowlist sind gültig', () => {
  const r = settings.update({ GUARD_ALLOWLIST: '2001:db8::1,2001:db8:abcd::/48,zuhause.example' });
  assert.strictEqual(r.ok, true);
});
