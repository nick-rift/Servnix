'use strict';

const test = require('node:test');
const assert = require('node:assert');
const totp = require('../server/lib/totp');
const rbac = require('../server/lib/rbac');
const csrf = require('../server/lib/csrf');
const identity = require('../server/lib/identity');

// --- TOTP (RFC 6238 Testvektoren, SHA1) ---

test('totp: RFC 6238 Testvektor (SHA1, T=59 -> 94287082)', () => {
  // RFC-Secret "12345678901234567890" als Base32
  const secret = totp.base32Encode(Buffer.from('12345678901234567890', 'ascii'));
  const code = totp.totp(secret, { time: 59 * 1000, digits: 8 });
  assert.strictEqual(code, '94287082');
});

test('totp: base32 round-trip', () => {
  const buf = Buffer.from('Hallo-Servnix-TOTP');
  assert.strictEqual(totp.base32Decode(totp.base32Encode(buf)).toString(), buf.toString());
});

test('totp: verify akzeptiert aktuellen Code, lehnt falschen ab', () => {
  const secret = totp.generateSecret();
  const now = Date.now();
  const code = totp.totp(secret, { time: now });
  assert.strictEqual(totp.verifyTotp(secret, code, { time: now }), true);
  assert.strictEqual(totp.verifyTotp(secret, '000000', { time: now }), false);
  assert.strictEqual(totp.verifyTotp(secret, '', { time: now }), false);
});

test('totp: Toleranzfenster ±1 Schritt gegen Drift', () => {
  const secret = totp.generateSecret();
  const now = Date.now();
  const prev = totp.totp(secret, { time: now - 30000 });
  assert.strictEqual(totp.verifyTotp(secret, prev, { time: now, window: 1 }), true);
  // ausserhalb des Fensters -> abgelehnt
  const old = totp.totp(secret, { time: now - 120000 });
  assert.strictEqual(totp.verifyTotp(secret, old, { time: now, window: 1 }), false);
});

// --- RBAC (fail-closed) ---

test('rbac: admin darf schreiben, readonly nur lesen', () => {
  assert.strictEqual(rbac.can('admin', 'POST'), true);
  assert.strictEqual(rbac.can('admin', 'DELETE'), true);
  assert.strictEqual(rbac.can('readonly', 'GET'), true);
  assert.strictEqual(rbac.can('readonly', 'POST'), false);
  assert.strictEqual(rbac.can('readonly', 'DELETE'), false);
});

test('rbac: fail-closed bei unbekannter Rolle/Methode', () => {
  assert.strictEqual(rbac.can('hacker', 'GET'), false);
  assert.strictEqual(rbac.can(undefined, 'GET'), false);
  assert.strictEqual(rbac.can('admin', ''), false);
  assert.strictEqual(rbac.canWrite('readonly'), false);
  assert.strictEqual(rbac.canWrite('admin'), true);
});

// --- CSRF / Origin (fail-closed) ---

test('csrf: sichere Methoden brauchen keinen Token', () => {
  assert.strictEqual(csrf.verifyRequest({ method: 'GET' }).ok, true);
});

test('csrf: Origin muss zum erlaubten Host passen', () => {
  const allowed = ['127.0.0.1:3000'];
  assert.strictEqual(csrf.checkOrigin('http://127.0.0.1:3000', null, allowed), true);
  assert.strictEqual(csrf.checkOrigin('http://evil.example', null, allowed), false);
  assert.strictEqual(csrf.checkOrigin(null, null, allowed), false);        // fehlt -> verweigern
  assert.strictEqual(csrf.checkOrigin('http://127.0.0.1:3000', null, []), false); // nichts erlaubt
});

test('csrf: Double-Submit-Token muss in Header und Cookie passen', () => {
  const secret = 'test-secret';
  const sessionId = 'sess-123';
  const token = csrf.issueToken(sessionId, secret);
  const base = { method: 'POST', origin: 'http://127.0.0.1:3000', allowedHosts: ['127.0.0.1:3000'], sessionId, secret };
  assert.strictEqual(csrf.verifyRequest({ ...base, headerToken: token, cookieToken: token }).ok, true);
  assert.strictEqual(csrf.verifyRequest({ ...base, headerToken: token, cookieToken: 'x' }).ok, false);
  assert.strictEqual(csrf.verifyRequest({ ...base, headerToken: 'x', cookieToken: token }).ok, false);
  assert.strictEqual(csrf.verifyRequest({ ...base, headerToken: token, cookieToken: token, origin: 'http://evil' }).ok, false);
});

// --- Identity-Store (isoliertes DATA_DIR via npm test) ---

test('identity: Benutzer anlegen, Passwort prüfen, Rollen trennen', () => {
  const admin = identity.createUser({ username: 'admin_' + Date.now(), password: 'superSecret1', role: 'admin' });
  const ro = identity.createUser({ username: 'viewer_' + Date.now(), password: 'readOnly12', role: 'readonly' });
  assert.strictEqual(identity.verifyPassword(admin.username, 'superSecret1').ok, true);
  assert.strictEqual(identity.verifyPassword(admin.username, 'falsch').ok, false);
  assert.strictEqual(identity.getUser(ro.username).role, 'readonly');
  // zu kurzes Passwort / ungueltige Rolle abgelehnt
  assert.throws(() => identity.createUser({ username: 'x_' + Date.now(), password: 'kurz', role: 'admin' }));
  assert.throws(() => identity.createUser({ username: 'y_' + Date.now(), password: 'langGenug1', role: 'root' }));
});

test('identity: MFA-Enrollment erfordert Passwort-Bestätigung (Re-Auth)', () => {
  const name = 'mfa_' + Date.now();
  identity.createUser({ username: name, password: 'mfaPass1234', role: 'admin' });
  // ohne/falsches Passwort -> abgelehnt (Re-Auth)
  assert.throws(() => identity.beginMfaEnrollment(name, { password: 'falsch' }));
  const { secret } = identity.beginMfaEnrollment(name, { password: 'mfaPass1234' });
  assert.strictEqual(identity.verifyPassword(name, 'mfaPass1234').mfaRequired, false);
  // Bestaetigung mit dem Code der Vorperiode (im Toleranzfenster); der aktuelle
  // Code ist danach noch unverbraucht (Replay-Schutz: jeder Code nur einmal).
  const r = identity.confirmMfa(name, totp.totp(secret, { time: Date.now() - 30000 }));
  assert.strictEqual(r.ok, true);
  assert.strictEqual(Array.isArray(r.recoveryCodes) && r.recoveryCodes.length, 10);
  assert.strictEqual(identity.verifyPassword(name, 'mfaPass1234').mfaRequired, true);
  assert.strictEqual(identity.verifyMfa(name, totp.totp(secret)), true);
  assert.strictEqual(identity.verifyMfa(name, totp.totp(secret)), false, 'derselbe Code nicht erneut');
  assert.strictEqual(identity.verifyMfa(name, '000000'), false);
});

test('identity: Wiederherstellungscode funktioniert einmalig, dann verbraucht', () => {
  const name = 'rec_' + Date.now();
  identity.createUser({ username: name, password: 'recPass1234', role: 'admin' });
  const { secret } = identity.beginMfaEnrollment(name, { password: 'recPass1234' });
  const { recoveryCodes } = identity.confirmMfa(name, totp.totp(secret));
  const code = recoveryCodes[0];
  assert.strictEqual(identity.recoveryCodesRemaining(name), 10);
  assert.strictEqual(identity.verifyMfa(name, code), true);       // einmalig gueltig
  assert.strictEqual(identity.recoveryCodesRemaining(name), 9);   // verbraucht
  assert.strictEqual(identity.verifyMfa(name, code), false);      // nicht erneut
});

test('identity: verlorene Wiederherstellungscodes -> Regenerieren macht alte ungültig', () => {
  const name = 'reg_' + Date.now();
  identity.createUser({ username: name, password: 'regPass1234', role: 'admin' });
  const { secret } = identity.beginMfaEnrollment(name, { password: 'regPass1234' });
  const old = identity.confirmMfa(name, totp.totp(secret)).recoveryCodes[0];
  const fresh = identity.regenerateRecoveryCodes(name, { password: 'regPass1234' });
  assert.strictEqual(fresh.length, 10);
  assert.strictEqual(identity.verifyMfa(name, old), false);       // alter Code ungueltig
  assert.throws(() => identity.regenerateRecoveryCodes(name, { password: 'falsch' })); // Re-Auth noetig
});

test('identity: MFA-Rate-Limit sperrt nach wiederholten Fehlversuchen', () => {
  const name = 'lock_' + Date.now();
  identity.createUser({ username: name, password: 'lockPass1234', role: 'admin' });
  const { secret } = identity.beginMfaEnrollment(name, { password: 'lockPass1234' });
  identity.confirmMfa(name, totp.totp(secret));
  for (let i = 0; i < identity.MFA_MAX_FAILURES; i++) identity.verifyMfa(name, '000000');
  assert.strictEqual(identity.mfaLocked(name), true);
  // trotz korrektem Code: waehrend der Sperre abgelehnt
  assert.strictEqual(identity.verifyMfa(name, totp.totp(secret)), false);
  // nach Ablauf der Sperre wieder moeglich
  const later = Date.now() + identity.MFA_LOCK_MS + 1000;
  assert.strictEqual(identity.mfaLocked(name, { now: later }), false);
  assert.strictEqual(identity.verifyMfa(name, totp.totp(secret, { time: later }), { now: later, time: later }), true);
});

test('identity: MFA deaktivieren erfordert Passwort UND gültigen Code', () => {
  const name = 'dis2_' + Date.now();
  identity.createUser({ username: name, password: 'dis2Pass1234', role: 'admin' });
  const { secret } = identity.beginMfaEnrollment(name, { password: 'dis2Pass1234' });
  identity.confirmMfa(name, totp.totp(secret, { time: Date.now() - 30000 }));
  assert.strictEqual(identity.disableMfa(name, { password: 'falsch', token: totp.totp(secret) }), false);
  assert.strictEqual(identity.disableMfa(name, { password: 'dis2Pass1234', token: '000000' }), false);
  assert.strictEqual(identity.disableMfa(name, { password: 'dis2Pass1234', token: totp.totp(secret) }), true);
  assert.strictEqual(identity.verifyPassword(name, 'dis2Pass1234').mfaRequired, false);
});

test('identity: Session anlegen, prüfen, Ablauf und Widerruf (fail-closed)', () => {
  const name = 'sess_' + Date.now();
  identity.createUser({ username: name, password: 'sessPass1234', role: 'readonly' });
  const s = identity.createSession(name, { ttlMs: 1000 });
  assert.strictEqual(identity.verifySession(s.id).ok, true);
  // abgelaufen
  assert.strictEqual(identity.verifySession(s.id, { now: Date.now() + 2000 }).ok, false);
  // Widerruf
  const s2 = identity.createSession(name, { ttlMs: 60000 });
  assert.strictEqual(identity.revokeSession(s2.id), true);
  assert.strictEqual(identity.verifySession(s2.id).ok, false);
  // unbekannte Session -> fail-closed
  assert.strictEqual(identity.verifySession('gibtsnicht').ok, false);
});

test('identity: deaktivierter Benutzer kann sich nicht anmelden, Sessions ungültig', () => {
  const name = 'dis_' + Date.now();
  identity.createUser({ username: name, password: 'disPass1234', role: 'admin' });
  const s = identity.createSession(name, { ttlMs: 60000 });
  identity.setDisabled(name, true);
  assert.strictEqual(identity.verifyPassword(name, 'disPass1234').ok, false);
  assert.strictEqual(identity.verifySession(s.id).ok, false);
});

test('identity: revokeAllForUser widerruft alle Sessions (Token-Widerruf)', () => {
  const name = 'rev_' + Date.now();
  identity.createUser({ username: name, password: 'revPass1234', role: 'admin' });
  const a = identity.createSession(name, { ttlMs: 60000 });
  const b = identity.createSession(name, { ttlMs: 60000 });
  assert.strictEqual(identity.revokeAllForUser(name) >= 2, true);
  assert.strictEqual(identity.verifySession(a.id).ok, false);
  assert.strictEqual(identity.verifySession(b.id).ok, false);
});
