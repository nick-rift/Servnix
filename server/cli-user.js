#!/usr/bin/env node
'use strict';

/**
 * cli-user.js – Benutzerverwaltung fuer die (opt-in) Session-Authentifizierung.
 *
 * Passwoerter werden NIE als Argument akzeptiert (Shell-History/`ps`), sondern
 * interaktiv und verdeckt abgefragt.
 *
 *   node server/cli-user.js create <name> --role admin|readonly
 *   node server/cli-user.js passwd <name>
 *   node server/cli-user.js role   <name> admin|readonly
 *   node server/cli-user.js disable <name> [--on|--off]
 *   node server/cli-user.js mfa-setup   <name>     # Secret + otpauth-URL ausgeben
 *   node server/cli-user.js mfa-confirm <name>     # mit 6-stelligem Code aktivieren
 *   node server/cli-user.js list
 */

// .env laden, BEVOR ein Modul den Datenordner aufloest (SERVNIX_DATA_DIR) –
// sonst wuerde die CLI einen anderen Ordner als Dashboard und Agent benutzen.
require('dotenv').config({ path: require('path').join(__dirname, '..', '.env') });

const readline = require('node:readline');
const { Writable } = require('node:stream');
const identity = require('./lib/identity');

function out(s) { process.stdout.write(s + '\n'); }
function err(s) { process.stderr.write(s + '\n'); }
function fail(s) { err('Fehler: ' + s); process.exit(1); }

// Eine gemeinsame Eingabe fuer alle Abfragen: funktioniert interaktiv (verdeckt)
// und mit umgeleiteter Eingabe (z. B. Automatisierung). Endet die Eingabe vor
// der Antwort, bricht das Programm mit Fehler ab statt still zu beenden.
let rlShared = null; let muted = null; const pendingLines = []; let waiting = null; let inputClosed = false;
function input() {
  if (rlShared) return rlShared;
  muted = new Writable({ write(chunk, enc, cb) { if (!muted.silent) process.stderr.write(chunk, enc); cb(); } });
  muted.silent = false;
  rlShared = readline.createInterface({ input: process.stdin, output: muted, terminal: Boolean(process.stdin.isTTY) });
  rlShared.on('line', (l) => { if (waiting) { const w = waiting; waiting = null; w.resolve(l); } else pendingLines.push(l); });
  rlShared.on('close', () => { inputClosed = true; if (waiting) { const w = waiting; waiting = null; w.reject(new Error('Eingabe beendet, bevor alle Angaben gemacht wurden.')); } });
  return rlShared;
}
function ask(promptText, { secret = false } = {}) {
  input();
  process.stderr.write(promptText);
  muted.silent = secret;
  return new Promise((resolve, reject) => {
    const done = (v) => { muted.silent = false; if (secret) process.stderr.write('\n'); resolve(v); };
    if (pendingLines.length) return done(pendingLines.shift());
    if (inputClosed) { muted.silent = false; return reject(new Error('Eingabe beendet, bevor alle Angaben gemacht wurden.')); }
    waiting = { resolve: done, reject: (e) => { muted.silent = false; reject(e); } };
  });
}
const readSecret = (p) => ask(p, { secret: true });
const readLine = (p) => ask(p).then((a) => a.trim());
function closeInput() { if (rlShared) rlShared.close(); }

function roleFromArgs(args) {
  const i = args.indexOf('--role');
  return i !== -1 ? args[i + 1] : null;
}

async function main() {
  const [cmd, name, ...rest] = process.argv.slice(2);
  try {
    switch (cmd) {
      case 'create': {
        if (!name) fail('Benutzername fehlt.');
        const role = roleFromArgs(rest) || 'readonly';
        const pw = await readSecret(`Passwort fuer ${name}: `);
        const pw2 = await readSecret('Passwort wiederholen: ');
        if (pw !== pw2) fail('Passwoerter stimmen nicht ueberein.');
        identity.createUser({ username: name, password: pw, role });
        out(`✅ Benutzer "${name}" (${role}) angelegt.`);
        if (role === 'admin') out('   Tipp: MFA aktivieren mit  node server/cli-user.js mfa-setup ' + name);
        break;
      }
      case 'passwd': {
        if (!name) fail('Benutzername fehlt.');
        const pw = await readSecret(`Neues Passwort fuer ${name}: `);
        const pw2 = await readSecret('Passwort wiederholen: ');
        if (pw !== pw2) fail('Passwoerter stimmen nicht ueberein.');
        identity.setPassword(name, pw);
        identity.revokeAllForUser(name); // bestehende Sessions widerrufen
        out(`✅ Passwort geaendert, bestehende Sessions widerrufen.`);
        break;
      }
      case 'role': {
        const role = rest[0];
        identity.setRole(name, role);
        out(`✅ Rolle von "${name}" auf ${role} gesetzt.`);
        break;
      }
      case 'disable': {
        const on = !rest.includes('--off');
        identity.setDisabled(name, on);
        if (on) identity.revokeAllForUser(name);
        out(`✅ Benutzer "${name}" ${on ? 'deaktiviert (Sessions widerrufen)' : 'aktiviert'}.`);
        break;
      }
      case 'mfa-setup': {
        if (!name) fail('Benutzername fehlt.');
        const pw = await readSecret(`Passwort von ${name} zur Bestaetigung: `);
        const { secret, otpauthUrl } = identity.beginMfaEnrollment(name, { password: pw });
        out('MFA-Enrollment gestartet. In die Authenticator-App eintragen:');
        out('  Secret:     ' + secret);
        out('  otpauth-URL: ' + otpauthUrl);
        out('Danach bestaetigen:  node server/cli-user.js mfa-confirm ' + name);
        break;
      }
      case 'mfa-confirm': {
        if (!name) fail('Benutzername fehlt.');
        const code = await readLine('6-stelliger Code aus der App: ');
        const r = identity.confirmMfa(name, code);
        if (!r.ok) fail('Code ungueltig – MFA nicht aktiviert.');
        out(`✅ MFA fuer "${name}" aktiviert.`);
        out('');
        out('WICHTIG: Wiederherstellungscodes sicher notieren (werden nur EINMAL angezeigt,');
        out('jeder Code ist einmalig verwendbar, falls die Authenticator-App verloren geht):');
        for (const c of r.recoveryCodes) out('   ' + c);
        break;
      }
      case 'mfa-disable': {
        if (!name) fail('Benutzername fehlt.');
        const pw = await readSecret(`Passwort von ${name}: `);
        const code = await readLine('MFA- oder Wiederherstellungscode: ');
        if (identity.disableMfa(name, { password: pw, token: code })) out(`✅ MFA fuer "${name}" deaktiviert.`);
        else fail('Passwort oder Code ungueltig – MFA bleibt aktiv.');
        break;
      }
      case 'recovery-codes': {
        if (!name) fail('Benutzername fehlt.');
        const pw = await readSecret(`Passwort von ${name}: `);
        const codes = identity.regenerateRecoveryCodes(name, { password: pw });
        out('Neue Wiederherstellungscodes (alte sind ungueltig, nur EINMAL angezeigt):');
        for (const c of codes) out('   ' + c);
        break;
      }
      case 'list': {
        const users = identity.listUsers();
        if (!users.length) { out('(keine Benutzer angelegt)'); break; }
        for (const u of users) out(`  ${u.username}\t${u.role}\tMFA:${u.mfaEnabled ? 'an' : 'aus'}\t${u.disabled ? 'DEAKTIVIERT' : 'aktiv'}`);
        break;
      }
      default:
        out('Verwendung: create | passwd | role | disable | mfa-setup | mfa-confirm | mfa-disable | recovery-codes | list');
        out('Beispiel:   node server/cli-user.js create admin --role admin');
    }
  } catch (e) {
    closeInput();
    fail(e.message);
  }
  closeInput();
}

main();
