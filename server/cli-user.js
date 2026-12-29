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

const readline = require('node:readline');
const { Writable } = require('node:stream');
const identity = require('./lib/identity');

function out(s) { process.stdout.write(s + '\n'); }
function err(s) { process.stderr.write(s + '\n'); }
function fail(s) { err('Fehler: ' + s); process.exit(1); }

function readSecret(promptText) {
  return new Promise((resolve, reject) => {
    const muted = new Writable({ write(chunk, enc, cb) { if (!muted.silent) process.stderr.write(chunk, enc); cb(); } });
    muted.silent = false;
    const rl = readline.createInterface({ input: process.stdin, output: muted, terminal: true });
    rl.on('error', reject);
    rl.question(promptText, (answer) => { muted.silent = false; process.stderr.write('\n'); rl.close(); resolve(answer); });
    muted.silent = true;
  });
}
function readLine(promptText) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr, terminal: true });
    rl.question(promptText, (a) => { rl.close(); resolve(a.trim()); });
  });
}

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
        const { secret, otpauthUrl } = identity.beginMfaEnrollment(name);
        out('MFA-Enrollment gestartet. In die Authenticator-App eintragen:');
        out('  Secret:     ' + secret);
        out('  otpauth-URL: ' + otpauthUrl);
        out('Danach bestaetigen:  node server/cli-user.js mfa-confirm ' + name);
        break;
      }
      case 'mfa-confirm': {
        if (!name) fail('Benutzername fehlt.');
        const code = await readLine('6-stelliger Code aus der App: ');
        if (identity.confirmMfa(name, code)) out(`✅ MFA fuer "${name}" aktiviert.`);
        else fail('Code ungueltig – MFA nicht aktiviert.');
        break;
      }
      case 'list': {
        const users = identity.listUsers();
        if (!users.length) { out('(keine Benutzer angelegt)'); break; }
        for (const u of users) out(`  ${u.username}\t${u.role}\tMFA:${u.mfaEnabled ? 'an' : 'aus'}\t${u.disabled ? 'DEAKTIVIERT' : 'aktiv'}`);
        break;
      }
      default:
        out('Verwendung: create | passwd | role | disable | mfa-setup | mfa-confirm | list');
        out('Beispiel:   node server/cli-user.js create admin --role admin');
    }
  } catch (e) {
    fail(e.message);
  }
}

main();
