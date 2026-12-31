'use strict';

/**
 * Etappe 7 – oeffentliche Landingpage (website/): alle Bereiche, Pflichtsatz,
 * Status-Badges, echte Screenshots mit Kennzeichnung, keine Links auf private
 * Dashboard-Adressen, keine externen Skripte/Schriften/Tracker.
 */

const fs = require('fs');
const path = require('path');
const { test } = require('node:test');
const assert = require('node:assert');

const SITE = path.join(__dirname, '..', 'website');
const pages = fs.readdirSync(SITE).filter((f) => f.endsWith('.html'));
const read = (f) => fs.readFileSync(path.join(SITE, f), 'utf8');

test('Landingpage: alle Bereiche, Pflichtsatz, alle Status-Badges', () => {
  const s = read('index.html');
  for (const id of ['top', 'product', 'features', 'how', 'sentinel', 'copilot', 'ai', 'availability', 'firewall', 'incidents', 'decisions', 'install', 'docs', 'faq', 'limitations']) {
    assert.match(s, new RegExp(`id="${id}"`), `Bereich ${id}`);
  }
  assert.match(s, /<footer>/);
  assert.ok(s.includes('Servnix improves visibility, detection and controlled response. It is not a guarantee of complete security.'));
  for (const b of ['Available', 'Optional', 'Monitor-only', 'Experimental', 'Planned']) assert.ok(s.includes(`>${b}</span>`), b);
  assert.match(s, /github\.com\/nick-rift\/Servnix/);
  assert.match(s, /<html lang="en">/);
});

test('Bilder vorhanden, mit alt-Text; Beispieldaten sind gekennzeichnet', () => {
  for (const f of pages) {
    const s = read(f);
    for (const m of s.matchAll(/<img\b[^>]*>/g)) {
      assert.match(m[0], /\balt="[^"]*"/, `${f}: ${m[0]}`);
      const src = /src="([^"]+)"/.exec(m[0])[1];
      assert.ok(fs.existsSync(path.join(SITE, src)), `${f}: ${src} fehlt`);
    }
  }
  const s = read('index.html');
  for (const img of ['en-desktop-overview', 'en-desktop-decisions', 'en-mobile-overview']) {
    assert.match(s, new RegExp(`${img}\\.png[\\s\\S]{0,300}Preview data`), `${img}: Beispieldaten markiert`);
  }
  assert.match(s, /Real screenshot/);
});

test('Keine Links auf private Dashboard-Adressen, keine externen Skripte/Schriften/Tracker, keine erfundenen Zahlen', () => {
  for (const f of pages) {
    const s = read(f);
    const hrefs = [...s.matchAll(/(?:href|src|action)="([^"]+)"/g)].map((m) => m[1]);
    for (const h of hrefs) {
      assert.ok(!/^https?:\/\/(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[?::1|0\.0\.0\.0)/i.test(h), `${f}: privater Link ${h}`);
      if (/^https?:\/\//.test(h)) assert.match(h, /^https:\/\/github\.com\/nick-rift\/Servnix/, `${f}: externer Link ${h}`);
    }
    assert.ok(!/<script\b[^>]*src=/i.test(s), `${f}: externes Skript`);
    assert.ok(!/fonts\.googleapis|googletagmanager|analytics|plausible|matomo/i.test(s), `${f}: Tracker/Fremdschrift`);
    assert.ok(!/\b\d{2,3}(?:[.,]\d)?\s?%\s+(of|fewer|less|more)\b|\bcustomers?\b|\btrusted by\b|\bpricing\b|\bcertified\b/i.test(s), `${f}: erfundene Zahlen/Kunden/Preise`);
  }
});

test('Social Preview und Favicon gesetzt', () => {
  const s = read('index.html');
  for (const re of [/property="og:image" content="assets\/og-image\.png"/, /rel="icon" href="assets\/favicon\.svg"/, /name="description"/]) assert.match(s, re);
});

test('Installationsseite: alle Schritte, nur echte Befehle, Node >= 22.5', () => {
  const s = read('install.html');
  for (const id of ['requirements', 'install', 'access', 'ai', 'backup', 'update']) assert.match(s, new RegExp(`id="${id}"`), id);
  for (const cmd of ['npm ci --omit=dev', 'node server/cli-user.js create admin --role admin', 'sudo ./scripts/servnix-services.sh install', 'node server/cli-backup.js create',
    'server/cli-backup.js restore', 'servnix-services.sh uninstall --purge', 'node server/cli-ai.js set-key', 'mfa-confirm', 'DASHBOARD_ALLOWED_NETWORKS']) assert.ok(s.includes(cmd), cmd);
  assert.match(s, /Node\.js 22\.5 or newer/);
  assert.ok(s.includes('Servnix improves visibility, detection and controlled response. It is not a guarantee of complete security.'));
  // jeder genannte Skript-/CLI-Pfad existiert im Repository
  for (const m of s.matchAll(/(?:\.\/)?(scripts\/[\w.-]+\.sh|server\/[\w.-]+\.js)/g)) assert.ok(fs.existsSync(path.join(__dirname, '..', m[1])), m[1]);
});
