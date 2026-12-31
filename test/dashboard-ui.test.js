'use strict';

/**
 * Etappe 5 – Dashboard: statische Qualitaetsregeln, damit sie nicht wieder
 * verloren gehen. (Browser-Pruefungen fuer Ueberlauf, Console-Fehler usw.
 * laufen getrennt mit Playwright; siehe docs/SERVNIX-INTELLIGENCE-PLAN.md.)
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { test } = require('node:test');
const assert = require('node:assert');

const ROOT = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
const js = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
const css = fs.readFileSync(path.join(ROOT, 'public', 'style.css'), 'utf8');

// I18N-Objekt aus app.js auswerten (nur das Literal, ohne den Rest der App)
const i18nSrc = js.slice(js.indexOf('const I18N = {'), js.indexOf('let lang = localStorage'));
const I18N = vm.runInNewContext(`${i18nSrc.replace('const I18N =', 'I18N =')}; I18N`, { I18N: null });

test('Navigation enthaelt alle Bereiche, jedes Ziel existiert genau einmal', () => {
  const required = { statusHero: 'Overview', availabilityPanel: 'Availability', incidentSection: 'Incidents', intelSection: 'Intelligence', detectSection: 'Detection',
    protCenter: 'Protection', fwCenter: 'Firewall', copilotSection: 'Copilot', decSection: 'Decisions', aiSection: 'AI Providers', auditSection: 'Audit Log', settingsSection: 'Settings' };
  const nav = html.slice(html.indexOf('<nav class="navbar"'), html.indexOf('</nav>'));
  for (const [id, name] of Object.entries(required)) {
    assert.ok(nav.includes(`href="#${id}"`), `Navigation: ${name}`);
    assert.strictEqual((html.match(new RegExp(`id="${id}"`, 'g')) || []).length, 1, `Ziel #${id}`);
  }
  assert.match(nav, /aria-label=/);
  // Reihenfolge der Navigation = Reihenfolge der Seite (Scrollspy)
  const order = [...nav.matchAll(/href="#([^"]+)"/g)].map((m) => m[1]);
  const pos = order.map((id) => html.indexOf(`id="${id}"`));
  assert.deepStrictEqual([...pos].sort((a, b) => a - b), pos);
});

test('Jeder data-i18n-Schluessel existiert auf Deutsch und Englisch', () => {
  const keys = new Set([...html.matchAll(/data-i18n(?:-ph|-aria)?="([^"]+)"/g)].map((m) => m[1]));
  const missing = [];
  for (const k of keys) for (const l of ['de', 'en']) if (I18N[l][k] == null) missing.push(`${l}:${k}`);
  assert.deepStrictEqual(missing, []);
  // keine deutschen Reste in englischen Texten der neuen Bereiche
  for (const k of Object.keys(I18N.en).filter((x) => /^(dec|intel|detect|audit|nav|pmode|sc|src|inc)/.test(x))) {
    assert.ok(!/\b(und|wird|nicht|gesperrt|Vorschau|Freigabe|Ereignisse)\b/.test(I18N.en[k]), `en:${k} = ${I18N.en[k]}`);
  }
});

test('Barrierefreiheit: Skip-Link, main-Ziel, Fokus-Stile, reduzierte Bewegung, lesbarer Nebentext', () => {
  assert.match(html, /<a class="skip-link" href="#main"/);
  assert.match(html, /<main id="main" tabindex="-1">/);
  assert.match(css, /:focus-visible/);
  assert.match(css, /prefers-reduced-motion: reduce\)[\s\S]*?scroll-behavior: auto/);
  const ink3 = /--ink-3:\s*(#[0-9a-f]{6})/i.exec(css)[1];
  const lum = (h) => { const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  const ratio = (lum(ink3) + 0.05) / (lum('#111a2b') + 0.05);
  assert.ok(ratio >= 4.5, `Nebentext-Kontrast ${ratio.toFixed(2)} < 4.5`);
  for (const m of html.matchAll(/<img\b[^>]*>/g)) assert.match(m[0], /\balt="/, m[0]);
  assert.match(js, /setAttribute\('aria-current', 'location'\)/);
});

test('Design: Cyan als Akzent, Emerald nur fuer OK, keine Deko-Emojis, keine Neon-Glows', () => {
  assert.match(css, /--accent:\s*#22d3ee/i);
  assert.match(css, /--ok:\s*#22e3a1/i);
  assert.ok(!/rgba\(0, ?240, ?168/.test(css) && !/#00f0a8/i.test(css + js), 'altes Neon-Gruen');
  assert.ok(!/drop-shadow\(/.test(css), 'Neon-Glow per drop-shadow');
  assert.ok(!/\.btn-ok \{[^}]*--ok/.test(css), 'Aktions-Buttons duerfen nicht als OK-Status gruen sein');
  const decor = /[\u{1F300}-\u{1FAFF}]|[⚙⚠✅🚫]/u;
  assert.ok(!decor.test(html), 'Deko-Emoji in index.html');
  const i18nText = JSON.stringify(I18N);
  assert.ok(!decor.test(i18nText), 'Deko-Emoji in UI-Texten');
});

test('Leerzustaende sind nicht gruen; Login zweisprachig und Recovery-Codes eingebbar', () => {
  assert.ok(!/class="status-ok">\$\{t\('(noConns|noBlocked)'\)/.test(js), 'leere Listen als OK eingefaerbt');
  const login = fs.readFileSync(path.join(ROOT, 'public', 'login.html'), 'utf8');
  const loginJs = fs.readFileSync(path.join(ROOT, 'public', 'login.js'), 'utf8');
  assert.ok(!/pattern="\[0-9\]\*"/.test(login), 'MFA-Feld blockiert Recovery-Codes');
  assert.match(login, /maxlength="20"/);
  for (const k of ['title', 'sub', 'user', 'pass', 'mfa', 'submit']) assert.match(login, new RegExp(`data-t="${k}"`));
  assert.match(loginJs, /de: \{/); assert.match(loginJs, /en: \{/);
});
