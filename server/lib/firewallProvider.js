'use strict';

/**
 * firewallProvider.js - gemeinsame Abstraktion fuer externe Firewalls.
 *
 * Servnix kann Sperrungen zusaetzlich an eine externe Firewall weitergeben.
 * Statt OPNsense fest zu verdrahten, waehlt dieses Modul anhand von
 * FIREWALL_PROVIDER (opnsense | sophos | none) den aktiven Adapter. Neue
 * Firewalls werden hinzugefuegt, indem man einen Adapter mit demselben kleinen
 * Interface schreibt (isConfigured / testConnection / blockIp / unblockIp) und
 * ihn hier registriert - der Rest von Servnix bleibt unveraendert.
 *
 * Ohne explizite Wahl wird automatisch der erste konfigurierte Adapter genutzt
 * (OPNsense vor Sophos), damit bestehende Setups unveraendert weiterlaufen.
 */

const opnsense = require('./opnsense');
const sophos = require('./sophos');

const ADAPTERS = {
  opnsense: {
    label: 'OPNsense',
    isConfigured: () => opnsense.isConfigured(),
    test: () => opnsense.testConnection(),
    blockIp: (ip) => opnsense.blockIpViaAlias(ip),
    // OPNsense-Unblock ist (noch) nicht automatisiert (Alias-Item-UUID noetig).
    unblockIp: () => Promise.resolve({ ok: false, skipped: true, note: 'OPNsense-Unblock manuell im Alias "servnix_blocklist"' }),
  },
  sophos: {
    label: 'Sophos Firewall',
    isConfigured: () => sophos.isConfigured(),
    test: () => sophos.testConnection(),
    blockIp: (ip) => sophos.blockIpViaGroup(ip),
    unblockIp: (ip) => sophos.unblockIp(ip),
  },
};

/** Liefert den Namen des aktiven Providers ('opnsense' | 'sophos' | 'none'). */
function active() {
  const sel = (process.env.FIREWALL_PROVIDER || '').trim().toLowerCase();
  if (sel && ADAPTERS[sel]) return sel;
  if (sel === 'none') return 'none';
  // Auto-Erkennung: erster konfigurierter Adapter.
  for (const name of Object.keys(ADAPTERS)) {
    if (ADAPTERS[name].isConfigured()) return name;
  }
  return 'none';
}

function label() {
  const a = active();
  return a === 'none' ? 'keine' : ADAPTERS[a].label;
}

function isConfigured() {
  const a = active();
  return a !== 'none' && ADAPTERS[a].isConfigured();
}

async function test() {
  const a = active();
  if (a === 'none') return { provider: 'none', connected: false, error: 'Keine externe Firewall konfiguriert' };
  const res = await ADAPTERS[a].test();
  return { provider: a, label: ADAPTERS[a].label, ...res };
}

async function blockIp(ip) {
  const a = active();
  if (a === 'none') return { ok: false, skipped: true };
  return ADAPTERS[a].blockIp(ip);
}

async function unblockIp(ip) {
  const a = active();
  if (a === 'none') return { ok: false, skipped: true };
  return ADAPTERS[a].unblockIp(ip);
}

module.exports = { active, label, isConfigured, test, blockIp, unblockIp, ADAPTERS };
