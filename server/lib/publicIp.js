'use strict';

/**
 * publicIp.js - ermittelt die feste oeffentliche IP des Servers, unter der der
 * Honeypot (und das Dashboard hinter einem Reverse-Proxy) aus dem Internet
 * erreichbar ist.
 *
 * Reihenfolge:
 *   1. SERVER_PUBLIC_IP / PUBLIC_IP aus der .env (feste IP fest vorgegeben) -
 *      hat IMMER Vorrang und braucht keinen Netzzugriff.
 *   2. automatische Erkennung ueber oeffentliche IP-Echo-Dienste (gecached).
 *
 * Es wird nichts erfunden: schlaegt die Erkennung fehl und ist keine feste IP
 * gesetzt, bleibt der Wert null und das Dashboard zeigt die lokale Adresse.
 */

const https = require('https');

const TTL_MS = 60 * 60 * 1000; // 1 Stunde
const SOURCES = ['https://api.ipify.org', 'https://ifconfig.me/ip', 'https://icanhazip.com'];
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

let cached = null;
let cachedAt = 0;

function envIp() {
  const v = (process.env.SERVER_PUBLIC_IP || process.env.PUBLIC_IP || '').trim();
  return v && IPV4.test(v) ? v : null;
}

function fetchOne(url) {
  return new Promise((resolve) => {
    const req = https.get(url, { timeout: 4000 }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve((data || '').trim()));
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => {
      req.destroy();
      resolve(null);
    });
  });
}

/** Ermittelt die oeffentliche IP (env hat Vorrang), mit Cache. */
async function detect(force = false) {
  const fixed = envIp();
  if (fixed) return fixed;
  if (!force && cached && Date.now() - cachedAt < TTL_MS) return cached;
  for (const url of SOURCES) {
    const ip = await fetchOne(url);
    if (ip && IPV4.test(ip)) {
      cached = ip;
      cachedAt = Date.now();
      return ip;
    }
  }
  return cached; // ggf. alter Cache oder null
}

/** Synchroner Zugriff auf die zuletzt bekannte oeffentliche IP (oder null). */
function current() {
  return envIp() || cached;
}

/** Ist die IP fest aus der .env vorgegeben? */
function isFixed() {
  return Boolean(envIp());
}

module.exports = { detect, current, isFixed, envIp };
