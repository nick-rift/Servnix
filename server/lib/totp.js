'use strict';

/**
 * totp.js – TOTP-MFA nach RFC 6238 (HOTP/RFC 4226) mit reinem Node-Crypto.
 * Keine externe Abhaengigkeit. Verwendet HMAC-SHA1, 6 Stellen, 30s-Schritt –
 * kompatibel mit Google Authenticator, Aegis, 1Password usw.
 */

const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Zufaelliges Base32-Secret (Standard 20 Byte = 160 Bit). */
function generateSecret(bytes = 20) {
  return base32Encode(crypto.randomBytes(bytes));
}

function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/=+$/g, '').replace(/\s/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Ungueltiges Base32-Zeichen');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/** HOTP (RFC 4226) fuer einen Zaehler. */
function hotp(secretBuf, counter, digits = 6) {
  const buf = Buffer.alloc(8);
  // 64-Bit-Counter big-endian
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', secretBuf).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

/** TOTP-Code fuer einen Zeitpunkt (ms). */
function totp(secretBase32, { time = Date.now(), step = 30, digits = 6 } = {}) {
  const counter = Math.floor(time / 1000 / step);
  return hotp(base32Decode(secretBase32), counter, digits);
}

/**
 * Prueft einen Token gegen das Secret mit Toleranzfenster (Standard ±1 Schritt
 * = ±30s gegen Uhren-Drift). Zeit-sicherer Vergleich.
 */
function verifyTotp(secretBase32, token, opts = {}) {
  return matchTotp(secretBase32, token, opts) !== null;
}

/**
 * Wie verifyTotp, liefert aber den passenden Zeitschritt (Counter) oder null.
 * Grundlage fuer den Replay-Schutz (RFC 6238, 5.2): ein Counter darf pro
 * Benutzer nur einmal akzeptiert werden. Alle Fenster-Schritte werden geprueft
 * (kein vorzeitiger Abbruch), damit die Laufzeit nicht vom Treffer abhaengt.
 */
function matchTotp(secretBase32, token, { time = Date.now(), step = 30, digits = 6, window = 1 } = {}) {
  if (!secretBase32 || !token) return null;
  const clean = String(token).replace(/\s/g, '');
  if (!/^\d+$/.test(clean) || clean.length !== digits) return null;
  const secretBuf = base32Decode(secretBase32);
  const counter = Math.floor(time / 1000 / step);
  let found = null;
  for (let w = -window; w <= window; w++) {
    const expected = hotp(secretBuf, counter + w, digits);
    if (timingSafeEqualStr(expected, clean) && found === null) found = counter + w;
  }
  return found;
}

function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

/** otpauth://-URL fuer QR-Codes in Authenticator-Apps. */
function otpauthUrl(secretBase32, { label = 'Servnix', issuer = 'Servnix' } = {}) {
  const l = encodeURIComponent(label);
  const params = new URLSearchParams({ secret: secretBase32, issuer, algorithm: 'SHA1', digits: '6', period: '30' });
  return `otpauth://totp/${l}?${params.toString()}`;
}

module.exports = { generateSecret, base32Encode, base32Decode, hotp, totp, verifyTotp, matchTotp, otpauthUrl };
