'use strict';

/**
 * Gemeinsamer, kurzlebiger Firewall-Nachweis zwischen Root-Agent und
 * nicht-root Dashboard.
 *
 * Das Dashboard darf bewusst kein sudo ausfuehren. Der Agent liest deshalb den
 * echten Host-Zustand und schreibt hier einen kleinen, atomar ersetzten
 * Snapshot. Der Snapshot ist nur ein Nachweis, kein Steuerkanal: Das Dashboard
 * kann ihn lesen, aber keine Firewall-Aktion darueber einschleusen.
 */

const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.SERVNIX_DATA_DIR || path.join(__dirname, '..', 'data');
const STATUS_FILE = path.join(DATA_DIR, 'firewall-status.json');
const MAX_AGE_SECONDS = 120;
const VERSION = 1;

function safeBool(value) {
  return typeof value === 'boolean' ? value : null;
}

function safeNumber(value) {
  return Number.isFinite(Number(value)) ? Number(value) : null;
}

function sanitizePorts(ports) {
  if (!ports || typeof ports !== 'object') return null;
  const out = {
    available: ports.available === true,
    privileged: ports.privileged === true,
    scannedAt: typeof ports.scannedAt === 'string' ? ports.scannedAt : null,
    ports: [],
    unexpectedCount: safeNumber(ports.unexpectedCount),
  };
  if (Array.isArray(ports.ports)) {
    out.ports = ports.ports.slice(0, 2000).map((p) => ({
      proto: typeof p.proto === 'string' ? p.proto : null,
      host: typeof p.host === 'string' ? p.host : null,
      port: safeNumber(p.port),
      process: typeof p.process === 'string' ? p.process : null,
      pid: safeNumber(p.pid),
      user: typeof p.user === 'string' ? p.user : null,
      unit: typeof p.unit === 'string' ? p.unit : null,
      container: typeof p.container === 'string' ? p.container : null,
    }));
  }
  return out;
}

function sanitizeSnapshot(snapshot) {
  const s = snapshot || {};
  const pick = (obj, keys) => {
    const out = {};
    for (const key of keys) {
      if (obj && Object.prototype.hasOwnProperty.call(obj, key)) out[key] = obj[key];
    }
    return out;
  };
  return {
    version: VERSION,
    generatedAt: new Date().toISOString(),
    source: 'servnix-agent',
    servnix: pick(s.servnix, ['active', 'defaultDeny', 'rateLimiting', 'statefulFiltering', 'ruleCount', 'reason']),
    ufw: pick(s.ufw, ['available', 'active', 'running', 'permissionDenied', 'reason', 'error']),
    fail2ban: pick(s.fail2ban, ['available', 'running', 'permissionDenied', 'jails', 'reason', 'error']),
    ddos: {
      synCookiesOn: safeBool(s.ddos && s.ddos.synCookiesOn),
      rpFilterOn: safeBool(s.ddos && s.ddos.rpFilterOn),
      redirectsOff: safeBool(s.ddos && s.ddos.redirectsOff),
      params: s.ddos && s.ddos.params && typeof s.ddos.params === 'object'
        ? pick(s.ddos.params, [
          'net.ipv4.tcp_syncookies',
          'net.ipv4.tcp_max_syn_backlog',
          'net.ipv4.icmp_echo_ignore_broadcasts',
          'net.ipv4.conf.all.rp_filter',
          'net.ipv4.conf.all.accept_redirects',
          'net.ipv4.conf.all.send_redirects',
        ])
        : {},
    },
    ports: sanitizePorts(s.ports),
  };
}

function write(snapshot, { file = STATUS_FILE } = {}) {
  const payload = JSON.stringify(sanitizeSnapshot(snapshot), null, 2);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o750 });
  const tmp = `${file}.${process.pid}.tmp`;
  // wx verhindert, dass ein unerwarteter Symlink als Temp-Datei verwendet wird.
  const fd = fs.openSync(tmp, 'wx', 0o640);
  try {
    fs.writeFileSync(fd, payload, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  // Der Snapshot enthaelt nur Betriebsmetadaten, keine Credentials/Secrets.
  fs.chmodSync(file, 0o640);
  return { ok: true, path: file };
}

function readFresh({ file = STATUS_FILE, now = Date.now(), maxAgeSeconds = MAX_AGE_SECONDS } = {}) {
  try {
    const stat = fs.lstatSync(file);
    if (!stat.isFile()) return null;
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!data || data.version !== VERSION || data.source !== 'servnix-agent') return null;
    const generated = Date.parse(data.generatedAt);
    if (!Number.isFinite(generated)) return null;
    const ageSeconds = Math.max(0, (now - generated) / 1000);
    if (ageSeconds > maxAgeSeconds) return null;
    return { ...data, ageSeconds: Math.round(ageSeconds) };
  } catch {
    return null;
  }
}

function statusFile() {
  return STATUS_FILE;
}

module.exports = {
  DATA_DIR,
  STATUS_FILE,
  MAX_AGE_SECONDS,
  sanitizeSnapshot,
  write,
  readFresh,
  statusFile,
};
