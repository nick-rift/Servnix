'use strict';

/**
 * collectors.js - sammelt den ECHTEN Ist-Zustand des Servers. Jede Funktion
 * gibt { available, items, error } zurueck: fehlt ein Werkzeug oder die
 * Berechtigung, wird das ehrlich als available:false gemeldet - nie erfunden.
 */

const fs = require('fs');
const path = require('path');
const { run, commandExists } = require('./exec');

async function services() {
  if (!(await commandExists('systemctl'))) return { available: false, items: [], error: 'systemctl nicht vorhanden' };
  const r = await run('systemctl', ['list-units', '--type=service', '--state=running', '--no-legend', '--no-pager', '--plain']);
  if (!r.ok) return { available: false, items: [], error: r.stderr || r.error };
  const items = r.stdout.split('\n').map((l) => l.trim().split(/\s+/)[0]).filter((n) => n && n.endsWith('.service'));
  return { available: true, items };
}

async function containers() {
  const out = [];
  let any = false;
  for (const engine of ['docker', 'podman']) {
    if (!(await commandExists(engine))) continue;
    any = true;
    const r = await run(engine, ['ps', '--format', '{{.Names}}|{{.Image}}|{{.Ports}}']);
    if (!r.ok) continue;
    for (const line of r.stdout.split('\n').filter(Boolean)) {
      const [name, image, ports] = line.split('|');
      out.push({ engine, name, image, ports: ports || '' });
    }
  }
  if (!any) return { available: false, items: [], error: 'weder docker noch podman vorhanden' };
  return { available: true, items: out };
}

async function openPorts() {
  if (!(await commandExists('ss'))) return { available: false, items: [], error: 'ss nicht vorhanden' };
  const r = await run('ss', ['-tulnH']);
  if (!r.ok) return { available: false, items: [], error: r.stderr || r.error };
  const items = [];
  for (const line of r.stdout.split('\n').filter(Boolean)) {
    const cols = line.trim().split(/\s+/);
    const proto = cols[0];
    const local = cols[4] || '';
    const m = local.match(/:(\d+)$/);
    if (m) items.push({ proto, port: Number(m[1]), bind: local });
  }
  // nach Port deduplizieren+sortieren
  const seen = new Map();
  for (const it of items) seen.set(`${it.proto}:${it.port}:${it.bind}`, it);
  return { available: true, items: [...seen.values()].sort((a, b) => a.port - b.port) };
}

function users() {
  try {
    const lines = fs.readFileSync('/etc/passwd', 'utf8').split('\n').filter(Boolean);
    const items = lines.map((l) => {
      const [name, , uid, , , home, shell] = l.split(':');
      return { name, uid: Number(uid), home, shell };
    }).filter((u) => u.uid === 0 || /sh$/.test(u.shell || '')); // root + Login-faehige
    return { available: true, items };
  } catch (err) {
    return { available: false, items: [], error: err.message };
  }
}

function sshKeys() {
  const pw = users();
  if (!pw.available) return { available: false, items: [], error: pw.error };
  const items = [];
  for (const u of pw.items) {
    if (!u.home) continue;
    const ak = path.join(u.home, '.ssh', 'authorized_keys');
    try {
      const keys = fs.readFileSync(ak, 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
      for (const k of keys) {
        const parts = k.split(/\s+/);
        const type = parts[0];
        const comment = parts.slice(2).join(' ') || '(ohne Kommentar)';
        // Fingerprint-aehnliche, stabile Kurz-ID ohne den vollen Key zu speichern.
        const fp = require('crypto').createHash('sha256').update(parts[1] || k).digest('hex').slice(0, 16);
        items.push({ user: u.name, type, comment, fp });
      }
    } catch {
      /* keine authorized_keys oder kein Lesezugriff - kein Fehler, nur nichts */
    }
  }
  return { available: true, items };
}

async function egress() {
  if (!(await commandExists('ss'))) return { available: false, items: [], error: 'ss nicht vorhanden' };
  const r = await run('ss', ['-tanH', 'state', 'established']);
  if (!r.ok) return { available: false, items: [], error: r.stderr || r.error };
  const dests = new Map();
  for (const line of r.stdout.split('\n').filter(Boolean)) {
    const cols = line.trim().split(/\s+/);
    const peer = cols[cols.length - 1] || '';
    const m = peer.match(/^\[?([0-9a-fA-F.:]+)\]?:(\d+)$/);
    if (!m) continue;
    const ip = m[1];
    // lokale/Loopback-Ziele ignorieren
    if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('172.')) continue;
    const key = `${ip}:${m[2]}`;
    dests.set(key, { ip, port: Number(m[2]) });
  }
  return { available: true, items: [...dests.values()] };
}

/** Alle Collectors auf einmal (fuer Baseline & Dashboard). */
async function collectAll() {
  const [svc, cont, ports, egr] = await Promise.all([services(), containers(), openPorts(), egress()]);
  return {
    services: svc,
    containers: cont,
    ports,
    users: users(),
    sshKeys: sshKeys(),
    egress: egr,
    collectedAt: new Date().toISOString(),
  };
}

module.exports = { services, containers, openPorts, users, sshKeys, egress, collectAll };
