'use strict';
/**
 * fw/preflightStatus.js – Ergebnis der Firewall-Vorpruefung vom Root-Agenten an das
 * nicht-root Dashboard (nur Nachweis, kein Steuerkanal).
 *
 * Der Agent prueft beim Start und alle 5 Minuten NUR LESEND und schreibt hier einen
 * bereinigten Snapshot (keine Prozess-Kommandozeilen, keine Umgebungswerte). Er wendet
 * dabei nie etwas an – auch nicht nach einem Neustart.
 */

const fs = require('fs');
const path = require('path');

const VERSION = 1;
const MAX_AGE_SECONDS = 15 * 60;
const INTERVAL_MS = 5 * 60 * 1000;

function file(env = process.env) {
  return path.join(require('../dataDir').resolveDataDir(env), 'firewall-preflight.json');
}

const clip = (s, n = 200) => (typeof s === 'string' ? s.slice(0, n) : s);

function sanitize(r, extra = {}) {
  return {
    version: VERSION, source: 'servnix-agent', generatedAt: new Date().toISOString(),
    ok: !!r.ok, active: !!r.active, configSource: r.configSource || null,
    blockers: (r.blockers || []).slice(0, 100).map((b) => ({ proto: b.proto || null, port: b.port || null, service: clip(b.service), exposure: b.exposure || null, reason: b.reason, message: clip(b.message, 300), suggestion: b.suggestion || null, command: clip(b.command) || null })),
    warnings: (r.warnings || []).slice(0, 100).map((w) => ({ code: w.code, message: clip(w.message, 300), service: clip(w.service) || null, proto: w.proto || null, port: w.port || null, detail: clip(w.detail) || null })),
    endpoints: (r.endpoints || []).slice(0, 300).map((e) => ({ proto: e.proto, port: e.port, exposure: e.exposure, status: e.status, label: clip(e.label), via: e.via })),
    plan: r.plan ? { sshPorts: r.plan.sshPorts, tcpPublic: r.plan.tcpPublic, udpPublic: r.plan.udpPublic, trustedCount: r.plan.trusted.length, allowlistCount: r.plan.allowlist.length, internal: r.plan.internal, containerForward: r.plan.containerForward, protected: r.plan.protected } : null,
    proposal: r.proposal ? { hash: r.proposal.hash, changes: r.proposal.changes, config: r.proposal.config } : null,
    detection: r.detection ? { root: r.detection.root, sources: r.detection.sources, mailcow: r.detection.mailcow.detected, wireguard: r.detection.wireguard.map((w) => ({ iface: clip(w.iface, 32), port: w.port })), dockerContainers: r.detection.docker.containers.length } : null,
    pendingConfirm: extra.pendingConfirm || null,
    error: extra.error || null,
  };
}

function write(snapshot, { target = file() } = {}) {
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o750 });
  const tmp = `${target}.${process.pid}.tmp`;
  try { fs.unlinkSync(tmp); } catch { /* egal */ }
  const fd = fs.openSync(tmp, 'wx', 0o640);
  try { fs.writeFileSync(fd, JSON.stringify(snapshot, null, 2)); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, target);
  fs.chmodSync(target, 0o640);
  return target;
}

function read({ target = file(), now = Date.now() } = {}) {
  try {
    const st = fs.lstatSync(target);
    if (!st.isFile()) return null;
    const d = JSON.parse(fs.readFileSync(target, 'utf8'));
    if (!d || d.version !== VERSION || d.source !== 'servnix-agent') return null;
    const age = (now - Date.parse(d.generatedAt)) / 1000;
    return { ...d, ageSeconds: Math.max(0, Math.round(age)), stale: !(age <= MAX_AGE_SECONDS) };
  } catch { return null; }
}

/** Ein Durchlauf im Agenten: nur lesen, Ergebnis ablegen. */
async function collect({ svc = null, target = file(), env = process.env } = {}) {
  const apply = svc || require('./apply').create({ env });
  let snap;
  try {
    const r = await apply.preflight();
    let pending = null;
    try { const p = JSON.parse(fs.readFileSync(apply.files.pending, 'utf8')); pending = { deadline: p.deadline, token: p.token }; } catch { pending = null; }
    snap = sanitize(r, { pendingConfirm: pending });
  } catch (e) {
    snap = sanitize({ ok: false }, { error: clip(String((e && e.message) || e), 300) });
  }
  write(snap, { target });
  return snap;
}

/** Agent-Job: beim Start und alle 5 Minuten. Wendet nie etwas an. */
function start({ intervalMs = INTERVAL_MS, ...opts } = {}) {
  const run = () => collect(opts).catch((e) => console.error('firewall-preflight:', e && e.message));
  run();
  const t = setInterval(run, intervalMs);
  if (t.unref) t.unref();
  return { stop: () => clearInterval(t), run };
}

module.exports = { VERSION, MAX_AGE_SECONDS, file, sanitize, write, read, collect, start };
