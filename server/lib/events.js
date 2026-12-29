'use strict';

/**
 * events.js - einheitliches Ereignismodell fuer Servnix.
 *
 * Jedes Ereignis hat exakt das vorgegebene Format und wird manipulationssicher
 * protokolliert: jeder Eintrag enthaelt den Hash des vorherigen (Hash-Chain).
 * Wird ein Eintrag nachtraeglich veraendert oder entfernt, bricht die Kette -
 * `verifyChain()` deckt das auf. Es werden keine Ereignisse erfunden.
 */

const crypto = require('crypto');
const os = require('os');
const db = require('./db');

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

function serverId() {
  return process.env.SERVNIX_SERVER_ID || os.hostname() || 'servnix';
}

function canonical(e) {
  // Stabile, reihenfolgefeste Repraesentation fuer den Hash.
  return JSON.stringify([
    e.eventId, e.timestamp, e.serverId, e.source, e.type || '', e.severity, e.confidence,
    e.evidence || [], e.affectedService || '', e.affectedProcess || '',
    e.sourceIp || '', e.destinationIp || '', e.recommendedActions || [], e.prevHash || '',
  ]);
}

function hashEvent(e) {
  return crypto.createHash('sha256').update(canonical(e)).digest('hex');
}

/**
 * Normalisiert beliebige Rohdaten ins Ereignismodell. severity/confidence werden
 * validiert (keine erfundenen Werte: fehlt die Confidence, ist sie 0).
 */
function normalize(raw = {}) {
  const severity = SEVERITIES.includes(raw.severity) ? raw.severity : 'info';
  let confidence = Number(raw.confidence);
  if (!Number.isFinite(confidence)) confidence = 0;
  confidence = Math.max(0, Math.min(1, confidence));
  return {
    eventId: raw.eventId || crypto.randomUUID(),
    timestamp: raw.timestamp || new Date().toISOString(),
    serverId: raw.serverId || serverId(),
    source: raw.source || 'unknown',
    type: raw.type || null,
    severity,
    confidence,
    evidence: Array.isArray(raw.evidence) ? raw.evidence : raw.evidence ? [raw.evidence] : [],
    affectedService: raw.affectedService || null,
    affectedProcess: raw.affectedProcess || null,
    sourceIp: raw.sourceIp || null,
    destinationIp: raw.destinationIp || null,
    recommendedActions: Array.isArray(raw.recommendedActions) ? raw.recommendedActions : [],
  };
}

/** Schreibt ein Ereignis mit korrektem prevHash/hash in den Store. */
function record(raw) {
  const e = normalize(raw);
  e.prevHash = db.get().lastEventHash();
  e.hash = hashEvent(e);
  db.get().insertEvent(e);
  return e;
}

function list(limit, opts) {
  return db.get().listEvents(limit, opts);
}

/**
 * Prueft die Hash-Chain aller Ereignisse. Gibt { ok, count, brokenAt } zurueck.
 * brokenAt ist die eventId des ersten manipulierten/luckenhaften Eintrags.
 */
function verifyChain() {
  const all = db.get().allEventsAsc();
  let prev = null;
  for (const e of all) {
    if ((e.prevHash || null) !== (prev || null)) return { ok: false, count: all.length, brokenAt: e.eventId, reason: 'prevHash' };
    const recomputed = hashEvent({ ...e, prevHash: e.prevHash });
    if (recomputed !== e.hash) return { ok: false, count: all.length, brokenAt: e.eventId, reason: 'hash' };
    prev = e.hash;
  }
  return { ok: true, count: all.length, brokenAt: null };
}

module.exports = { record, list, verifyChain, normalize, hashEvent, SEVERITIES, serverId };
