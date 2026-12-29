'use strict';

/**
 * baseline.js - erfasst den "normalen" Zustand des Servers und erkennt
 * Abweichungen (Drift). Kategorien: ports, services, containers, users,
 * sshKeys, egress. Nichts wird bewertet, was nicht wirklich gemessen wurde.
 */

const collectors = require('./collectors');
const db = require('./db');

const CATEGORIES = ['ports', 'services', 'containers', 'users', 'sshKeys', 'egress'];

/** Stabile Schluessel pro Kategorie, damit der Diff aussagekraeftig ist. */
function keyOf(category, item) {
  switch (category) {
    case 'ports': return `${item.proto}:${item.port}`;
    case 'services': return item;
    case 'containers': return `${item.engine}/${item.name}`;
    case 'users': return `${item.name}:${item.uid}`;
    case 'sshKeys': return `${item.user}:${item.fp}`;
    case 'egress': return `${item.ip}:${item.port}`;
    default: return JSON.stringify(item);
  }
}

function itemsFor(snapshot, category) {
  const c = snapshot[category];
  return c && c.available ? c.items : [];
}

/** Nimmt eine frische Baseline auf (aktueller Zustand = Normalzustand). */
async function capture() {
  const snap = await collectors.collectAll();
  const result = {};
  for (const cat of CATEGORIES) {
    const items = itemsFor(snap, cat);
    db.get().saveBaseline(cat, items);
    result[cat] = items.length;
  }
  return { ok: true, captured: result, at: new Date().toISOString() };
}

/** Vergleicht den aktuellen Zustand mit der Baseline. */
async function diff() {
  const snap = await collectors.collectAll();
  const out = { hasBaseline: false, categories: {}, driftCount: 0, at: snap.collectedAt };
  for (const cat of CATEGORIES) {
    const base = db.get().getBaseline(cat);
    const current = itemsFor(snap, cat);
    const available = snap[cat] ? snap[cat].available : false;
    if (!base) {
      out.categories[cat] = { available, baseline: false, added: [], removed: [], current: current.length };
      continue;
    }
    out.hasBaseline = true;
    const baseKeys = new Map(base.items.map((i) => [keyOf(cat, i), i]));
    const curKeys = new Map(current.map((i) => [keyOf(cat, i), i]));
    const added = [];
    const removed = [];
    for (const [k, v] of curKeys) if (!baseKeys.has(k)) added.push(v);
    for (const [k, v] of baseKeys) if (!curKeys.has(k)) removed.push(v);
    out.driftCount += added.length + removed.length;
    out.categories[cat] = { available, baseline: true, capturedAt: base.capturedAt, added, removed, current: current.length };
  }
  return out;
}

module.exports = { capture, diff, CATEGORIES, keyOf };
