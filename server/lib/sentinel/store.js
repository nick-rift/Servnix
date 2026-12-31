'use strict';

/**
 * sentinel/store.js - duenner Adapter auf die Sentinel-Tabellen (db.js,
 * Migration m005_sentinel). Schreibt AUSSCHLIESSLICH in sentinel_incidents und
 * sentinel_runs - nie in events/incidents/actions/blocklist.
 *
 * create(dbModule) erlaubt das Injizieren eines In-Memory-Stores in Tests.
 */

function create(dbModule) {
  const dbm = dbModule || require('../db');
  const d = () => dbm.get();
  return {
    findLatest: (dedupKey) => d().sentinelFindLatestByKey(dedupKey),
    upsert: (inc) => d().sentinelUpsertIncident(inc),
    get: (id) => d().sentinelGetIncident(id),
    list: (limit, opts) => d().sentinelListIncidents(limit, opts),
    insertRun: (r) => d().sentinelInsertRun(r),
    listRuns: (limit) => d().sentinelListRuns(limit),
    pruneRuns: (keep) => d().sentinelPruneRuns(keep),
  };
}

/** In-Memory-Store mit identischer Schnittstelle (Tests, CLI ohne Persistenz). */
function memory() {
  const incidents = [];
  const runs = [];
  return {
    _incidents: incidents,
    _runs: runs,
    findLatest: (k) => [...incidents].reverse().find((i) => i.dedupKey === k) || null,
    upsert(inc) {
      const copy = JSON.parse(JSON.stringify(inc));
      const i = incidents.findIndex((x) => x.incidentId === inc.incidentId);
      if (i >= 0) incidents[i] = copy; else incidents.push(copy);
    },
    get: (id) => incidents.find((x) => x.incidentId === id) || null,
    list(limit = 100, opts = {}) {
      return incidents.filter((x) => (!opts.status || x.status === opts.status) && (!opts.scenarioId || x.scenarioId === opts.scenarioId))
        .slice().reverse().slice(0, limit);
    },
    // wie SQLite (runId UNIQUE) und Datei-Fallback: dieselbe runId nur einmal
    insertRun(r) { if (!runs.some((x) => x.runId === r.runId)) runs.push(JSON.parse(JSON.stringify(r))); },
    listRuns: (limit = 20) => runs.slice().reverse().slice(0, limit),
    pruneRuns(keep = 500) { while (runs.length > keep) runs.shift(); },
  };
}

module.exports = { create, memory };
