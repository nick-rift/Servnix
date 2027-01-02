'use strict';

/**
 * ai/stateStore.js – nicht sensibler KI-Status, den NUR der Agent schreibt und
 * das Dashboard liest: Key-Status je Provider (configured/source/version –
 * nie der Key), letzter Verbindungstest, abgerufene Modell-Liste und der
 * Startzustand der Dashboard-Übergabe.
 *
 * <Datenordner>/ai-state.json, 0640, Gruppe des Datenordners, atomar unter
 * Sperre geschrieben. Gleiche Lesepruefungen wie ai-config.json.
 */

const path = require('path');
const sfs = require('./fsSecure');

const FILE_NAME = 'ai-state.json';
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$/;
const CODE_RE = /[^a-z0-9:._-]/gi;

function filePath(env = process.env) { return path.join(sfs.dataDir(env), FILE_NAME); }

function read({ env = process.env } = {}) {
  const d = sfs.statDir(sfs.dataDir(env));
  const r = sfs.readJsonChecked(filePath(env), { owners: sfs.sharedOwners(env), forbiddenMode: 0o037, groupGid: d ? d.gid : null });
  const data = r.data || {};
  return {
    keys: data.keys && typeof data.keys === 'object' ? data.keys : {},
    oauth: data.oauth && typeof data.oauth === 'object' ? data.oauth : {},
    tests: data.tests && typeof data.tests === 'object' ? data.tests : {},
    models: data.models && typeof data.models === 'object' ? data.models : {},
    agent: data.agent && typeof data.agent === 'object' ? data.agent : null,
    schedule: data.schedule && typeof data.schedule === 'object' ? data.schedule : null,
    handoff: cleanHandoff(data.handoff),
    problem: r.problem,
  };
}

const code = (v) => (typeof v === 'string' ? v.replace(CODE_RE, '').slice(0, 80) : null);

/** Nur erlaubte, nicht sensible Felder uebernehmen. */
function cleanKeyStatus(s) {
  return { configured: s.configured === true, source: ['environment', 'agent-store'].includes(s.source) ? s.source : null, version: code(s.version), updatedAt: typeof s.updatedAt === 'string' ? s.updatedAt.slice(0, 40) : null, problem: code(s.problem) };
}

function cleanHandoff(s) {
  if (!s || typeof s !== 'object') return null;
  return { ready: s.ready === true, problem: code(s.problem), updatedAt: typeof s.updatedAt === 'string' ? s.updatedAt.slice(0, 40) : null };
}

function cleanTest(t) {
  if (!t || typeof t !== 'object') return null;
  return {
    at: typeof t.at === 'string' ? t.at.slice(0, 40) : null,
    ok: t.ok === true,
    status: ['available', 'unavailable', 'model-unavailable', 'invalid-key', 'not-configured', 'blocked'].includes(t.status) ? t.status : 'unavailable',
    reason: code(t.reason),
    model: typeof t.model === 'string' && MODEL_RE.test(t.model) ? t.model : null,
    fingerprint: typeof t.fingerprint === 'string' ? t.fingerprint.replace(/[^a-f0-9]/g, '').slice(0, 64) : null,
    latencyMs: Number.isFinite(t.latencyMs) ? Math.max(0, Math.round(t.latencyMs)) : null,
  };
}

function mutate(fn, { env = process.env } = {}) {
  const dir = sfs.dataDir(env);
  const d = sfs.statDir(dir);
  if (!d) throw new sfs.SecureFsError('data-dir-missing');
  return sfs.withLock(path.join(dir, 'ai-state.lock'), () => {
    const cur = read({ env });
    const next = { version: 1, keys: { ...cur.keys }, oauth: { ...cur.oauth }, tests: { ...cur.tests }, models: { ...cur.models }, agent: cur.agent, schedule: cur.schedule, handoff: cur.handoff };
    fn(next);
    sfs.atomicWrite(filePath(env), JSON.stringify(next, null, 2), { mode: 0o640, gid: d.gid, env });
    return next;
  });
}

function publishKeys(statusByProvider, { env = process.env, now = Date.now() } = {}) {
  return mutate((s) => {
    for (const [p, st] of Object.entries(statusByProvider || {})) s.keys[p] = cleanKeyStatus(st || {});
    s.agent = { uid: sfs.uid(), updatedAt: new Date(now).toISOString() };
  }, { env });
}

function cleanOAuthStatus(s) {
  if (!s || typeof s !== 'object') return { configured: false, connected: false, source: null, version: null, email: null, scopes: [], expiresAt: null, problem: null };
  return {
    configured: s.configured === true,
    connected: s.connected === true,
    source: s.source === 'agent-oauth' ? s.source : null,
    version: code(s.version),
    email: typeof s.email === 'string' ? s.email.slice(0, 200) : null,
    scopes: Array.isArray(s.scopes) ? s.scopes.filter((v) => typeof v === 'string' && /^[a-z0-9._:-]{1,100}$/i.test(v)).slice(0, 30) : [],
    expiresAt: typeof s.expiresAt === 'string' ? s.expiresAt.slice(0, 40) : null,
    problem: code(s.problem),
  };
}

function publishOAuth(statusByProvider, { env = process.env } = {}) {
  return mutate((s) => {
    for (const [p, st] of Object.entries(statusByProvider || {})) s.oauth[p] = cleanOAuthStatus(st || {});
  }, { env });
}

/** Veröffentlicht nur den nicht sensiblen Startzustand der Agenten-Übergabe. */
function publishHandoff(status, { env = process.env, now = Date.now() } = {}) {
  return mutate((s) => {
    s.handoff = cleanHandoff({ ready: status && status.ready === true, problem: status && status.problem, updatedAt: new Date(now).toISOString() });
  }, { env });
}

function recordTest(provider, result, { env = process.env } = {}) {
  return mutate((s) => { s.tests[provider] = cleanTest(result); }, { env });
}

function recordModels(provider, ids, { env = process.env, now = Date.now() } = {}) {
  return mutate((s) => {
    s.models[provider] = { at: new Date(now).toISOString(), ids: (ids || []).filter((m) => typeof m === 'string' && MODEL_RE.test(m)).slice(0, 500) };
  }, { env });
}

/** Status des Copilot-Zeitplans (nur Codes, Zeiten, Zaehler). */
function recordSchedule(st, { env = process.env } = {}) {
  return mutate((s) => {
    s.schedule = {
      lastRunAt: typeof st.lastRunAt === 'string' ? st.lastRunAt.slice(0, 40) : null,
      nextRunAt: typeof st.nextRunAt === 'string' ? st.nextRunAt.slice(0, 40) : null,
      outcome: code(st.outcome),
      reason: code(st.reason),
      analyzed: Number.isInteger(st.analyzed) ? st.analyzed : 0,
      skippedDuplicates: Number.isInteger(st.skippedDuplicates) ? st.skippedDuplicates : 0,
      candidates: Number.isInteger(st.candidates) ? st.candidates : 0,
    };
  }, { env });
}

function clearProvider(provider, { env = process.env } = {}) {
  return mutate((s) => { delete s.tests[provider]; delete s.models[provider]; }, { env });
}

module.exports = { FILE_NAME, read, publishKeys, publishOAuth, publishHandoff, cleanOAuthStatus, cleanHandoff, recordTest, recordModels, recordSchedule, clearProvider, cleanTest, _filePath: filePath };
