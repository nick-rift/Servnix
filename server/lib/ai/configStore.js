'use strict';

/**
 * ai/configStore.js – Provider-Konfiguration (ohne Keys!), geteilt zwischen
 * Dashboard (schreibt, nicht-root) und Agent (liest, root).
 *
 * Speicherort: <Datenordner>/ai-config.json
 *   - Rechte 0640, Gruppe = Gruppe des Datenordners (setgid-Ordner des
 *     Installers). Nie Gruppen-schreibbar, nie fuer "andere" lesbar.
 *   - Eigentuemer darf sein: aktueller Prozess, root, Eigentuemer des
 *     Datenordners. Fremde Eigentuemer, Symlinks, zu offene Rechte oder fremde
 *     Gruppe -> Datei wird ignoriert (Standards aus der Umgebung, fail-closed).
 *   - Schreiben atomar (fsSecure.atomicWrite) unter prozessuebergreifender
 *     Sperre (ai-config.lock), damit parallele Aenderungen nichts verlieren.
 * Nur das Dashboard (bzw. die CLI) schreibt diese Datei. Testergebnisse und
 * Modell-Listen schreibt der Agent separat (ai/stateStore.js).
 *
 * Harte Grenze: AI_FORCE_DISABLED=true (nur Umgebung) schaltet jede
 * KI-Anfrage ab – unabhaengig vom Dashboard. Ebenso sind die lokalen
 * Ausnahmen (Ollama, lokaler OpenAI-kompatibler Server auf 127.0.0.1) nur per
 * Umgebung freischaltbar, nie ueber das Dashboard.
 *
 * Alle Werte werden validiert; unbekannte Felder werden verworfen.
 */

const path = require('path');
const crypto = require('crypto');
const sfs = require('./fsSecure');

const PROVIDER_IDS = Object.freeze(['openai', 'anthropic', 'google-gemini', 'ollama', 'openai-compatible']);
const FILE_NAME = 'ai-config.json';
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/;
const ID_RE = /^[A-Za-z0-9._:-]{8,256}$/;
const EMAIL_RE = /^[^@\s]{1,200}@[^@\s]{1,200}$/;

const LIMITS = Object.freeze({
  analysisIntervalMinutes: { min: 15, max: 1440, def: 60 },
  maxTokensPerRequest: { min: 64, max: 8192, def: 1024 },
  dailyTokenLimit: { min: 1000, max: 5000000, def: 50000 },
  maxRequestsPerHour: { min: 1, max: 500, def: 20 },
  timeoutSeconds: { min: 5, max: 120, def: 30 },
  maxRetries: { min: 0, max: 3, def: 1 },
  monthlyCostLimit: { min: 0, max: 10000, def: 5 },
});

class ConfigError extends Error {
  constructor(code, field) { super(code); this.code = code; this.field = field || null; }
}

function dataDir(env) { return require('../dataDir').resolveDataDir(env); }
function filePath(env = process.env) { return path.join(dataDir(env), FILE_NAME); }
const bool = (v) => String(v || '').toLowerCase() === 'true';

function clampInt(v, spec) {
  const n = Number(v);
  if (!Number.isFinite(n)) return spec.def;
  return Math.min(Math.max(spec.min, Math.round(n)), spec.max);
}

function envDefaults(env) {
  const provider = PROVIDER_IDS.includes(env.AI_PROVIDER) ? env.AI_PROVIDER : null;
  const providers = {};
  if (provider) {
    providers[provider] = {
      model: MODEL_RE.test(String(env.AI_MODEL || '')) ? env.AI_MODEL : null,
      baseUrl: provider === 'openai-compatible' && env.AI_BASE_URL ? String(env.AI_BASE_URL) : null,
    };
  }
  return {
    enabled: bool(env.AI_ENABLED) && String(env.AI_MODE || 'rules-only') === 'ai',
    activeProvider: provider,
    privacyMode: env.AI_PRIVACY_MODE === 'standard' ? 'standard' : 'strict',
    // Geplante Copilot-Analysen: Standard aus; zusaetzlich braucht der Zeitplan
    // AI_ENABLED=true in der Server-Umgebung des Agenten (ai/copilotSchedule.js).
    scheduledAnalysis: false,
    analysisIntervalMinutes: clampInt(env.AI_ANALYSIS_INTERVAL_MINUTES, LIMITS.analysisIntervalMinutes),
    maxTokensPerRequest: clampInt(env.AI_MAX_TOKENS_PER_REQUEST, LIMITS.maxTokensPerRequest),
    dailyTokenLimit: clampInt(env.AI_DAILY_TOKEN_LIMIT, LIMITS.dailyTokenLimit),
    maxRequestsPerHour: clampInt(env.AI_MAX_REQUESTS_PER_HOUR, LIMITS.maxRequestsPerHour),
    timeoutSeconds: clampInt(env.AI_TIMEOUT_SECONDS, LIMITS.timeoutSeconds),
    maxRetries: clampInt(env.AI_MAX_RETRIES, LIMITS.maxRetries),
    monthlyCostLimit: Number.isFinite(Number(env.AI_MONTHLY_COST_LIMIT)) && env.AI_MONTHLY_COST_LIMIT !== undefined && env.AI_MONTHLY_COST_LIMIT !== ''
      ? Math.min(Math.max(0, Number(env.AI_MONTHLY_COST_LIMIT)), LIMITS.monthlyCostLimit.max) : LIMITS.monthlyCostLimit.def,
    providers,
  };
}

function readFileConfig(env) {
  const d = sfs.statDir(dataDir(env));
  return sfs.readJsonChecked(filePath(env), { owners: sfs.sharedOwners(env), forbiddenMode: 0o037, groupGid: d ? d.gid : null });
}

function validPrice(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0 || n > 10000) throw new ConfigError('invalid-price');
  return Math.round(n * 1e6) / 1e6;
}

function normalizeProvider(id, p) {
  const out = { model: null, baseUrl: null, priceInputPerMTok: null, priceOutputPerMTok: null, authMode: id === 'openai' ? 'api-key' : null, chatgptClientId: null, chatgptHostId: null, chatgptEmail: null };
  if (!p || typeof p !== 'object') return out;
  if (p.model != null && p.model !== '') {
    if (!MODEL_RE.test(String(p.model))) throw new ConfigError('invalid-model', 'model');
    out.model = String(p.model);
  }
  if (id === 'openai-compatible' && p.baseUrl) {
    const s = String(p.baseUrl).trim().replace(/\/+$/, '');
    if (s.length > 2048) throw new ConfigError('invalid-url', 'baseUrl');
    out.baseUrl = s;
  }
  out.priceInputPerMTok = validPrice(p.priceInputPerMTok);
  out.priceOutputPerMTok = validPrice(p.priceOutputPerMTok);
  if (id === 'openai') {
    out.authMode = p.authMode === 'chatgpt-plan' ? 'chatgpt-plan' : 'api-key';
    if (p.chatgptClientId && ID_RE.test(String(p.chatgptClientId))) out.chatgptClientId = String(p.chatgptClientId);
    if (p.chatgptHostId && ID_RE.test(String(p.chatgptHostId))) out.chatgptHostId = String(p.chatgptHostId);
    if (p.chatgptEmail && EMAIL_RE.test(String(p.chatgptEmail))) out.chatgptEmail = String(p.chatgptEmail).slice(0, 200);
  }
  return out;
}

function normalize(raw, env) {
  const d = envDefaults(env);
  const c = raw && typeof raw === 'object' ? raw : {};
  const out = {
    version: 1,
    revision: Number.isInteger(c.revision) && c.revision >= 0 ? c.revision : 0,
    enabled: typeof c.enabled === 'boolean' ? c.enabled : d.enabled,
    activeProvider: PROVIDER_IDS.includes(c.activeProvider) ? c.activeProvider : (c.activeProvider === null ? null : d.activeProvider),
    privacyMode: c.privacyMode === 'standard' || c.privacyMode === 'strict' ? c.privacyMode : d.privacyMode,
    scheduledAnalysis: c.scheduledAnalysis === true,
    monthlyCostLimit: c.monthlyCostLimit != null && Number.isFinite(Number(c.monthlyCostLimit))
      ? Math.min(Math.max(0, Number(c.monthlyCostLimit)), LIMITS.monthlyCostLimit.max) : d.monthlyCostLimit,
    providers: {},
  };
  for (const k of ['analysisIntervalMinutes', 'maxTokensPerRequest', 'dailyTokenLimit', 'maxRequestsPerHour', 'timeoutSeconds', 'maxRetries']) {
    out[k] = c[k] != null ? clampInt(c[k], LIMITS[k]) : d[k];
  }
  const src = c.providers && typeof c.providers === 'object' ? c.providers : d.providers;
  for (const id of PROVIDER_IDS) {
    if (src[id]) {
      try { out.providers[id] = normalizeProvider(id, src[id]); } catch { /* defekter Eintrag wird verworfen */ }
    }
  }
  return out;
}

/** Effektive Konfiguration (nie mit Keys). */
function load({ env = process.env } = {}) {
  const r = readFileConfig(env);
  const cfg = normalize(r.data, env);
  cfg.source = r.data ? 'file' : 'env';
  cfg.fileProblem = r.problem;
  cfg.forceDisabled = bool(env.AI_FORCE_DISABLED);
  cfg.localAllowed = {
    ollama: bool(env.AI_OLLAMA_ALLOWED),
    'openai-compatible': bool(env.AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED),
  };
  return cfg;
}

function stripRuntime(cfg) {
  const { source, fileProblem, forceDisabled, localAllowed, ...rest } = cfg;
  return rest;
}

function writeConfig(cfg, env) {
  const clean = normalize(stripRuntime(cfg), env);
  clean.revision = (Number(cfg.revision) || 0) + 1;
  const d = sfs.statDir(dataDir(env));
  sfs.atomicWrite(filePath(env), JSON.stringify(clean, null, 2), { mode: 0o640, gid: d ? d.gid : null, env });
}

/** Lesen-Aendern-Schreiben unter prozessuebergreifender Sperre. */
function mutate(fn, { env = process.env } = {}) {
  if (sfs.readOnly(env)) throw new ConfigError('read-only');
  const dir = dataDir(env);
  if (!sfs.statDir(dir)) throw new ConfigError('data-dir-missing');
  sfs.withLock(path.join(dir, 'ai-config.lock'), () => {
    const cfg = load({ env });
    fn(cfg);
    writeConfig(cfg, env);
  });
  return load({ env });
}

function save(cfg, { env = process.env } = {}) {
  return mutate((cur) => { Object.assign(cur, stripRuntime(cfg)); }, { env });
}

/**
 * Aenderungen anwenden (validiert). patch: { enabled, activeProvider, privacyMode, scheduledAnalysis,
 * analysisIntervalMinutes, maxTokensPerRequest, dailyTokenLimit, maxRequestsPerHour,
 * timeoutSeconds, maxRetries, monthlyCostLimit }
 */
function applySettings(patch, { env = process.env } = {}) {
  const p = patch && typeof patch === 'object' ? patch : {};
  // Erst vollstaendig validieren, dann unter Sperre schreiben.
  if ('enabled' in p && typeof p.enabled !== 'boolean') throw new ConfigError('invalid-value', 'enabled');
  if ('activeProvider' in p && p.activeProvider !== null && !PROVIDER_IDS.includes(p.activeProvider)) throw new ConfigError('unknown-provider', 'activeProvider');
  if ('privacyMode' in p && !['strict', 'standard'].includes(p.privacyMode)) throw new ConfigError('invalid-value', 'privacyMode');
  if ('scheduledAnalysis' in p && typeof p.scheduledAnalysis !== 'boolean') throw new ConfigError('invalid-value', 'scheduledAnalysis');
  const nums = {};
  for (const k of Object.keys(LIMITS)) {
    if (!(k in p)) continue;
    const n = Number(p[k]);
    if (p[k] === null || p[k] === '' || !Number.isFinite(n) || n < LIMITS[k].min || n > LIMITS[k].max) throw new ConfigError('out-of-range', k);
    nums[k] = k === 'monthlyCostLimit' ? Math.round(n * 100) / 100 : Math.round(n);
  }
  return mutate((cfg) => {
    if ('enabled' in p) cfg.enabled = p.enabled;
    if ('activeProvider' in p) cfg.activeProvider = p.activeProvider;
    if ('privacyMode' in p) cfg.privacyMode = p.privacyMode;
    if ('scheduledAnalysis' in p) cfg.scheduledAnalysis = p.scheduledAnalysis;
    Object.assign(cfg, nums);
  }, { env });
}

/** Fingerabdruck der verbindungsrelevanten Werte (Modell, URL, Key-Quelle). */
function fingerprint(id, prov, keyMarker) {
  return crypto.createHash('sha256').update(JSON.stringify([id, prov.model || '', prov.baseUrl || '', prov.authMode || 'api-key', prov.chatgptClientId || '', prov.chatgptHostId || '', keyMarker || ''])).digest('hex').slice(0, 32);
}

/** Provider-Eintrag aendern; Modell-/URL-Aenderung setzt den Teststatus zurueck. */
function upsertProvider(id, patch, { env = process.env } = {}) {
  if (!PROVIDER_IDS.includes(id)) throw new ConfigError('unknown-provider');
  const p = patch && typeof patch === 'object' ? patch : {};
  if ('model' in p && p.model !== null && !MODEL_RE.test(String(p.model))) throw new ConfigError('invalid-model', 'model');
  if ('baseUrl' in p && id !== 'openai-compatible' && p.baseUrl) throw new ConfigError('base-url-not-allowed', 'baseUrl');
  if ('baseUrl' in p && p.baseUrl && String(p.baseUrl).length > 2048) throw new ConfigError('invalid-url', 'baseUrl');
  if (id === 'openai') {
    if ('authMode' in p && !['api-key', 'chatgpt-plan'].includes(p.authMode)) throw new ConfigError('invalid-auth-mode', 'authMode');
    for (const k of ['chatgptClientId', 'chatgptHostId']) if (k in p && p[k] !== null && p[k] !== '' && !ID_RE.test(String(p[k]))) throw new ConfigError('invalid-oauth-id', k);
    if ('chatgptEmail' in p && p.chatgptEmail !== null && p.chatgptEmail !== '' && !EMAIL_RE.test(String(p.chatgptEmail))) throw new ConfigError('invalid-oauth-email', 'chatgptEmail');
  }
  const prices = {};
  if ('priceInputPerMTok' in p) prices.priceInputPerMTok = validPrice(p.priceInputPerMTok);
  if ('priceOutputPerMTok' in p) prices.priceOutputPerMTok = validPrice(p.priceOutputPerMTok);
  return mutate((cfg) => {
    const cur = cfg.providers[id] || normalizeProvider(id, {});
    const next = { ...cur, ...prices };
    if ('model' in p) next.model = p.model === null || p.model === '' ? null : String(p.model);
    if ('baseUrl' in p) next.baseUrl = p.baseUrl ? String(p.baseUrl).trim().replace(/\/+$/, '') : null;
    if (id === 'openai') {
      if ('authMode' in p) next.authMode = p.authMode || 'api-key';
      if ('chatgptClientId' in p) next.chatgptClientId = p.chatgptClientId ? String(p.chatgptClientId) : null;
      if ('chatgptHostId' in p) next.chatgptHostId = p.chatgptHostId ? String(p.chatgptHostId) : null;
      if ('chatgptEmail' in p) next.chatgptEmail = p.chatgptEmail ? String(p.chatgptEmail).slice(0, 200) : null;
    }
    cfg.providers[id] = next;
  }, { env });
}

function removeProvider(id, { env = process.env } = {}) {
  if (!PROVIDER_IDS.includes(id)) throw new ConfigError('unknown-provider');
  return mutate((cfg) => {
    delete cfg.providers[id];
    if (cfg.activeProvider === id) { cfg.activeProvider = null; cfg.enabled = false; }
  }, { env });
}

module.exports = {
  PROVIDER_IDS, LIMITS, MODEL_RE, FILE_NAME, ConfigError,
  load, save, applySettings, upsertProvider, removeProvider, fingerprint, _filePath: filePath,
};
