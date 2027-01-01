'use strict';

/**
 * ai/usage.js – Rate-, Token- und Kostenlimits fuer KI-Anfragen.
 *
 * Grundlage ist die Tabelle ai_usage (m007): nur Metadaten (Zeit, Provider,
 * Modell, Zweck, Token-Zahlen, Kostenschaetzung, Ergebnis) – nie Prompt,
 * Antwort, Key oder Header.
 *
 *   - Rate-Limit: hoechstens maxRequestsPerHour Versuche pro rollender Stunde
 *     (jeder Versuch zaehlt, auch fehlgeschlagene und Wiederholungen).
 *   - Tokenlimit: max_tokens je Anfrage = maxTokensPerRequest; Tagesbudget
 *     dailyTokenLimit (UTC-Tag) inkl. Worst-Case der naechsten Anfrage.
 *   - Kostenlimit (Cloud): Schaetzung aus den beim Provider hinterlegten Preisen
 *     (USD je 1 Mio. Tokens). Ohne Preise ist die Schaetzung unmoeglich ->
 *     fail-closed ('cost-unknown'). monthlyCostLimit 0 = kein Cloud-Budget.
 *     Die offizielle ChatGPT-Abo-Verbindung ist keine API-Abrechnung und
 *     benötigt deshalb keine hinterlegten API-Preise.
 *     Ollama (lokal) verursacht keine Providerkosten.
 * Die Kostenschaetzung ist eine Schaetzung – die Abrechnung des Anbieters ist
 * massgeblich.
 */

const db = require('../db');

const RETENTION_DEFAULT_DAYS = 90;
const LOCAL_PROVIDERS = new Set(['ollama']);

function retentionDays(env = process.env) {
  const n = Number(env.AI_USAGE_RETENTION_DAYS);
  return Number.isFinite(n) ? Math.min(Math.max(32, Math.trunc(n)), 400) : RETENTION_DEFAULT_DAYS;
}

function estimateTokens(text) { return Math.ceil(String(text || '').length / 4); }

function startOfUtcDay(now) { const d = new Date(now); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()); }
function startOfUtcMonth(now) { const d = new Date(now); return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1); }

function isLocal(providerId, prov) {
  if (LOCAL_PROVIDERS.has(providerId)) return true;
  // Lokaler OpenAI-kompatibler Server (LM Studio, vLLM, ...) auf 127.0.0.1
  return providerId === 'openai-compatible' && !!(prov && typeof prov.baseUrl === 'string' && /^http:\/\/127\.0\.0\.1(:\d+)?(\/|$)/.test(prov.baseUrl));
}

function isSubscription(providerId, prov) {
  return providerId === 'openai' && !!(prov && prov.authMode === 'chatgpt-plan');
}

function cost(prov, inputTokens, outputTokens) {
  if (!prov || prov.priceInputPerMTok == null || prov.priceOutputPerMTok == null) return null;
  return (inputTokens * prov.priceInputPerMTok + outputTokens * prov.priceOutputPerMTok) / 1e6;
}

function summary(cfg, { now = Date.now() } = {}) {
  const rows = db.get().listAiUsage({ since: new Date(startOfUtcMonth(now)).toISOString(), limit: 50000 });
  const hourAgo = now - 3600000; const day = startOfUtcDay(now);
  let hourRequests = 0; let dayTokens = 0; let monthCost = 0; let monthRequests = 0;
  for (const r of rows) {
    const t = Date.parse(r.at);
    monthRequests += r.attempts || 1;
    monthCost += r.costEstimate || 0;
    if (t >= hourAgo) hourRequests += r.attempts || 1;
    if (t >= day) dayTokens += (r.inputTokens || 0) + (r.outputTokens || 0);
  }
  return {
    hourRequests, dayTokens, monthRequests, monthCostEstimate: Math.round(monthCost * 10000) / 10000,
    limits: {
      maxRequestsPerHour: cfg.maxRequestsPerHour, maxTokensPerRequest: cfg.maxTokensPerRequest,
      dailyTokenLimit: cfg.dailyTokenLimit, monthlyCostLimit: cfg.monthlyCostLimit,
    },
  };
}

/**
 * Darf die naechste Anfrage raus?
 * @returns {{ok:boolean, reason?:string, summary:object, worstCaseCost:number|null}}
 */
function check(cfg, providerId, { inputTokens = 0, now = Date.now(), attempts = 1 } = {}) {
  const s = summary(cfg, { now });
  const prov = cfg.providers[providerId] || {};
  const maxOut = cfg.maxTokensPerRequest;
  if (s.hourRequests + attempts > cfg.maxRequestsPerHour) return { ok: false, reason: 'rate-limit', summary: s, worstCaseCost: null };
  if (s.dayTokens + inputTokens + maxOut > cfg.dailyTokenLimit) return { ok: false, reason: 'daily-token-limit', summary: s, worstCaseCost: null };
  if (isLocal(providerId, prov) || isSubscription(providerId, prov)) return { ok: true, summary: s, worstCaseCost: 0 };
  if (!(cfg.monthlyCostLimit > 0)) return { ok: false, reason: 'cost-limit', summary: s, worstCaseCost: null };
  const worst = cost(prov, inputTokens, maxOut);
  if (worst == null) return { ok: false, reason: 'cost-unknown', summary: s, worstCaseCost: null };
  if (s.monthCostEstimate + worst * attempts > cfg.monthlyCostLimit) return { ok: false, reason: 'cost-limit', summary: s, worstCaseCost: worst };
  return { ok: true, summary: s, worstCaseCost: worst };
}

const OUTCOMES = new Set(['ok', 'invalid-response', 'provider-error', 'timeout', 'network-error', 'ssrf-blocked', 'tls-error', 'redirect-blocked', 'invalid-key', 'rate-limited-by-provider', 'model-unavailable', 'response-too-large', 'tls-verification-disabled', 'request-rejected', 'schema-mismatch', 'rate-limit', 'cost-limit', 'cost-unknown', 'daily-token-limit']);
const PURPOSES = new Set(['connection-test', 'list-models', 'incident-analysis', 'scheduled-analysis']);

function record(r, { env = process.env, now = Date.now(), cfg = null } = {}) {
  const prov = cfg && cfg.providers ? cfg.providers[r.provider] : null;
  const inputTokens = Math.max(0, Math.trunc(Number(r.inputTokens) || 0));
  const outputTokens = Math.max(0, Math.trunc(Number(r.outputTokens) || 0));
  const c = isLocal(r.provider, prov) || isSubscription(r.provider, prov) ? 0 : (cost(prov, inputTokens, outputTokens) || 0);
  const rec = {
    at: new Date(now).toISOString(),
    provider: String(r.provider).slice(0, 40),
    model: r.model ? String(r.model).slice(0, 128) : null,
    purpose: PURPOSES.has(r.purpose) ? r.purpose : 'incident-analysis',
    inputTokens, outputTokens, costEstimate: Math.round(c * 1e6) / 1e6,
    outcome: OUTCOMES.has(r.outcome) ? r.outcome : 'provider-error',
    attempts: Math.min(Math.max(1, Math.trunc(Number(r.attempts) || 1)), 10),
    durationMs: r.durationMs == null ? null : Math.max(0, Math.trunc(Number(r.durationMs))),
  };
  const store = db.get();
  store.insertAiUsage(rec);
  store.pruneAiUsage({ before: new Date(now - retentionDays(env) * 86400000).toISOString() });
  return rec;
}

module.exports = { check, record, summary, estimateTokens, cost, retentionDays, isLocal, isSubscription };
