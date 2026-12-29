'use strict';

/**
 * availabilityChecks.js – Verfuegbarkeits-Healthchecks im REINEN MONITOR-MODUS.
 *
 * Dieses Modul BEOBACHTET nur. Es fuehrt KEINE Neustarts, KEINE Firewall-
 * Aenderungen und KEINEN Lockdown aus und schreibt nichts am System. Es loggt
 * keine Geheimnisse (keine Tokens/Passwoerter; URLs werden ohne Query gemeldet).
 *
 * Jede Pruefung liefert einen normalisierten Datensatz:
 *   { name, status, timestamp, source, durationMs, detail, error }
 * Status-Werte: ok | warning | critical | unavailable | stale | not_configured
 *
 * Alle Pruefungen nehmen injizierbare Implementierungen (fetchImpl/runImpl/...),
 * damit Fehlerzustaende vollstaendig testbar sind.
 */

const STATUS = Object.freeze({
  OK: 'ok', WARNING: 'warning', CRITICAL: 'critical',
  UNAVAILABLE: 'unavailable', STALE: 'stale', NOT_CONFIGURED: 'not_configured',
  NOT_INSTALLED: 'not_installed',
});

function rec(name, status, { source = 'local', durationMs = 0, detail = null, error = null } = {}) {
  return { name, status, timestamp: new Date().toISOString(), source, durationMs, detail, error };
}

/** URL ohne Query/Secrets fuer die Anzeige. */
function safeUrl(u) {
  try { const x = new URL(u); return x.origin + x.pathname; } catch { return '(ungueltige URL)'; }
}

// --- Klassifizierer (rein, getestet) --------------------------------------

/** HTTP-Ergebnis -> Status. 2xx/3xx ok (langsam -> warning), sonst critical. */
function classifyHttp({ httpStatus, responseMs, error, slowMs = 2000 }) {
  if (error) return STATUS.CRITICAL;
  if (httpStatus == null) return STATUS.CRITICAL;
  if (httpStatus >= 500) return STATUS.CRITICAL;
  if (httpStatus >= 400) return STATUS.WARNING;      // falscher Status, aber Server antwortet
  if (httpStatus >= 200 && httpStatus < 400) return responseMs > slowMs ? STATUS.WARNING : STATUS.OK;
  return STATUS.CRITICAL;
}

/** TLS: abgelaufen -> critical, bald ablaufend -> warning. */
function classifyTls({ valid, daysLeft, error, warnDays = 14 }) {
  if (error) return STATUS.CRITICAL;
  if (valid === false) return STATUS.CRITICAL;
  if (typeof daysLeft === 'number') {
    if (daysLeft <= 0) return STATUS.CRITICAL;
    if (daysLeft <= warnDays) return STATUS.WARNING;
  }
  return STATUS.OK;
}

/** Ressourcen -> hoechster Schweregrad ueber CPU/RAM/Disk/Conns/SYN_RECV. */
function classifyResources(r = {}, th = {}) {
  const t = {
    cpuWarn: 80, cpuCrit: 95, ramWarn: 85, ramCrit: 95,
    diskWarn: 85, diskCrit: 95, synRecvWarn: 500, synRecvCrit: 2000,
    connWarn: 5000, connCrit: 20000, ...th,
  };
  const checks = [
    ['cpuPct', t.cpuWarn, t.cpuCrit], ['ramPct', t.ramWarn, t.ramCrit],
    ['diskPct', t.diskWarn, t.diskCrit], ['synRecv', t.synRecvWarn, t.synRecvCrit],
    ['connections', t.connWarn, t.connCrit],
  ];
  let worst = STATUS.OK;
  const reasons = [];
  for (const [key, warn, crit] of checks) {
    const v = Number(r[key]);
    if (!isFinite(v)) continue;
    if (v >= crit) { worst = STATUS.CRITICAL; reasons.push(`${key}=${v} (kritisch >=${crit})`); }
    else if (v >= warn && worst !== STATUS.CRITICAL) { worst = STATUS.WARNING; reasons.push(`${key}=${v} (Warnung >=${warn})`); }
  }
  return { status: worst, reasons };
}

/**
 * Agent-Heartbeat: zu alt -> STALE (und NIE als aktiv anzeigen). Fehlt die Zeit
 * ganz -> UNAVAILABLE.
 */
function classifyAgent({ lastHeartbeat, intervalSec = 30, now = Date.now(), staleFactor = 2.5 }) {
  if (!lastHeartbeat) return { status: STATUS.UNAVAILABLE, active: false, ageSec: null };
  const ageSec = Math.max(0, (now - new Date(lastHeartbeat).getTime()) / 1000);
  const stale = ageSec > intervalSec * staleFactor;
  return { status: stale ? STATUS.STALE : STATUS.OK, active: !stale, ageSec: Math.round(ageSec) };
}

/**
 * Gesamt-Verfuegbarkeit der Webseite: LOKAL allein darf NIE "erreichbar" melden.
 * reachable=true nur, wenn ein externer Probe-Dienst OK meldet.
 */
function aggregateWebsite({ local, external }) {
  const localOk = local && local.status === STATUS.OK;
  if (!external || external.status === STATUS.NOT_CONFIGURED) {
    return {
      reachable: null,                 // unbekannt – NICHT gruen
      status: STATUS.NOT_CONFIGURED,
      label: 'externe Pruefung nicht eingerichtet',
      localStatus: local ? local.status : STATUS.UNAVAILABLE,
      note: localOk ? 'lokal OK, aber extern nicht bestaetigt' : 'lokal nicht OK',
    };
  }
  if (external.status === STATUS.OK) {
    return { reachable: true, status: STATUS.OK, label: 'Webseite erreichbar (extern bestaetigt)', localStatus: local ? local.status : null };
  }
  return { reachable: false, status: STATUS.CRITICAL, label: 'Webseite extern NICHT erreichbar', localStatus: local ? local.status : null };
}

/** Schlechtester Status einer Liste (fuer eine Gesamtampel). */
function worstStatus(statuses) {
  // not_installed/not_configured/unavailable sind INFORMATIV, nicht kritisch –
  // sie duerfen die Gesamtampel in Dev/Test nicht faelschlich auf rot ziehen.
  const order = [STATUS.OK, STATUS.NOT_INSTALLED, STATUS.NOT_CONFIGURED, STATUS.UNAVAILABLE, STATUS.WARNING, STATUS.STALE, STATUS.CRITICAL];
  let worst = STATUS.OK;
  for (const s of statuses) if (order.indexOf(s) > order.indexOf(worst)) worst = s;
  return worst;
}

// --- Pruefungen (injizierbare Implementierungen) --------------------------

/** HTTP/HTTPS-Check mit festem Timeout. fetchImpl(url, {signal}) -> {status}. */
async function checkHttp(url, { timeoutMs = 5000, slowMs = 2000, fetchImpl = globalThis.fetch, source = 'local' } = {}) {
  if (!url) return rec('http', STATUS.NOT_CONFIGURED, { source, detail: 'keine URL konfiguriert' });
  const t0 = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { signal: ctrl.signal, redirect: 'manual' });
    const durationMs = Date.now() - t0;
    const status = classifyHttp({ httpStatus: res.status, responseMs: durationMs, slowMs });
    return rec('http', status, { source, durationMs, detail: { url: safeUrl(url), httpStatus: res.status } });
  } catch (e) {
    const durationMs = Date.now() - t0;
    const timedOut = e && (e.name === 'AbortError');
    return rec('http', STATUS.CRITICAL, { source, durationMs, detail: { url: safeUrl(url) }, error: timedOut ? 'Timeout' : (e && e.message) || 'Verbindungsfehler' });
  } finally { clearTimeout(timer); }
}

/** TLS-Check. tlsImpl(host, port, {timeoutMs}) -> {valid, daysLeft}. */
async function checkTls(host, port = 443, { timeoutMs = 5000, warnDays = 14, tlsImpl, source = 'local' } = {}) {
  if (!host) return rec('tls', STATUS.NOT_CONFIGURED, { source, detail: 'kein Host konfiguriert' });
  if (!tlsImpl) return rec('tls', STATUS.UNAVAILABLE, { source, detail: 'TLS-Pruefung nicht verfuegbar' });
  const t0 = Date.now();
  try {
    const r = await tlsImpl(host, port, { timeoutMs });
    return rec('tls', classifyTls({ valid: r.valid, daysLeft: r.daysLeft, warnDays }), { source, durationMs: Date.now() - t0, detail: { host, daysLeft: r.daysLeft } });
  } catch (e) {
    return rec('tls', STATUS.CRITICAL, { source, durationMs: Date.now() - t0, detail: { host }, error: (e && e.message) || 'TLS-Fehler' });
  }
}

/**
 * Reine systemd-Klassifizierung (fail-safe, kein falsches Rot in Dev/Test):
 *   - systemctl/Berechtigung fehlt       -> UNAVAILABLE  ("Nicht verfügbar")
 *   - Unit nicht vorhanden (not-found)   -> NOT_INSTALLED ("Nicht installiert")
 *   - geladen & active                   -> OK
 *   - geladen & activating/reloading     -> WARNING
 *   - geladen & failed/inactive          -> CRITICAL  (nur wenn installiert!)
 */
function classifySystemd({ available, permissionDenied, loadState, activeState }) {
  if (available === false) return STATUS.UNAVAILABLE;
  if (permissionDenied) return STATUS.UNAVAILABLE;
  const load = String(loadState || '').toLowerCase();
  if (load === 'not-found' || load === 'masked' || load === '') return STATUS.NOT_INSTALLED;
  const act = String(activeState || '').toLowerCase();
  if (act === 'active') return STATUS.OK;
  if (act === 'activating' || act === 'reloading') return STATUS.WARNING;
  // installiert, aber nicht aktiv -> das ist ein echter kritischer Zustand
  if (act === 'failed' || act === 'inactive' || act === 'deactivating') return STATUS.CRITICAL;
  return STATUS.UNAVAILABLE; // unbekannter Zustand -> lieber nicht rot
}

/**
 * systemd-Dienststatus. probeImpl(unit) liefert
 *   { available, permissionDenied, loadState, activeState }.
 */
async function checkSystemd(unit, { probeImpl, source = 'local' } = {}) {
  if (!unit) return rec('systemd:' + unit, STATUS.NOT_CONFIGURED, { source });
  if (!probeImpl) return rec('systemd:' + unit, STATUS.UNAVAILABLE, { source });
  const t0 = Date.now();
  try {
    const p = await probeImpl(unit);
    const status = classifySystemd(p || {});
    const detail = { loadState: (p && p.loadState) || null, activeState: (p && p.activeState) || null };
    const err = status === STATUS.UNAVAILABLE && p && p.permissionDenied ? 'keine Berechtigung'
      : status === STATUS.UNAVAILABLE && p && p.available === false ? 'systemd nicht verfügbar' : null;
    return rec('systemd:' + unit, status, { source, durationMs: Date.now() - t0, detail, error: err });
  } catch (e) {
    return rec('systemd:' + unit, STATUS.UNAVAILABLE, { source, durationMs: Date.now() - t0, error: (e && e.message) || 'Fehler' });
  }
}

/** Ressourcen-Check. readImpl() -> {cpuPct,ramPct,diskPct,synRecv,connections}. */
async function checkResources({ readImpl, thresholds, source = 'local' } = {}) {
  if (!readImpl) return rec('resources', STATUS.UNAVAILABLE, { source });
  const t0 = Date.now();
  try {
    const r = await readImpl();
    const { status, reasons } = classifyResources(r, thresholds);
    return rec('resources', status, { source, durationMs: Date.now() - t0, detail: { ...r, reasons } });
  } catch (e) {
    return rec('resources', STATUS.UNAVAILABLE, { source, durationMs: Date.now() - t0, error: (e && e.message) || 'Fehler' });
  }
}

/** Datenbank-Healthcheck mit festem Timeout. pingImpl({timeoutMs}) -> {ok}. */
async function checkDatabase({ pingImpl, timeoutMs = 3000, source = 'local' } = {}) {
  if (!pingImpl) return rec('database', STATUS.NOT_CONFIGURED, { source, detail: 'keine DB konfiguriert' });
  const t0 = Date.now();
  try {
    const r = await Promise.race([
      pingImpl({ timeoutMs }),
      new Promise((_, rej) => setTimeout(() => rej(new Error('Timeout')), timeoutMs)),
    ]);
    return rec('database', r && r.ok ? STATUS.OK : STATUS.CRITICAL, { source, durationMs: Date.now() - t0 });
  } catch (e) {
    return rec('database', STATUS.CRITICAL, { source, durationMs: Date.now() - t0, error: (e && e.message) || 'DB-Fehler' });
  }
}

/** Externer Probe-Check. Ohne Endpunkt: NOT_CONFIGURED (nie gruen). */
async function checkExternalProbe(endpoint, { timeoutMs = 5000, fetchImpl = globalThis.fetch } = {}) {
  if (!endpoint) return rec('external-probe', STATUS.NOT_CONFIGURED, { source: 'external', detail: 'externe Pruefung nicht eingerichtet' });
  const t0 = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(endpoint, { signal: ctrl.signal });
    const durationMs = Date.now() - t0;
    // Der externe Probe-Dienst meldet die Erreichbarkeit der Zielseite.
    const status = classifyHttp({ httpStatus: res.status, responseMs: durationMs });
    return rec('external-probe', status, { source: 'external', durationMs, detail: { httpStatus: res.status } });
  } catch (e) {
    const timedOut = e && e.name === 'AbortError';
    return rec('external-probe', STATUS.CRITICAL, { source: 'external', durationMs: Date.now() - t0, error: timedOut ? 'Timeout' : (e && e.message) || 'nicht erreichbar' });
  } finally { clearTimeout(timer); }
}

module.exports = {
  STATUS, rec, safeUrl,
  classifyHttp, classifyTls, classifyResources, classifyAgent, classifySystemd, aggregateWebsite, worstStatus,
  checkHttp, checkTls, checkSystemd, checkResources, checkDatabase, checkExternalProbe,
};
