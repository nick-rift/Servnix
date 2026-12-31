'use strict';

/**
 * blocklist.js - persistente IP-Blockliste. Zentrale Quelle der Wahrheit fuer
 * "wer ist gesperrt" - genutzt vom Dashboard (App-Ebene), vom Guard
 * (server/guard.js) und synchronisiert best-effort mit der Servnix-nftables-
 * Firewall (Sets "blackhole_v4"/"blackhole_v6") sowie optional mit OPNsense.
 *
 * Wichtig fuer Ehrlichkeit: Ein Sperren auf App-Ebene (diese Datei) schuetzt
 * nur das Servnix-Dashboard selbst. Der eigentliche, wirksame Schutz fuer den
 * GESAMTEN Server (inkl. Webserver auf Port 80/443) passiert erst, wenn die
 * IP zusaetzlich in die nftables-"blackhole_v4"-Menge eingetragen wird - das
 * blockt den Traffic schon auf Netzwerkebene, bevor er irgendeinen Dienst
 * erreicht. Deshalb versucht blockIp() IMMER auch den nftables-Sync.
 */

const fs = require('fs');
const path = require('path');
const net = require('net');
const { run } = require('./exec');
const firewall = require('./firewallProvider');
const allowlistLib = require('./allowlist');
const protectionMode = require('./protectionMode');
const fwCommandQueue = require('./fwCommandQueue');
let events = null; // lazy, um Zyklen/Ladefehler nie das Sperren brechen zu lassen
function eventStore() {
  if (events === null) { try { events = require('./events'); } catch { events = false; } }
  return events || null;
}

// Grobe Zuordnung Event-Typ -> Schweregrad fuer das einheitliche Ereignismodell.
const SEVERITY_BY_TYPE = {
  block: 'high', 'shield-engage': 'critical', 'usb-blocked': 'high', 'usb-block-failed': 'medium',
  'login-bruteforce': 'high', 'web-attack': 'high', 'invalid-user': 'medium', 'usb-detected': 'low',
  unblock: 'info', 'shield-disengage': 'info', 'honeypot-on': 'info', 'honeypot-off': 'info',
  'settings-changed': 'info', 'self-update': 'info', 'update-available': 'info',
};

/** Manuelle Quellen duerfen immer handeln; automatische unterliegen dem Modus. */
function isManualSource(source) {
  return source === 'manual' || source === 'dashboard' || source === 'api';
}

const DATA_DIR = require('./dataDir').resolveDataDir();
const BLOCKLIST_FILE = path.join(DATA_DIR, 'blocklist.json');
const EVENTS_FILE = path.join(DATA_DIR, 'security-events.log');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadBlocklist() {
  ensureDataDir();
  if (!fs.existsSync(BLOCKLIST_FILE)) return {};
  try {
    return JSON.parse(fs.readFileSync(BLOCKLIST_FILE, 'utf8'));
  } catch {
    return {};
  }
}

function saveBlocklist(list) {
  ensureDataDir();
  fs.writeFileSync(BLOCKLIST_FILE, JSON.stringify(list, null, 2));
}

/** Normalisiert IPv4-in-IPv6-Notation ("::ffff:127.0.0.1") auf reines IPv4. */
function normalizeIp(ip) {
  if (!ip) return ip;
  const m = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  return m ? m[1] : ip;
}

function isPrivateOrLoopback(ip) {
  const normalized = normalizeIp(ip);
  if (net.isIP(normalized) === 4) {
    return (
      normalized === '127.0.0.1' ||
      /^10\./.test(normalized) ||
      /^192\.168\./.test(normalized) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(normalized)
    );
  }
  if (net.isIP(normalized) === 6) {
    const v6 = normalized.toLowerCase();
    // Loopback, unspecified, link-local, unique-local and multicast are not
    // remote public attacker addresses and must never be auto-blocked.
    return v6 === '::1' || v6 === '::' || v6.startsWith('fe80:') || v6.startsWith('fc') || v6.startsWith('fd') || v6.startsWith('ff');
  }
  return true;
}

const MAX_EVENTS_LOG_LINES = 5000;

function logEvent(event) {
  ensureDataDir();
  const line = JSON.stringify({ timestamp: new Date().toISOString(), ...event });
  fs.appendFileSync(EVENTS_FILE, line + '\n');
  rotateEventsLogIfNeeded();
  // Zusaetzlich ins einheitliche, manipulationssichere Ereignismodell spiegeln
  // (best effort - darf das klassische Logging nie brechen).
  const store = eventStore();
  if (store) {
    try {
      store.record({
        source: event.source || 'servnix',
        type: event.type || null,
        severity: SEVERITY_BY_TYPE[event.type] || 'info',
        confidence: typeof event.confidence === 'number' ? event.confidence : undefined,
        sourceIp: event.ip || event.sourceIp || null,
        destinationIp: event.destinationIp || null,
        affectedService: event.affectedService || null,
        affectedProcess: event.affectedProcess || null,
        evidence: event.detail ? [event.detail] : event.reason ? [event.reason] : [],
        recommendedActions: event.recommendedActions || [],
      });
    } catch {
      /* Ereignis-Store optional - niemals das Logging stoeren */
    }
  }
}

/**
 * Verhindert, dass ein Angreifer durch massenhaft ausgeloeste Events (z.B.
 * wiederholte Scan-/Login-Versuche) die Festplatte mit einer endlos
 * wachsenden Logdatei fuellt (Disk-Exhaustion-DoS). Kappt die Datei auf die
 * letzten MAX_EVENTS_LOG_LINES Zeilen, sobald sie deutlich groesser wird.
 */
function rotateEventsLogIfNeeded() {
  try {
    const stat = fs.statSync(EVENTS_FILE);
    if (stat.size < 10 * 1024 * 1024) return; // erst ab 10 MB rotieren
    const lines = fs.readFileSync(EVENTS_FILE, 'utf8').split('\n').filter(Boolean);
    const trimmed = lines.slice(-MAX_EVENTS_LOG_LINES);
    fs.writeFileSync(EVENTS_FILE, trimmed.join('\n') + '\n');
  } catch {
    // best effort - Rotation darf niemals das eigentliche Logging zum Absturz bringen
  }
}

function listEvents(limit = 100) {
  ensureDataDir();
  if (!fs.existsSync(EVENTS_FILE)) return [];
  const lines = fs.readFileSync(EVENTS_FILE, 'utf8').split('\n').filter(Boolean);
  return lines
    .slice(-limit)
    .reverse()
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

function isBlocked(ip) {
  const list = loadBlocklist();
  return Boolean(list[normalizeIp(ip)]);
}

function listBlocked() {
  return loadBlocklist();
}

/** Prueft echte IPv4- und IPv6-Adressen ueber Node's Standardparser. */
function isValidIp(ip) {
  return net.isIP(normalizeIp(ip)) !== 0;
}

/** Waehlt das passende nftables-Set fuer die IP-Familie. */
function blackholeSetForIp(ip) {
  const normalized = normalizeIp(ip);
  if (!isValidIp(normalized)) return null;
  return net.isIP(normalized) === 6 ? 'blackhole_v6' : 'blackhole_v4';
}

const FW_SCRIPT = path.join(__dirname, '..', '..', 'scripts', 'servnix-firewall.sh');
function isRoot() {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

async function syncNftBlock(ip) {
  // best effort: als root direkt via nft, sonst ueber das Firewall-Script per
  // sudo - so greift die Sperre auch, wenn das Dashboard nicht als root laeuft.
  const set = blackholeSetForIp(ip);
  if (!set) return { ok: false, error: 'Ungueltige IP-Adresse' };
  const res = isRoot()
    ? await run('nft', ['add', 'element', 'inet', 'servnix_fw', set, `{ ${ip} }`])
    : await run('sudo', [FW_SCRIPT, 'block-ip', ip]);
  return { ok: res.ok, error: res.ok ? null : res.stderr || res.error };
}

async function syncNftUnblock(ip) {
  const set = blackholeSetForIp(ip);
  if (!set) return { ok: false, error: 'Ungueltige IP-Adresse' };
  const res = isRoot()
    ? await run('nft', ['delete', 'element', 'inet', 'servnix_fw', set, `{ ${ip} }`])
    : await run('sudo', [FW_SCRIPT, 'unblock-ip', ip]);
  return { ok: res.ok, error: res.ok ? null : res.stderr || res.error };
}

function enqueueFirewallAction(action, ip) {
  try {
    const request = fwCommandQueue.enqueue(action, ip, { source: 'blocklist' });
    return { ok: false, pending: true, via: 'servnix-agent', requestId: request.id };
  } catch (err) {
    return { ok: false, pending: false, error: err.message };
  }
}

function updateNftSyncState(ip, result) {
  const normalized = normalizeIp(ip);
  const list = loadBlocklist();
  if (!list[normalized]) return;
  list[normalized].nftSynced = result.ok === true;
  list[normalized].nftPending = false;
  if (result.ok !== true) list[normalized].nftError = result.error || 'nftables-Sync fehlgeschlagen';
  saveBlocklist(list);
}

/** Wird ausschließlich vom Root-Agent für delegierte IP-Sperren aufgerufen. */
async function applyQueuedFirewallAction(action, ip) {
  const normalized = normalizeIp(ip);
  if (!isValidIp(normalized)) return { ok: false, error: 'Ungueltige IP-Adresse' };
  if (action === 'block-ip') {
    if (isPrivateOrLoopback(normalized)) return { ok: false, error: 'Private/Loopback-Adressen werden nicht gesperrt' };
    if (isAllowlisted(normalized)) return { ok: false, error: 'IP steht auf GUARD_ALLOWLIST' };
    const result = await syncNftBlock(normalized);
    updateNftSyncState(normalized, result);
    return result;
  }
  if (action === 'unblock-ip') return syncNftUnblock(normalized);
  return { ok: false, error: 'Unerlaubte delegierte Aktion' };
}

function finalizeQueuedUnblock(ip, result) {
  const normalized = normalizeIp(ip);
  const list = loadBlocklist();
  if (!list[normalized]) return;
  if (result.ok === true) delete list[normalized];
  else {
    list[normalized].unblockPending = false;
    list[normalized].nftError = result.error || 'nftables-Unblock fehlgeschlagen';
  }
  saveBlocklist(list);
}

function isAllowlisted(ip) {
  return allowlistLib.isAllowlisted(ip);
}

/**
 * Sperrt eine IP. Traegt sie in die App-Blockliste ein, versucht sie
 * zusaetzlich in die nftables-Firewall UND (falls konfiguriert) in OPNsense
 * einzutragen, und schreibt ein Security-Event. Gibt zurueck, welche der drei
 * Ebenen tatsaechlich erfolgreich waren - keine der Ebenen wird vorgetaeuscht.
 */
async function blockIp(ip, reason, source = 'manual') {
  const normalized = normalizeIp(ip);
  if (!isValidIp(normalized)) {
    return { ok: false, error: 'Ungueltige IP-Adresse' };
  }
  if (isPrivateOrLoopback(normalized)) {
    return { ok: false, error: 'Private/Loopback-Adressen werden nicht gesperrt (Selbstaussperr-Schutz)' };
  }
  if (isAllowlisted(normalized)) {
    // Zweite Verteidigungslinie: selbst wenn ein Aufrufer vergisst, die
    // Allowlist selbst zu pruefen, wird eine als GUARD_ALLOWLIST markierte
    // IP hier nie gesperrt (Selbstaussperr-Schutz fuer den/die Admin(s)).
    return { ok: false, error: 'IP steht auf GUARD_ALLOWLIST und wird nicht gesperrt' };
  }

  // Protection-Engine-Modus: automatische Sperren nur ausfuehren, wenn der
  // Modus es zulaesst. In monitor/recommend wird der Vorfall nur protokolliert
  // (ehrlich: NICHTS wird vorgetaeuscht, die IP bleibt frei).
  if (!isManualSource(source) && !protectionMode.shouldAutoApply('safe')) {
    logEvent({ type: 'block-suppressed', ip: normalized, reason, source, mode: protectionMode.current() });
    return { ok: false, suppressed: true, mode: protectionMode.current(), error: `Modus ${protectionMode.current()}: Auto-Sperre nicht ausgefuehrt (nur protokolliert)` };
  }

  const list = loadBlocklist();
  if (list[normalized]) {
    return { ok: true, alreadyBlocked: true };
  }

  const runningAsRoot = isRoot();
  let nft;
  const [_, ext] = await Promise.all([
    (async () => {
      nft = runningAsRoot
        ? await syncNftBlock(normalized)
        : { ok: false, pending: true, via: 'servnix-agent' };
    })(),
    firewall.isConfigured() ? firewall.blockIp(normalized) : Promise.resolve({ ok: false, skipped: true }),
  ]);

  list[normalized] = {
    reason,
    source,
    blockedAt: new Date().toISOString(),
    nftSynced: nft.ok,
    // "opnsenseSynced" aus Kompatibilitaet beibehalten; bedeutet jetzt
    // allgemein: externe Firewall (OPNsense/Sophos/...) erfolgreich synchronisiert.
    opnsenseSynced: ext.ok === true,
    externalProvider: firewall.active(),
  };
  saveBlocklist(list);
  if (!runningAsRoot) {
    const queued = enqueueFirewallAction('block-ip', normalized);
    list[normalized].nftPending = queued.pending === true;
    list[normalized].nftQueueId = queued.requestId || null;
    if (!queued.pending) list[normalized].nftError = queued.error || 'Agent-Delegation fehlgeschlagen';
    saveBlocklist(list);
    nft = { ...nft, ...queued };
  }
  logEvent({ type: 'block', ip: normalized, reason, source, nftSynced: nft.ok, externalSynced: ext.ok === true, externalProvider: firewall.active() });

  return { ok: true, nft, external: ext };
}

async function unblockIp(ip) {
  const normalized = normalizeIp(ip);
  const list = loadBlocklist();
  if (!list[normalized]) return { ok: false, error: 'IP ist nicht gesperrt' };

  const runningAsRoot = isRoot();
  let nft;
  if (runningAsRoot) {
    nft = await syncNftUnblock(normalized);
  } else {
    // Erst sichtbar als "noch gesperrt, Unblock wartet" speichern. Der Agent
    // darf die App-Sperre erst nach erfolgreichem nftables-Unblock entfernen.
    list[normalized].unblockPending = true;
    saveBlocklist(list);
    nft = enqueueFirewallAction('unblock-ip', normalized);
  }
  // Externe Firewall: Sophos entsperrt automatisch (Entfernen aus der
  // Hostgruppe); OPNsense (noch) nicht automatisiert -> manueller Hinweis.
  const ext = firewall.isConfigured() ? await firewall.unblockIp(normalized) : { ok: false, skipped: true };

  if (runningAsRoot) {
    delete list[normalized];
    saveBlocklist(list);
  } else {
    // Der Agent kann zwischen enqueue() und hier bereits fertig geworden sein.
    // Deshalb nie den alten Snapshot blind zurückschreiben.
    const current = loadBlocklist();
    if (current[normalized]) {
      current[normalized].unblockPending = nft.pending === true;
      current[normalized].unblockQueueId = nft.requestId || null;
      saveBlocklist(current);
    }
    // Falls der Agent während des Schreibens schon fertig war, den alten
    // Eintrag nicht wiederbeleben.
    const completed = nft.requestId && fwCommandQueue.get(nft.requestId);
    if (completed && completed.status === 'success') {
      const after = loadBlocklist();
      if (after[normalized]) {
        delete after[normalized];
        saveBlocklist(after);
      }
    }
  }
  logEvent({ type: 'unblock', ip: normalized, nftSynced: nft.ok, externalSynced: ext.ok === true });

  return { ok: true, nft, external: ext };
}

module.exports = {
  normalizeIp,
  isValidIp,
  blackholeSetForIp,
  isPrivateOrLoopback,
  // Rueckwaertskompatibler Alias fuer alte Aufrufer; validiert inzwischen
  // bewusst beide IP-Familien.
  isValidIpv4: isValidIp,
  isBlocked,
  listBlocked,
  blockIp,
  unblockIp,
  applyQueuedFirewallAction,
  finalizeQueuedUnblock,
  logEvent,
  listEvents,
};
