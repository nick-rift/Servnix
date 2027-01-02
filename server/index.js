'use strict';

require('./lib/loadEnv').loadEnv(); // .env relativ zum Repository, nicht zum Arbeitsverzeichnis
const path = require('path');
const fs = require('fs');
const express = require('express');
const helmet = require('helmet');

require('./lib/settings'); // zuerst: gespeicherte Einstellungen in process.env spiegeln
const settings = require('./lib/settings');
const { runFullScan } = require('./lib/runScan');
const { basicAuthMiddleware } = require('./lib/auth');
const opnsense = require('./lib/opnsense');
const { run } = require('./lib/exec');
const blocklist = require('./lib/blocklist');
const { recordFailure, recordSuccess } = require('./lib/bruteforceGuard');
const { createRateLimiter } = require('./lib/rateLimiter');
const sshLive = require('./lib/sshLive');
const network = require('./lib/network'); // NEU: Live-Netzwerk-Monitoring
const shield = require('./lib/shield'); // NEU: Servnix Shield (Auto-Lockdown)
const firewall = require('./lib/firewallProvider'); // NEU: externe Firewalls (OPNsense/Sophos/...)
const honeypot = require('./lib/honeypot'); // NEU: Fake-Login-Falle
const publicIp = require('./lib/publicIp'); // NEU: feste/oeffentliche Server-IP
const protection = require('./lib/protection'); // NEU: Schutz-Status-Zentrum
const updater = require('./lib/updater'); // NEU: Auto-Update gegen GitHub
const events = require('./lib/events'); // NEU: einheitliches Ereignismodell (SQLite)
const protectionMode = require('./lib/protectionMode'); // NEU: Protection-Engine-Modi
const baseline = require('./lib/baseline'); // NEU: Sicherheits-Baseline & Drift
const collectors = require('./lib/collectors'); // NEU: Ist-Zustand-Collectors
const actions = require('./lib/actions'); // NEU: Aktions-Framework (Dry-Run/Apply/Rollback)
const correlation = require('./lib/correlation'); // NEU: Incident-Korrelation (Stufe 3)
const db = require('./lib/db'); // NEU: Persistenz-Zugriff fuer Incident-Endpunkte
const guardHeartbeat = require('./lib/guardHeartbeat'); // NEU: Agent-Heartbeat lesen
const agentStatus = require('./lib/agentStatus'); // NEU: Gesamt-Schutzstatus

// Gecachter Firewall-Aktiv-Status fuers Schutz-Zentrum (alle 60s aktualisiert).
let cachedFwActive = null;

const app = express();
app.disable('x-powered-by');

// Etappe 8: Netzwerk-Zugriff (DASHBOARD_BIND_ADDRESS / _PORT / _ALLOWED_NETWORKS /
// _PUBLIC_ACCESS). Ungueltige Konfiguration oder ein Netzwerk-Bind ohne
// Anmeldung verhindern den Start. Die Pruefung laeuft vor allem anderen.
const dashboardAccess = require('./lib/dashboardAccess');
const ACCESS = dashboardAccess.resolveConfig(process.env);
if (ACCESS.errors.length) {
  for (const e of ACCESS.errors) console.error(`✖ ${e}`);
  console.error('Dashboard wird nicht gestartet. Bitte .env korrigieren.');
  process.exit(1);
}
if (!ACCESS.loopbackOnly && !dashboardAccess.authConfigured(process.env)) {
  console.error(`✖ Das Dashboard soll an ${ACCESS.bind} binden, aber es ist keine Anmeldung konfiguriert.`);
  console.error('  AUTH_MODE=session (empfohlen) oder DASHBOARD_PASSWORD_HASH setzen. Ohne Anmeldung nur 127.0.0.1.');
  process.exit(1);
}
app.use(dashboardAccess.middleware(ACCESS));
// Eigene Security-Header setzen (Helmet) - das Dashboard soll bei den Checks,
// die es selbst bei anderen Servern durchfuehrt (HSTS, CSP, X-Frame-Options,
// ...), nicht schlechter dastehen als das, was es verlangt. CSP ist bewusst
// restriktiv: nur eigene Assets, keine Inline-Skripte/externe Quellen noetig.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
    // HSTS ergibt nur ueber HTTPS Sinn; das Dashboard laeuft standardmaessig
    // nur ueber localhost/SSH-Tunnel (kein TLS noetig) - daher deaktiviert,
    // sonst wuerde ein Browser faelschlich HTTPS erzwingen.
    hsts: false,
  }),
);
app.use(express.json({ limit: '64kb' }));

const PORT = ACCESS.port;
// Sicherheitsvorgabe: Das Dashboard bindet standardmaessig NUR an localhost,
// damit es nicht ungewollt ueber die oeffentliche Server-IP erreichbar ist.
// Zugriff von aussen erfolgt bewusst per SSH-Tunnel (siehe README/INSTALLATION.md).
// Nur wenn HOST explizit gesetzt wird (z.B. hinter einem eigenen Reverse-Proxy),
// bindet der Server auf ein anderes Interface.
const HOST = ACCESS.bind;
const DATA_DIR = require('./lib/dataDir').resolveDataDir();
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
const LATEST_SCAN_FILE = path.join(DATA_DIR, 'latest-scan.json');

const SESSION_MODE = (process.env.AUTH_MODE || 'basic').toLowerCase() === 'session';
if (SESSION_MODE) {
  // Session-Modus: geschuetzt durch Benutzerkonten – warnen, wenn noch keins existiert
  try {
    if (!require('./lib/identity').listUsers().some((u) => u.role === 'admin' && !u.disabled)) {
      console.warn('⚠️  Noch kein Admin-Konto – anlegen mit: node server/cli-user.js create admin --role admin');
    }
  } catch { /* Anzeige nur informativ */ }
} else if (!process.env.DASHBOARD_PASSWORD_HASH) {
  console.warn(
    '⚠️  Kein DASHBOARD_PASSWORD_HASH gesetzt - das Dashboard ist ungeschuetzt erreichbar!\n' +
    '   Empfohlen: AUTH_MODE=session (Konten, MFA). Alternativ: node server/cli-hash-password.js "DeinPasswort"',
  );
}

// Gesperrte IPs werden schon hier abgewiesen (vor Auth/Statics) - so sieht ein
// bereits gesperrter Angreifer noch nicht mal die Login-Abfrage.
app.use((req, res, next) => {
  const ip = blocklist.normalizeIp(req.socket.remoteAddress);
  if (blocklist.isBlocked(ip)) {
    return res.status(403).json({ error: 'Diese IP-Adresse wurde vom Servnix Guard gesperrt.' });
  }
  next();
});

// App-Ebene-Rate-Limiting: wer wiederholt in Folge ueber das Limit kommt,
// wird nicht nur mit 429 abgewiesen, sondern zusaetzlich komplett gesperrt -
// das faengt Request-Fluten/DoS-Versuche ab, die ueber einen erlaubten Port
// (z.B. den SSH-Tunnel-Port) an der Netzwerk-Firewall vorbeikommen.
app.use(
  createRateLimiter({
    onRepeatedViolation: (ip, violations) => {
      blocklist.blockIp(ip, `Wiederholtes Ueberschreiten des Rate-Limits (${violations}x)`, 'rate-limiter').catch(() => {});
    },
  }),
);

// Fehlgeschlagene Dashboard-Logins mit normalisierter Quell-IP protokollieren
// (eigene Tabelle mit begrenzter Aufbewahrung, nie Passwoerter/Codes/Tokens).
// X-Forwarded-For zaehlt nur von ausdruecklich konfigurierten TRUSTED_PROXIES.
const clientIp = require('./lib/clientIp');
const authFailures = require('./lib/authFailures');
const AUTH_LOG_MODE = (process.env.AUTH_MODE || 'basic').toLowerCase() === 'session' ? 'session' : 'basic';
{
  const tp = clientIp.parseTrustedProxies(process.env.TRUSTED_PROXIES);
  if (tp.invalid.length) console.warn(`⚠️  TRUSTED_PROXIES: ungueltige Eintraege ignoriert: ${tp.invalid.join(', ')}`);
}
function logLoginFailure(req, info) {
  try {
    const c = clientIp.resolve(req);
    authFailures.record({ ip: c.ip, via: c.via, proxy: c.proxy, user: info.user, userKnown: info.userKnown, reason: info.reason, mode: AUTH_LOG_MODE });
  } catch (err) {
    console.error('Login-Fehlversuch konnte nicht protokolliert werden:', err && err.message);
  }
}

// Dashboard-Login-Bruteforce-Schutz: wer wiederholt ein falsches Passwort
// probiert, wird - wie bei SSH-Bruteforce ueber den Servnix Guard - komplett
// vom Server gesperrt, nicht nur mit 401 abgewiesen.
// Authentifizierung: Standard = HTTP-Basic (unveraendert). Opt-in ueber
// AUTH_MODE=session: echtes Identitaets-/Session-System mit Rollen, MFA,
// Session-Ablauf/-Widerruf und CSRF-/Origin-Schutz (fail-closed).
if ((process.env.AUTH_MODE || 'basic').toLowerCase() === 'session') {
  const sessionAuth = require('./lib/sessionAuth');
  const sa = sessionAuth.create({
    onFailure: (ip) => recordFailure(ip).catch(() => {}),
    onSuccess: (ip) => recordSuccess(ip),
    audit: (ev) => { try { events.record(ev); } catch { /* egal */ } },
    onAuthFailure: logLoginFailure,
  });
  sa.mountRoutes(app);          // /api/auth/login|logout|me (teils oeffentlich)
  app.use(sa.authGate);         // 1) Session pruefen (fail-closed)
  app.use(sa.csrfGate);         // 2) CSRF/Origin fuer Schreibzugriffe
  app.use(sa.rbacGate);         // 3) Rollen (readonly darf nicht schreiben)
} else {
  app.use(
    basicAuthMiddleware({
      onFailure: (ip) => recordFailure(ip).catch(() => {}),
      onSuccess: (ip) => recordSuccess(ip),
      onAuthFailure: logLoginFailure,
    }),
  );
}
app.use(
  express.static(path.join(__dirname, '..', 'public'), {
    // Kein Caching fuer die App-Dateien, damit Updates nach git pull + Neustart
    // sofort sichtbar sind (kein "ich sehe noch die alte Version" mehr).
    // Grosse statische Daten (GeoJSON) duerfen kurz gecached werden.
    setHeaders(res, filePath) {
      if (/\.(html|js|css)$/.test(filePath)) {
        res.setHeader('Cache-Control', 'no-cache, must-revalidate');
      } else if (filePath.endsWith('.geojson')) {
        res.setHeader('Cache-Control', 'public, max-age=86400');
      }
    },
  })
);

let scanInProgress = false;

async function performScan(options) {
  scanInProgress = true;
  try {
    // Vorherigen Scan laden, damit der neue Scan Delta + Begruendung liefert.
    let previousScan = null;
    try {
      if (fs.existsSync(LATEST_SCAN_FILE)) previousScan = JSON.parse(fs.readFileSync(LATEST_SCAN_FILE, 'utf8'));
    } catch { previousScan = null; }
    const result = await runFullScan({ ...options, previousScan });
    fs.writeFileSync(LATEST_SCAN_FILE, JSON.stringify(result, null, 2));
    return result;
  } finally {
    scanInProgress = false;
  }
}

// --- API: Scans ---

// Gibt es schon einen Scan? Immer 200 (fuer ehrliche Leerzustaende ohne 404).
app.get('/api/scan/status', (req, res) => {
  try {
    if (!fs.existsSync(LATEST_SCAN_FILE)) return res.json({ available: false, timestamp: null });
    const st = fs.statSync(LATEST_SCAN_FILE);
    let timestamp = null;
    try { timestamp = JSON.parse(fs.readFileSync(LATEST_SCAN_FILE, 'utf8')).timestamp || null; } catch { timestamp = null; }
    return res.json({ available: true, timestamp: timestamp || st.mtime.toISOString() });
  } catch {
    return res.json({ available: false, timestamp: null });
  }
});

app.get('/api/scan/latest', (req, res) => {
  if (fs.existsSync(LATEST_SCAN_FILE)) {
    res.json(JSON.parse(fs.readFileSync(LATEST_SCAN_FILE, 'utf8')));
  } else {
    res.status(404).json({ error: 'Noch kein Scan durchgefuehrt. POST /api/scan ausloesen.' });
  }
});

app.post('/api/scan', async (req, res) => {
  if (scanInProgress) {
    return res.status(409).json({ error: 'Ein Scan laeuft bereits' });
  }
  try {
    const result = await performScan(req.body || {});
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- API: Servnix-Firewall Steuerung ---

app.get('/api/firewall/status', async (req, res) => {
  const { scanFirewall } = require('./lib/firewall');
  res.json(await scanFirewall());
});

const FW_SCRIPT = path.join(__dirname, '..', 'scripts', 'servnix-firewall.sh');
const fwCommandQueue = require('./lib/fwCommandQueue');
// Wird nach dem Auth-/Entscheidungsmodul gesetzt. Alte Firewall-Aliase nutzen
// denselben Re-Auth-Gate wie die versionierte API und bleiben damit kein
// ungepruefter Umgehungsweg.
let decisionsApiHandle = null;

/**
 * Fuehrt ein Firewall-Script-Kommando aus – mit der richtigen Rechte-Reihenfolge:
 *  1. Dashboard laeuft als root (z.B. Dev-Start) -> Script direkt (ohne sudo).
 *  2. sudo moeglich (Dev, nicht gehaertet) -> sudo -n.
 *  3. Gehaertetes Dashboard (nicht-root, NoNewPrivileges) + Agent laeuft ->
 *     an den root-Agenten delegieren (Warteschlange) und auf Ergebnis warten.
 *  4. sonst: ehrliche, umsetzbare Meldung (kein kryptischer sudo-Fehler).
 */
function privBlocked(r) {
  const s = `${r.stderr || ''} ${r.error || ''}`;
  return /no new privileges|not permitted|a password is required|may not run sudo|command not found|is not installed/i.test(s);
}
async function runFirewallControl(action, arg) {
  const v = fwCommandQueue.validate(action, arg);
  if (!v.ok) return { ok: false, error: v.error };
  // Der Honeypot ist ein Prozess des root-Agenten. Niemals aus dem Dashboard-
  // Prozess direkt starten: sonst wuerde der Koeder beim Neustart des Dashboards
  // verschwinden und die Firewall-Freigabe waere nicht synchron.
  const agentOnly = action === 'honeypot-enable' || action === 'honeypot-disable';
  // 1) root-Prozess -> direkt
  // Vorschlaege aus dem Dashboard immer mit Bestaetigungsfrist (ohne Bestaetigung: Rollback)
  const extra = action === 'apply-proposal' ? ['--confirm-within', '120'] : [];
  if (!agentOnly && process.getuid && process.getuid() === 0) {
    return await run(FW_SCRIPT, [action, ...v.args, ...extra], { timeout: 60000 });
  }
  // 2) sudo versuchen (nicht gehaertete Umgebung)
  if (!agentOnly) {
    const sudoTry = await run('sudo', ['-n', FW_SCRIPT, action, ...v.args, ...extra], { timeout: 60000 });
    if (sudoTry.ok || !privBlocked(sudoTry)) return sudoTry;
  }
  // 3) gehaertetes Dashboard -> an den root-Agenten delegieren, wenn er lebt
  if (guardHeartbeat.read().alive) {
    try {
      const { id } = fwCommandQueue.enqueue(action, arg);
      const started = Date.now();
      while (Date.now() - started < 25000) {
        await new Promise((r) => setTimeout(r, 500));
        const c = fwCommandQueue.get(id);
        if (c && (c.status === 'success' || c.status === 'failed')) return { ...c.result, via: 'agent', status: c.status };
        if (c && c.status === 'expired') return { ok: false, error: 'Firewall-Auftrag abgelaufen (Agent hat ihn nicht rechtzeitig ausgefuehrt).' };
      }
      return { ok: false, error: 'Firewall-Kommando an den Agenten delegiert, aber kein Ergebnis innerhalb 25s.' };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }
  // 4) ehrliche Meldung
  return {
    ok: false, blocked: true,
    error: 'Das Dashboard laeuft gehaertet (nicht-root, NoNewPrivileges) und kann sudo nicht nutzen; der Agent laeuft nicht. '
      + `Bitte auf dem Server ausfuehren:  sudo ./scripts/servnix-firewall.sh ${action}${v.args.length ? ' ' + v.args.join(' ') : ''}`,
  };
}

function guardLegacyFirewallMutation(req, res, purpose) {
  if (!decisionsApiHandle || !decisionsApiHandle.guard(req, res)) return false;
  return decisionsApiHandle.reauth(req, res, req.body || {}, purpose);
}

// Kritische Dienst-Ports: ein Sperren gefaehrdet die Verfuegbarkeit und braucht
// eine ausdrueckliche Bestaetigung (Verfuegbarkeitsschutz).
const PROTECTED_PORTS = { 22: 'SSH (Management)', 25: 'Mail (SMTP)', 80: 'Web (HTTP)', 443: 'Web (HTTPS)', 465: 'Mail (SMTPS)', 587: 'Mail (Submission)', 993: 'Mail (IMAPS)', 995: 'Mail (POP3S)' };
// Aktionen, die eine sichtbare Bestaetigung erfordern (riskant/veraendernd).
app.post('/api/firewall/servnix/:action', async (req, res) => {
  const action = req.params.action;
  const allowed = ['install', 'enable', 'disable', 'status'];
  if (!allowed.includes(action)) {
    return res.status(400).json({ error: `Unbekannte Aktion. Erlaubt: ${allowed.join(', ')}` });
  }
  // Alte Alias-Route bleibt aus Kompatibilitaet, ist aber kein Schreib-Bypass:
  // jede veraendernde Aktion braucht explizite Zustimmung und Re-Auth/MFA.
  if (action !== 'status' && (req.body || {}).confirm !== true) {
    return res.status(428).json({ error: 'Bestaetigung erforderlich', needsConfirmation: true, action,
      warning: action === 'disable' ? 'Die Firewall wird deaktiviert – der Server ist danach ungeschuetzt.' : 'Die Firewall wird veraendert – pruefe die Vorpruefung und bestaetige den Vorgang.' });
  }
  if (action !== 'status' && !guardLegacyFirewallMutation(req, res, `legacy-firewall:${action}`)) return;
  const result = await runFirewallControl(action);
  res.json({ action, ok: result.ok, stdout: result.stdout, stderr: result.stderr, via: result.via, status: result.status, note: result.error || undefined });
});

// --- API: Firewall-Ports oeffnen/schliessen (wie eine echte Firewall) ---

app.get('/api/firewall/ports', async (req, res) => {
  const r = await runFirewallControl('list-ports');  // list-ports ist read-only
  const ports = (r.stdout || '')
    .trim()
    .split(',')
    .map((s) => s.trim())
    .filter((s) => /^\d+$/.test(s))
    .map(Number);
  res.json({ ok: r.ok, ports, note: r.error || undefined });
});

app.post('/api/firewall/ports', async (req, res) => {
  const port = String((req.body || {}).port || '').trim();
  if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    return res.status(400).json({ error: 'Ungueltiger Port (1-65535)' });
  }
  if ((req.body || {}).confirm !== true) {
    return res.status(428).json({ error: 'Bestaetigung erforderlich', needsConfirmation: true, action: 'allow-port', port });
  }
  if (!guardLegacyFirewallMutation(req, res, 'legacy-firewall:allow-port')) return;
  const r = await runFirewallControl('allow-port', port);
  if (!r.ok) return res.status(r.blocked ? 409 : 500).json({ error: (r.error || r.stderr || 'fehlgeschlagen').trim() });
  res.json({ ok: true, stdout: r.stdout, via: r.via });
});

app.delete('/api/firewall/ports/:port', async (req, res) => {
  const port = String(req.params.port || '').trim();
  if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) return res.status(400).json({ error: 'Ungueltiger Port (1-65535)' });
  // Confirm kommt per Query/Header (DELETE ohne Body-Konvention): ?confirm=1
  const confirmed = req.query.confirm === '1' || req.query.confirm === 'true' || (req.body || {}).confirm === true;
  const svc = PROTECTED_PORTS[Number(port)];
  if (!confirmed) {
    return res.status(428).json({
      error: 'Bestaetigung erforderlich', needsConfirmation: true, action: 'block-port', port: Number(port),
      affectedService: svc || null,
      warning: svc
        ? `Port ${port} gehoert zu ${svc}. Ein Sperren kann die Erreichbarkeit dieses Dienstes/der Webseite beeintraechtigen.`
        : `Port ${port} wird gesperrt.`,
    });
  }
  if (!guardLegacyFirewallMutation(req, res, 'legacy-firewall:block-port')) return;
  const r = await runFirewallControl('block-port', port);
  if (!r.ok) return res.status(r.blocked ? 409 : 500).json({ error: (r.error || r.stderr || 'fehlgeschlagen').trim() });
  res.json({ ok: true, stdout: r.stdout, via: r.via, affectedService: svc || null });
});

// --- API: OPNsense ---

app.get('/api/opnsense/config', (req, res) => {
  const cfg = opnsense.loadConfig();
  res.json({ configured: opnsense.isConfigured(cfg), host: cfg.host });
});

app.get('/api/opnsense/test', async (req, res) => {
  res.json(await opnsense.testConnection());
});

app.get('/api/opnsense/rules', async (req, res) => {
  res.json(await opnsense.getFirewallRules());
});

app.get('/api/opnsense/health', async (req, res) => {
  res.json(await opnsense.getSystemHealth());
});

app.post('/api/opnsense/block-ip', async (req, res) => {
  const { ip } = req.body || {};
  if (!ip) return res.status(400).json({ error: 'ip fehlt im Body' });
  res.json(await opnsense.blockIpViaAlias(ip));
});

// --- API: Aktive externe Firewall (Provider-Abstraktion: OPNsense/Sophos/...) ---

app.get('/api/firewall/provider', async (req, res) => {
  try {
    res.json(await firewall.test());
  } catch (err) {
    res.status(500).json({ provider: firewall.active(), connected: false, error: err.message });
  }
});

app.get('/api/health', (req, res) => res.json({ ok: true, uptime: process.uptime() }));

// --- API: Servnix Guard (Blockliste + Security-Events) ---

app.get('/api/blocklist', (req, res) => {
  res.json(blocklist.listBlocked());
});

app.post('/api/blocklist', async (req, res) => {
  const { ip, reason } = req.body || {};
  if (!ip) return res.status(400).json({ error: 'ip fehlt im Body' });
  const result = await blocklist.blockIp(ip, reason || 'Manuell ueber Dashboard gesperrt', 'manual');
  if (!result.ok) return res.status(400).json(result);
  res.json(result);
});

app.delete('/api/blocklist/:ip', async (req, res) => {
  const result = await blocklist.unblockIp(req.params.ip);
  if (!result.ok) return res.status(400).json(result);
  res.json(result);
});

app.get('/api/security-events', (req, res) => {
  const limit = Number(req.query.limit) || 100;
  res.json(blocklist.listEvents(limit));
});

// --- API: Haertungsstatus (fuer die neue Dashboard-Karte, keine Fake-Werte) ---

app.get('/api/hardening/status', (req, res) => {
  res.json({
    securityHeaders: true, // helmet ist immer aktiv, siehe oben
    dashboardAuth: Boolean(process.env.DASHBOARD_PASSWORD_HASH),
    loginBruteforceProtection: {
      maxFailures: Number(process.env.DASHBOARD_MAX_LOGIN_FAILURES) || 5,
      windowMinutes: Number(process.env.DASHBOARD_LOGIN_WINDOW_MINUTES) || 10,
    },
    rateLimiting: {
      maxRequests: Number(process.env.RATE_LIMIT_MAX_REQUESTS) || 120,
      windowSeconds: Number(process.env.RATE_LIMIT_WINDOW_SECONDS) || 60,
    },
    guardAllowlistConfigured: Boolean(process.env.GUARD_ALLOWLIST),
    hostBinding: HOST,
  });
});

// --- API: Netzwerk-Momentaufnahme (einmalige Abfrage, ergaenzt den Live-Stream) ---

app.get('/api/network', async (req, res) => {
  try {
    const net = await network.sample();
    if (net.connections && net.connections.talkers && net.connections.talkers.length) {
      net.geo = await sshLive.geoLookup(net.connections.talkers.map((t) => t.ip));
    }
    net.shield = shield.getState();
    net.honeypot = honeypot.getState();
    res.json(net);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- API: Servnix Shield (Auto-Lockdown bei DDoS/Ueberlast) ---

app.get('/api/shield/status', (req, res) => {
  res.json(shield.getState());
});

// Der Lockdown laesst nur die Allowlist herein: Website, Mail, DNS, WireGuard und Docker-Ports
// fallen fuer alle anderen aus. Er wird deshalb nur mit ausdruecklicher Bestaetigung gesetzt.
app.post('/api/shield/engage', async (req, res) => {
  if (!require('./lib/fw/api').lockdownGate(req, res, { allowlist: shield.allowlist() })) return;
  const result = await shield.engage('Manuell ueber Dashboard ausgeloest', 'manual');
  blocklist.logEvent({ type: 'shield-engage', reason: 'Manuell ueber Dashboard', source: 'manual', nftOk: result.ok });
  if (!result.ok) return res.status(500).json({ error: result.stderr || 'Lockdown fehlgeschlagen' });
  res.json({ ok: true, state: shield.getState() });
});

app.post('/api/shield/disengage', async (req, res) => {
  const result = await shield.disengage('manual');
  blocklist.logEvent({ type: 'shield-disengage', source: 'manual', nftOk: result.ok });
  if (!result.ok) return res.status(500).json({ error: result.stderr || 'Aufheben fehlgeschlagen' });
  res.json({ ok: true, state: shield.getState() });
});

// --- API: Honeypot (Fake-Login-Falle, ein-/ausschaltbar) ---

app.get('/api/honeypot/status', (req, res) => {
  res.json(honeypot.getState());
});

app.post('/api/honeypot/enable', async (req, res) => {
  if ((req.body || {}).confirm !== true) {
    return res.status(428).json({ error: 'Bestaetigung erforderlich', needsConfirmation: true, action: 'honeypot-enable' });
  }
  if (!guardLegacyFirewallMutation(req, res, 'honeypot-enable')) return;
  const port = (req.body || {}).port == null ? honeypot.envPort() : Number(req.body.port);
  const v = fwCommandQueue.validate('honeypot-enable', port);
  if (!v.ok) return res.status(400).json({ error: v.error });
  const r = await runFirewallControl('honeypot-enable', port);
  if (!r.ok) return res.status(r.blocked ? 409 : 502).json({ error: r.error || r.stderr || 'Start fehlgeschlagen' });
  blocklist.logEvent({ type: 'honeypot-on', detail: `Port ${port}`, source: 'manual' });
  res.json({ ok: true, state: honeypot.getState(), output: r.stdout || '' });
});

app.post('/api/honeypot/disable', async (req, res) => {
  if ((req.body || {}).confirm !== true) {
    return res.status(428).json({ error: 'Bestaetigung erforderlich', needsConfirmation: true, action: 'honeypot-disable' });
  }
  if (!guardLegacyFirewallMutation(req, res, 'honeypot-disable')) return;
  const r = await runFirewallControl('honeypot-disable');
  if (!r.ok) return res.status(r.blocked ? 409 : 502).json({ error: r.error || r.stderr || 'Deaktivierung fehlgeschlagen' });
  blocklist.logEvent({ type: 'honeypot-off', source: 'manual' });
  res.json({ ok: true, state: honeypot.getState(), output: r.stdout || '' });
});

// --- API v1: Ereignisse, Baseline, Protection-Engine (versionierte API) ---

app.get('/api/v1/events', (req, res) => {
  const limit = Number(req.query.limit) || 100;
  const opts = {};
  if (req.query.severity) opts.severity = String(req.query.severity);
  if (req.query.source) opts.source = String(req.query.source);
  res.json({ events: events.list(limit, opts) });
});

app.get('/api/v1/events/verify', (req, res) => {
  res.json(events.verifyChain());
});

app.get('/api/v1/protection/mode', (req, res) => {
  res.json({ mode: protectionMode.current(), label: protectionMode.label(), modes: protectionMode.MODES });
});

app.get('/api/v1/baseline', async (req, res) => {
  try {
    res.json(await baseline.diff());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/v1/baseline/capture', async (req, res) => {
  try {
    const r = await baseline.capture();
    blocklist.logEvent({ type: 'baseline-captured', detail: JSON.stringify(r.captured), source: 'manual' });
    res.json(r);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/v1/collectors', async (req, res) => {
  try {
    res.json(await collectors.collectAll());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- API v1: Aktions-Framework (Dry-Run, Apply, Rollback) ---

app.get('/api/v1/actions', (req, res) => {
  res.json({ actions: actions.list(Number(req.query.limit) || 100) });
});

// Readonly-Modus (SERVNIX_DB_READONLY=1): jede Schreibaktion des Aktions-
// und Freigabe-Workflows wird mit 403 abgewiesen.
const READONLY_WRITE_PATHS = /^\/api\/v1\/(actions|decisions)(\/|$)/;
app.use((req, res, next) => {
  if (String(process.env.SERVNIX_DB_READONLY || '') === '1' && !['GET', 'HEAD', 'OPTIONS'].includes(req.method) && READONLY_WRITE_PATHS.test(req.path)) {
    return res.status(403).json({ error: 'read-only' });
  }
  next();
});

app.post('/api/v1/actions/preview', async (req, res) => {
  const { kind, params } = req.body || {};
  res.json(await actions.preview(kind, params || {}));
});

app.post('/api/v1/actions/apply', async (req, res) => {
  const { kind, params, reason, evidence, confidence, ttlSeconds } = req.body || {};
  // Etappe 4: ausfuehrbare Aktionen laufen NUR noch ueber den Freigabe-Workflow
  // (/api/v1/decisions: Vorschau -> Admin-Klick mit Re-Auth/MFA -> Backup ->
  // Guard -> Healthcheck -> Rollback). Hier bleibt nur die ehrliche Vorschau
  // fuer Helper-Aktionen (es wird nichts ausgefuehrt) - Schutz-Ports und
  // geschuetzte IPs werden auch dort vorher abgewiesen.
  const def = actions.kindDef(kind);
  if (def && !def.requiresHelper) {
    return res.status(409).json({ ok: false, error: 'approval-required', detail: 'Ausfuehrung nur ueber den Freigabe-Workflow (/api/v1/decisions) mit Vorschau, Admin-Freigabe und Re-Auth.' });
  }
  const r = await actions.apply(kind, params || {}, { manual: true, reason, evidence, confidence, ttlSeconds, source: 'dashboard' });
  res.status(r.ok ? 200 : 400).json(r);
});

app.get('/api/v1/actions/:id', (req, res) => {
  const rec = db.get().getAction(req.params.id);
  if (!rec) return res.status(404).json({ error: 'Aktion nicht gefunden' });
  res.json({ ...rec, status: actions.status(rec) });
});

app.post('/api/v1/actions/:id/rollback', async (req, res) => {
  const r = await actions.rollback(req.params.id);
  res.status(r.ok ? 200 : 400).json(r);
});

// --- API v1: Incidents (Korrelation mehrerer Ereignisse) ---

const INCIDENT_STATUSES = ['open', 'investigating', 'contained', 'resolved', 'false-positive'];

app.get('/api/v1/incidents', (req, res) => {
  res.json({ incidents: db.get().listIncidents(Number(req.query.limit) || 100, req.query.status) });
});

app.get('/api/v1/incidents/:id', (req, res) => {
  const inc = db.get().getIncident(req.params.id);
  if (!inc) return res.status(404).json({ error: 'Incident nicht gefunden' });
  // Detailansicht inkl. der zugehoerigen Ereignisse.
  const allEvents = db.get().allEventsAsc();
  const byId = new Map(allEvents.map((e) => [e.eventId, e]));
  res.json({ incident: inc, events: inc.eventIds.map((id) => byId.get(id)).filter(Boolean) });
});

app.post('/api/v1/incidents/:id/status', (req, res) => {
  const status = (req.body || {}).status;
  if (!INCIDENT_STATUSES.includes(status)) return res.status(400).json({ error: `status muss eines sein: ${INCIDENT_STATUSES.join(', ')}` });
  const inc = db.get().getIncident(req.params.id);
  if (!inc) return res.status(404).json({ error: 'Incident nicht gefunden' });
  db.get().setIncidentStatus(req.params.id, status);
  blocklist.logEvent({ type: 'incident-status', detail: `${req.params.id} -> ${status}`, source: 'manual' });
  res.json({ ok: true, status });
});

app.post('/api/v1/incidents/correlate', async (req, res) => {
  res.json(await correlation.run());
});

// --- API v1: Servnix Intelligence (Sentinel, rules-only) – AUSSCHLIESSLICH LESEND ---
// In dieser Phase gibt es hier bewusst NUR GET-Endpunkte: keine Schreib-,
// Triage- oder Aktionsendpunkte, keine Firewall-Aenderung, keine KI-Anbindung.
// Authentifizierung, CSRF/Origin und RBAC greifen wie fuer alle Routen (global
// oben eingehaengt); auch der Readonly-Rolle ist Lesen erlaubt. Die Analyse
// selbst laeuft im Agenten - das Dashboard liest nur deren Ergebnisse.
const sentinel = require('./lib/sentinel');
const sentinelStore = require('./lib/sentinel/store');
const sentinelIncidents = require('./lib/sentinel/incidents');

const SENTINEL_SCENARIO_ID = /^SN-[A-Z]{2,5}-\d{3}$/;
const SENTINEL_INCIDENT_ID = /^[A-Za-z0-9_-]{1,100}$/;

function intelligenceLimit(value, fallback, max) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? Math.min(n, max) : fallback;
}

function intelligenceRead(res, fn) {
  try {
    res.json(fn());
  } catch (err) {
    console.error('intelligence:', err && err.message);
    res.status(500).json({ error: 'Sentinel-Daten konnten nicht gelesen werden.' });
  }
}

// KI-Provider-Verwaltung ("AI Providers"): lesen fuer jede Rolle; aendern nur
// Admin + AUTH_MODE=session + CSRF/Origin + Re-Auth (Passwort, ggf. MFA).
// Keys gehen write-only an den Agenten – dieses Modul kennt keinen Key-Speicher.
require('./lib/ai/dashboardApi').mount(app, {
  authMode: AUTH_LOG_MODE,
  identity: AUTH_LOG_MODE === 'session' ? require('./lib/identity') : null,
  audit: (ev) => { try { events.record(ev); } catch { /* egal */ } },
  logLoginFailure,
});

// Etappe 4: Entscheidungen mit manueller Freigabe (Vorschau, Admin-Klick mit
// Re-Auth/MFA, Backup, Pre-Apply-Guard, Healthcheck, Rollback, Ablauf).
// Ausfuehrung ueber das Aktions-Framework und die Firewall-Warteschlange des
// Agenten – keine Shell-/sudo-Aufrufe in diesem Modul.
decisionsApiHandle = require('./lib/decisionsApi').mount(app, {
  authMode: AUTH_LOG_MODE,
  identity: AUTH_LOG_MODE === 'session' ? require('./lib/identity') : null,
  audit: (ev) => { try { events.record(ev); } catch { /* egal */ } },
  logLoginFailure,
});

// Firewall-Vorpruefung: Anzeige des Agent-Snapshots, Freigabe eines Vorschlags nur mit
// Re-Auth/MFA; angewendet wird ausschliesslich vom Agenten (mit Vorpruefung und Frist).
require('./lib/fw/api').mount(app, {
  decisionsApi: decisionsApiHandle,
  run: (action, arg) => (action === 'preflight' && process.getuid && process.getuid() === 0
    ? require('./lib/fw/preflightStatus').collect().then((snap) => ({ ok: true, stdout: snap.ok ? 'ok' : 'blocker' }))
    : runFirewallControl(action, arg)),
  audit: (ev) => { try { events.record(ev); } catch { /* egal */ } },
});

// Einheitliche, sichere Befehlsleiste: feste Servnix-Kommandos, keine Shell.
require('./lib/commandCenter').mount(app, {
  decisionsApi: decisionsApiHandle,
  run: runFirewallControl,
  audit: (ev) => { try { events.record(ev); } catch { /* egal */ } },
});

app.get('/api/v1/intelligence/status', (req, res) => {
  intelligenceRead(res, () => sentinel.status());
});

app.get('/api/v1/intelligence/scenarios', (req, res) => {
  intelligenceRead(res, () => ({ mode: sentinel.MODE, scenarios: sentinel.scenarioCatalog() }));
});

app.get('/api/v1/intelligence/scenarios/:id', (req, res) => {
  const id = String(req.params.id || '');
  if (!SENTINEL_SCENARIO_ID.test(id)) return res.status(400).json({ error: 'Ungueltige Scenario-ID' });
  intelligenceRead(res, () => {
    const s = sentinel.scenarioCatalog().find((x) => x.id === id);
    if (!s) { res.status(404); return { error: 'Scenario nicht gefunden' }; }
    return { scenario: s };
  });
});

app.get('/api/v1/intelligence/incidents', (req, res) => {
  const status = req.query.status ? String(req.query.status) : null;
  const scenarioId = req.query.scenarioId ? String(req.query.scenarioId) : null;
  if (status && !sentinelIncidents.STATUSES.includes(status)) {
    return res.status(400).json({ error: `status muss eines sein: ${sentinelIncidents.STATUSES.join(', ')}` });
  }
  if (scenarioId && !SENTINEL_SCENARIO_ID.test(scenarioId)) return res.status(400).json({ error: 'Ungueltige Scenario-ID' });
  const limit = intelligenceLimit(req.query.limit, 100, 500);
  intelligenceRead(res, () => {
    const now = Date.now();
    const list = sentinelStore.create().list(limit, { status: status || undefined, scenarioId: scenarioId || undefined }) || [];
    return { filter: { status, scenarioId, limit }, incidents: list.map((i) => sentinel.withComputed(i, now)) };
  });
});

app.get('/api/v1/intelligence/incidents/:id', (req, res) => {
  const id = String(req.params.id || '');
  if (!SENTINEL_INCIDENT_ID.test(id)) return res.status(400).json({ error: 'Ungueltige Incident-ID' });
  intelligenceRead(res, () => {
    const inc = sentinelStore.create().get(id);
    if (!inc) { res.status(404); return { error: 'Incident nicht gefunden' }; }
    const scenario = sentinel.scenarioCatalog().find((x) => x.id === inc.scenarioId) || null;
    return { incident: sentinel.withComputed(inc), scenario };
  });
});

app.get('/api/v1/intelligence/runs', (req, res) => {
  const limit = intelligenceLimit(req.query.limit, 20, 100);
  intelligenceRead(res, () => ({ runs: sentinelStore.create().listRuns(limit) || [] }));
});

// --- API v1: Agent-Gesamtstatus (fuer den grossen Statusbereich + Karte) ---

// Ist der Agent als systemd-Dienst eingerichtet? (nur Dateipruefung, kein systemctl-Aufruf)
const AGENT_UNIT_FILES = ['/etc/systemd/system/servnix-agent.service', '/lib/systemd/system/servnix-agent.service', '/usr/lib/systemd/system/servnix-agent.service'];
function agentUnitInstalled() { return AGENT_UNIT_FILES.some((f) => { try { return fs.existsSync(f); } catch { return false; } }); }

app.get('/api/v1/agent/status', async (req, res) => {
  const hb = guardHeartbeat.read();
  const incidents = db.get().listIncidents(200);
  const shieldState = shield.getState();
  const prot = protection.buildStatus({ firewallActive: cachedFwActive });
  const status = agentStatus.compute({
    heartbeat: hb,
    shieldActive: shieldState.active,
    incidents,
    protection: prot,
    agentInstalled: agentUnitInstalled(),
  });
  const hp = honeypot.getState();
  res.json({
    ...status,
    protectionMode: protectionMode.current(),
    protectionModeLabel: protectionMode.label(),
    blockedIps: Object.keys(blocklist.listBlocked()).length,
    lastAction: db.get().listActions(1)[0] || null,
    serverId: events.serverId(),
    publicIp: hp.publicIp || null,
    lockdownActive: shieldState.active,
  });
});

// --- API v1: Firewall / Port-Inventar (echte Daten, serverseitig klassifiziert) ---

const hostFirewall = require('./lib/firewall');
const portClassify = require('./lib/portClassify');

function firewallContext() {
  const mgmt = Number(process.env.SSH_PORT || process.env.GUARD_SSH_PORT || 22) || 22;
  return {
    managementPort: mgmt,
    dashboardPort: Number(PORT) || 3000,
    firewallActive: cachedFwActive,
    // Port-Level-Blocks kennen wir nur, wenn das Regelwerk sie ausweist – sonst leer
    // (es wird nichts als "blockiert" vorgetaeuscht).
    blockedPorts: [],
    allowedPorts: [22, 80, 443, Number(PORT) || 3000, mgmt],
    expected: [22, 80, 443, mgmt],
  };
}

// --- API v1: Verfuegbarkeit (reiner Monitor-Modus, nur lesend) ---
const availabilityMonitor = require('./lib/availabilityMonitor');
app.get('/api/v1/availability', async (req, res) => {
  try {
    res.json(await availabilityMonitor.snapshot());
  } catch (err) {
    res.status(500).json({ error: err.message, monitorOnly: true });
  }
});

// Read-only Handlungsempfehlungen + Dry-Run (fuehren NICHTS aus).
const availabilityAdvisor = require('./lib/availabilityAdvisor');
const availabilityActions = require('./lib/availabilityActions');

// Leitet Signale aus dem (read-only) Monitor-Snapshot + offenen Incidents ab.
async function deriveAvailabilitySignals() {
  const snap = await availabilityMonitor.snapshot();
  const resCheck = (snap.checks || []).find((c) => c.name === 'resources');
  const r = (resCheck && resCheck.detail) || {};
  const failedServices = (snap.checks || [])
    .filter((c) => c.name.startsWith('systemd:') && c.status === 'critical')
    .map((c) => ({ unit: c.name.replace('systemd:', ''), public: /nginx|apache|caddy|http/i.test(c.name) }));
  let suspiciousSources = [];
  try {
    const incidents = db.get().listIncidents(50, 'open') || [];
    suspiciousSources = incidents
      .filter((i) => i.entityType === 'sourceIp' && (i.confidence || 0) >= 0.8)
      .map((i) => ({ ip: i.entityKey, hits: i.eventCount || null, confidence: i.confidence }));
  } catch { /* keine Incidents -> keine Quellen */ }
  return {
    cpuPct: r.cpuPct, ramPct: r.ramPct, diskPct: r.diskPct,
    synRecv: r.synRecv, newConnRatePerSec: null,
    confirmedAttack: suspiciousSources.length > 0,
    websiteReachable: snap.website ? snap.website.reachable !== false : true,
    suspiciousSources, failedServices,
  };
}

// Geo-IP: nur Status (keine Anfrage nach aussen). Standard aus.
app.get('/api/v1/geo/status', (req, res) => res.json(require('./lib/geoLookup').status()));

// Backups: nur Metadaten (Name, Groesse, Zeit) – liest keine Archivinhalte, erstellt nichts.
app.get('/api/v1/backups', (req, res) => {
  const dir = require('./lib/backupDir').backupDir();
  const out = { available: true, dir, items: [], beforeRestore: 0, create: 'node server/cli-backup.js create', auto: false };
  try {
    if (!fs.existsSync(dir)) return res.json({ ...out, reason: 'no-backup-dir' });
    const stat = (f) => { try { return fs.statSync(path.join(dir, f)); } catch { return null; } };
    out.items = fs.readdirSync(dir).filter((f) => /^servnix-backup-[\w.-]+\.tar\.gz$/.test(f))
      .map((f) => { const s = stat(f); return s && s.isFile() ? { name: f, size: s.size, at: s.mtime.toISOString() } : null; })
      .filter(Boolean).sort((a, b) => b.at.localeCompare(a.at)).slice(0, 50);
    try { out.beforeRestore = fs.readdirSync(path.join(dir, 'before-restore')).filter((f) => f.endsWith('.tar.gz')).length; } catch { /* keiner */ }
    res.json(out);
  } catch (e) {
    res.json({ available: false, dir, reason: e && e.code === 'EACCES' ? 'no-permission' : 'unreadable', items: [], auto: false });
  }
});

// Etappe 10/11: DDoS-Lage (live gemessen, nur lesend) und Patch-Stand (vom
// Agenten gesammelt, hier nur gelesen). Beide fuehren nichts aus.
app.get('/api/v1/availability/ddos', async (req, res) => {
  try { res.json(await require('./lib/ddosPosture').assess()); } catch (e) { res.status(500).json({ error: 'ddos-posture-unavailable' }); }
});
app.get('/api/v1/patches', (req, res) => {
  const r = require('./lib/patchStatus').read();
  if (!r) return res.json({ available: false, reason: 'not-collected-yet', note: 'Der Agent sammelt den Patch-Stand alle 6 h (erster Lauf etwa 60 s nach dem Start).', auto: false, installs: false });
  res.json({ available: true, ...r });
});

app.get('/api/v1/availability/recommendations', async (req, res) => {
  try {
    const out = availabilityAdvisor.recommend(await deriveAvailabilitySignals());
    res.json({ monitorOnly: true, generatedAt: new Date().toISOString(), ...out });
  } catch (err) {
    res.status(500).json({ error: err.message, monitorOnly: true });
  }
});

// Dry-Run/Vorschau (read-only, serverseitig berechnet, fuehrt NICHTS aus).
app.get('/api/v1/availability/dry-run', async (req, res) => {
  try {
    const out = availabilityAdvisor.recommend(await deriveAvailabilitySignals());
    const ctx = { currentRateLimit: Number(process.env.RATE_LIMIT_MAX_REQUESTS || 120) };
    const previews = [];
    for (const rec of out.recommendations) {
      if (rec.actionable) previews.push(await availabilityActions.dryRun(rec, ctx));
    }
    res.json({ monitorOnly: true, wouldExecute: false, generatedAt: new Date().toISOString(), previews });
  } catch (err) {
    res.status(500).json({ error: err.message, monitorOnly: true });
  }
});

app.get('/api/v1/firewall/ports', async (req, res) => {
  try {
    const inv = await hostFirewall.getPortInventory();
    if (!inv.available) {
      return res.status(200).json({ available: false, error: inv.error || 'ss nicht verfügbar', firewallActive: cachedFwActive });
    }
    const ctx = firewallContext();
    const classified = portClassify.classifyAll(inv.ports, ctx);
    res.json({
      available: true,
      scannedAt: inv.scannedAt,
      privileged: inv.privileged,
      firewallActive: cachedFwActive,
      managementPort: ctx.managementPort,
      ports: classified,
      summary: portClassify.summarize(classified),
    });
  } catch (err) {
    res.status(500).json({ available: false, error: err.message });
  }
});

app.post('/api/v1/firewall/close/preview', async (req, res) => {
  // Reine Vorschau – fuehrt NICHTS aus. Schliessen selbst laeuft ueber die
  // bestehende Aktions-/Helper-API (Backup, Healthcheck, Bestaetigung, Rollback).
  try {
    const { port, proto } = req.body || {};
    if (port == null) return res.status(400).json({ error: 'port erforderlich' });
    const inv = await hostFirewall.getPortInventory();
    if (!inv.available) return res.status(200).json({ available: false, error: inv.error });
    const ctx = firewallContext();
    const classified = portClassify.classifyAll(inv.ports, ctx);
    const match = classified.find((p) => p.port === Number(port) && (!proto || p.proto === proto));
    if (!match) return res.status(404).json({ error: 'Port nicht (mehr) im Inventar gefunden' });
    res.json({ available: true, preview: portClassify.closePreview(match, ctx) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- API v1: Lese-Aliase der bestehenden Endpunkte (versioniert) ---

app.get('/api/v1/security-events', (req, res) => {
  res.json({ events: blocklist.listEvents(Number(req.query.limit) || 100) });
});

app.get('/api/v1/blocklist', (req, res) => {
  res.json({ blocked: blocklist.listBlocked() });
});

app.get('/api/v1/network', async (req, res) => {
  try {
    const net = await network.sample();
    if (net.connections && net.connections.talkers && net.connections.talkers.length) {
      net.geo = await sshLive.geoLookup(net.connections.talkers.map((t) => t.ip));
    }
    net.shield = shield.getState();
    net.honeypot = honeypot.getState();
    res.json(net);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- API: Einstellungen (persistent, wirken ueber process.env auf die Module) ---

app.get('/api/settings', (req, res) => {
  res.json(settings.effective());
});

app.post('/api/settings', (req, res) => {
  const r = settings.update(req.body || {});
  if (!r.ok) return res.status(400).json({ error: (r.errors || ['ungueltig']).join('; ') });
  blocklist.logEvent({ type: 'settings-changed', detail: Object.keys(req.body || {}).join(','), source: 'manual' });
  res.json(r);
});

// --- API: Automatischer Schutz (Live-Statusuebersicht aller Abwehr-Ebenen) ---

app.get('/api/protection', async (req, res) => {
  let fwActive = null;
  try {
    const { scanFirewall } = require('./lib/firewall');
    const fw = await scanFirewall();
    fwActive = fw.servnix ? fw.servnix.active : fw.ufw ? fw.ufw.active : false;
  } catch {
    fwActive = null;
  }
  res.json(protection.buildStatus({ firewallActive: fwActive }));
});

// --- API: Auto-Update (echter Git-Abgleich mit GitHub) ---

app.get('/api/update/check', async (req, res) => {
  res.json(await updater.checkForUpdate());
});

app.post('/api/update/apply', async (req, res) => {
  const r = await updater.applyUpdate();
  blocklist.logEvent({ type: 'self-update', detail: r.applied ? `${r.from} -> ${r.to}` : r.message || r.reason, source: 'manual' });
  if (!r.ok) return res.status(500).json({ error: r.reason || 'Update fehlgeschlagen' });
  res.json(r);
});

// --- API: SSH-Echtzeit (echte Logs, kein Demo-Material) ---

const SSH_WINDOW_MINUTES = Number(process.env.SSH_LIVE_WINDOW_MINUTES) || 1440;

async function buildSshSnapshot(limit = 300) {
  const { events, source, warning } = await sshLive.readEvents(SSH_WINDOW_MINUTES, 5000);
  const stats = sshLive.buildStats(events);
  const recent = events.slice(0, limit);
  const geo = await sshLive.geoLookup([...recent.map((e) => e.ip), ...stats.topIps.map((t) => t.ip)]);
  return { events: recent, stats, geo, source, warning, geoEnabled: sshLive.geoEnabled(), windowMinutes: SSH_WINDOW_MINUTES };
}

app.get('/api/ssh/events', async (req, res) => {
  try {
    res.json(await buildSshSnapshot(Math.min(Number(req.query.limit) || 300, 2000)));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/ssh/sessions', async (req, res) => {
  res.json(await sshLive.activeSessions());
});

app.get('/api/ssh/geo', async (req, res) => {
  const ips = String(req.query.ips || '').split(',').map((s) => s.trim()).filter(Boolean).slice(0, 100);
  res.json(await sshLive.geoLookup(ips));
});

/**
 * Server-Sent-Events: pusht alle paar Sekunden neue SSH-Ereignisse, die
 * Blockliste, Security-Events, aktive Sitzungen und einen System-Puls.
 * Der Browser haelt eine einzige Verbindung offen - kein Polling-Gewitter.
 */
app.get('/api/live', async (req, res) => {
  res.set({
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  res.flushHeaders();
  const send = (event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);

  let lastTs = 0;
  let lastEventCount = -1;
  let lastBlockKey = '';
  let closed = false;
  // timer erst nach dem ersten Durchlauf gesetzt: schliesst der Browser die
  // Verbindung vorher, darf das weder abstuerzen (TDZ) noch ein Intervall
  // zuruecklassen, das nie wieder gestoppt wird.
  let timer = null;
  req.on('close', () => {
    closed = true;
    if (timer) clearInterval(timer);
  });

  const tick = async (initial) => {
    if (closed) return;
    try {
      const { events, source, warning } = await sshLive.readEvents(initial ? SSH_WINDOW_MINUTES : 15, initial ? 5000 : 500);
      const fresh = initial ? events : events.filter((e) => e.ts > lastTs);
      if (events.length) lastTs = Math.max(lastTs, events[0].ts);
      if (fresh.length) {
        const geo = await sshLive.geoLookup(fresh.map((e) => e.ip));
        send('ssh', { events: fresh.slice(0, initial ? 300 : 100), geo, source, warning, initial });
      }
      if (initial || fresh.length) {
        const all = initial ? events : (await sshLive.readEvents(SSH_WINDOW_MINUTES, 5000)).events;
        send('stats', sshLive.buildStats(all));
      }

      const blocked = blocklist.listBlocked();
      const blockKey = Object.keys(blocked).sort().join(',');
      const evs = blocklist.listEvents(50);
      if (blockKey !== lastBlockKey || evs.length !== lastEventCount) {
        lastBlockKey = blockKey;
        lastEventCount = evs.length;
        send('blocklist', { blocked, events: evs });
      }

      send('pulse', { ...sshLive.pulse(), sessions: await sshLive.activeSessions(), ts: Date.now() });

      // NEU: Netzwerk-Monitoring (Durchsatz, Verbindungen, Top-Talker, Disk/Swap).
      // Talker-IPs mit der bereits vorhandenen Geo-Lookup-Funktion anreichern
      // (gleicher Cache wie beim SSH-Feed; private IPs verlassen den Server nie).
      const net = await network.sample();
      if (net.connections && net.connections.talkers && net.connections.talkers.length) {
        net.geo = await sshLive.geoLookup(net.connections.talkers.map((t) => t.ip));
      }
      net.shield = shield.getState();
      net.honeypot = honeypot.getState();
      net.protection = protection.buildStatus({ firewallActive: cachedFwActive });
      send('network', net);
    } catch (err) {
      send('error', { message: err.message });
    }
  };

  await tick(true);
  if (!closed) timer = setInterval(() => tick(false), Number(process.env.SSH_LIVE_INTERVAL_SECONDS) * 1000 || 4000);
});

// Unbekannte Pfade und unerwartete Fehler: API -> JSON, Seiten -> eigene
// Fehlerseite (ohne Stacktrace, ohne interne Details).
const ERROR_PAGES = path.join(__dirname, '..', 'public');
app.use((req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'not-found' });
  res.status(404).sendFile(path.join(ERROR_PAGES, '404.html'));
});
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('Unerwarteter Fehler:', err && err.message ? err.message : 'unbekannt');
  if (res.headersSent) return;
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) return res.status(err.status || 400).json({ error: err.type === 'entity.too.large' ? 'payload-too-large' : 'invalid-json' });
  if (req.path.startsWith('/api/')) return res.status(500).json({ error: 'internal-error' });
  res.status(500).sendFile(path.join(ERROR_PAGES, '500.html'));
});

const server = app.listen(PORT, HOST, () => {
  console.log(`Servnix Dashboard laeuft auf http://${HOST.includes(':') ? `[${HOST}]` : HOST}:${PORT}`);
  for (const w of ACCESS.warnings) console.warn(`⚠️  ${w}`);
  if (!ACCESS.loopbackOnly) {
    console.log(`→ Erlaubte Netze: ${ACCESS.allowed.join(', ')}${ACCESS.allowedExplicit ? '' : ' (Standard: private Netze)'} · Internet: ${ACCESS.publicAccess ? 'erlaubt' : 'abgewiesen'}`);
  }
  if (ACCESS.loopbackOnly) {
    console.log('→ Nur lokal erreichbar (Sicherheitsvorgabe). Zugriff von deinem PC per SSH-Tunnel:');
    console.log(`   ssh -L ${PORT}:localhost:${PORT} <user>@<server-ip>`);
    console.log(`   Danach im Browser: http://localhost:${PORT}`);
  }
  console.log(SESSION_MODE
    ? 'Ersten Scan: im Dashboard anmelden und „Scan ausfuehren“ klicken.'
    : `Ersten Scan ausloesen mit: curl -u <user>:<passwort> -X POST http://${HOST}:${PORT}/api/scan`);
  // Feste/oeffentliche IP ermitteln (env hat Vorrang) und stuendlich auffrischen,
  // damit die Honeypot-Aktivitaet automatisch die oeffentliche IP anzeigt.
  publicIp
    .detect()
    .then((ip) => {
      if (ip) console.log(`🌐 Oeffentliche IP: ${ip}${publicIp.isFixed() ? ' (fest aus .env)' : ' (automatisch erkannt)'}`);
    })
    .catch(() => {});
  if (!publicIp.isFixed()) {
    setInterval(() => publicIp.detect(true).catch(() => {}), 60 * 60 * 1000).unref();
  }
  // Firewall-Status fuers Schutz-Zentrum cachen (nicht bei jedem 4s-Tick neu).
  const refreshFw = async () => {
    try {
      const { scanFirewall } = require('./lib/firewall');
      const fw = await scanFirewall();
      cachedFwActive = fw.servnix ? fw.servnix.active : fw.ufw ? fw.ufw.active : false;
    } catch {
      cachedFwActive = null;
    }
  };
  refreshFw();
  setInterval(refreshFw, 60 * 1000).unref();
  // Auto-Update: regelmaessig auf neue Version pruefen; bei AUTO_UPDATE=true
  // automatisch einspielen, sonst nur im Security-Log vermerken.
  const checkUpdates = async () => {
    try {
      const u = await updater.checkForUpdate();
      if (u.ok && u.updateAvailable) {
        blocklist.logEvent({ type: 'update-available', detail: `${u.currentShort} -> ${u.latestShort} (${u.behind} Commits)`, source: 'updater' });
        if (process.env.AUTO_UPDATE === 'true') {
          const r = await updater.applyUpdate();
          if (r.applied) {
            blocklist.logEvent({ type: 'self-update', detail: `${r.from} -> ${r.to} (automatisch)`, source: 'updater' });
            console.log(`⬆️  Auto-Update eingespielt: ${r.from} -> ${r.to}. Neustart erforderlich.`);
            if (process.env.AUTO_UPDATE_RESTART === 'true') process.exit(0); // systemd Restart=always startet neu
          }
        }
      }
    } catch {
      /* Update-Pruefung darf das Dashboard nie stoeren */
    }
  };
  // HINWEIS: Die eigentliche Schutz-Hintergrundlogik (Guard, Shield, Korrelation,
  // Ablaufaktionen/Rollbacks, DDNS, Honeypot, Update-Einspielung) laeuft NICHT
  // mehr im Dashboard, sondern im dauerhaften Agent-Dienst (server/agent.js).
  // Das Dashboard liest nur noch den vom Agenten gepflegten Zustand (SQLite +
  // Heartbeat) und fuehrt ausschliesslich MANUELLE, vom Admin ausgeloeste
  // Aktionen aus. So haengt der Schutz nie am geoeffneten Dashboard/Browser.
  // DDNS wird fuer die manuelle Allowlist-Pruefung auch hier aufgeloest.
  require('./lib/allowlist').refreshHostnames().catch(() => {});
  setInterval(() => require('./lib/allowlist').refreshHostnames().catch(() => {}), 5 * 60 * 1000).unref();
});

// Haertung gegen Slowloris/Slow-POST-artige Verbindungs-Erschoepfungsangriffe:
// Verbindungen, die Header/Requests kuenstlich in die Laenge ziehen, werden
// nach kurzer Zeit hart getrennt statt Worker-Kapazitaet zu blockieren.
server.headersTimeout = 15000; // Zeit fuer vollstaendige Header
server.requestTimeout = 30000; // Zeit fuer die gesamte Anfrage
server.keepAliveTimeout = 5000; // wie lange Keep-Alive-Verbindungen offen bleiben
