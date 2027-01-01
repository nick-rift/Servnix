#!/usr/bin/env node
'use strict';

/**
 * agent.js - der Servnix-AGENT: der dauerhafte Hintergrund-Schutzdienst.
 *
 * WICHTIG: Der gesamte Schutz laeuft hier - unabhaengig vom Dashboard, vom
 * Browser und von einer SSE-Verbindung. Ist das Dashboard aus, schuetzt der
 * Agent weiter. Er wird als systemd-Dienst 'servnix-agent' betrieben
 * (Restart=always, Start beim Boot).
 *
 * Verantwortlich fuer:
 *   - Firewall-/Angriffsueberwachung + Guard (SSH-Bruteforce, Portscan, Web)
 *   - Servnix Shield (Auto-Lockdown bei DDoS/Ueberlast)
 *   - Collector / Baseline- und Drift-Erkennung
 *   - Incident-Korrelation
 *   - automatische Aktionen inkl. Ablaufzeiten/Rollbacks (sweepExpired)
 *   - DDNS-Allowlist-Aufloesung
 *   - Update-Pruefungen
 *   - Honeypot (falls aktiviert)
 *   - Heartbeat (Lebenszeichen fuers Dashboard)
 *   - persistente Security-Events (SQLite)
 *
 * Das Dashboard (server/index.js) liefert nur noch Oberflaeche/API und LIEST
 * die vom Agenten gepflegten Daten (SQLite + Heartbeat).
 */

require('./lib/loadEnv').loadEnv(); // .env relativ zum Repository, nicht zum Arbeitsverzeichnis
require('./lib/settings'); // gespeicherte Einstellungen in process.env spiegeln

const guard = require('./guard'); // Guard-Loop + Shield + Heartbeat + DDNS (main)
const correlation = require('./lib/correlation');
const actions = require('./lib/actions');
const baseline = require('./lib/baseline');
const updater = require('./lib/updater');
const publicIp = require('./lib/publicIp');
const honeypot = require('./lib/honeypot');
const hostFirewall = require('./lib/firewall');
const firewallStatus = require('./lib/firewallStatus');
const { logEvent } = require('./lib/blocklist');

function startBackgroundJobs() {
  // Root-Agent -> nicht-root Dashboard: der Agent ist die einzige Instanz,
  // die den echten nftables-/fail2ban-/Kernel-Zustand privilegiert lesen darf.
  // Der Snapshot ist read-only, kurzlebig und wird atomar geschrieben. Dadurch
  // braucht das Dashboard weder sudo noch gelockerte systemd-Rechte.
  const publishFirewallStatus = async () => {
    try {
      const snapshot = await hostFirewall.scanFirewall();
      firewallStatus.write(snapshot);
    } catch (e) {
      console.error('firewall status snapshot:', e.message);
    }
  };
  publishFirewallStatus();
  setInterval(publishFirewallStatus, 30 * 1000).unref();

  // Firewall-Vorpruefung: nur lesend, beim Start und alle 5 Minuten. Wendet NIE etwas an.
  (async () => {
    try {
      // abgelaufene, unbestaetigte Firewall-Aenderung nach einem Neustart zurueckrollen
      const rec = await require('./lib/fw/apply').create({ log: (ev) => logEvent(ev) }).recoverPending();
      if (rec.action === 'rolled-back') console.log('firewall: unbestaetigte Aenderung nach Neustart zurueckgerollt');
    } catch (e) { console.error('firewall-recover:', e && e.message); }
    try { require('./lib/fw/preflightStatus').start(); } catch (e) { console.error('firewall-preflight:', e && e.message); }
  })();

  // Ablaufaktionen durchsetzen (auch direkt nach einem Neustart: Zustand liegt
  // in SQLite, faellige temporaere Aktionen werden zurueckgerollt).
  const sweep = () => actions.sweepExpired().catch((e) => console.error('sweepExpired:', e.message));
  sweep();
  setInterval(sweep, 60 * 1000).unref();

  // Incident-Korrelation (mehrere Signale -> ein Incident; Auto-Aktion nur
  // ueber das Aktions-Framework, modus-gated).
  const correlate = () => correlation.run().catch((e) => console.error('correlation:', e.message));
  setInterval(correlate, 30 * 1000).unref();

  // Baseline-Drift regelmaessig pruefen (nur messen, nicht bewerten).
  const drift = () => baseline.diff().catch(() => {});
  setInterval(drift, 10 * 60 * 1000).unref();

  // Servnix Sentinel (rules-only): erkennt, bewertet und EMPFIEHLT - fuehrt nie
  // eine Aktion aus. Funktioniert ohne KI/API-Key/Internet. Abschaltbar mit
  // SENTINEL_ENABLED=false. Ein Fehler hier darf den Agenten nie beeintraechtigen.
  // Aufbewahrungsfrist fehlgeschlagener Dashboard-Logins durchsetzen
  // (AUTH_FAILURE_RETENTION_DAYS / AUTH_FAILURE_MAX_ROWS) - Datenschutz.
  const pruneAuthFailures = () => {
    try { require('./lib/authFailures').prune(); } catch (e) { console.error('authFailures.prune:', e && e.message); }
  };
  pruneAuthFailures();
  setInterval(pruneAuthFailures, 6 * 60 * 60 * 1000).unref();

  try {
    require('./lib/sentinel').startJob();
  } catch (e) {
    console.error('Servnix Sentinel konnte nicht gestartet werden (Agent laeuft weiter):', e && e.message);
  }

  // KI-Provider: write-only Key-Uebergabe vom Dashboard verarbeiten. Nur der
  // Agent liest/speichert Keys (Agent-Secret-Store, 0700/0600). Ein Fehler
  // hier stoppt den Agenten nie.
  try {
    require('./lib/ai/agentWorker').start();
  } catch (e) {
    console.error('KI-Uebergabe konnte nicht gestartet werden (Agent laeuft weiter):', e && e.code ? e.code : 'error');
  }

  // Geplante Copilot-Analysen (nur lesend). Standard aus; laeuft nur mit
  // AI_ENABLED=true in dieser Umgebung UND aktiviertem Zeitplan (Dashboard/CLI)
  // UND getestetem Modell. Fehler stoppen den Agenten nie.
  try {
    require('./lib/ai/copilotSchedule').start();
  } catch (e) {
    console.error('Copilot-Zeitplan konnte nicht gestartet werden (Agent laeuft weiter):', e && e.code ? e.code : 'error');
  }

  // Firewall-Kommandos ausfuehren, die das gehaertete (nicht-root) Dashboard in
  // die Warteschlange gelegt hat. Der Agent laeuft als root und braucht KEIN
  // sudo; es werden NUR die fest zugelassenen Script-Kommandos ausgefuehrt.
  // Durchlauf in lib/agentFwQueue.js: Fehler eines Kommandos stoppen den Agenten nie.
  const runFwQueue = require('./lib/agentFwQueue').createRunner();
  setInterval(() => runFwQueue().catch(() => {}), 3000).unref();

  // Patch-Stand (nur beobachten, installiert nichts): alle 6 h, erster Lauf nach 60 s.
  const patchRun = () => require('./lib/patchStatus').collectAndStore().catch((e) => console.error('patch-status:', e && e.message));
  setTimeout(patchRun, 60 * 1000).unref();
  setInterval(patchRun, 6 * 60 * 60 * 1000).unref();

  // Update-Pruefung (bei AUTO_UPDATE=true automatisch einspielen).
  const checkUpdates = async () => {
    if (process.env.SERVNIX_UPDATE_CHECK === 'false') return; // kein git fetch (offline/Tests)
    try {
      const u = await updater.checkForUpdate();
      if (u.ok && u.updateAvailable) {
        logEvent({ type: 'update-available', detail: `${u.currentShort} -> ${u.latestShort} (${u.behind} Commits)`, source: 'updater' });
        if (process.env.AUTO_UPDATE === 'true') {
          const r = await updater.applyUpdate();
          if (r.applied) {
            logEvent({ type: 'self-update', detail: `${r.from} -> ${r.to} (automatisch)`, source: 'updater' });
            console.log(`⬆️  Auto-Update eingespielt: ${r.from} -> ${r.to}.`);
            if (process.env.AUTO_UPDATE_RESTART === 'true') process.exit(0); // systemd Restart startet neu
          }
        }
      }
    } catch { /* darf den Agenten nie stoeren */ }
  };
  checkUpdates();
  setInterval(checkUpdates, 6 * 60 * 60 * 1000).unref();

  // Oeffentliche IP (fuer Anzeige/Threat-Intel), env hat Vorrang.
  publicIp.detect().catch(() => {});
  if (!publicIp.isFixed()) setInterval(() => publicIp.detect(true).catch(() => {}), 60 * 60 * 1000).unref();

  // Honeypot im AGENTEN starten (nicht im Dashboard), damit die Falle auch
  // ohne geoeffnetes Dashboard scharf ist.
  if (process.env.HONEYPOT_ENABLE === 'true') {
    honeypot.enable().then((r) => {
      if (r.ok) console.log(`🍯 Honeypot aktiv auf Port ${r.port}`);
      else console.warn(`🍯 Honeypot konnte nicht starten: ${r.error}`);
    }).catch(() => {});
  }
}

async function main() {
  console.log('🧩 Servnix Agent startet (dauerhafter Hintergrund-Schutzdienst)');
  logEvent({ type: 'agent-start', detail: `pid ${process.pid}`, source: 'agent' });

  // Sauberer Shutdown: systemd-Stop/Reboot sauber quittieren.
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, () => {
      console.log(`Servnix Agent beendet (${sig}).`);
      try { logEvent({ type: 'agent-stop', detail: sig, source: 'agent' }); } catch { /* egal */ }
      try { require('./lib/guardHeartbeat').markStopped(); } catch { /* egal */ }
      process.exit(0);
    });
  }
  process.on('unhandledRejection', (e) => console.error('unhandledRejection:', e && e.message));

  startBackgroundJobs();
  // Guard-Hauptschleife (Threat-Detection + Shield + Heartbeat + DDNS). Kehrt
  // nicht zurueck - haelt den Agenten am Leben.
  await guard.main();
}

if (require.main === module) {
  main().catch((err) => {
    console.error('Servnix Agent abgestuerzt:', err);
    process.exit(1);
  });
}

module.exports = { main, startBackgroundJobs };
