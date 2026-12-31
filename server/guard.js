#!/usr/bin/env node
'use strict';

/**
 * guard.js - "Servnix Guard": laeuft als eigener Prozess (empfohlen: root via
 * systemd, siehe scripts/servnix-guard.sh) und sperrt Angreifer automatisch.
 *
 * Ablauf pro Durchlauf:
 *   1. server/lib/intrusionDetection.js liest echte Logs aus und ermittelt
 *      IPs, die die konfigurierten Schwellenwerte ueberschreiten.
 *   2. server/lib/blocklist.js sperrt diese IPs: App-Blockliste + Eintrag in
 *      die nftables-Menge "blackhole_v4"/"blackhole_v6" (blockt den GESAMTEN Server-Traffic
 *      dieser IP, nicht nur das Dashboard) + optional OPNsense-Alias.
 *   3. Jede Aktion wird als Security-Event protokolliert (Dashboard zeigt sie an).
 *
 * Nutzung:
 *   node server/guard.js --once     # einmaliger Durchlauf (fuer Tests/Cron)
 *   node server/guard.js            # Dauerbetrieb (Endlosschleife, fuer systemd)
 */

require('./lib/loadEnv').loadEnv(); // .env relativ zum Repository, nicht zum Arbeitsverzeichnis
require('./lib/settings'); // gespeicherte Dashboard-Einstellungen uebernehmen
const { detectThreats } = require('./lib/intrusionDetection');
const { detectWebThreats } = require('./lib/webAttackDetection');
const { blockIp, isBlocked, logEvent } = require('./lib/blocklist');
const { inspectUsbDevices, enforceLockdown } = require('./lib/usbMonitor');
const network = require('./lib/network');
const shield = require('./lib/shield');
const protectionMode = require('./lib/protectionMode');
const guardHeartbeat = require('./lib/guardHeartbeat');

function getEnvInt(name, fallback) {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

async function runOnce() {
  // Lebenszeichen schreiben, damit das Dashboard ehrlich erkennt, ob der Guard
  // laeuft - der groesste Schwachpunkt klassischer Tools: faellt der Schutz aus,
  // merkt es sonst niemand.
  guardHeartbeat.beat(getEnvInt('GUARD_POLL_INTERVAL_SECONDS', 60));
  const threats = await detectThreats();

  if (process.env.WEBGUARD_ENABLE !== 'false') {
    // Web-Angriffserkennung ist synchron (liest nur lokale Logdateien),
    // deshalb kein await noetig - Fehler beim Log-Lesen duerfen den Guard
    // aber trotzdem nicht abstuerzen lassen.
    try {
      threats.push(...detectWebThreats());
    } catch (err) {
      console.error('Web-Angriffserkennung fehlgeschlagen:', err.message);
    }
  }

  for (const threat of threats) {
    if (isBlocked(threat.ip)) continue;
    const result = await blockIp(threat.ip, threat.reason, threat.source);
    if (result.ok && !result.alreadyBlocked) {
      console.log(`🚫 Gesperrt: ${threat.ip} - ${threat.reason} (nftables: ${result.nft?.ok ? 'ok' : 'fehlgeschlagen'})`);
    }
  }

  if (process.env.GUARD_ENABLE_USB_MONITOR !== 'false') {
    const usb = await inspectUsbDevices();
    for (const dev of usb.added) {
      console.log(`🔌 Neues USB-Geraet erkannt: ${dev.label}`);
      logEvent({ type: 'usb-detected', detail: dev.label, source: 'guard-usb' });
    }
    // USB-Lockdown: fremde Geraete nicht nur melden, sondern wirklich sperren.
    const lock = enforceLockdown(usb.added);
    for (const b of lock.blocked) {
      if (b.ok) {
        console.log(`⛔ Fremdes USB-Geraet blockiert (deautorisiert): ${b.label}`);
        logEvent({ type: 'usb-blocked', detail: `${b.label} (Port ${b.port}) deautorisiert`, source: 'guard-usb' });
      } else {
        console.warn(`⚠️  USB-Geraet konnte nicht blockiert werden: ${b.label} - ${b.error}`);
        logEvent({ type: 'usb-block-failed', detail: `${b.label}: ${b.error}`, source: 'guard-usb' });
      }
    }
  }

  if (threats.length === 0) {
    console.log(`✅ Kein Angriffsmuster erkannt (${new Date().toISOString()})`);
  }
}

/* =========================================================================
   Servnix Shield - automatischer Lockdown bei DDoS/Ueberlast
   ========================================================================= */

function shieldConfig() {
  return {
    // Ein pauschaler Lockdown kann eine Webseite bei einer Fehlklassifizierung
    // offline nehmen. Deshalb ist er bewusst opt-in; ohne explizites
    // SHIELD_AUTO=true bleibt Servnix im Monitor-Modus.
    auto: process.env.SHIELD_AUTO === 'true',
    poll: getEnvInt('SHIELD_POLL_SECONDS', 10), // schneller als die Threat-Schleife (60s)
    synThreshold: getEnvInt('SHIELD_SYN_RECV_THRESHOLD', 80), // halboffene Verbindungen = SYN-Flood
    connThreshold: getEnvInt('SHIELD_CONN_THRESHOLD', 1500), // Gesamt-TCP-Sockets
    calmCycles: getEnvInt('SHIELD_CALM_CYCLES', 6), // so viele ruhige Durchlaeufe -> Lockdown aufheben
  };
}

/**
 * Darf der Shield einen Lockdown AUTOMATISCH setzen? Nur wenn beides explizit gewaehlt ist:
 * SHIELD_AUTO=true UND ein Schutzmodus, der eingreifende Automatik erlaubt (full_auto, emergency).
 * Im Standard (recommend), in monitor und in safe_auto nie.
 */
function shieldAutoAllowed(env = process.env) {
  return env.SHIELD_AUTO === 'true' && protectionMode.shouldAutoApply('intrusive', protectionMode.current(env));
}

/**
 * Ein Durchlauf der Ueberlast-Erkennung. Liest die aktuellen Verbindungs-
 * zustaende (ss) und loest bei Ueberschreiten der Schwellen den Lockdown aus.
 * Hebt einen AUTOMATISCH gesetzten Lockdown nach `calmCycles` ruhigen
 * Durchlaeufen von selbst wieder auf; einen manuell gesetzten niemals.
 */
async function shieldTick(ctx) {
  const cfg = shieldConfig();
  let conn;
  try {
    conn = await network.connections();
  } catch (err) {
    console.error('Shield: Verbindungsabfrage fehlgeschlagen:', err.message);
    return;
  }
  if (!conn || !conn.available) return;

  const syn = conn.states.synRecv || 0;
  const total = conn.total || 0;
  const underAttack = syn >= cfg.synThreshold || total >= cfg.connThreshold;
  const state = shield.getState();

  if (underAttack) {
    ctx.calm = 0;
    if (!state.active) {
      if (shield.allowlist().length === 0) {
        if (!ctx.warnedNoAllowlist) {
          console.error(
            '⚠️  Ueberlast erkannt, aber SHIELD_ALLOW/GUARD_ALLOWLIST ist leer - Auto-Lockdown abgebrochen ' +
            '(Selbstaussperr-Schutz). Bitte deine eigene IP in GUARD_ALLOWLIST eintragen.',
          );
          ctx.warnedNoAllowlist = true;
        }
        return;
      }
      const reason = `Auto-Lockdown: SYN_RECV=${syn}, Verbindungen=${total}`;
      if (!shieldAutoAllowed()) {
        if (!ctx.warnedMode) {
          console.warn(`Shield: Ueberlast erkannt (${reason}), aber der Schutzmodus „${protectionMode.current()}“ ` +
            'erlaubt keinen automatischen Lockdown (nur full_auto/emergency). Lockdown nur manuell.');
          logEvent({ type: 'shield-suppressed', reason, source: 'shield-auto', mode: protectionMode.current() });
          ctx.warnedMode = true;
        }
        return;
      }
      ctx.warnedMode = false;
      console.log(`🛡️  ANGRIFF/UEBERLAST erkannt (${reason}) -> aktiviere Lockdown`);
      const res = await shield.engage(reason, 'shield-auto');
      logEvent({ type: 'shield-engage', reason, source: 'shield-auto', nftOk: res.ok });
      if (!res.ok) console.error('Shield: Lockdown-Aktivierung fehlgeschlagen:', res.stderr);
    }
  } else if (state.active && state.source === 'shield-auto') {
    ctx.calm = (ctx.calm || 0) + 1;
    if (ctx.calm >= cfg.calmCycles) {
      console.log(`✅ Ueberlast abgeklungen (${cfg.calmCycles} ruhige Durchlaeufe) -> hebe Lockdown auf`);
      const res = await shield.disengage('shield-auto');
      logEvent({ type: 'shield-disengage', source: 'shield-auto', nftOk: res.ok });
      ctx.calm = 0;
    }
  } else {
    ctx.calm = 0;
  }
}

async function main() {
  const once = process.argv.includes('--once');
  const intervalSeconds = getEnvInt('GUARD_POLL_INTERVAL_SECONDS', 60);

  // DDNS-Allowlist auch im Guard-Prozess aufloesen (fuer den Lockdown wichtig),
  // damit ein wechselnder Admin-Anschluss nie aus dem Lockdown ausgesperrt wird.
  const allowlistLib = require('./lib/allowlist');
  await allowlistLib.refreshHostnames().catch(() => {});
  setInterval(() => allowlistLib.refreshHostnames().catch(() => {}), 5 * 60 * 1000).unref();

  // Heartbeat vom Arbeitslauf ENTKOPPELT: beweist "Prozess lebt" alle 30s,
  // unabhaengig davon, wie lange ein einzelner runOnce-Durchlauf dauert. So
  // zeigt das Dashboard den Guard korrekt als aktiv, solange der Prozess laeuft.
  guardHeartbeat.beat(30);
  setInterval(() => guardHeartbeat.beat(30), 30 * 1000);

  console.log('🛡️  Servnix Guard gestartet');
  console.log(`   SSH-Bruteforce-Schwelle: ${getEnvInt('GUARD_SSH_MAX_FAILURES', 8)} Fehlversuche / ${getEnvInt('GUARD_SSH_WINDOW_MINUTES', 10)} Minuten`);
  console.log(`   Portscan-Schwelle:       ${getEnvInt('GUARD_PORTSCAN_MAX_PORTS', 15)} Ports / ${getEnvInt('GUARD_PORTSCAN_WINDOW_MINUTES', 5)} Minuten`);
  if (process.env.WEBGUARD_ENABLE !== 'false') {
    console.log(`   Web-Angriffs-Schwelle:   ${getEnvInt('WEBGUARD_MAX_HITS', 3)} Treffer aus ${process.env.WEBGUARD_ACCESS_LOGS || '/var/log/nginx/access.log,/var/log/apache2/access.log'}`);
  }

  if (once) {
    await runOnce();
    return;
  }

  // Servnix Shield: eigene, schnellere Schleife fuer die Ueberlast-/DDoS-
  // Erkennung (unabhaengig vom langsameren Threat-Poll oben).
  const scfg = shieldConfig();
  if (scfg.auto && !shieldAutoAllowed()) {
    console.warn(`   🛡️  SHIELD_AUTO=true, aber Schutzmodus „${protectionMode.current()}“ erlaubt keinen automatischen ` +
      'Lockdown (nur full_auto/emergency). Ueberlast wird nur gemeldet.');
  }
  if (scfg.auto) {
    const allow = shield.allowlist();
    console.log(
      `   🛡️  Auto-Shield aktiv: Lockdown ab SYN_RECV>=${scfg.synThreshold} oder ${scfg.connThreshold} Verbindungen ` +
      `(Pruefung alle ${scfg.poll}s)`,
    );
    if (allow.length === 0) {
      console.warn('   ⚠️  GUARD_ALLOWLIST/SHIELD_ALLOW leer - Auto-Lockdown bleibt bis zum Setzen deiner IP deaktiviert.');
    }
    const shieldCtx = { calm: 0, warnedNoAllowlist: false };
    setInterval(() => shieldTick(shieldCtx).catch((err) => console.error('Shield-Durchlauf fehlgeschlagen:', err.message)), scfg.poll * 1000);
  } else {
    console.log('   🛡️  Auto-Shield deaktiviert (SHIELD_AUTO=false) - Lockdown nur manuell ueber das Dashboard.');
  }

  // Dauerbetrieb: einfache Poll-Schleife statt Cron, damit ein einzelner
  // systemd-Service (servnix-guard.service) genuegt.
  // eslint-disable-next-line no-constant-condition
  while (true) {
    try {
      await runOnce();
    } catch (err) {
      console.error('Guard-Durchlauf fehlgeschlagen:', err.message);
    }
    await new Promise((resolve) => setTimeout(resolve, intervalSeconds * 1000));
  }
}

// Nur direkt starten, wenn guard.js selbst das Hauptmodul ist. Wird guard.js
// vom Agenten (server/agent.js) eingebunden, ruft der Agent main() selbst auf,
// damit Guard, Korrelation, Ablaufaktionen usw. in EINEM Hintergrunddienst laufen.
if (require.main === module) {
  main().catch((err) => {
    console.error('Servnix Guard abgestuerzt:', err);
    process.exit(1);
  });
}

module.exports = { main, runOnce, shieldConfig, shieldAutoAllowed, _shieldTick: shieldTick };
