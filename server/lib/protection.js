'use strict';

/**
 * protection.js - fasst den Status ALLER Schutzebenen zu einer ehrlichen
 * Live-Uebersicht zusammen ("Automatischer Schutz"-Zentrum im Dashboard).
 *
 * Es wird nichts beschoenigt: ein Schutz gilt nur dann als aktiv, wenn er
 * wirklich laeuft. Die Ebenen, die im Dashboard-Prozess selbst laufen, sind
 * immer aktiv; die Ebenen des Servnix Guard (root-Dienst) nur, wenn dessen
 * Lebenszeichen frisch ist.
 */

const guardHeartbeat = require('./guardHeartbeat');
const honeypot = require('./honeypot');
const protectionMode = require('./protectionMode');

function envOn(name) {
  // Schutz-Erkennung ist standardmaessig an. Ein automatischer, potentiell
  // ausfallverursachender Gesamt-Lockdown ist dagegen ausdruecklich opt-in.
  if (name === 'SHIELD_AUTO') return process.env[name] === 'true';
  return process.env[name] !== 'false';
}

/**
 * Baut die Schutzliste. firewallActive (true/false/null) kommt vom Aufrufer,
 * damit hier kein teurer nft-Aufruf noetig ist.
 */
function buildStatus({ firewallActive } = {}) {
  const guard = guardHeartbeat.read();
  const hp = honeypot.getState();
  const guardRunning = guard.alive;

  const layers = [
    {
      key: 'blocklist',
      label: 'IP-Sperrliste',
      labelEn: 'IP blocklist enforcement',
      desc: 'Gesperrte IPs werden bei jeder Anfrage sofort abgewiesen.',
      descEn: 'Blocked IPs are rejected on every request.',
      runsIn: 'dashboard',
      auto: true,
      active: true,
    },
    {
      key: 'ratelimit',
      label: 'Rate-Limiting / DoS-Schutz',
      labelEn: 'Rate limiting / DoS',
      desc: 'Request-Fluten werden gedrosselt; Wiederholungstaeter werden gesperrt.',
      descEn: 'Request floods are throttled; repeat offenders get blocked.',
      runsIn: 'dashboard',
      auto: true,
      active: true,
    },
    {
      key: 'login-bruteforce',
      label: 'Login-Bruteforce-Schutz',
      labelEn: 'Login brute-force protection',
      desc: 'Wer wiederholt ein falsches Dashboard-Passwort probiert, wird komplett gesperrt.',
      descEn: 'Repeated wrong dashboard passwords get the IP blocked.',
      runsIn: 'dashboard',
      auto: true,
      active: true,
    },
    {
      key: 'ssh-bruteforce',
      label: 'SSH-Bruteforce-Schutz',
      labelEn: 'SSH brute-force protection',
      desc: 'Erkennt wiederholt fehlgeschlagene SSH-Logins und sperrt die Quelle.',
      descEn: 'Detects repeated failed SSH logins and blocks the source.',
      runsIn: 'guard',
      auto: true,
      active: guardRunning,
    },
    {
      key: 'invalid-user',
      label: 'Schutz vor komischen Benutzernamen',
      labelEn: 'Invalid-username protection',
      desc: 'Bots, die mit ungueltigen/komischen Benutzernamen anklopfen, werden dauerhaft gesperrt.',
      descEn: 'Bots probing with invalid/weird usernames get permanently blocked.',
      runsIn: 'guard',
      auto: true,
      active: guardRunning,
    },
    {
      key: 'web-attacks',
      label: 'Web-Angriffserkennung (OS/Exploit)',
      labelEn: 'Web attack detection',
      desc: 'Erkennt Angriffsmuster in Web-Logs (Path-Traversal, Injection, Exploit-Scans) und sperrt die Quelle.',
      descEn: 'Spots attack patterns in web logs (traversal, injection, exploit scans) and blocks the source.',
      runsIn: 'guard',
      auto: envOn('WEBGUARD_ENABLE'),
      active: guardRunning && envOn('WEBGUARD_ENABLE'),
    },
    {
      key: 'shield',
      label: 'Auto-Lockdown (Servnix Shield)',
      labelEn: 'Auto-lockdown (Servnix Shield)',
      desc: 'Sperrt bei DDoS/Ueberlast automatisch alles ausser der Management-Allowlist.',
      descEn: 'On DDoS/overload, auto-blocks everything except the management allowlist.',
      runsIn: 'guard',
      auto: envOn('SHIELD_AUTO'),
      // Automatisch nur mit SHIELD_AUTO=true UND eingreifendem Auto-Modus (full_auto/emergency)
      modeAllows: protectionMode.shouldAutoApply('intrusive'),
      active: guardRunning && envOn('SHIELD_AUTO') && protectionMode.shouldAutoApply('intrusive'),
    },
    {
      key: 'usb-monitor',
      label: 'USB-Geraete-Ueberwachung',
      labelEn: 'USB device monitoring',
      desc: 'Meldet neu angeschlossene USB-Geraete (physischer Zugriff).',
      descEn: 'Reports newly attached USB devices (physical access).',
      runsIn: 'guard',
      auto: envOn('GUARD_ENABLE_USB_MONITOR'),
      active: guardRunning && envOn('GUARD_ENABLE_USB_MONITOR'),
    },
    {
      key: 'honeypot',
      label: 'Honeypot-Falle',
      labelEn: 'Honeypot trap',
      desc: 'Koeder-Login; jede Interaktion sperrt die Angreifer-IP sofort dauerhaft.',
      descEn: 'Decoy login; any interaction instantly and permanently blocks the attacker IP.',
      runsIn: 'dashboard',
      auto: process.env.HONEYPOT_ENABLE === 'true',
      active: Boolean(hp.enabled),
    },
    {
      key: 'firewall',
      label: 'Netzwerk-Firewall (nftables)',
      labelEn: 'Network firewall (nftables)',
      desc: 'Default-Deny-Regelwerk mit Rate-Limiting und Portscan-Erkennung.',
      descEn: 'Default-deny ruleset with rate limiting and port-scan detection.',
      runsIn: 'system',
      auto: true,
      required: true,
      active: firewallActive === true,
      unknown: firewallActive === null || firewallActive === undefined,
    },
  ];

  const total = layers.length;
  const activeCount = layers.filter((l) => l.active).length;

  // Watchdog: Guard-Ebenen sind konfiguriert, aber der Guard laeuft nicht ->
  // das ist genau die Luecke, an der klassische Tools scheitern.
  const guardLayers = layers.filter((l) => l.runsIn === 'guard');
  const guardDown = !guardRunning && guardLayers.some((l) => l.auto);
  const requiredLayers = layers.filter((l) => l.required === true);
  const requiredDown = requiredLayers.some((l) => !l.active || l.unknown === true);

  return {
    layers,
    total,
    activeCount,
    guard: {
      running: guardRunning,
      lastBeat: guard.at,
      ageSec: guard.ageSec,
    },
    guardDown,
    requiredDown,
    // Gesamtbewertung fuer die Ampel oben.
    // Ein fehlender/ungeklaerter Pflicht-Layer darf nicht durch viele optionale
    // Karten ueberstimmt werden. Sonst wuerde "9 von 10 aktiv" trotz fehlender
    // Netzwerk-Firewall faelschlich als starker Schutz erscheinen.
    level: guardDown || requiredDown
      ? 'warn'
      : activeCount >= total - 1 ? 'strong' : activeCount >= total / 2 ? 'ok' : 'weak',
  };
}

module.exports = { buildStatus };
