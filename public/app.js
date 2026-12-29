'use strict';

/**
 * app.js - Frontend des Servnix Security Operations Centers.
 * Reines Vanilla-JS (CSP: keine Inline-Skripte, keine externen Quellen).
 * Alle Daten kommen live aus der Servnix-API; der Echtzeit-Teil laeuft ueber
 * einen Server-Sent-Events-Stream (/api/live). Keine Demo-Daten.
 */

const $ = (sel) => document.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* =========================================================================
   i18n - Deutsch/Englisch, automatisch nach Browser-Sprache (mit Umschalter).
   Sprache wird in localStorage gemerkt; Umschalten lädt die Seite neu, damit
   auch alle live gerenderten Texte sofort in der neuen Sprache erscheinen.
   ========================================================================= */
const I18N = {
  de: {
    soc: 'Security Operations Center', host: 'Host', time: 'Uhrzeit', connecting: 'Verbinde…', live: 'LIVE',
    scan: 'Scan ausführen', noScan: 'Noch kein Scan', lastScan: 'Letzter Scan', scanDone: 'Scan abgeschlossen', scanFailed: 'Scan fehlgeschlagen',
    sFailed: 'Fehlgeschlagene SSH-Logins · 24h', sFailedFoot: 'pro Stunde Ø', sIps: 'Angreifer-IPs · 24h', sCountries: 'Länder',
    sAccepted: 'Erfolgreiche Logins · 24h', sSessions: 'aktive Sitzungen', sBlocked: 'Gesperrte IPs', sBlockedToday: 'heute neu',
    scoreLabel: 'Security Score', openPoints: 'Offene Punkte', noData: 'Noch keine Daten – Scan starten.', noOpen: 'Keine offenen Punkte 🎉',
    cpu: 'CPU-Last', ram: 'RAM', disk: 'Disk /', swap: 'Swap', net: 'Netz ↓/↑', uptime: 'Uptime', logsrc: 'Log-Quelle', stream: 'Stream',
    cores: 'Kerne', used: 'belegt', getting: 'getrennt', connLost: 'Verbindung verloren – neu verbinden…',
    netTraffic: 'Netzwerk-Verkehr', throughput: 'Durchsatz · Echtzeit', incoming: 'Eingehend', outgoing: 'Ausgehend',
    connByState: 'Verbindungen nach Status', synNote1: 'Ein plötzlicher Anstieg bei', synNote2: 'deutet auf einen SYN-Flood hin – passt direkt zur DDoS-Härtung weiter unten.',
    topTalkers: 'Top-Talker', activeConns: 'aktive Verbindungen', remoteGeo: 'Remote-IP / Herkunft', port: 'Port', conns: 'Verb.',
    loadingConns: 'Lade Verbindungen…', noConns: 'Keine aktiven Verbindungen', connOrigin: 'Verbindungs-Herkunft', geoProj: 'Geo-Projektion', geoCap: 'schematisch · Position aus Geo-Lookup der IPs',
    sshLive: 'SSH-Zugriffe in Echtzeit', fFailed: 'Fehlversuche', fAccepted: 'Erfolgreich', fPause: 'Pause', waiting: 'Warte auf Ereignisse…', noSsh: 'Keine SSH-Ereignisse im Zeitfenster.',
    colType: 'Typ', colUser: 'Benutzer', colMethod: 'Methode', loginAttempts: 'Login-Versuche · letzte 24 Stunden', failed: 'Fehlgeschlagen', accepted: 'Erfolgreich',
    topAttackers: 'Top-Angreifer', noAttacks: 'Keine Angriffe im Zeitfenster. 🎉', usernames: 'Benutzernamen', lastSeen: 'zuletzt', blockBtn: 'Sperren', blockedBadge: 'gesperrt',
    topUsers: 'Meistprobierte Benutzernamen', activeSessions: 'Aktive Sitzungen', noSessions: 'Keine aktiven Sitzungen', whoNa: '`who` nicht verfügbar', since: 'seit',
    guardTitle: '🛡️ Servnix Guard · Blockliste', serverwide: 'serverweit via nftables', guardDesc: 'Regelbasierte Erkennung (keine KI): zählt echte SSH-Fehlversuche und Portscan-Muster aus den Server-Logs und sperrt Angreifer am gesamten Server. Daemon:',
    blockPlaceholder: 'IP manuell sperren, z. B. 203.0.113.5', colOrigin: 'Herkunft', colReason: 'Grund', colSource: 'Quelle', colSync: 'Sync', loadingBlock: 'Lade Blockliste…', noBlocked: 'Keine gesperrten IPs 🎉',
    unblockBtn: 'Entsperren', unblockConfirm: 'IP {ip} wirklich entsperren?', secEvents: '📜 Security-Events', loadingEvents: 'Lade Ereignisse…', noEvents: 'Noch keine Ereignisse.',
    evBlock: '🚫 Gesperrt', evUnblock: '✅ Entsperrt', evUsb: '🔌 USB-Gerät erkannt', evShieldOn: '🔒 Lockdown aktiviert', evShieldOff: '✅ Lockdown aufgehoben', evHpOn: '🍯 Honeypot an', evHpOff: '🍯 Honeypot aus',
    sysCheck: 'Systemprüfung', fw: '🧱 Firewall', ddos: '🚨 DDoS-Schutz', ports: '🌐 Offene Ports', tls: '🔒 TLS/SSL', headers: '🛡️ HTTP Security Header',
    webvuln: '🕸️ Website-Sicherheit', deps: '📦 Dependency-Audit', system: '🖥️ System', opnsense: '🔗 OPNsense', servnixFw: '⚙️ Servnix-Firewall', hardening: '🔐 Dashboard-Härtung',
    install: 'Installieren', enable: 'Aktivieren', disable: 'Deaktivieren', status: 'Status',
    servnixFwDesc: 'Eigenes nftables-Regelwerk mit Default-Deny, Rate-Limiting und Portscan-Erkennung.',
    opnHint: 'Noch nicht verbunden. Trage Host, API-Key und API-Secret in .env ein (unter System → Access → Users → API Keys in OPNsense erzeugen) und starte den Server neu.',
    hardeningDesc: 'Schutzmaßnahmen der Dashboard-App selbst, zusätzlich zur Netzwerk-Firewall.',
    fwCenter: 'Firewall-Regeln & Schutz', fwRulesPorts: 'Firewall-Regeln · Offene Ports', fwProtection: 'Schutz-Steuerung',
    openPorts: 'Offene Ports', portPlaceholder: 'Port, z. B. 8080', openPortBtn: 'Port öffnen',
    noOpenPorts: 'Keine Ports offen', closePort: 'Port schließen', loadingPorts: 'Lade Ports…',
    closePortConfirm: 'Port {p} wirklich schließen?', portOpened: 'Port {p} geöffnet', portClosed: 'Port {p} geschlossen', invalidPort: 'Ungültiger Port',
    dlSpeed: 'Download', ulSpeed: 'Upload',
    honeypotTitle: '🍯 Honeypot-Falle', honeypotDesc: 'Täuschend echte Fake-Login-Seite auf einem eigenen Port. Wer dort etwas eingibt oder Pfade abklappert, wird sofort und dauerhaft gesperrt.',
    honeypotOff: 'Aus', honeypotOn: 'Aktiv', honeypotEnable: 'Einschalten', honeypotDisable: 'Ausschalten',
    honeypotPort: 'Port', honeypotCaught: 'Gefangene Angreifer', honeypotEnabled: 'Honeypot aktiv', honeypotDisabled: 'Honeypot aus',
    honeypotHint: 'Tipp: Honeypot-Port oben in der Firewall öffnen, damit Angreifer den Köder erreichen.', nicLabel: 'Netzwerkkarte',
    hpActTitle: '🍯 Honeypot-Aktivität & Angreifer-IPs', hpActListen: 'Läuft auf', hpActReach: 'Erreichbar unter', hpActLast: 'Letzter Fang',
    hpActHow: 'Der Köder gibt sich als Admin-Login aus. Wer dort etwas eingibt oder Pfade abklappert, gilt als Angreifer und wird sofort dauerhaft gesperrt — die IP siehst du unten in Echtzeit.',
    hpColWhen: 'Zeit', hpColIp: 'Angreifer-IP', hpColWhat: 'Aktion', hpColStatus: 'Status', hpNone: 'Noch keine Angreifer gefangen.', hpBlocked: 'gesperrt',
    justNow: 'gerade eben', minAgo: 'Min. her', hAgo: 'Std. her', hpFixedIp: 'feste IP', hpAutoIp: 'automatisch erkannt',
    protectionCenter: 'Automatischer Schutz', protLoading: 'Status wird geladen…', protSummaryTpl: '{active} von {total} Schutzebenen aktiv',
    protStrong: 'Server umfassend geschützt', protOk: 'Server geschützt', protWeak: 'Schutz unvollständig', protWarn: 'Achtung: Schutz-Dienst inaktiv',
    protGuardOk: 'Guard-Dienst läuft', protGuardOff: 'Guard-Dienst aus', protActive: 'aktiv', protInactive: 'inaktiv', protUnknownState: 'nicht prüfbar',
    protGuardDown: '⚠️ Schutz-Dienst (Servnix Guard) läuft nicht — SSH-/Benutzernamen-/Web-Angriffsschutz sind inaktiv! Guard als root-Dienst starten.',
    runsDashboard: 'Dashboard', runsGuard: 'Guard-Dienst', runsSystem: 'System',
    navOverview: 'Übersicht', navProtection: 'Schutz', navFirewall: 'Firewall', navHoneypot: 'Honeypot', navNetwork: 'Netzwerk', navSettings: '⚙️ Einstellungen',
    settingsTitle: '⚙️ Einstellungen', settingsIntro: 'Alle Schutzfunktionen hier konfigurieren. Änderungen werden gespeichert und sofort angewendet; wo ein Neustart nötig ist, steht ein Hinweis.',
    settingsSave: 'Einstellungen speichern', settingsSaved: 'Einstellungen gespeichert', needsRestart: 'Neustart nötig', needsGuardRestart: 'Guard-Neustart nötig', restartNeededFor: 'bitte {what} neu starten',
    updateAvailable: 'Update verfügbar', updateAvailableTpl: 'Update verfügbar: {n} neue Commits (→ {to})', updateApplyBtn: 'Jetzt aktualisieren',
    updateRunning: 'Aktualisiere…', updateRestart: 'Bitte neu starten', updateUpToDate: 'Servnix ist aktuell', updateDone: 'Aktualisiert: {from} → {to}', updateRestartNote: 'Neustart erforderlich',
    fwServnix: 'Servnix-Firewall', fwActive: 'aktiv', defaultDeny: 'Default-Deny', rateLimit: 'Rate-Limiting', rules: 'Regeln', fwNone: 'keine aktiv', notInstalled: 'nicht installiert', jails: 'Jail(s)',
    synCookies: 'SYN-Cookies', rpFilter: 'rp_filter (Anti-Spoofing)', icmpOff: 'ICMP-Redirects deaktiviert', notAvail: 'Nicht verfügbar', unexpectedPorts: 'Unerwartete Ports',
    notReachable: 'Nicht erreichbar', grade: 'Grade', protocol: 'Protokoll', expiresIn: 'Läuft ab in', days: 'Tagen', issuer: 'Aussteller',
    exposedFiles: 'Sensible Dateien öffentlich', dangerMethods: 'Gefährliche HTTP-Methoden', corsMis: 'CORS-Fehlkonfiguration', dirListing: 'Directory-Listing', versionLeak: 'Versionsangabe im Header', foundPaths: 'Gefundene Pfade',
    vulns: 'Vulns', kernel: 'Kernel', ramFreeTotal: 'RAM frei/gesamt', uidZero: 'UID-0-Accounts',
    opnCheck: 'Prüfe Verbindung…', opnNotConf: 'Nicht konfiguriert', opnConnected: 'Verbunden mit', opnFailed: 'Verbindung fehlgeschlagen', fwRules: 'Firewall-Regeln',
    fwActionRun: 'Führe "{a}" aus…', hint: 'Hinweis', error: 'Fehler', loadingStatus: 'Lade Status…',
    secHeaders: 'Security-Header (Helmet)', dashPw: 'Dashboard-Passwort gesetzt', loginBf: 'Login-Bruteforce-Schutz', attempts: 'Versuche', min: 'Min.', appRate: 'App-Rate-Limiting', reqs: 'Req.',
    guardAllow: 'Guard-Allowlist gesetzt', hostBinding: 'Host-Bindung',
    hardeningHint: 'Über den SSH-Tunnel sieht das Dashboard jeden Zugriff als 127.0.0.1 – die Login-Bruteforce-Sperre schützt daher primär bei abweichender HOST-Konfiguration (z. B. hinter einem Reverse-Proxy). Den SSH-Zugang selbst schützt der Servnix Guard / fail2ban.',
    footer: 'Servnix · alle Werte auf dieser Seite stammen aus echten, live ausgeführten Systemchecks und Server-Logs – keine Beispieldaten.',
    tFailed: 'Fehlversuch', tInvalid: 'Ungültig', tClosed: 'Abbruch', tAccepted: 'Login OK',
    shieldReady: 'Schutzschild bereit', shieldLockdown: '🔒 LOCKDOWN AKTIV', shieldEngageBtn: 'Lockdown aktivieren', shieldDisengageBtn: 'Lockdown aufheben',
    shieldReadyAllow: 'Kein Angriff erkannt. Bei DDoS/Überlast wird automatisch alles außer deiner Allowlist gesperrt.',
    shieldNoAllow: '⚠️ Keine Management-Allowlist (GUARD_ALLOWLIST) gesetzt – Auto-Lockdown ist aus Selbstschutz deaktiviert.',
    shieldAuto: 'automatisch', shieldManual: 'manuell', shieldOnlyAllow: 'nur Allowlist + Loopback kommen durch', allowlist: 'Allowlist',
    shieldConfirm: 'Lockdown aktivieren? Es werden ALLE IPs gesperrt – außer deiner Management-Allowlist, Loopback und bestehenden Verbindungen.',
    shieldWarnNoAllow: '\n\nACHTUNG: Es ist KEINE Allowlist gesetzt – ohne deine eigene IP in GUARD_ALLOWLIST sperrst du dich selbst aus!',
    shieldEngaged: 'Lockdown aktiviert', shieldLifted: 'Lockdown aufgehoben', blocked: 'gesperrt', unblocked: 'entsperrt', blockFail: 'Sperren fehlgeschlagen', unblockFail: 'Entsperren fehlgeschlagen', streamErr: 'Stream-Fehler',
    manualFeed: 'Manuell über Dashboard gesperrt (Live-Feed)', manualDash: 'Manuell über Dashboard gesperrt', nftFail: 'nftables-Sync fehlgeschlagen!',
  },
  en: {
    soc: 'Security Operations Center', host: 'Host', time: 'Time', connecting: 'Connecting…', live: 'LIVE',
    scan: 'Run scan', noScan: 'No scan yet', lastScan: 'Last scan', scanDone: 'Scan complete', scanFailed: 'Scan failed',
    sFailed: 'Failed SSH logins · 24h', sFailedFoot: 'per hour avg', sIps: 'Attacker IPs · 24h', sCountries: 'countries',
    sAccepted: 'Successful logins · 24h', sSessions: 'active sessions', sBlocked: 'Blocked IPs', sBlockedToday: 'new today',
    scoreLabel: 'Security Score', openPoints: 'Open issues', noData: 'No data yet – run a scan.', noOpen: 'No open issues 🎉',
    cpu: 'CPU load', ram: 'RAM', disk: 'Disk /', swap: 'Swap', net: 'Net ↓/↑', uptime: 'Uptime', logsrc: 'Log source', stream: 'Stream',
    cores: 'cores', used: 'used', getting: 'disconnected', connLost: 'Connection lost – reconnecting…',
    netTraffic: 'Network traffic', throughput: 'Throughput · live', incoming: 'Incoming', outgoing: 'Outgoing',
    connByState: 'Connections by state', synNote1: 'A sudden spike in', synNote2: 'indicates a SYN flood – ties directly into the DDoS hardening below.',
    topTalkers: 'Top talkers', activeConns: 'active connections', remoteGeo: 'Remote IP / origin', port: 'Port', conns: 'Conn.',
    loadingConns: 'Loading connections…', noConns: 'No active connections', connOrigin: 'Connection origin', geoProj: 'Geo projection', geoCap: 'schematic · position from the IPs\' geo lookup',
    sshLive: 'SSH access in real time', fFailed: 'Failed', fAccepted: 'Successful', fPause: 'Pause', waiting: 'Waiting for events…', noSsh: 'No SSH events in the time window.',
    colType: 'Type', colUser: 'User', colMethod: 'Method', loginAttempts: 'Login attempts · last 24 hours', failed: 'Failed', accepted: 'Successful',
    topAttackers: 'Top attackers', noAttacks: 'No attacks in the time window. 🎉', usernames: 'usernames', lastSeen: 'last', blockBtn: 'Block', blockedBadge: 'blocked',
    topUsers: 'Most-tried usernames', activeSessions: 'Active sessions', noSessions: 'No active sessions', whoNa: '`who` not available', since: 'since',
    guardTitle: '🛡️ Servnix Guard · blocklist', serverwide: 'server-wide via nftables', guardDesc: 'Rule-based detection (no AI): counts real SSH failures and port-scan patterns from the server logs and blocks attackers across the whole server. Daemon:',
    blockPlaceholder: 'Block an IP manually, e.g. 203.0.113.5', colOrigin: 'Origin', colReason: 'Reason', colSource: 'Source', colSync: 'Sync', loadingBlock: 'Loading blocklist…', noBlocked: 'No blocked IPs 🎉',
    unblockBtn: 'Unblock', unblockConfirm: 'Really unblock IP {ip}?', secEvents: '📜 Security events', loadingEvents: 'Loading events…', noEvents: 'No events yet.',
    evBlock: '🚫 Blocked', evUnblock: '✅ Unblocked', evUsb: '🔌 USB device detected', evShieldOn: '🔒 Lockdown engaged', evShieldOff: '✅ Lockdown lifted', evHpOn: '🍯 Honeypot on', evHpOff: '🍯 Honeypot off',
    sysCheck: 'System check', fw: '🧱 Firewall', ddos: '🚨 DDoS protection', ports: '🌐 Open ports', tls: '🔒 TLS/SSL', headers: '🛡️ HTTP security headers',
    webvuln: '🕸️ Website security', deps: '📦 Dependency audit', system: '🖥️ System', opnsense: '🔗 OPNsense', servnixFw: '⚙️ Servnix firewall', hardening: '🔐 Dashboard hardening',
    install: 'Install', enable: 'Enable', disable: 'Disable', status: 'Status',
    servnixFwDesc: 'Its own nftables ruleset with default-deny, rate limiting and port-scan detection.',
    opnHint: 'Not connected yet. Put host, API key and API secret into .env (create them under System → Access → Users → API Keys in OPNsense) and restart the server.',
    hardeningDesc: 'Protections of the dashboard app itself, on top of the network firewall.',
    fwCenter: 'Firewall rules & protection', fwRulesPorts: 'Firewall rules · Open ports', fwProtection: 'Protection controls',
    openPorts: 'Open ports', portPlaceholder: 'Port, e.g. 8080', openPortBtn: 'Open port',
    noOpenPorts: 'No ports open', closePort: 'Close port', loadingPorts: 'Loading ports…',
    closePortConfirm: 'Really close port {p}?', portOpened: 'Port {p} opened', portClosed: 'Port {p} closed', invalidPort: 'Invalid port',
    dlSpeed: 'Download', ulSpeed: 'Upload',
    honeypotTitle: '🍯 Honeypot trap', honeypotDesc: 'A convincing fake login page on its own port. Anyone who enters something or probes paths is blocked instantly and permanently.',
    honeypotOff: 'Off', honeypotOn: 'Active', honeypotEnable: 'Enable', honeypotDisable: 'Disable',
    honeypotPort: 'Port', honeypotCaught: 'Attackers caught', honeypotEnabled: 'Honeypot active', honeypotDisabled: 'Honeypot off',
    honeypotHint: 'Tip: open the honeypot port in the firewall above so attackers can reach the lure.', nicLabel: 'Network card',
    hpActTitle: '🍯 Honeypot activity & attacker IPs', hpActListen: 'Running on', hpActReach: 'Reachable at', hpActLast: 'Last catch',
    hpActHow: 'The lure poses as an admin login. Anyone who submits something or probes paths counts as an attacker and is blocked instantly and permanently — you see the IP below in real time.',
    hpColWhen: 'Time', hpColIp: 'Attacker IP', hpColWhat: 'Action', hpColStatus: 'Status', hpNone: 'No attackers caught yet.', hpBlocked: 'blocked',
    justNow: 'just now', minAgo: 'min ago', hAgo: 'h ago', hpFixedIp: 'fixed IP', hpAutoIp: 'auto-detected',
    protectionCenter: 'Automatic protection', protLoading: 'Loading status…', protSummaryTpl: '{active} of {total} protection layers active',
    protStrong: 'Server fully protected', protOk: 'Server protected', protWeak: 'Protection incomplete', protWarn: 'Warning: protection service down',
    protGuardOk: 'Guard service running', protGuardOff: 'Guard service off', protActive: 'active', protInactive: 'inactive', protUnknownState: 'unverifiable',
    protGuardDown: '⚠️ Protection service (Servnix Guard) is not running — SSH/username/web-attack protection are inactive! Start the Guard as a root service.',
    runsDashboard: 'Dashboard', runsGuard: 'Guard service', runsSystem: 'System',
    navOverview: 'Overview', navProtection: 'Protection', navFirewall: 'Firewall', navHoneypot: 'Honeypot', navNetwork: 'Network', navSettings: '⚙️ Settings',
    settingsTitle: '⚙️ Settings', settingsIntro: 'Configure all protections here. Changes are saved and applied immediately; a note appears where a restart is needed.',
    settingsSave: 'Save settings', settingsSaved: 'Settings saved', needsRestart: 'restart needed', needsGuardRestart: 'guard restart needed', restartNeededFor: 'please restart {what}',
    updateAvailable: 'Update available', updateAvailableTpl: 'Update available: {n} new commits (→ {to})', updateApplyBtn: 'Update now',
    updateRunning: 'Updating…', updateRestart: 'Please restart', updateUpToDate: 'Servnix is up to date', updateDone: 'Updated: {from} → {to}', updateRestartNote: 'Restart required',
    fwServnix: 'Servnix firewall', fwActive: 'active', defaultDeny: 'Default-deny', rateLimit: 'Rate limiting', rules: 'Rules', fwNone: 'none active', notInstalled: 'not installed', jails: 'jail(s)',
    synCookies: 'SYN cookies', rpFilter: 'rp_filter (anti-spoofing)', icmpOff: 'ICMP redirects disabled', notAvail: 'Not available', unexpectedPorts: 'Unexpected ports',
    notReachable: 'Not reachable', grade: 'Grade', protocol: 'Protocol', expiresIn: 'Expires in', days: 'days', issuer: 'Issuer',
    exposedFiles: 'Sensitive files public', dangerMethods: 'Dangerous HTTP methods', corsMis: 'CORS misconfiguration', dirListing: 'Directory listing', versionLeak: 'Version banner in header', foundPaths: 'Found paths',
    vulns: 'vulns', kernel: 'Kernel', ramFreeTotal: 'RAM free/total', uidZero: 'UID-0 accounts',
    opnCheck: 'Checking connection…', opnNotConf: 'Not configured', opnConnected: 'Connected to', opnFailed: 'Connection failed', fwRules: 'Firewall rules',
    fwActionRun: 'Running "{a}"…', hint: 'Note', error: 'Error', loadingStatus: 'Loading status…',
    secHeaders: 'Security headers (Helmet)', dashPw: 'Dashboard password set', loginBf: 'Login brute-force protection', attempts: 'attempts', min: 'min', appRate: 'App rate limiting', reqs: 'req.',
    guardAllow: 'Guard allowlist set', hostBinding: 'Host binding',
    hardeningHint: 'Over the SSH tunnel the dashboard sees every request as 127.0.0.1 – so the login brute-force block mainly helps with a different HOST config (e.g. behind a reverse proxy). SSH access itself is protected by the Servnix Guard / fail2ban.',
    footer: 'Servnix · every value on this page comes from real, live system checks and server logs – no sample data.',
    tFailed: 'Failed', tInvalid: 'Invalid', tClosed: 'Aborted', tAccepted: 'Login OK',
    shieldReady: 'Shield ready', shieldLockdown: '🔒 LOCKDOWN ACTIVE', shieldEngageBtn: 'Engage lockdown', shieldDisengageBtn: 'Lift lockdown',
    shieldReadyAllow: 'No attack detected. On DDoS/overload everything except your allowlist is blocked automatically.',
    shieldNoAllow: '⚠️ No management allowlist (GUARD_ALLOWLIST) set – auto-lockdown is disabled for self-protection.',
    shieldAuto: 'automatically', shieldManual: 'manually', shieldOnlyAllow: 'only allowlist + loopback get through', allowlist: 'Allowlist',
    shieldConfirm: 'Engage lockdown? ALL IPs will be blocked – except your management allowlist, loopback and existing connections.',
    shieldWarnNoAllow: '\n\nWARNING: NO allowlist is set – without your own IP in GUARD_ALLOWLIST you will lock yourself out!',
    shieldEngaged: 'Lockdown engaged', shieldLifted: 'Lockdown lifted', blocked: 'blocked', unblocked: 'unblocked', blockFail: 'Block failed', unblockFail: 'Unblock failed', streamErr: 'Stream error',
    manualFeed: 'Manually blocked via dashboard (live feed)', manualDash: 'Manually blocked via dashboard', nftFail: 'nftables sync failed!',
  },
};
let lang = localStorage.getItem('servnix-lang');
if (lang !== 'de' && lang !== 'en') lang = (navigator.language || 'en').toLowerCase().startsWith('de') ? 'de' : 'en';
const LOCALE = lang === 'de' ? 'de-DE' : 'en-US';
const decSep = lang === 'de' ? ',' : '.';
function t(key, vars) {
  let s = (I18N[lang] && I18N[lang][key]) != null ? I18N[lang][key] : I18N.en[key] != null ? I18N.en[key] : key;
  if (vars) for (const k in vars) s = s.replace('{' + k + '}', vars[k]);
  return s;
}
const tr = t; // Alias für Stellen, in denen eine .map()-Laufvariable "t" heißt
function applyStaticI18n() {
  document.documentElement.lang = lang;
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-ph]').forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
  const lt = $('#langToggle');
  if (lt) lt.textContent = lang === 'de' ? 'DE · EN' : 'EN · DE';
}
function toggleLang() {
  localStorage.setItem('servnix-lang', lang === 'de' ? 'en' : 'de');
  location.reload();
}

const fmtTime = (ts) => new Date(ts).toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const fmtDateTime = (ts) => new Date(ts).toLocaleString(LOCALE);

function icon(ok) {
  if (ok === true) return '<span class="status-ok">●</span>';
  if (ok === false) return '<span class="status-bad">●</span>';
  return '<span class="status-warn">●</span>';
}
function kv(label, value) {
  return `<div class="kv"><span>${label}</span><span>${value}</span></div>`;
}
function flag(cc) {
  if (!cc || cc.length !== 2) return '';
  const base = 0x1f1e6;
  return String.fromCodePoint(base + cc.charCodeAt(0) - 65, base + cc.charCodeAt(1) - 65);
}
function geoLabel(ip) {
  const g = state.geo[ip];
  if (!g) return '';
  if (!g.country) return '';
  const parts = [g.city, g.country].filter(Boolean).join(', ');
  return `${flag(g.countryCode)}${esc(parts)}${g.org ? ' · ' + esc(g.org) : ''}`;
}
// CSP erlaubt keine Inline-style-Attribute -> Groessen per CSSOM setzen.
function applySizes(root) {
  root.querySelectorAll('[data-h]').forEach((el) => (el.style.height = `${el.dataset.h}%`));
  root.querySelectorAll('[data-w]').forEach((el) => (el.style.width = `${el.dataset.w}%`));
}
function toast(msg, kind = '') {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $('#toasts').appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

async function api(path, options) {
  const res = await fetch(path, options);
  if (!res.ok && res.status !== 404) throw new Error(`API-Fehler ${res.status}`);
  return res.json();
}

/* =========================================================================
   State
   ========================================================================= */
const state = {
  geo: {},
  blocked: {},
  seenKeys: new Set(),
  feedCount: 0,
  stats: null,
  paused: false,
  pending: [],
  net: { rx: [], tx: [] }, // Durchsatz-Verlauf (Mbit/s) fuer den Live-Chart
  netTalkers: [],
};
const FEED_MAX = 400;

/* =========================================================================
   Uhr
   ========================================================================= */
setInterval(() => {
  $('#clock').textContent = new Date().toLocaleTimeString(LOCALE);
}, 1000);

/* =========================================================================
   Live-Feed (SSH)
   ========================================================================= */
const TYPE_KEY = { failed: 'tFailed', invalid: 'tInvalid', closed: 'tClosed', accepted: 'tAccepted' };

function eventKey(e) {
  return `${e.ts}|${e.type}|${e.ip}|${e.port}|${e.user}`;
}

function feedVisible(e) {
  if (e.type === 'accepted') return $('#filterAccepted').checked;
  return $('#filterFailed').checked;
}

function renderFeedRow(e, fresh) {
  const row = document.createElement('div');
  row.className = `feed-row${fresh ? ' fresh' : ''}`;
  row.dataset.type = e.type;
  row.dataset.ip = e.ip;
  const blocked = Boolean(state.blocked[e.ip]);
  row.innerHTML = `
    <span title="${esc(fmtDateTime(e.ts))}">${fmtTime(e.ts)}</span>
    <span><span class="badge badge-${e.type}">${t(TYPE_KEY[e.type]) || e.type}</span></span>
    <span><span class="ip">${esc(e.ip)}</span><span class="ip-geo" data-geo="${esc(e.ip)}">${geoLabel(e.ip)}</span></span>
    <span class="user" title="${esc(e.user || '')}">${esc(e.user || '–')}</span>
    <span class="method">${esc(e.method || '–')}${e.port ? ' :' + e.port : ''}</span>
    <span class="row-act">${
      e.type === 'accepted'
        ? ''
        : blocked
          ? `<span class="badge badge-blocked">${t('blockedBadge')}</span>`
          : `<button class="btn btn-danger btn-sm" data-block-ip="${esc(e.ip)}">${t('blockBtn')}</button>`
    }</span>`;
  if (!feedVisible(e)) row.classList.add('hidden');
  return row;
}

function pushEvents(events, initial) {
  const feed = $('#feed');
  const empty = $('#feedEmpty');
  // Neueste zuerst: sortiert absteigend einfuegen.
  const sorted = [...events].sort((a, b) => a.ts - b.ts); // aelteste zuerst -> prepend nacheinander
  let added = 0;
  for (const e of sorted) {
    const key = eventKey(e);
    if (state.seenKeys.has(key)) continue;
    state.seenKeys.add(key);
    feed.prepend(renderFeedRow(e, !initial));
    added++;
    state.feedCount++;
  }
  if (added) empty.classList.add('hidden');
  while (feed.children.length > FEED_MAX + 1) feed.lastElementChild.remove();
  if (!initial && added) {
    const tile = $('#statFailed');
    tile.classList.remove('bump');
    void tile.offsetWidth;
    tile.classList.add('bump');
  }
}

function applyFeedFilter() {
  document.querySelectorAll('.feed-row').forEach((row) => {
    const type = row.dataset.type;
    const show = type === 'accepted' ? $('#filterAccepted').checked : $('#filterFailed').checked;
    row.classList.toggle('hidden', !show);
  });
}

function refreshGeoLabels() {
  document.querySelectorAll('[data-geo]').forEach((el) => {
    if (!el.textContent) el.innerHTML = geoLabel(el.dataset.geo);
  });
}

/* =========================================================================
   Statistik / Chart / Top-Listen
   ========================================================================= */
function renderStats(stats) {
  state.stats = stats;
  const c = stats.counts;
  const failedTotal = (c.failed || 0) + (c.invalid || 0) + (c.closed || 0);
  $('#statFailed').textContent = failedTotal.toLocaleString(LOCALE);
  $('#statFailedRate').textContent = (failedTotal / 24).toFixed(1).replace('.', decSep);
  $('#statIps').textContent = stats.uniqueIps.toLocaleString(LOCALE);
  $('#statAccepted').textContent = (c.accepted || 0).toLocaleString(LOCALE);

  const countries = new Set();
  for (const t of stats.topIps) {
    const g = state.geo[t.ip];
    if (g && g.countryCode) countries.add(g.countryCode);
  }
  $('#statCountries').textContent = countries.size ? `≥ ${countries.size}` : '–';

  // Sparkline (Fehlversuche je Stunde)
  const spark = $('#sparkFailed');
  const max = Math.max(1, ...stats.timeline.map((h) => h.failed));
  spark.innerHTML = stats.timeline.map((h) => `<i data-h="${Math.round((h.failed / max) * 100)}"></i>`).join('');
  applySizes(spark);

  renderChart(stats.timeline);
  renderTopIps(stats.topIps);
  renderTopUsers(stats.topUsers);
  renderNetMap(collectMapPoints()); // Karte nutzt Geo der Top-Angreifer
}

function renderChart(timeline) {
  const bars = $('#chartBars');
  const axis = $('#chartAxis');
  const max = Math.max(1, ...timeline.map((h) => h.failed + h.accepted));
  bars.innerHTML = timeline
    .map((h, i) => {
      const f = (h.failed / max) * 100;
      const a = (h.accepted / max) * 100;
      return `<div class="bar-group" data-i="${i}">
        <div class="bar bar-accepted" data-h="${a}"></div>
        <div class="bar bar-failed" data-h="${f}"></div>
      </div>`;
    })
    .join('');
  applySizes(bars);
  axis.innerHTML = timeline
    .filter((_, i) => i % 4 === 0 || i === 23)
    .map((h) => `<span>${new Date(h.hourStart).getHours().toString().padStart(2, '0')}h</span>`)
    .join('');

  const tip = $('#chartTip');
  bars.querySelectorAll('.bar-group').forEach((g) => {
    g.addEventListener('mouseenter', () => {
      const h = timeline[Number(g.dataset.i)];
      const d = new Date(h.hourStart);
      tip.innerHTML = `<b>${d.getHours().toString().padStart(2, '0')}:00 – ${((d.getHours() + 1) % 24).toString().padStart(2, '0')}:00</b><br>
        <span class="status-bad">●</span> ${h.failed} ${t('failed').toLowerCase()}<br>
        <span class="status-ok">●</span> ${h.accepted} ${t('accepted').toLowerCase()}`;
      tip.classList.remove('hidden');
      const r = g.getBoundingClientRect();
      const cr = $('#chart').getBoundingClientRect();
      tip.style.left = `${r.left - cr.left + r.width / 2}px`;
      tip.style.top = `${Math.max(40, r.top - cr.top + (r.height - (Math.max(h.failed + h.accepted, 0) / max) * r.height))}px`;
    });
    g.addEventListener('mouseleave', () => tip.classList.add('hidden'));
  });
}

function renderTopIps(top) {
  const el = $('#topIps');
  if (!top.length) {
    el.innerHTML = `<div class="muted">${t('noAttacks')}</div>`;
    return;
  }
  const max = top[0].attempts;
  el.innerHTML = top
    .slice(0, 10)
    .map((t) => {
      const blocked = Boolean(state.blocked[t.ip]);
      return `<div class="top-row">
        <div class="top-ip">
          <span class="ip">${esc(t.ip)}</span>
          <span class="top-meta" data-geo="${esc(t.ip)}">${geoLabel(t.ip)}</span>
          <span class="top-meta">${t.userCount} ${tr('usernames')} · ${tr('lastSeen')} ${fmtTime(t.last)}</span>
        </div>
        <div class="top-actions">
          <span class="count">${t.attempts}</span>
          ${blocked ? `<span class="badge badge-blocked">${tr('blockedBadge')}</span>` : `<button class="btn btn-danger btn-sm" data-block-ip="${esc(t.ip)}">${tr('blockBtn')}</button>`}
        </div>
        <div class="bar-wrap"><div class="bar-fill" data-w="${Math.round((t.attempts / max) * 100)}"></div></div>
      </div>`;
    })
    .join('');
  applySizes(el);
}

function renderTopUsers(users) {
  const el = $('#topUsers');
  if (!users.length) {
    el.innerHTML = '<span class="muted">–</span>';
    return;
  }
  el.innerHTML = users.map((u) => `<span class="chip">${esc(u.user)}<b>${u.attempts}</b></span>`).join('');
}

function renderSessions(s) {
  const el = $('#sessions');
  $('#statSessions').textContent = s.available ? s.sessions.length : '–';
  if (!s.available) {
    el.innerHTML = `<span class="muted">${t('whoNa')}</span>`;
    return;
  }
  if (!s.sessions.length) {
    el.innerHTML = `<span class="muted">${t('noSessions')}</span>`;
    return;
  }
  el.innerHTML = s.sessions
    .map((x) => `<div class="session"><span>👤 ${esc(x.user)} <span class="muted">${esc(x.tty)}</span></span><span>${esc(x.from)} <span class="muted">${t('since')} ${esc(x.since)}</span></span></div>`)
    .join('');
}

function renderPulse(p) {
  $('#hostName').textContent = p.hostname || '–';
  $('#pulseLoad').textContent = `${p.load1} / ${p.cpus} ${t('cores')}`;
  const loadPct = Math.min(100, Math.round((p.load1 / Math.max(1, p.cpus)) * 100));
  const ml = $('#meterLoad');
  ml.style.width = `${loadPct}%`;
  ml.classList.toggle('hot', loadPct > 80);
  $('#pulseMem').textContent = `${p.memUsedPct} % ${t('used')}`;
  const mm = $('#meterMem');
  mm.style.width = `${p.memUsedPct}%`;
  mm.classList.toggle('hot', p.memUsedPct > 85);
  const d = Math.floor(p.uptimeSec / 86400);
  const h = Math.floor((p.uptimeSec % 86400) / 3600);
  const m = Math.floor((p.uptimeSec % 3600) / 60);
  $('#pulseUptime').textContent = `${d}d ${h}h ${m}m`;
  $('#pulseStream').textContent = `live · ${fmtTime(p.ts)}`;
  renderSessions(p.sessions);
}

/* =========================================================================
   Netzwerk-Monitoring (Durchsatz, Verbindungen, Top-Talker, Geo-Karte)
   Daten aus dem 'network'-Event des /api/live-Streams.
   ========================================================================= */
const NET_MAX = 90;

function fmtRate(bps) {
  const bits = (bps || 0) * 8;
  if (bits >= 1e9) return (bits / 1e9).toFixed(2).replace('.', decSep) + ' Gbit/s';
  if (bits >= 1e6) return (bits / 1e6).toFixed(1).replace('.', decSep) + ' Mbit/s';
  if (bits >= 1e3) return Math.round(bits / 1e3) + ' kbit/s';
  return Math.round(bits) + ' bit/s';
}

function drawThroughput() {
  const cvs = $('#tpChart');
  if (!cvs) return;
  const ctx = cvs.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const rect = cvs.getBoundingClientRect();
  if (!rect.width) return;
  cvs.width = rect.width * dpr;
  cvs.height = rect.height * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const W = rect.width;
  const H = rect.height;
  ctx.clearRect(0, 0, W, H);
  const rx = state.net.rx;
  const tx = state.net.tx;
  const max = Math.max(1, ...rx, ...tx) * 1.2;

  // Raster + Achsenbeschriftung (Mbit/s)
  ctx.strokeStyle = 'rgba(94,132,190,0.12)';
  ctx.fillStyle = '#5f6f88';
  ctx.font = '10px monospace';
  ctx.lineWidth = 1;
  for (let g = 0; g <= 4; g++) {
    const y = H - (H * g) / 4;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(W, y);
    ctx.stroke();
    ctx.fillText((max * g / 4).toFixed(max < 4 ? 1 : 0) + ' Mb', 4, y - 3);
  }

  const step = W / Math.max(NET_MAX - 1, 1);
  function area(arr, stroke, fill) {
    if (arr.length < 2) return;
    const off = W - (arr.length - 1) * step;
    ctx.beginPath();
    arr.forEach((v, i) => {
      const x = off + i * step;
      const y = H - (v / max) * H;
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.lineTo(off + (arr.length - 1) * step, H);
    ctx.lineTo(off, H);
    ctx.closePath();
    const grd = ctx.createLinearGradient(0, 0, 0, H);
    grd.addColorStop(0, fill);
    grd.addColorStop(1, 'rgba(0,0,0,0)');
    ctx.fillStyle = grd;
    ctx.fill();
    ctx.beginPath();
    arr.forEach((v, i) => {
      const x = off + i * step;
      const y = H - (v / max) * H;
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2;
    ctx.stroke();
  }
  area(rx, '#00f0a8', 'rgba(0,240,168,0.28)');
  area(tx, '#38bdf8', 'rgba(56,189,248,0.22)');
}

function renderConnStates(s) {
  if (!s) return;
  const vals = { Est: s.established || 0, Tw: s.timeWait || 0, Syn: s.synRecv || 0, Lis: s.listen || 0 };
  const max = Math.max(1, ...Object.values(vals));
  for (const k of ['Est', 'Tw', 'Syn', 'Lis']) {
    const fill = $('#cs' + k);
    const cnt = $('#cs' + k + 'N');
    if (fill) fill.style.width = (vals[k] / max) * 100 + '%';
    if (cnt) cnt.textContent = vals[k];
  }
}

function renderNetTalkers(talkers) {
  const body = $('#talkersBody');
  if (!body) return;
  if (!talkers || !talkers.length) {
    body.innerHTML = `<tr><td colspan="3" class="status-ok">${t('noConns')}</td></tr>`;
    return;
  }
  const max = talkers[0].count || 1;
  body.innerHTML = talkers
    .map(
      (t) => `<tr>
      <td>
        <span class="ip">${esc(t.ip)}</span><br>
        <span class="geo" data-geo="${esc(t.ip)}">${geoLabel(t.ip)}</span>
        <div class="bar-mini"><i data-w="${Math.round((t.count / max) * 100)}"></i></div>
      </td>
      <td>${(t.ports || []).map((p) => ':' + p).join(' ') || '–'}</td>
      <td class="count">${t.count}</td>
    </tr>`,
    )
    .join('');
  applySizes(body);
}

// Geo-Punkte fuer die Karte aus Top-Angreifern + Top-Talkern (sofern lat/lon bekannt).
function collectMapPoints() {
  const seen = new Set();
  const pts = [];
  const add = (ip) => {
    const g = state.geo[ip];
    if (!g || typeof g.lat !== 'number' || typeof g.lon !== 'number') return;
    if (seen.has(ip)) return;
    seen.add(ip);
    pts.push({ x: ((g.lon + 180) / 360) * 100, y: ((90 - g.lat) / 180) * 56, cc: g.countryCode });
  };
  (state.stats && state.stats.topIps ? state.stats.topIps : []).forEach((t) => add(t.ip));
  (state.netTalkers || []).forEach((t) => add(t.ip));
  return pts.slice(0, 12);
}

function renderNetMap(points) {
  const svg = $('#netMap');
  if (!svg) return;
  const SRV = { x: 50, y: 28 };
  let h = '';
  for (let lx = 0; lx <= 100.001; lx += 100 / 6) h += `<path class="graticule" d="M${lx.toFixed(1)} 0 L${lx.toFixed(1)} 56"/>`;
  for (let ly = 0; ly <= 56.001; ly += 56 / 6) h += `<path class="graticule" d="M0 ${ly.toFixed(1)} L100 ${ly.toFixed(1)}"/>`;
  for (const p of points) {
    const mx = (p.x + SRV.x) / 2;
    const my = Math.min(p.y, SRV.y) - 6;
    h += `<path class="arc" d="M${p.x.toFixed(1)} ${p.y.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${SRV.x} ${SRV.y}"/>`;
  }
  for (const p of points) {
    h += `<circle class="pulse-ring" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="1.5"><animate attributeName="r" values="1.5;5;1.5" dur="2s" repeatCount="indefinite"/><animate attributeName="opacity" values="0.6;0;0.6" dur="2s" repeatCount="indefinite"/></circle>`;
    h += `<circle class="node-atk" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="1.6"/>`;
    if (p.cc) h += `<text x="${p.x.toFixed(1)}" y="${(p.y - 2.4).toFixed(1)}" class="map-flag" text-anchor="middle">${flag(p.cc)}</text>`;
  }
  h += `<circle cx="${SRV.x}" cy="${SRV.y}" r="3" fill="none" stroke="#00f0a8" stroke-width="0.4" opacity="0.5"><animate attributeName="r" values="3;7;3" dur="2.4s" repeatCount="indefinite"/><animate attributeName="opacity" values="0.5;0;0.5" dur="2.4s" repeatCount="indefinite"/></circle>`;
  h += `<circle class="node-srv" cx="${SRV.x}" cy="${SRV.y}" r="2.8"><animate attributeName="r" values="2.8;3.4;2.8" dur="1.6s" repeatCount="indefinite"/></circle>`;
  h += `<text x="${SRV.x}" y="${SRV.y + 5.5}" class="map-srv" text-anchor="middle">SERVER</text>`;
  svg.innerHTML = h;
}

function renderShield(s) {
  if (!s) return;
  const panel = $('#shieldPanel');
  const stateEl = $('#shieldState');
  const subEl = $('#shieldSub');
  const allowEl = $('#shieldAllow');
  const engageBtn = $('#shieldEngage');
  const disengageBtn = $('#shieldDisengage');
  if (!panel) return;
  if (s.active) {
    panel.dataset.state = 'lockdown';
    stateEl.textContent = t('shieldLockdown');
    const src = s.source === 'shield-auto' ? t('shieldAuto') : t('shieldManual');
    subEl.textContent = `${src} · ${t('since')} ${s.since ? fmtDateTime(s.since) : '–'} · ${s.reason || ''} · ${t('shieldOnlyAllow')}`;
    engageBtn.classList.add('hidden');
    disengageBtn.classList.remove('hidden');
  } else {
    panel.dataset.state = s.allowlistConfigured ? 'normal' : 'warn';
    stateEl.textContent = t('shieldReady');
    subEl.textContent = s.allowlistConfigured ? t('shieldReadyAllow') : t('shieldNoAllow');
    engageBtn.classList.remove('hidden');
    disengageBtn.classList.add('hidden');
  }
  allowEl.textContent = s.allowlist && s.allowlist.length ? `${t('allowlist')}: ${s.allowlist.join(', ')}` : '';
}

async function setShield(engage) {
  const path = engage ? '/api/shield/engage' : '/api/shield/disengage';
  try {
    const res = await api(path, { method: 'POST' });
    if (res && res.ok) {
      toast(engage ? t('shieldEngaged') : t('shieldLifted'), engage ? 'danger' : 'ok');
      if (res.state) renderShield(res.state);
    } else {
      toast(`${t('error')}: ${(res && res.error) || '?'}`, 'danger');
    }
  } catch (err) {
    toast(`${t('error')}: ${err.message}`, 'danger');
  }
}

async function loadShield() {
  try {
    renderShield(await api('/api/shield/status'));
  } catch {
    /* Shield-Status noch nicht verfügbar */
  }
}

function renderHoneypot(h) {
  if (!h) return;
  const stateEl = $('#hpState');
  const btn = $('#hpToggle');
  const card = document.querySelector('.hp-panel');
  state.honeypotEnabled = !!h.enabled;
  if (!stateEl || !btn) return;
  if (h.enabled) {
    stateEl.textContent = `● ${t('honeypotOn')} :${h.port}`;
    stateEl.className = 'hp-state on';
    btn.textContent = t('honeypotDisable');
    btn.classList.remove('btn-ok');
    btn.classList.add('btn-danger');
    if (card) card.classList.add('pulse-ok');
  } else {
    stateEl.textContent = t('honeypotOff');
    stateEl.className = 'hp-state';
    btn.textContent = t('honeypotEnable');
    btn.classList.add('btn-ok');
    btn.classList.remove('btn-danger');
    if (card) card.classList.remove('pulse-ok');
  }
  $('#hpPort').textContent = h.port || '–';
  $('#hpCaught').textContent = h.caught || 0;
  renderHoneypotActivity(h);
}

function fmtCatchTime(iso) {
  if (!iso) return '–';
  const d = new Date(iso);
  if (isNaN(d)) return '–';
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60) return t('justNow');
  if (diff < 3600) return `${Math.floor(diff / 60)} ${t('minAgo')}`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} ${t('hAgo')}`;
  return d.toLocaleString(lang === 'de' ? 'de-DE' : 'en-GB');
}

function renderHoneypotActivity(h) {
  const dot = $('#hpActDot');
  if (dot) dot.className = 'hp-dot' + (h.enabled ? ' on' : '');
  const port = h.port || '–';
  const listen = $('#hpActListen');
  if (listen) listen.textContent = h.enabled ? `${h.bindHost || '0.0.0.0'}:${port}` : t('honeypotOff');
  const endpoints = Array.isArray(h.endpoints) && h.endpoints.length ? h.endpoints : (h.port ? [`:${port}`] : []);
  const reach = $('#hpActReach');
  if (reach) {
    if (h.publicIp) {
      reach.textContent = `${h.publicIp}:${port}` + (h.publicIpFixed ? ` (${t('hpFixedIp')})` : ` (${t('hpAutoIp')})`);
    } else {
      reach.textContent = endpoints.length ? endpoints.join(', ') : '–';
    }
  }
  const ep = $('#hpActEndpoint');
  if (ep) ep.textContent = h.enabled ? `${t('honeypotOn')} · ${endpoints[0] || ':' + port}` : t('honeypotOff');
  const caught = $('#hpActCaught');
  if (caught) caught.textContent = h.caught || 0;
  const last = $('#hpActLast');
  if (last) last.textContent = fmtCatchTime(h.lastCatch);

  const tbody = $('#hpActTable');
  if (!tbody) return;
  tbody.textContent = '';
  const rows = Array.isArray(h.recent) ? h.recent : [];
  if (!rows.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 4;
    td.className = 'muted small';
    td.textContent = t('hpNone');
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const r of rows) {
    const tr = document.createElement('tr');
    const cells = [
      fmtCatchTime(r.at),
      r.ip || '?',
      `${r.method || '?'} ${r.path || ''}`.trim(),
    ];
    for (const val of cells) {
      const td = document.createElement('td');
      td.textContent = val; // bewusst textContent: Angreifer-Pfad ist nicht vertrauenswuerdig
      tr.appendChild(td);
    }
    const tdStatus = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = 'hp-badge-blocked';
    badge.textContent = t('hpBlocked');
    tdStatus.appendChild(badge);
    tr.appendChild(tdStatus);
    tbody.appendChild(tr);
  }
}

async function setHoneypot(enable) {
  try {
    const r = await api(enable ? '/api/honeypot/enable' : '/api/honeypot/disable', { method: 'POST' });
    if (r && r.ok) {
      toast(enable ? t('honeypotEnabled') : t('honeypotDisabled'), enable ? 'ok' : '');
      if (r.state) renderHoneypot(r.state);
    } else {
      toast(`${t('error')}: ${(r && r.error) || '?'}`, 'danger');
    }
  } catch (err) {
    toast(`${t('error')}: ${err.message}`, 'danger');
  }
}

async function loadHoneypot() {
  try {
    renderHoneypot(await api('/api/honeypot/status'));
  } catch {
    /* Honeypot-Status noch nicht verfügbar */
  }
}

function renderProtection(p) {
  if (!p) return;
  const center = $('#protCenter');
  if (center) center.dataset.level = p.level || 'unknown';
  const levelText = { strong: t('protStrong'), ok: t('protOk'), weak: t('protWeak'), warn: t('protWarn') };
  const lt = $('#protLevelText');
  if (lt) lt.textContent = levelText[p.level] || t('protLoading');
  const summary = $('#protSummary');
  if (summary) summary.textContent = t('protSummaryTpl', { active: p.activeCount, total: p.total });
  const guard = $('#protGuard');
  if (guard) {
    guard.textContent = p.guard && p.guard.running ? `● ${t('protGuardOk')}` : `○ ${t('protGuardOff')}`;
    guard.className = 'prot-guard ' + (p.guard && p.guard.running ? 'on' : 'off');
  }
  const wd = $('#protWatchdog');
  if (wd) wd.classList.toggle('hidden', !p.guardDown);

  const grid = $('#protGrid');
  if (!grid) return;
  grid.textContent = '';
  const runsLabel = { dashboard: t('runsDashboard'), guard: t('runsGuard'), system: t('runsSystem') };
  for (const l of p.layers || []) {
    const card = document.createElement('div');
    card.className = 'prot-item ' + (l.active ? 'on' : l.unknown ? 'unknown' : 'off');
    const dot = document.createElement('span');
    dot.className = 'prot-item-dot';
    const head = document.createElement('div');
    head.className = 'prot-item-head';
    const title = document.createElement('strong');
    title.textContent = lang === 'de' ? l.label : l.labelEn || l.label;
    const badge = document.createElement('span');
    badge.className = 'prot-run';
    badge.textContent = runsLabel[l.runsIn] || l.runsIn;
    head.appendChild(dot);
    head.appendChild(title);
    const desc = document.createElement('div');
    desc.className = 'prot-item-desc muted small';
    desc.textContent = lang === 'de' ? l.desc : l.descEn || l.desc;
    const foot = document.createElement('div');
    foot.className = 'prot-item-foot';
    const status = document.createElement('span');
    status.className = 'prot-item-status';
    status.textContent = l.active ? t('protActive') : l.unknown ? t('protUnknownState') : t('protInactive');
    foot.appendChild(status);
    foot.appendChild(badge);
    card.appendChild(head);
    card.appendChild(desc);
    card.appendChild(foot);
    grid.appendChild(card);
  }
}

const SETTINGS_GROUPS = {
  honeypot: 'Honeypot', shield: 'Auto-Lockdown (Shield)', allowlist: 'Management-Allowlist',
  usb: 'USB-Lockdown', update: 'Auto-Updates', guard: 'Guard-Dienst', dashboard: 'Dashboard-Härtung',
};
const SETTINGS_GROUPS_EN = {
  honeypot: 'Honeypot', shield: 'Auto-lockdown (Shield)', allowlist: 'Management allowlist',
  usb: 'USB lockdown', update: 'Auto-updates', guard: 'Guard service', dashboard: 'Dashboard hardening',
};
let settingsSchema = null;

function settingLabel(key) {
  const map = {
    HONEYPOT_ENABLE: ['Honeypot beim Start aktivieren', 'Enable honeypot on startup'],
    HONEYPOT_PORT: ['Honeypot-Port', 'Honeypot port'],
    SHIELD_AUTO: ['Auto-Lockdown bei DDoS/Überlast', 'Auto-lockdown on DDoS/overload'],
    GUARD_ALLOWLIST: ['Eigene IP(s) / Bereich (nie sperren)', 'Your IP(s) / range (never block)'],
    USB_LOCKDOWN: ['Fremde USB-Geräte blockieren', 'Block foreign USB devices'],
    USB_LOCKDOWN_ALL: ['Jedes neue USB-Gerät blockieren (nicht nur Speicher)', 'Block every new USB device (not just storage)'],
    USB_ALLOW: ['Erlaubte USB-Geräte (vendor:product)', 'Allowed USB devices (vendor:product)'],
    AUTO_UPDATE: ['Updates automatisch einspielen', 'Apply updates automatically'],
    AUTO_UPDATE_RESTART: ['Nach Auto-Update neu starten', 'Restart after auto-update'],
    WEBGUARD_ENABLE: ['Web-Angriffserkennung', 'Web attack detection'],
    GUARD_ENABLE_USB_MONITOR: ['USB-Überwachung', 'USB monitoring'],
    GUARD_INVALID_USER_MAX: ['Max. komische Benutzernamen bis Sperre', 'Max invalid usernames before block'],
    DASHBOARD_MAX_LOGIN_FAILURES: ['Max. Fehllogins bis Sperre', 'Max failed logins before block'],
    DASHBOARD_LOGIN_WINDOW_MINUTES: ['Login-Zeitfenster (Min.)', 'Login window (min)'],
    RATE_LIMIT_MAX_REQUESTS: ['Max. Anfragen pro Fenster', 'Max requests per window'],
    RATE_LIMIT_WINDOW_SECONDS: ['Rate-Limit-Fenster (Sek.)', 'Rate-limit window (sec)'],
  };
  const e = map[key];
  return e ? (lang === 'de' ? e[0] : e[1]) : key;
}

function renderSettings(schema) {
  settingsSchema = schema;
  const grid = $('#settingsGrid');
  if (!grid) return;
  grid.textContent = '';
  const groups = {};
  for (const [key, spec] of Object.entries(schema)) {
    (groups[spec.group] = groups[spec.group] || []).push([key, spec]);
  }
  for (const [gkey, entries] of Object.entries(groups)) {
    const box = document.createElement('div');
    box.className = 'settings-group';
    const h = document.createElement('h3');
    h.textContent = (lang === 'de' ? SETTINGS_GROUPS : SETTINGS_GROUPS_EN)[gkey] || gkey;
    box.appendChild(h);
    for (const [key, spec] of entries) {
      const row = document.createElement('label');
      row.className = 'settings-row';
      const name = document.createElement('span');
      name.className = 'settings-name';
      name.textContent = settingLabel(key);
      if (spec.needsRestart || spec.needsGuardRestart) {
        const badge = document.createElement('span');
        badge.className = 'settings-badge';
        badge.textContent = spec.needsGuardRestart ? t('needsGuardRestart') : t('needsRestart');
        name.appendChild(badge);
      }
      let input;
      if (spec.type === 'bool') {
        input = document.createElement('input');
        input.type = 'checkbox';
        input.checked = spec.value === 'true';
        input.className = 'settings-toggle';
      } else {
        input = document.createElement('input');
        input.type = spec.type === 'int' ? 'number' : 'text';
        if (spec.type === 'int') { if (spec.min != null) input.min = spec.min; if (spec.max != null) input.max = spec.max; }
        input.value = spec.value || '';
        input.className = 'settings-input';
      }
      input.dataset.key = key;
      input.dataset.type = spec.type;
      row.appendChild(name);
      row.appendChild(input);
      box.appendChild(row);
    }
    grid.appendChild(box);
  }
}

async function loadSettings() {
  try {
    renderSettings(await api('/api/settings'));
  } catch {
    /* Einstellungen noch nicht verfügbar */
  }
}

async function saveSettings() {
  const grid = $('#settingsGrid');
  if (!grid) return;
  const patch = {};
  grid.querySelectorAll('[data-key]').forEach((el) => {
    patch[el.dataset.key] = el.dataset.type === 'bool' ? el.checked : el.value;
  });
  const btn = $('#settingsSave');
  if (btn) btn.disabled = true;
  try {
    const r = await api('/api/settings', { method: 'POST', body: JSON.stringify(patch), headers: { 'Content-Type': 'application/json' } });
    if (r && r.ok) {
      let msg = t('settingsSaved');
      if (r.restart && (r.restart.dashboard || r.restart.guard)) {
        const parts = [];
        if (r.restart.dashboard) parts.push('Servnix');
        if (r.restart.guard) parts.push('Guard');
        msg += ' — ' + t('restartNeededFor', { what: parts.join(' + ') });
      }
      toast(msg, 'ok');
      const hint = $('#settingsHint');
      if (hint) hint.textContent = msg;
      loadProtection();
    } else {
      toast((r && r.error) || t('error'), 'danger');
    }
  } catch (err) {
    toast(`${t('error')}: ${err.message}`, 'danger');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadProtection() {
  try {
    renderProtection(await api('/api/protection'));
  } catch {
    /* Schutzstatus noch nicht verfügbar */
  }
}

async function checkUpdate(manual) {
  try {
    const u = await api('/api/update/check');
    const bar = $('#updateBar');
    const txt = $('#updateText');
    if (!bar) return;
    if (u && u.ok && u.updateAvailable) {
      bar.classList.remove('hidden');
      if (txt) txt.textContent = t('updateAvailableTpl', { n: u.behind, to: u.latestShort });
    } else {
      bar.classList.add('hidden');
      if (manual) toast(u && u.ok ? t('updateUpToDate') : (u && u.reason) || t('error'), u && u.ok ? 'ok' : 'danger');
    }
  } catch {
    /* Update-Check nicht verfügbar */
  }
}

async function applyUpdate() {
  const btn = $('#updateApply');
  if (btn) {
    btn.disabled = true;
    btn.textContent = t('updateRunning');
  }
  try {
    const r = await api('/api/update/apply', { method: 'POST' });
    if (r && r.applied) {
      toast(t('updateDone', { from: r.from, to: r.to }), 'ok');
      if (btn) btn.textContent = t('updateRestart');
    } else {
      toast((r && (r.message || r.error)) || t('error'), r && r.ok ? '' : 'danger');
      if (btn) { btn.disabled = false; btn.textContent = t('updateApplyBtn'); }
    }
  } catch (err) {
    toast(`${t('error')}: ${err.message}`, 'danger');
    if (btn) { btn.disabled = false; btn.textContent = t('updateApplyBtn'); }
  }
}

function renderNetwork(data) {
  if (data.shield) renderShield(data.shield);
  if (data.honeypot) renderHoneypot(data.honeypot);
  if (data.protection) renderProtection(data.protection);
  if (data.geo) {
    Object.assign(state.geo, data.geo);
    refreshGeoLabels();
  }
  const tp = data.throughput || {};
  const rxM = ((tp.rxBps || 0) * 8) / 1e6;
  const txM = ((tp.txBps || 0) * 8) / 1e6;
  state.net.rx.push(rxM);
  state.net.tx.push(txM);
  while (state.net.rx.length > NET_MAX) state.net.rx.shift();
  while (state.net.tx.length > NET_MAX) state.net.tx.shift();
  const rxEl = $('#netRx');
  const txEl = $('#netTx');
  if (rxEl) rxEl.textContent = fmtRate(tp.rxBps);
  if (txEl) txEl.textContent = fmtRate(tp.txBps);
  const ifaceEl = $('#netIface');
  if (ifaceEl) ifaceEl.textContent = tp.ifaces && tp.ifaces[0] ? tp.ifaces[0].name : tp.available ? 'eth' : 'n/a';
  drawThroughput();

  const conn = data.connections || {};
  renderConnStates(conn.states);
  state.netTalkers = conn.talkers || [];
  renderNetTalkers(state.netTalkers);
  renderNetMap(collectMapPoints());

  // Pulse-Strip: Disk / Swap / Netz
  const dsk = data.disk || {};
  const plDisk = $('#pulseDisk');
  const mDisk = $('#meterDisk');
  if (plDisk) {
    plDisk.textContent = dsk.diskPct != null ? `${dsk.diskPct} %${dsk.diskTotalGB ? ` (${dsk.diskUsedGB}/${dsk.diskTotalGB} GB)` : ''}` : 'n/a';
    if (mDisk && dsk.diskPct != null) {
      mDisk.style.width = dsk.diskPct + '%';
      mDisk.classList.toggle('hot', dsk.diskPct > 85);
    }
  }
  const plSwap = $('#pulseSwap');
  const mSwap = $('#meterSwap');
  if (plSwap) {
    plSwap.textContent = dsk.swapPct != null ? dsk.swapPct + ' %' : 'n/a';
    if (mSwap && dsk.swapPct != null) {
      mSwap.style.width = dsk.swapPct + '%';
      mSwap.classList.toggle('hot', dsk.swapPct > 50);
    }
  }
  const plNet = $('#pulseNet');
  if (plNet) plNet.textContent = `${rxM.toFixed(1).replace('.', decSep)} / ${txM.toFixed(1).replace('.', decSep)} Mb`;
}

/* =========================================================================
   SSE-Verbindung
   ========================================================================= */
let es = null;
let reconnectDelay = 2000;

function connectLive() {
  if (es) es.close();
  es = new EventSource('/api/live');
  const pill = $('#livePill');

  es.onopen = () => {
    pill.classList.remove('off');
    $('#liveLabel').textContent = t('live');
    reconnectDelay = 2000;
  };
  es.onerror = () => {
    pill.classList.add('off');
    $('#liveLabel').textContent = t('connLost');
    $('#pulseStream').textContent = t('getting');
    es.close();
    setTimeout(connectLive, reconnectDelay);
    reconnectDelay = Math.min(reconnectDelay * 1.5, 20000);
  };

  es.addEventListener('ssh', (ev) => {
    const data = JSON.parse(ev.data);
    Object.assign(state.geo, data.geo || {});
    const warn = $('#feedWarning');
    warn.textContent = data.warning ? `⚠️ ${data.warning}` : '';
    $('#pulseSource').textContent = data.source || '–';
    if (data.initial) {
      pushEvents(data.events, true);
      if (!data.events.length && !data.warning) $('#feedEmpty').textContent = t('noSsh');
    } else if (state.paused) {
      state.pending.push(...data.events);
      $('#liveLabel').textContent = `PAUSE · ${state.pending.length}`;
    } else {
      pushEvents(data.events, false);
    }
    refreshGeoLabels();
  });
  es.addEventListener('stats', (ev) => renderStats(JSON.parse(ev.data)));
  es.addEventListener('blocklist', (ev) => {
    const data = JSON.parse(ev.data);
    state.blocked = data.blocked || {};
    renderBlocklist(data.blocked);
    renderSecurityEvents(data.events);
    if (state.stats) renderTopIps(state.stats.topIps);
  });
  es.addEventListener('pulse', (ev) => renderPulse(JSON.parse(ev.data)));
  es.addEventListener('network', (ev) => renderNetwork(JSON.parse(ev.data)));
  es.addEventListener('error', (ev) => {
    try {
      const d = JSON.parse(ev.data);
      if (d && d.message) toast(`${t('streamErr')}: ${d.message}`, 'danger');
    } catch {
      /* natives Verbindungs-Event, wird von onerror behandelt */
    }
  });
}

/* =========================================================================
   Blockliste / Security-Events
   ========================================================================= */
function renderBlocklist(list) {
  const body = $('#blocklistBody');
  const entries = Object.entries(list || {});
  $('#statBlocked').textContent = entries.length;
  const dayStart = new Date();
  dayStart.setHours(0, 0, 0, 0);
  $('#statBlockedToday').textContent = entries.filter(([, i]) => i.blockedAt && new Date(i.blockedAt) >= dayStart).length;

  if (!entries.length) {
    body.innerHTML = `<tr><td colspan="6" class="status-ok">${t('noBlocked')}</td></tr>`;
    return;
  }
  // Geo fuer gesperrte IPs nachladen (gecacht serverseitig)
  const missing = entries.map(([ip]) => ip).filter((ip) => !state.geo[ip]);
  if (missing.length) {
    api(`/api/ssh/geo?ips=${encodeURIComponent(missing.join(','))}`)
      .then((g) => {
        Object.assign(state.geo, g);
        refreshGeoLabels();
      })
      .catch(() => {});
  }
  body.innerHTML = entries
    .sort((a, b) => new Date(b[1].blockedAt || 0) - new Date(a[1].blockedAt || 0))
    .map(
      ([ip, info]) => `
      <tr>
        <td><span class="ip">${esc(ip)}</span><br><span class="muted small">${info.blockedAt ? fmtDateTime(info.blockedAt) : ''}</span></td>
        <td><span class="ip-geo" data-geo="${esc(ip)}">${geoLabel(ip)}</span></td>
        <td>${esc(info.reason || '–')}</td>
        <td>${esc(info.source || '–')}</td>
        <td>${icon(info.nftSynced)} nft${info.opnsenseSynced ? ' + ' + (info.externalProvider === 'sophos' ? 'Sophos' : 'OPN') : ''}</td>
        <td><button data-unblock-ip="${esc(ip)}" class="btn btn-sm">${t('unblockBtn')}</button></td>
      </tr>`,
    )
    .join('');
}

function renderSecurityEvents(events) {
  const list = $('#securityEventsList');
  if (!events || !events.length) {
    list.innerHTML = `<li class="muted">${t('noEvents')}</li>`;
    return;
  }
  const label = { block: t('evBlock'), unblock: t('evUnblock'), 'usb-detected': t('evUsb'), 'shield-engage': t('evShieldOn'), 'shield-disengage': t('evShieldOff'), 'honeypot-on': t('evHpOn'), 'honeypot-off': t('evHpOff') };
  list.innerHTML = events
    .map((e) => {
      const detail = e.ip ? `${e.ip} – ${e.reason || ''}` : e.detail || '';
      return `<li><time title="${esc(fmtDateTime(e.timestamp))}">${fmtTime(e.timestamp)}</time><div><div class="ev-title">${label[e.type] || esc(e.type)}</div><div class="ev-detail">${esc(detail)}</div></div></li>`;
    })
    .join('');
}

async function blockIp(ip, reason) {
  try {
    const res = await api('/api/blocklist', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason }),
    });
    if (!res.ok) {
      toast(`${t('blockFail')}: ${res.error || '?'}`, 'danger');
      return false;
    }
    toast(`${ip} ${t('blocked')}${res.nft && res.nft.ok === false ? ' (' + t('nftFail') + ')' : ''}`, 'ok');
    return true;
  } catch (err) {
    toast(`${t('blockFail')}: ${err.message}`, 'danger');
    return false;
  }
}

// Delegation fuer alle Sperren/Entsperren-Buttons (Feed, Top-Liste, Tabelle)
document.addEventListener('click', async (ev) => {
  const b = ev.target.closest('[data-block-ip]');
  if (b) {
    b.disabled = true;
    await blockIp(b.dataset.blockIp, t('manualFeed'));
    return;
  }
  const u = ev.target.closest('[data-unblock-ip]');
  if (u) {
    const ip = u.dataset.unblockIp;
    if (!confirm(t('unblockConfirm', { ip }))) return;
    try {
      await api(`/api/blocklist/${encodeURIComponent(ip)}`, { method: 'DELETE' });
      toast(`${ip} ${t('unblocked')}`, 'ok');
    } catch (err) {
      toast(`${t('unblockFail')}: ${err.message}`, 'danger');
    }
  }
});

$('#blockIpBtn').addEventListener('click', async () => {
  const input = $('#blockIpInput');
  const ip = input.value.trim();
  if (!ip) return;
  if (await blockIp(ip, t('manualDash'))) input.value = '';
});
$('#blockIpInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') $('#blockIpBtn').click();
});

$('#filterFailed').addEventListener('change', applyFeedFilter);
$('#filterAccepted').addEventListener('change', applyFeedFilter);
$('#filterPause').addEventListener('change', (e) => {
  state.paused = e.target.checked;
  if (!state.paused) {
    pushEvents(state.pending, false);
    state.pending = [];
    $('#liveLabel').textContent = t('live');
  } else {
    $('#liveLabel').textContent = 'PAUSE';
  }
});

/* =========================================================================
   Scan-Karten (bestehende Funktionen)
   ========================================================================= */
function setCardState(id, ok) {
  const card = $(id);
  card.classList.toggle('pulse-ok', ok === true);
  card.classList.toggle('pulse-bad', ok === false);
}

function renderFirewall(fw) {
  const el = $('#card-firewall .body');
  const parts = [];
  if (fw.servnix.active) {
    parts.push(kv(t('fwServnix'), `${icon(true)} ${t('fwActive')}`));
    parts.push(kv(t('defaultDeny'), icon(fw.servnix.defaultDeny)));
    parts.push(kv(t('rateLimit'), icon(fw.servnix.rateLimiting)));
    parts.push(kv(t('rules'), fw.servnix.ruleCount));
  } else if (fw.ufw.active) {
    parts.push(kv('ufw', `${icon(true)} ${t('fwActive')} (${fw.ufw.rules.length} ${t('rules')})`));
  } else {
    parts.push(kv('Firewall', `${icon(false)} ${t('fwNone')}`));
  }
  parts.push(
    kv(
      'fail2ban',
      fw.fail2ban.available
        ? fw.fail2ban.running
          ? `${icon(true)} ${fw.fail2ban.jails.length} ${t('jails')}`
          : icon(false)
        : `<span class="muted">${t('notInstalled')}</span>`,
    ),
  );
  el.innerHTML = parts.join('');
  setCardState('#card-firewall', Boolean(fw.servnix.active || fw.ufw.active));
}

function renderDdos(fw) {
  const d = fw.ddos;
  $('#card-ddos .body').innerHTML = [
    kv(t('synCookies'), icon(d.synCookiesOn)),
    kv(t('rpFilter'), icon(d.rpFilterOn)),
    kv(t('icmpOff'), icon(d.redirectsOff)),
  ].join('');
  setCardState('#card-ddos', Boolean(d.synCookiesOn && d.rpFilterOn && d.redirectsOff));
}

function renderPorts(fw) {
  const el = $('#card-ports .body');
  if (!fw.ports.available) {
    el.innerHTML = `<p class="muted">${t('notAvail')}</p>`;
    return;
  }
  const rows = fw.ports.ports.map((p) => kv(`${esc(p.proto)} ${esc(p.address)}`, p.port)).join('');
  el.innerHTML = rows + kv(t('unexpectedPorts'), fw.ports.unexpectedCount);
  setCardState('#card-ports', fw.ports.unexpectedCount === 0);
}

function renderSsl(ssl) {
  const el = $('#card-ssl .body');
  if (!ssl.reachable) {
    el.innerHTML = `<p class="muted">${t('notReachable')}: ${esc(ssl.error)}</p>`;
    setCardState('#card-ssl', null);
    return;
  }
  el.innerHTML = [
    kv(t('grade'), ssl.grade),
    kv(t('protocol'), ssl.protocol),
    kv(t('expiresIn'), `${ssl.daysRemaining} ${t('days')}`),
    kv(t('issuer'), esc(ssl.issuer || '–')),
  ].join('');
  setCardState('#card-ssl', ssl.daysRemaining > 14);
}

function renderHeaders(headers) {
  const el = $('#card-headers .body');
  if (!headers.reachable) {
    el.innerHTML = `<p class="muted">${t('notReachable')}: ${esc(headers.error)}</p>`;
    return;
  }
  el.innerHTML = headers.findings.map((f) => kv(esc(f.name), icon(f.present))).join('');
  setCardState('#card-headers', headers.findings.every((f) => f.present));
}

function renderWebVuln(web) {
  const el = $('#card-webvuln .body');
  if (!web || !web.reachable) {
    el.innerHTML = `<p class="muted">${t('notReachable')}: ${esc((web && web.error) || '?')}</p>`;
    return;
  }
  const checks = [
    [t('exposedFiles'), !web.exposedFiles || web.exposedFiles.length === 0],
    [t('dangerMethods'), !web.methods || !web.methods.dangerous || web.methods.dangerous.length === 0],
    [t('corsMis'), !(web.cors && web.cors.wildcardWithCredentials)],
    [t('dirListing'), !web.directoryListing],
    [t('versionLeak'), !(web.banner && web.banner.versionLeak)],
  ];
  const parts = checks.map(([l, ok]) => kv(l, icon(ok)));
  if (web.exposedFiles && web.exposedFiles.length) parts.splice(1, 0, kv(t('foundPaths'), esc(web.exposedFiles.join(', '))));
  el.innerHTML = parts.join('');
  setCardState('#card-webvuln', checks.every(([, ok]) => ok));
}

function renderDeps(deps) {
  $('#card-deps .body').innerHTML = [
    kv('npm audit', deps.npm.available ? `${icon(deps.npm.total === 0)} ${deps.npm.total} ${t('vulns')}` : '<span class="muted">n/a</span>'),
    kv('pip-audit', deps.pip.available ? `${icon(deps.pip.total === 0)} ${deps.pip.total} ${t('vulns')}` : '<span class="muted">n/a</span>'),
  ].join('');
  setCardState('#card-deps', (deps.npm.total || 0) + (deps.pip.total || 0) === 0);
}

function renderSystem(system) {
  $('#card-system .body').innerHTML = [
    kv('OS', esc(system.osRelease || system.platform)),
    kv(t('kernel'), esc(system.kernelVersion)),
    kv(t('uptime'), esc(system.uptime || '–')),
    kv(t('ramFreeTotal'), `${system.freeMemGB} / ${system.totalMemGB} GB`),
    kv(t('uidZero'), esc((system.uidZeroAccounts || []).join(', '))),
  ].join('');
}

function renderScore(score) {
  const v = Number(score.scoreOutOf10) || 0;
  $('#scoreValue').textContent = score.scoreOutOf10;
  const ring = $('#ringFg');
  const circ = 2 * Math.PI * 52;
  ring.style.strokeDashoffset = circ - (v / 10) * circ;
  const color = v >= 8 ? 'var(--ok)' : v >= 5 ? 'var(--warn)' : 'var(--danger)';
  ring.style.stroke = color;
  ring.style.color = color;
  $('#scoreValue').style.color = color;
  const list = $('#findingsList');
  list.innerHTML = score.findings.length
    ? score.findings.map((f) => `<li>${esc(f)}</li>`).join('')
    : `<li class="status-ok">${t('noOpen')}</li>`;
}

function renderScan(result) {
  $('#lastScan').textContent = `${t('lastScan')}: ${fmtDateTime(result.timestamp)}`;
  renderFirewall(result.firewall);
  renderDdos(result.firewall);
  renderPorts(result.firewall);
  renderSsl(result.ssl);
  renderHeaders(result.headers);
  renderWebVuln(result.webVulnerabilities);
  renderDeps(result.dependencies);
  renderSystem(result.system);
  renderScore(result.score);
}

async function loadLatest() {
  try {
    const data = await api('/api/scan/latest');
    if (data && !data.error) renderScan(data);
  } catch {
    /* noch kein Scan vorhanden */
  }
}

async function triggerScan() {
  const btn = $('#scanBtn');
  btn.disabled = true;
  btn.classList.add('busy');
  try {
    const data = await api('/api/scan', { method: 'POST' });
    if (data.error) throw new Error(data.error);
    renderScan(data);
    toast(t('scanDone'), 'ok');
  } catch (err) {
    toast(t('scanFailed') + ': ' + err.message, 'danger');
  } finally {
    btn.disabled = false;
    btn.classList.remove('busy');
  }
}

async function loadOpnsense() {
  try {
    const cfg = await api('/api/opnsense/config');
    const statusEl = $('#opnsenseStatus');
    const hintEl = $('#opnsenseHint');
    if (!cfg.configured) {
      statusEl.innerHTML = `${icon(false)} ${t('opnNotConf')}`;
      hintEl.classList.remove('hidden');
      return;
    }
    const test = await api('/api/opnsense/test');
    if (test.connected) {
      statusEl.innerHTML = `${icon(true)} ${t('opnConnected')} ${esc(cfg.host)}`;
      hintEl.classList.add('hidden');
      setCardState('#card-opnsense', true);
      const rules = await api('/api/opnsense/rules');
      if (rules.ok && rules.data && Array.isArray(rules.data.rows)) {
        $('#opnsenseRules').innerHTML = kv(t('fwRules'), rules.data.rows.length);
      }
    } else {
      statusEl.innerHTML = `${icon(false)} ${t('opnFailed')}: ${esc(test.error)}`;
      hintEl.classList.remove('hidden');
      setCardState('#card-opnsense', false);
    }
  } catch (err) {
    $('#opnsenseStatus').textContent = `${t('error')}: ${err.message}`;
  }
}

function bindFirewallActions() {
  document.querySelectorAll('[data-fw-action]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const action = btn.dataset.fwAction;
      const out = $('#fwActionOutput');
      out.textContent = t('fwActionRun', { a: action });
      try {
        const res = await api(`/api/firewall/servnix/${action}`, { method: 'POST' });
        out.textContent = (res.stdout || '') + (res.stderr || '') + (res.note ? `\n\n${t('hint')}: ${res.note}` : '');
      } catch (err) {
        out.textContent = t('error') + ': ' + err.message;
      }
    });
  });
}

async function loadHardeningStatus() {
  const el = $('#hardeningBody');
  try {
    const s = await api('/api/hardening/status');
    el.innerHTML =
      [
        kv(t('secHeaders'), icon(s.securityHeaders)),
        kv(t('dashPw'), icon(s.dashboardAuth)),
        kv(t('loginBf'), `${icon(true)} ${s.loginBruteforceProtection.maxFailures} ${t('attempts')} / ${s.loginBruteforceProtection.windowMinutes} ${t('min')}`),
        kv(t('appRate'), `${icon(true)} ${s.rateLimiting.maxRequests} ${t('reqs')} / ${s.rateLimiting.windowSeconds}s`),
        kv(t('guardAllow'), icon(s.guardAllowlistConfigured)),
        kv(t('hostBinding'), esc(s.hostBinding)),
      ].join('') +
      (s.hostBinding === '127.0.0.1' || s.hostBinding === 'localhost'
        ? `<p class="hint hint-spaced">${t('hardeningHint')}</p>`
        : '');
    setCardState('#card-hardening', Boolean(s.dashboardAuth && s.guardAllowlistConfigured));
  } catch (err) {
    el.innerHTML = `<p class="muted">${t('error')}: ${esc(err.message)}</p>`;
  }
}

/* =========================================================================
   Firewall-Ports (öffnen/schließen)
   ========================================================================= */
async function loadPorts() {
  const el = $('#fwPortList');
  if (!el) return;
  try {
    const d = await api('/api/firewall/ports');
    const ports = (d && d.ports) || [];
    el.innerHTML = ports.length
      ? ports.map((p) => `<span class="port-chip">${p}<button data-close-port="${p}" title="${esc(t('closePort'))}">×</button></span>`).join('')
      : `<span class="muted small">${t('noOpenPorts')}</span>`;
  } catch {
    el.innerHTML = '<span class="muted small">–</span>';
  }
}
async function addPort() {
  const inp = $('#fwPortInput');
  const port = inp.value.trim();
  if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    toast(t('invalidPort'), 'danger');
    return;
  }
  try {
    const r = await api('/api/firewall/ports', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ port }) });
    if (r && r.ok) {
      toast(t('portOpened', { p: port }), 'ok');
      inp.value = '';
      loadPorts();
    } else {
      toast(`${t('error')}: ${(r && r.error) || '?'}`, 'danger');
    }
  } catch (err) {
    toast(`${t('error')}: ${err.message}`, 'danger');
  }
}
// Delegierter Klick für die Schließen-Buttons der Port-Chips
document.addEventListener('click', async (ev) => {
  const b = ev.target.closest('[data-close-port]');
  if (!b) return;
  const p = b.dataset.closePort;
  if (!confirm(t('closePortConfirm', { p }))) return;
  try {
    await api(`/api/firewall/ports/${encodeURIComponent(p)}`, { method: 'DELETE' });
    toast(t('portClosed', { p }), 'ok');
    loadPorts();
  } catch (err) {
    toast(`${t('error')}: ${err.message}`, 'danger');
  }
});

/* =========================================================================
   Start
   ========================================================================= */
applyStaticI18n();
const langBtn = $('#langToggle');
if (langBtn) langBtn.addEventListener('click', toggleLang);
const portAddBtn = $('#fwPortAdd');
if (portAddBtn) portAddBtn.addEventListener('click', addPort);
const portInput = $('#fwPortInput');
if (portInput) portInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') addPort(); });
loadPorts();
const hpBtn = $('#hpToggle');
if (hpBtn) hpBtn.addEventListener('click', () => setHoneypot(!state.honeypotEnabled));
loadHoneypot();
loadProtection();
const updateApplyBtn = $('#updateApply');
if (updateApplyBtn) updateApplyBtn.addEventListener('click', applyUpdate);
checkUpdate(false);
loadSettings();
const settingsSaveBtn = $('#settingsSave');
if (settingsSaveBtn) settingsSaveBtn.addEventListener('click', saveSettings);
$('#scanBtn').addEventListener('click', triggerScan);
bindFirewallActions();
loadLatest();
loadOpnsense();
loadHardeningStatus();
loadShield();
$('#shieldEngage').addEventListener('click', () => {
  const warn = $('#shieldPanel').dataset.state === 'warn' ? t('shieldWarnNoAllow') : '';
  if (confirm(t('shieldConfirm') + warn)) {
    setShield(true);
  }
});
$('#shieldDisengage').addEventListener('click', () => setShield(false));
connectLive();
setInterval(loadLatest, 60000);
window.addEventListener('resize', drawThroughput);

/* Scrollspy: aktiven Menüpunkt hervorheben */
(function navScrollspy() {
  const links = Array.from(document.querySelectorAll('.navbar .nav-link'));
  if (!links.length) return;
  const targets = links
    .map((a) => ({ a, el: document.querySelector(a.getAttribute('href')) }))
    .filter((t) => t.el);
  function onScroll() {
    let active = targets[0];
    for (const t of targets) {
      if (t.el.getBoundingClientRect().top <= 120) active = t;
    }
    for (const t of targets) t.a.classList.toggle('active', t === active);
  }
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();
})();
