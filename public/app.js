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
    scan: 'Scan ausführen', noScan: 'Noch kein Scan', noScanYet: 'Noch kein Scan vorhanden – „Scan ausführen“ starten.', lastScan: 'Letzter Scan', scanDone: 'Scan abgeschlossen', scanFailed: 'Scan fehlgeschlagen',
    sFailed: 'Fehlgeschlagene SSH-Logins · 24h', sFailedFoot: 'pro Stunde Ø', sIps: 'Angreifer-IPs · 24h', sCountries: 'Länder',
    sAccepted: 'Erfolgreiche Logins · 24h', sSessions: 'aktive Sitzungen', sBlocked: 'Gesperrte IPs', sBlockedToday: 'heute neu',
    scoreLabel: 'Security Score', scoreCoverage: 'geprüft', scorePartial: 'Nur teilweise geprüft', scoreNotAssessable: 'Nicht bewertbar', scoreUnverified: 'Nicht geprüft',
    bAttack: 'AKTIV', bHigh: 'HOCH', bMedium: 'MITTEL', bInfo: 'HINWEIS',
    ftAttack: 'aktiver Angriff', ftConfig: 'Konfigurationslücke', ftTool: 'Tool fehlt', ftNotConf: 'nicht eingerichtet', ftNotAvail: 'nicht verfügbar',
    fCat: 'Kategorie', fAffected: 'Dienst', fSource: 'Quelle', fChecked: 'geprüft', fEvidence: 'Beweis',
    openPoints: 'Offene Punkte', noData: 'Noch keine Daten – Scan starten.', noOpen: 'Keine offenen Punkte',
    cpu: 'CPU-Last', ram: 'RAM', disk: 'Disk /', swap: 'Swap', net: 'Netz ↓/↑', uptime: 'Uptime', logsrc: 'Log-Quelle', stream: 'Stream',
    cores: 'Kerne', used: 'belegt', getting: 'getrennt', connLost: 'Verbindung verloren – neu verbinden…',
    netTraffic: 'Netzwerk-Verkehr', throughput: 'Internetgeschwindigkeit · aktueller Durchsatz', networkSpeedHint: 'Download und Upload zeigen den aktuellen Server-Durchsatz, keinen externen Leitungstest.', incoming: 'Eingehend', outgoing: 'Ausgehend',
    connByState: 'Verbindungen nach Status', synNote1: 'Ein plötzlicher Anstieg bei', synNote2: 'deutet auf einen SYN-Flood hin – passt direkt zur DDoS-Härtung weiter unten.',
    topTalkers: 'Top-Talker', activeConns: 'aktive Verbindungen', remoteGeo: 'Remote-IP / Herkunft', port: 'Port', conns: 'Verb.',
    nicTitle: 'Netzwerkkarten · Echtzeit', nicHint: 'Download und Upload je physischer Netzwerkkarte – aus dem aktuellen Server-Durchsatz, kein externer Speedtest.', nicWaiting: 'Warte auf die erste Messung…', nicWaitingShort: 'warte auf Messung', nicUnavailable: 'Netzwerkdaten nicht verfügbar', nicDownload: 'Download', nicUpload: 'Upload', nicCombined: 'Zusammen', nicActive: 'Datenverkehr', nicIdle: 'keine aktuelle Übertragung',
    loadingConns: 'Lade Verbindungen…', noConns: 'Keine aktiven Verbindungen', connOrigin: 'Verbindungs-Herkunft', geoProj: 'Geo-Projektion', geoCap: 'schematisch · Position aus Geo-Lookup der IPs',
    sshLive: 'SSH-Zugriffe in Echtzeit', fFailed: 'Fehlversuche', fAccepted: 'Erfolgreich', fPause: 'Pause', waiting: 'Warte auf Ereignisse…', noSsh: 'Keine SSH-Ereignisse im Zeitfenster.',
    colType: 'Typ', colUser: 'Benutzer', colMethod: 'Methode', loginAttempts: 'Login-Versuche · letzte 24 Stunden', failed: 'Fehlgeschlagen', accepted: 'Erfolgreich',
    topAttackers: 'Top-Angreifer', noAttacks: 'Keine Angriffe im Zeitfenster.', usernames: 'Benutzernamen', lastSeen: 'zuletzt', blockBtn: 'Sperren', blockedBadge: 'gesperrt',
    topUsers: 'Meistprobierte Benutzernamen', activeSessions: 'Aktive Sitzungen', noSessions: 'Keine aktiven Sitzungen', whoNa: '`who` nicht verfügbar', since: 'seit',
    guardTitle: 'Servnix Guard · Blockliste', serverwide: 'serverweit via nftables', guardDesc: 'Regelbasierte Erkennung (keine KI): zählt echte SSH-Fehlversuche und Portscan-Muster aus den Server-Logs und sperrt Angreifer am gesamten Server. Daemon:',
    blockPlaceholder: 'IP-Adresse zum manuellen Sperren eingeben', colOrigin: 'Herkunft', colReason: 'Grund', colSource: 'Quelle', colSync: 'Sync', loadingBlock: 'Lade Blockliste…', noBlocked: 'Keine gesperrten IPs ',
    unblockBtn: 'Entsperren', unblockConfirm: 'IP {ip} wirklich entsperren?', secEvents: 'Security-Events', loadingEvents: 'Lade Ereignisse…', noEvents: 'Noch keine Ereignisse.',
    evBlock: 'Gesperrt', evUnblock: 'Entsperrt', evUsb: 'USB-Gerät erkannt', evShieldOn: 'Lockdown aktiviert', evShieldOff: 'Lockdown aufgehoben', evHpOn: 'Honeypot an', evHpOff: 'Honeypot aus',
    sysCheck: 'Systemprüfung', fw: 'Firewall', ddos: 'DDoS-Schutz', ports: 'Offene Ports', tls: 'TLS/SSL', headers: 'HTTP Security Header',
    webvuln: 'Website-Sicherheit', deps: 'Dependency-Audit', system: 'System', opnsense: 'OPNsense', servnixFw: 'Servnix-Firewall', hardening: 'Dashboard-Härtung',
    install: 'Installieren', enable: 'Aktivieren', disable: 'Deaktivieren', status: 'Status',
    servnixFwDesc: 'Eigenes nftables-Regelwerk mit Default-Deny, Rate-Limiting und Portscan-Erkennung.',
    opnHint: 'Noch nicht verbunden. Trage Host, API-Key und API-Secret in .env ein (unter System → Access → Users → API Keys in OPNsense erzeugen) und starte den Server neu.',
    hardeningDesc: 'Schutzmaßnahmen der Dashboard-App selbst, zusätzlich zur Netzwerk-Firewall.',
    fwCenter: 'Firewall-Regeln & Schutz', fwRulesPorts: 'Firewall-Regeln · Offene Ports', fwProtection: 'Schutz-Steuerung',
    openPorts: 'Offene Ports', portPlaceholder: 'Port, z. B. 8080', openPortBtn: 'Port öffnen', fwQuickTitle: 'Schnellaktionen', fwQuickAuth: 'Jede Änderung braucht Admin, Passwort und MFA, falls aktiv.', fwOpenTcp: 'TCP öffentlich', fwOpenUdp: 'UDP öffentlich', fwOpenInternal: 'Nur intern öffnen', fwQuickHint: 'Öffentlich bedeutet erreichbar aus dem Internet. Für interne Dienste muss ein privates Netz eingetragen werden.',
    fwProfilesTitle: 'Sicherheitsprofile', fwProfilesHint: 'Nur Vorschläge – jede Freigabe wird einzeln geprüft.', fwProfileWeb: 'Webserver', fwProfileWebDesc: 'Typische Webports für HTTP, HTTPS und optional HTTP/3.', fwProfileMail: 'Mailcow', fwProfileMailDesc: 'Die üblichen SMTP-, IMAP-, POP3- und Sieve-Ports für einen Mailserver.', fwProfileWireguard: 'WireGuard', fwProfileWireguardDesc: 'Erkannte WireGuard-Ports werden angezeigt. Ein unbekannter Port muss bewusst eingetragen werden.', fwProfileDns: 'Öffentlicher DNS', fwProfileDnsDesc: 'Nur für einen absichtlich öffentlichen DNS-Resolver. Loopback-DNS bleibt davon unberührt.', fwProfilePrepare: 'Freigabe vorbereiten', fwProfileDetected: 'Erkannt', fwProfileNoDetected: 'Kein WireGuard-Port erkannt – tatsächlichen Listen-Port eintragen.', fwProfileCustomPort: 'Anderen UDP-Port', fwProfileDnsWarn: 'Achtung: DNS wird nur öffentlich geöffnet, wenn du diese einzelne Freigabe ausdrücklich bestätigst. Für lokalen DNS ist sie nicht nötig.', fwPolicyLabel: 'Firewall-Policy', fwExposureLabel: 'Öffentliche Risiken', fwPendingLabel: 'Offene Freigaben', fwPolicyActive: 'aktiv · Default-Deny', fwPolicyInactive: 'inaktiv', fwPolicyUnknown: 'nicht prüfbar', fwExposureSafe: 'keine unerwarteten Ports', fwExposureWarn: '{n} unerwartete Ports', fwExposureUnknown: 'noch kein Portscan', fwPendingNone: 'keine', fwPendingCount: '{n} offen', fwRecentTitle: 'Letzte Firewall-Aktivität', fwRecentHint: 'aus dem Maßnahmen-Center', fwRecentEmpty: 'Noch keine Firewall-Aktionen.', fwRecentUnknown: 'Maßnahmen werden geladen…',
    noOpenPorts: 'Keine Ports offen', closePort: 'Port schließen', loadingPorts: 'Lade Ports…',
    closePortConfirm: 'Port {p} wirklich schließen?', portOpened: 'Port {p} geöffnet', portClosed: 'Port {p} geschlossen', invalidPort: 'Ungültiger Port',
    dlSpeed: 'Download', ulSpeed: 'Upload',
    honeypotTitle: 'Honeypot-Falle', honeypotDesc: 'Täuschend echte Fake-Login-Seite auf einem eigenen Port. Wer dort etwas eingibt oder Pfade abklappert, wird sofort und dauerhaft gesperrt.',
    honeypotOff: 'Aus', honeypotOn: 'Aktiv', honeypotEnable: 'Einschalten', honeypotDisable: 'Ausschalten',
    honeypotPort: 'Port', honeypotCaught: 'Gefangene Angreifer', honeypotEnabled: 'Honeypot aktiv', honeypotDisabled: 'Honeypot aus',
    honeypotHint: 'Beim Einschalten wird der festgelegte Honeypot-Port nach Vorprüfung automatisch öffentlich freigegeben. Ausschalten beendet den Köder und entfernt seine Regel, sofern sie nicht von einem anderen Dienst benötigt wird.', nicLabel: 'Netzwerkkarte',
    hpActTitle: 'Honeypot-Aktivität & Angreifer-IPs', hpActListen: 'Läuft auf', hpActReach: 'Erreichbar unter', hpActLast: 'Letzter Fang',
    hpActHow: 'Der Köder gibt sich als Admin-Login aus. Wer dort etwas eingibt oder Pfade abklappert, gilt als Angreifer und wird sofort dauerhaft gesperrt — die IP siehst du unten in Echtzeit.',
    hpColWhen: 'Zeit', hpColIp: 'Angreifer-IP', hpColWhat: 'Aktion', hpColStatus: 'Status', hpNone: 'Noch keine Angreifer gefangen.', hpBlocked: 'gesperrt',
    justNow: 'gerade eben', minAgo: 'Min. her', hAgo: 'Std. her', hpFixedIp: 'feste IP', hpAutoIp: 'automatisch erkannt',
    protectionCenter: 'Automatischer Schutz', protLoading: 'Status wird geladen…', protSummaryTpl: '{active} von {total} Schutzebenen aktiv',
    protStrong: 'Server umfassend geschützt', protOk: 'Server geschützt', protWeak: 'Schutz unvollständig', protWarn: 'Achtung: Schutz-Dienst inaktiv',
    protGuardOk: 'Guard-Dienst läuft', protGuardOff: 'Guard-Dienst aus', protActive: 'aktiv', protInactive: 'inaktiv', protUnknownState: 'nicht prüfbar',
    protGuardDown: 'Schutz-Dienst (Servnix Guard) läuft nicht — SSH-/Benutzernamen-/Web-Angriffsschutz sind inaktiv! Guard als root-Dienst starten.',
    runsDashboard: 'Dashboard', runsGuard: 'Guard-Dienst', runsSystem: 'System',
    navOverview: 'Übersicht', navProtection: 'Schutz', navFirewall: 'Firewall', navHoneypot: 'Honeypot', navNetwork: 'Netzwerk', navSettings: 'Einstellungen',
    settingsTitle: 'Einstellungen', settingsIntro: 'Alle Schutzfunktionen hier konfigurieren. Änderungen werden gespeichert und sofort angewendet; wo ein Neustart nötig ist, steht ein Hinweis.',
    fwDisableConfirm: 'Firewall wirklich DEAKTIVIEREN? Der Server ist danach ungeschützt.',
    fwOpenConfirm: 'Port {p} in der Firewall öffnen?', closePortProtected: 'Achtung: Port {p} gehört zu {svc}. Sperren kann die Erreichbarkeit beeinträchtigen. Fortfahren?',
    settingsLockedEnv: 'aus der Server-Umgebung (.env/systemd) – dort ändern', settingsSave: 'Einstellungen speichern', settingsSaved: 'Einstellungen gespeichert', needsRestart: 'Neustart nötig', needsGuardRestart: 'Guard-Neustart nötig', restartNeededFor: 'bitte {what} neu starten',
    navIncidents: 'Incidents', navActions: 'Maßnahmen',
    shLoading: 'Status wird geladen…', shAgent: 'Agent', shMode: 'Modus', shIncidents: 'Aktive Incidents', shBlocked: 'Gesperrte IPs', shHeartbeat: 'Letzter Heartbeat', shLastAction: 'Letzte Maßnahme', shServer: 'Server', shUpdated: 'Aktualisiert',
    shRunning: 'läuft', shStopped: 'ausgefallen', shNoAction: 'keine',
    modeWarn_safe_auto: 'Achtung: Automatische Sperren sind aktiv (Modus „Safe Auto“). Servnix sperrt einzelne Angreifer-IPs ohne Rückfrage – geschützte IPs und Ports ausgenommen. Ohne Automatik: Modus „Recommend“.', modeWarn_full_auto: 'Achtung: Modus „Full Auto“ – Servnix führt auch eingreifende Maßnahmen ohne Rückfrage aus. Nicht empfohlen.', modeWarn_emergency: 'Achtung: Notfallmodus aktiv – alle automatischen Maßnahmen sind erlaubt. Nur kurzzeitig und bewusst verwenden.',
    navUpdates: 'Updates', navBackups: 'Backups', navDocs: 'Doku',
    bkTitle: 'Backups', bkIntro: 'Nur Anzeige. Backups erstellt und prüft die CLI auf dem Server – mit Prüfsummen und konsistenter Datenbank-Kopie.', bkNone: 'Noch kein Backup in {d}. Erstellen auf dem Server: {c}', bkNoPerm: 'Backup-Ordner {d} ist für das Dashboard nicht lesbar.', bkError: 'Backups konnten nicht geladen werden.', bkFile: 'Datei', bkSize: 'Größe', bkWhen: 'Erstellt', bkBefore: '{n} automatische Sicherung(en) vor Wiederherstellungen.', bkHow: 'Neues Backup: {c} · prüfen: node server/cli-backup.js verify <datei>',
    docsTitle: 'Dokumentation', docsInstall: 'Installation, Update und Rollback', docsReadiness: 'Produktionsreife, Grenzen und Testnachweis', docsSecurity: 'Sicherheitsmodell und Datenfluss', docsApi: 'API-Referenz', docsAccess: 'Dashboard im Heimnetz / VPN',
    ofCritical: 'Kritische Incidents', ofCoverage: 'Prüfabdeckung', ofPorts: 'Offene Ports', ofUnexpected: 'Unerwartete Ports', ofFirewall: 'Firewall', ofTls: 'TLS', ofLoad: 'Systemlast', ofDisk: 'Speicherplatz', ofNet: 'Netzwerk', ofAi: 'KI', ofNext: 'Nächster Sentinel-Lauf',
    ofEmptyText: 'Noch keine Daten vorhanden. Starte einen Scan, um den Sicherheitsstatus zu ermitteln.', ofNa: 'nicht verfügbar', ofNcfg: 'nicht konfiguriert', ofNoData: 'keine Daten', ofOn: 'aktiv', ofOff: 'inaktiv', ofAiOff: 'aus (nur Regeln)', ofNotAssessable: 'nicht auswertbar', ofPortsVal: '{n} öffentlich · {t} gesamt', ofLoadVal: 'CPU {c} % · RAM {r} %', ofNetVal: '{n} Verbindungen · SYN_RECV {s}', ofSentinelOff: 'deaktiviert', ofDue: 'fällig', ofInMin: 'in {m} min', ofInSec: 'in {s} s', ofStatus_ok: 'OK', ofStatus_warning: 'Warnung', ofStatus_critical: 'kritisch',
    scoreSummary: 'Geprüft: {c} von {n} Bereichen · offen: {o} · nicht auswertbar: {u} · Scan: {d}',
    shAgent_active: 'läuft', shAgent_down: 'ausgefallen', shAgent_heartbeat_stale: 'Heartbeat veraltet', shAgent_not_installed: 'nicht installiert', shAgent_unreachable: 'nicht erreichbar', shAgent_unknown: 'unbekannt', shHbStale: 'veraltet',
    shSubAgentStale: 'Heartbeat veraltet — der Agent hat sich seit einigen Minuten nicht gemeldet. Schutzstatus ungewiss.', shSubNotInstalled: 'Kein Schutz-Agent installiert — Servnix zeigt nur Dashboard-Daten (Installation: scripts/servnix-services.sh install).', shSubUnreachable: 'Agent-Heartbeat nicht lesbar (Rechte oder Datenträger) — Datenordner und Gruppenrechte prüfen.', shSubUnknown: 'Agent-Zustand unbekannt (Heartbeat ungültig) — keine Aussage zum Schutz möglich.',
    shSubProtected: 'Agent läuft, keine aktiven Bedrohungen, Daten frisch.', shSubLimited: 'Agent läuft, aber Schutz unvollständig — Punkte unten prüfen.', shSubAttack: 'Aktiver Incident mit hohem Schweregrad — siehe Incidents.', shSubEmergency: 'Notfall-Lockdown aktiv: alles außer Allowlist gesperrt.', shSubDown: 'Kein frischer Heartbeat — Schutz-Agent prüfen (systemctl status servnix-agent).', shSubStale: 'Daten sind veraltet — letzte bekannte Werte angezeigt.', shSubConn: 'Keine Live-Verbindung zum Agent — zeige letzten Stand, verbinde neu…',
    incidentsTitle: 'Aktive Incidents', incidentTimeline: 'Live-Incident-Timeline', incidentsEmpty: 'Keine aktiven Incidents — Servnix korreliert Ereignisse im Hintergrund.', incActive: 'aktiv', incNone: 'keine aktiven', incStatus: 'Status',
    actionsTitle: 'Maßnahmen-Center', actionsRecent: 'Letzte & aktive Maßnahmen', actionsHint: 'Vorschau, Backup, Ablaufzeit & Rollback', actionsEmpty: 'Noch keine automatischen oder manuellen Maßnahmen.',
    acApplied: 'angewandt', acRolledBack: 'zurückgerollt', acInactive: 'inaktiv', acTarget: 'Ziel', acMode: 'Modus', acExpires: 'läuft ab', acBackup: 'Backup vorhanden', acRollback: 'Rückgängig', acRollbackConfirm: 'Maßnahme „{kind}“ wirklich rückgängig machen?', acRolledBackOk: 'Maßnahme zurückgerollt',
    attackMapTitle: 'Angriffskarte', mapAll: 'Alle Angriffe', mapBlocked: 'Nur blockierte', mapSsh: 'SSH-Bruteforce', mapPortscan: 'Portscans', mapWeb: 'Webangriffe', mapLgBlocked: 'blockiert', mapLgSus: 'verdächtig', geoEstimate: 'Geo-IP ist nur geschätzt (ungefähre Position)', geoOff: 'Geo-Lookup aus – keine IP-Adressen an Dritte (aktivieren: GEO_LOOKUP=true).', geoOn: 'Geo-Lookup aktiv: öffentliche IP-Adressen werden per HTTPS an den Drittanbieter {h} übertragen.', geoInvalid: 'Geo-Lookup eingeschaltet, aber GEO_LOOKUP_URL ist unzulässig ({r}) – es wird nichts übertragen.', mapUnknownLoc: 'ohne Geo-Standort',
    mdLocation: 'Standort', mdProvider: 'Provider/Org', mdType: 'Angriffstyp', mdAttempts: 'Versuche', mdLast: 'Zuletzt', mdStatus: 'Status', mdBlocked: 'blockiert', mdSuspicious: 'verdächtig', mdReason: 'Grund', connLost: 'Verbindung verloren',
    shProtSystem: 'Schutzsystem', shSecState: 'Sicherheitszustand', shSecHint: 'Konfiguration & offene Findings — unabhängig davon, ob der Agent läuft.',
    secUnknown: 'unbekannt', sec_good: 'Gut', sec_medium: 'Mittel', sec_critical: 'Kritisch', secOpenProblems: 'offene Sicherheitsprobleme', secNoProblems: 'keine offenen Probleme',
    mapViewWorld: 'Welt', mapViewEurope: 'Europa', mapViewServer: 'Server', mapSevAll: 'Jeder Schweregrad', mapSevHigh: 'Hoch (blockiert)', mapSevMed: 'Mittel (verdächtig)', mapFullscreen: '⛶ Vollbild', mapSource: 'Quelle: lokale Security-Events · Geo geschätzt',
    mdReaction: 'Servnix-Reaktion', mdReactBlocked: 'IP gesperrt (nftables)', mdReactWatch: 'beobachtet', mdOpenIncident: 'Incident öffnen',
    acfAll: 'Alle', acfProposed: 'Vorgeschlagen', acfApplied: 'Angewandt', acfFailed: 'Fehlgeschlagen', acfRolledback: 'Zurückgerollt', acfExpired: 'Abgelaufen',
    acSearchPh: 'Suche: Action-ID, IP oder Incident-ID', acCollapseOld: 'Ältere einklappen',
    acShowOlder: '{n} ältere Maßnahmen anzeigen', acHideOlder: 'Ältere ausblenden',
    acShowDetail: 'Details', acHideDetail: 'Details ausblenden', acNoMatch: 'Keine Maßnahme passt zu Filter/Suche.',
    actionsEmptyTitle: 'Noch keine Maßnahmen', actionsEmptyHint: 'Sobald Servnix automatisch oder manuell eingreift, erscheinen Maßnahmen hier mit Backup und Rollback.',
    acId: 'Action-ID', acStatusLbl: 'Status', acIncident: 'Incident', acReason: 'Grund', acConfidence: 'Konfidenz',
    acEvidence: 'Beweise', acHealthcheck: 'Healthcheck', acHcOk: 'bestanden', acHcFail: 'fehlgeschlagen', acHcNa: 'nicht geprüft',
    acBackupLbl: 'Backup', acNoBackup: 'kein Backup', acExpiry: 'Ablaufzeit', acNoExpiry: 'dauerhaft', acNote: 'Hinweis',
    acRiskWarn: 'Achtung: Rollback nimmt diese Schutzmaßnahme zurück. Eine gesperrte IP wäre danach wieder erlaubt.',
    acRollbackFail: 'Rollback nicht möglich', acAlreadyRolled: 'Maßnahme war bereits zurückgerollt',
    stLoading: 'Lade Daten …', stLoadingHint: 'Daten werden vom Agent abgerufen.',
    stError: 'Daten konnten nicht geladen werden', stErrorHint: 'Dashboard-API nicht erreichbar. Läuft der Dienst servnix-dashboard?',
    noEventsTitle: 'Noch keine Security-Events', noEventsHint: 'Blockierungen, Shield- und Honeypot-Ereignisse erscheinen hier, sobald sie auftreten.',
    evShowEach: '{n} Einzelereignisse anzeigen', evHideEach: 'Einzelereignisse ausblenden',
    avTitle: 'Verfügbarkeit', avMonitor: 'nur Beobachtung', avServer: 'Server', avWebsite: 'Webseite', avAgent: 'Schutz-Agent', avExternal: 'Externe Prüfung',
    avRunning: 'läuft', avDown: 'ausgefallen', avReachable: 'erreichbar (extern bestätigt)', avUnreachable: 'nicht erreichbar', avExtMissing: 'extern nicht eingerichtet',
    avActive: 'aktiv', avStaleAgent: 'veraltet', avNoAgent: 'nicht erreichbar', avConfigured: 'eingerichtet',
    avOk: 'OK', avWarn: 'Warnung', avCrit: 'Kritisch', avNa: 'Nicht verfügbar', avStale: 'Veraltet', avNcfg: 'Nicht eingerichtet', avNinst: 'Nicht installiert',
    avRecoTitle: 'Handlungsempfehlungen', avRecoReadonly: 'nur Vorschlag · Freigabe nötig',
    avRecoEvidence: 'Beweise', avRecoImpact: 'Erwartete Auswirkung', avRecoOffline: 'Webseite offline möglich?',
    avRecoOfflineYes: 'ja – Vorsicht', avRecoOfflineNo: 'nein', avRecoExpiry: 'Ablaufzeit', avRecoRollback: 'Backup · Rollback',
    avRecoBackupYes: 'Backup', avRecoBackupNo: 'kein Backup', avRecoRbYes: 'Rollback', avRecoRbNo: 'kein Rollback',
    avRecoApprovalNote: 'Nur Empfehlung – wird nicht automatisch ausgeführt. Freigabe erforderlich.',
    avDryRun: 'Dry-Run / Vorschau', avDryRunShown: 'Vorschau angezeigt', avDryRunNone: 'Keine Vorschau verfügbar.',
    avDryRunTitle: 'Vorschau (Dry-Run)', avDryRunNoExec: 'wird NICHT ausgeführt', avDryRunChange: 'Geplante Änderung',
    avDryRunBackup: 'Backup · Healthcheck · Rollback', avDryRunProtected: 'Geschützt: Ziel ist eine Allowlist-/Management-IP – keine Sperre.',
    avDryRunFoot: 'Dies ist nur eine Vorschau. Eine Ausführung (mit manueller Freigabe) kommt erst in einer späteren Stufe.',
    fwInvTitle: 'Port-Inventar', fwScanned: 'Gescannt', fwNoRoot: 'ohne Root — Prozessnamen evtl. unvollständig',
    fwSearchPh: 'Suche: Port, Prozess, Benutzer, IP, Dienst',
    fwCatAll: 'Alle Kategorien', fwCatPublic: 'Öffentlich', fwCatLan: 'Nur LAN', fwCatLoopback: 'Nur lokal', fwCatContainer: 'Container', fwCatUnexpected: 'Unerwartet', fwCatBlocked: 'Blockiert',
    fwRiskAll: 'Jedes Risiko', fwRiskHigh: 'Hoch', fwRiskMed: 'Mittel', fwRiskMedium: 'Mittel', fwRiskLow: 'Niedrig', fwRiskInfo: 'Info',
    fwProtoAll: 'TCP + UDP', fwSortPort: 'Sortieren: Port', fwSortRisk: 'Sortieren: Risiko', fwSortProc: 'Sortieren: Prozess', fwSortUser: 'Sortieren: Benutzer', fwSortCat: 'Sortieren: Kategorie',
    fwThPort: 'Port', fwThProto: 'Proto', fwThCat: 'Kategorie', fwThProc: 'Prozess', fwThUser: 'Benutzer', fwThAddr: 'Listen-Adresse', fwThRisk: 'Risiko',
    fwSum_total: 'Ports gesamt', fwSum_public: 'Öffentlich', fwSum_loopback: 'Nur lokal', fwSum_container: 'Container', fwSum_unexpected: 'Unerwartet',
    fwUnverified: 'nicht verifiziert', fwUnverifiedShort: 'nicht verifiziert', fwUnverifiedNote: 'Kein Prozess/Dienst ermittelbar (Root erforderlich). Diese Angabe ist nicht verifiziert.',
    fwUnavailTitle: 'Port-Scan nicht verfügbar', fwUnavailHint: 'Das Werkzeug „ss" ist auf dem Server nicht verfügbar oder lieferte keine Daten. Es werden keine Ports vorgetäuscht.',
    fwEmptyTitle: 'Keine lauschenden Ports gefunden', fwEmptyHint: 'Aktuell lauscht kein Dienst auf einem Port — oder der Scan hatte keine Berechtigung.',
    fwNoMatch: 'Kein Port passt zu Filter/Suche.',
    fwDetBinding: 'Bindung', fwDetReach: 'Erreichbarkeit', fwDetProc: 'Prozess', fwDetUser: 'Benutzer', fwDetUnit: 'Systemd-Unit', fwDetContainer: 'Container', fwDetAddr: 'Listen-Adresse', fwDetFamily: 'IP-Familie', fwDetSource: 'Datenquelle', fwDetScan: 'Letzter Scan',
    fwBind_public: 'an alle Interfaces (0.0.0.0 / ::)', fwBind_external: 'an feste öffentliche Adresse', fwBind_lan: 'an LAN-Adresse', fwBind_loopback: 'nur Loopback',
    fwReach_public: 'öffentlich erreichbar', fwReach_lan: 'nur im LAN', fwReach_loopback: 'nur lokal (nicht von außen)', fwReach_blocked: 'durch Firewall blockiert', fwReach_container: 'Container-intern',
    fwPurposeService: 'Port {port} ist offen, weil {svc} auf diesem Serverdienst lauscht.', fwPurposeMgmt: 'Port {port} ist der Management-/SSH-Zugang.', fwPurposeDash: 'Port {port} bedient das Servnix-Dashboard.', fwPurposeLoopback: 'Port {port} lauscht nur lokal und ist von außen nicht erreichbar.', fwPurposeContainer: 'Port {port} gehört zu einem Container.', fwPurposeUnverified: 'Port {port} ist offen — der zugehörige Dienst konnte nicht verifiziert werden.',
    fwClosePreview: 'Port schließen (Vorschau)', fwCloseTitle: '{proto} {port} schließen?', fwRule: 'Regel', fwAffected: 'Betroffener Dienst', fwDeps: 'Abhängigkeiten',
    fwCloseWarn: 'Achtung: Der Dienst wäre danach von außen nicht mehr erreichbar. Ausführung mit Backup, Healthcheck und Rollback über die sichere Agent-API.',
    fwProtected: 'Dieser Port ist geschützt (SSH/Management/Dashboard oder nur lokal) und kann hier nicht geschlossen werden.',
    fwCloseConfirm: 'Schließen über sichere API', fwCloseApplied: 'Schließen über die sichere API angestoßen', fwNeedsHelper: 'Schließen erfordert den privilegierten Helper (serverseitig freizuschalten).', fwCloseFail: 'Schließen nicht möglich',
    cancel: 'Abbrechen', close: 'Schließen',
    updateAvailable: 'Update verfügbar', updateAvailableTpl: 'Update verfügbar: {n} neue Commits (→ {to})', updateApplyBtn: 'Jetzt aktualisieren',
    updateRunning: 'Aktualisiere…', updateRestart: 'Bitte neu starten', updateUpToDate: 'Servnix ist aktuell', updateDone: 'Aktualisiert: {from} → {to}', updateRestartNote: 'Neustart erforderlich',
    fwServnix: 'Servnix-Firewall', fwActive: 'aktiv', defaultDeny: 'Default-Deny', rateLimit: 'Rate-Limiting', rules: 'Regeln', fwNone: 'keine aktiv', fwUnknown: 'nicht prüfbar', fwSource: 'Statusquelle', fwSourceAgent: 'Root-Agent', notInstalled: 'nicht installiert', jails: 'Jail(s)',
    synCookies: 'SYN-Cookies', rpFilter: 'rp_filter (Anti-Spoofing)', icmpOff: 'ICMP-Redirects deaktiviert', notAvail: 'Nicht verfügbar', unexpectedPorts: 'Unerwartete Ports',
    notReachable: 'Nicht erreichbar', grade: 'Grade', protocol: 'Protokoll', expiresIn: 'Läuft ab in', days: 'Tagen', issuer: 'Aussteller',
    exposedFiles: 'Sensible Dateien öffentlich', dangerMethods: 'Gefährliche HTTP-Methoden', corsMis: 'CORS-Fehlkonfiguration', dirListing: 'Directory-Listing', versionLeak: 'Versionsangabe im Header', foundPaths: 'Gefundene Pfade',
    vulns: 'Vulns', kernel: 'Kernel', ramFreeTotal: 'RAM frei/gesamt', uidZero: 'UID-0-Accounts',
    opnCheck: 'Prüfe Verbindung…', opnNotConf: 'Nicht konfiguriert', opnConnected: 'Verbunden mit', opnFailed: 'Verbindung fehlgeschlagen', fwRules: 'Firewall-Regeln',
    fwActionRun: 'Führe "{a}" aus…', hint: 'Hinweis', error: 'Fehler', loadingStatus: 'Lade Status…', noResults: 'Keine passenden Befehle.', commandRead: 'Nur lesen', commandChange: 'Änderung', commandNeedApproval: 'Bitte die ausdrückliche Freigabe bestätigen.', commandDone: 'Befehl abgeschlossen.',
    commandCenterButton: 'Befehle', commandCenterTitle: 'Servnix-Befehlsleiste', commandCenterIntro: 'Nur geprüfte Servnix-Aktionen. Firewall-Änderungen brauchen Admin, Passwort und MFA, falls aktiviert.', commandCenterSearchLabel: 'Befehle durchsuchen', commandCenterSearchPh: 'Befehl suchen…', commandCenterRun: 'Ausführen', commandCenterAuthHint: 'Diese Aktion verändert Firewall oder Honeypot. Prüfe zuerst die Vorprüfung und bestätige die Änderung.', commandCenterApprove: 'Ich habe die Aktion geprüft und gebe sie ausdrücklich frei.', commandProto: 'Protokoll', commandPort: 'Port', commandNetwork: 'Erlaubtes internes Netz', commandNetworkPh: 'z. B. 192.168.10.0/24',
    cmdFirewallStatus: 'Firewall-Status anzeigen', cmdFirewallStatusDesc: 'Zeigt den aktiven nftables-Stand an. Keine Änderung.', cmdFirewallPreflight: 'Firewall-Vorprüfung aktualisieren', cmdFirewallPreflightDesc: 'Erkennt laufende Dienste und prüft, ob die aktuelle Planung sicher ist.', cmdFirewallPublicAdd: 'Öffentlichen Port freigeben', cmdFirewallPublicAddDesc: 'Erlaubt TCP oder UDP aus dem Internet. Nur für bewusst öffentliche Dienste.', cmdFirewallPublicRemove: 'Öffentliche Portregel entfernen', cmdFirewallPublicRemoveDesc: 'Entfernt eine öffentliche Portregel; die Vorprüfung muss den Schritt erlauben.', cmdFirewallInternalAdd: 'Port nur intern freigeben', cmdFirewallInternalAddDesc: 'Erlaubt einen Port ausschließlich aus einem bestimmten Netz – nie öffentlich.', cmdFirewallInternalRemove: 'Interne Portregel entfernen', cmdFirewallInternalRemoveDesc: 'Entfernt die Freigabe für ein internes Netz; laufende Dienste werden vorher geprüft.', cmdFirewallInstall: 'Firewall installieren / anwenden', cmdFirewallInstallDesc: 'Wendet das geprüfte Regelwerk an und installiert den Boot-Dienst.', cmdFirewallEnable: 'Firewall aktivieren', cmdFirewallEnableDesc: 'Aktiviert das geprüfte Servnix-Regelwerk.', cmdFirewallDisable: 'Firewall deaktivieren', cmdFirewallDisableDesc: 'Schaltet nur die Servnix-Tabelle aus. Der Server verliert diesen Schutz.', cmdHoneypotEnable: 'Honeypot starten und öffentlich freigeben', cmdHoneypotEnableDesc: 'Startet den Köder im root-Agenten und erlaubt seinen TCP-Port nach der Sicherheitsprüfung aus dem Internet.', cmdHoneypotDisable: 'Honeypot stoppen und Portregel entfernen', cmdHoneypotDisableDesc: 'Stoppt den Köder und entfernt seine eigene öffentliche Portregel.',
    secHeaders: 'Security-Header (Helmet)', dashPw: 'Dashboard-Passwort gesetzt', loginBf: 'Login-Bruteforce-Schutz', attempts: 'Versuche', min: 'Min.', appRate: 'App-Rate-Limiting', reqs: 'Req.',
    guardAllow: 'Guard-Allowlist gesetzt', hostBinding: 'Host-Bindung',
    hardeningHint: 'Über den SSH-Tunnel sieht das Dashboard jeden Zugriff als 127.0.0.1 – die Login-Bruteforce-Sperre schützt daher primär bei abweichender HOST-Konfiguration (z. B. hinter einem Reverse-Proxy). Den SSH-Zugang selbst schützt der Servnix Guard / fail2ban.',
    footer: 'Servnix · alle Werte auf dieser Seite stammen aus echten, live ausgeführten Systemchecks und Server-Logs – keine Beispieldaten.',
    tFailed: 'Fehlversuch', tInvalid: 'Ungültig', tClosed: 'Abbruch', tAccepted: 'Login OK',
    shieldReady: 'Schutzschild bereit', shieldLockdown: 'LOCKDOWN AKTIV', shieldEngageBtn: 'Lockdown aktivieren', shieldDisengageBtn: 'Lockdown aufheben',
    shieldReadyAllow: 'Kein Angriff erkannt. Bei DDoS/Überlast wird automatisch alles außer deiner Allowlist gesperrt.',
    shieldNoAllow: 'Keine Management-Allowlist (GUARD_ALLOWLIST) gesetzt – Auto-Lockdown ist aus Selbstschutz deaktiviert.',
    shieldAuto: 'automatisch', shieldManual: 'manuell', shieldOnlyAllow: 'nur Allowlist + Loopback kommen durch', allowlist: 'Allowlist',
    shieldConfirm: 'Lockdown aktivieren? Es werden ALLE IPs gesperrt – außer deiner Management-Allowlist, Loopback und bestehenden Verbindungen.',
    shieldWarnText: 'Lockdown: Nur die Allowlist erhält Zugriff. Website, Mail, DNS und andere öffentliche Dienste fallen für alle anderen aus. Er wird nie automatisch ausgelöst, solange du das nicht ausdrücklich einschaltest.',
    fwPreTitle: 'Firewall-Vorprüfung', fwPreDesc: 'Bevor die Servnix-Firewall aktiviert oder geändert wird, prüft der Agent alle laufenden Dienste (TCP, UDP, Docker, Mailcow, WireGuard, DNS, Website, SSH, Dashboard). Wäre danach ein aktiver Dienst nicht mehr erreichbar, wird nichts angewendet.',
    fwPreB_port_not_allowed: '{s} ({p}) wäre nach der Aktivierung von außen nicht mehr erreichbar.', fwPreB_lan_not_trusted: '{s} ({p}) lauscht im LAN, das Netz ist aber nicht freigegeben.',
    fwPreB_container_forward_off: '{s} ({p}) läuft in Docker, aber die Container-Weiterleitung ist aus.', fwPreB_detection_unavailable: 'Dienste konnten nicht erkannt werden (/proc/net nicht lesbar) – ohne Erkennung wird die Firewall nicht aktiviert.',
    fwPreW_internal_only: '{s} ({p}) ist nur aus {d} erreichbar.', fwPreW_mailcow_ports: 'Mailcow erkannt, aber nicht veröffentlicht: {d}.', fwPreW_service_not_listening: '{s} läuft, lauscht aber nicht erkennbar auf {p}.',
    fwPreW_wireguard_port_unknown: '{s}: Port unbekannt (als root prüfen: wg show).', fwPreW_partial_process_info: 'Prozess-Zuordnung unvollständig (ohne root). Die Prüfung der Ports selbst ist vollständig.',
    fwPreW_docker_unavailable: 'Docker läuft, ist aber nicht abfragbar. Veröffentlichte Ports werden über docker-proxy und Sockets erkannt.', fwPreW_bridge_unknown: '{s}: Docker-Port {p}, aber weder „docker0“ noch „br-*“ wird weitergeleitet.',
    fwPreThService: 'Dienst', fwPreThReach: 'Erreichbar von', fwPreThState: 'Nach Aktivierung', fwPreLoading: 'Lade Vorprüfung…',
    fwPreConfirmBtn: 'Neue Regeln behalten', fwPreRollbackBtn: 'Zurückrollen', fwPrePropTitle: 'Vorschlag zur manuellen Prüfung (nicht angewendet)', fwPrePropHash: 'Hash',
    fwPrePropCli: 'Auf dem Server prüfen: sudo ./scripts/servnix-firewall.sh dry-run-proposal', fwPrePassword: 'Passwort', fwPreMfa: 'MFA-Code (falls aktiv)',
    fwPreAck: 'Ich habe den Vorschlag geprüft. Er wird mit 120 Sekunden Bestätigungsfrist angewendet; ohne Bestätigung wird automatisch zurückgerollt.',
    fwPreApproveBtn: 'Vorschlag freigeben', fwPreRefreshBtn: 'Neu prüfen',
    fwPreOk: 'Aktivierung sicher: kein erkannter Dienst verliert seine Erreichbarkeit.', fwPreBlocked: 'Aktivierung blockiert: {n} Dienst(e) wären danach nicht erreichbar. Es wird nichts angewendet.',
    fwPreNone: 'Noch keine Vorprüfung vom Agenten. Läuft der Agent?', fwPreStale: 'Vorprüfung ist älter als 15 Minuten – bitte neu prüfen.',
    fwPreActive: 'Servnix-Firewall aktiv', fwPreInactive: 'Servnix-Firewall nicht aktiv', fwPrePlan: 'Geplant öffentlich – SSH {ssh} · TCP {tcp} · UDP {udp}',
    fwPreState_open: 'erreichbar', fwPreState_local: 'nur lokal', fwPreState_lan: 'LAN', fwPreState_internal: 'nur interne Netze', fwPreState_acknowledged: 'bewusst gesperrt', fwPreState_blocked: 'WÄRE GESPERRT',
    fwPreExp_public: 'Internet', fwPreExp_lan: 'LAN', fwPreExp_loopback: 'nur Server',
    fwPreMissing: 'Fehlende Regel', fwPreCmd: 'Einzeln freigeben', fwPrePendingText: 'Neue Firewall-Regeln sind aktiv. Ohne Bestätigung bis {d} wird automatisch zurückgerollt.',
    fwPreApplied: 'Vorschlag angewendet – bitte innerhalb von 120 Sekunden bestätigen.', fwPreConfirmed: 'Neue Regeln bestätigt.', fwPreRolledBack: 'Zurückgerollt.',
    fwPreReadonly: 'Freigeben können nur Administratoren im Session-Modus.', fwPreNeedPw: 'Passwort eingeben und die Prüfung bestätigen.',
    lockdownTitle: 'Lockdown wirklich aktivieren?', lockdownWarn: 'Im Lockdown erhält NUR die Management-Allowlist Zugriff (dazu Loopback und bestehende Verbindungen). Öffentliche Dienste sind für alle anderen NICHT erreichbar. Servnix verspricht nicht, dass Website, Mail oder DNS dabei erreichbar bleiben.',
    lockdownAffected: 'Betroffene öffentliche Dienste:', lockdownNoAllow: 'Keine Allowlist gesetzt – du sperrst dich womöglich selbst aus.',
    lockdownAck: 'Ich verstehe, dass Website, Mail, DNS und andere öffentliche Dienste ausfallen können.', lockdownUnknownServices: 'Unbekannt (keine aktuelle Vorprüfung) – rechne mit dem Ausfall aller öffentlichen Dienste.',
    shieldWarnNoAllow: '\n\nACHTUNG: Es ist KEINE Allowlist gesetzt – ohne deine eigene IP in GUARD_ALLOWLIST sperrst du dich selbst aus!',
    shieldEngaged: 'Lockdown aktiviert', shieldLifted: 'Lockdown aufgehoben', blocked: 'gesperrt', unblocked: 'entsperrt', blockFail: 'Sperren fehlgeschlagen', unblockFail: 'Entsperren fehlgeschlagen', streamErr: 'Stream-Fehler',
    manualFeed: 'Manuell über Dashboard gesperrt (Live-Feed)', manualDash: 'Manuell über Dashboard gesperrt', nftFail: 'nftables-Sync fehlgeschlagen!', nftQueued: 'wird durch den Root-Agent angewandt',
    navAi: 'KI-Provider', aiTitle: 'KI-Provider', aiIntro: 'Optional. Ohne Provider arbeitet Servnix vollständig regelbasiert (rules-only). Keys werden nur an den Agenten übergeben und nie angezeigt.',
    aiConnectTitle: 'Kontoverbindungen', aiConnectIntro: 'Verbinde einen offiziell unterstützten Zugang. Passwörter und Browser-Cookies werden nie von Servnix abgefragt.', aiConnectChatGPT: 'Mit ChatGPT verbinden', aiDisconnectChatGPT: 'ChatGPT trennen', aiChatGPTConnected: 'ChatGPT-Abo verbunden', aiChatGPTNotConnected: 'Nicht verbunden', aiChatGPTAccount: 'Konto: {e}', aiChatGPTPlanHint: 'Ein berechtigtes ChatGPT-Abo kann für Servnix-Analysen verwendet werden; dafür ist kein API-Key nötig.', aiConnectRemoteHint: 'Bei einem entfernten Server muss das Dashboard über einen lokalen SSH-Tunnel geöffnet sein, damit die Rückleitung auf 127.0.0.1 funktioniert.', aiConnectLocalOnly: 'ChatGPT kann nur verbunden werden, wenn dieses Dashboard über http://127.0.0.1 geöffnet ist. Öffne zuerst einen SSH-Tunnel und rufe danach http://127.0.0.1:3000 auf – die Server-IP im Browser führt den Rückweg auf das falsche Gerät.', aiConnectSuccess: 'ChatGPT-Abo verbunden. Der Zugang bleibt im Agenten gespeichert.', aiConnectError: 'ChatGPT-Verbindung fehlgeschlagen: {e}', aiConnectAgentNotReady: 'Die Anmeldung war erfolgreich, aber der Servnix-Agent hat den Zugang nicht übernommen. Prüfe, ob servnix-agent aktiv ist.', aiConnectConsentDenied: 'Die Anmeldung wurde abgebrochen oder nicht freigegeben.', aiConnectInvalidState: 'Der Rückweg ist abgelaufen oder stammt aus einer anderen Sitzung. Bitte „Mit ChatGPT verbinden“ erneut starten.', aiConnectPlanNotAuthorized: 'Das angemeldete ChatGPT-Konto hat den erforderlichen Servnix-Zugriff nicht freigegeben.', aiConnectTokenExchange: 'OpenAI konnte die Anmeldung nicht abschließen. Bitte erneut versuchen.', aiConnectGeneric: 'Die Verbindung konnte nicht hergestellt werden. Bitte erneut versuchen und die Meldung im Audit-Log prüfen.', aiOAuthKey: 'ChatGPT-Abo', aiDisconnectConfirm: 'ChatGPT-Abo-Verbindung trennen? Der API-Key-Fallback bleibt erhalten.',
    aiLoading: 'KI-Status wird geladen…', aiUnavailable: 'KI-Status nicht verfügbar.', aiProvider: 'Provider', aiCompat: 'OpenAI-kompatibel (LM Studio, vLLM, …)', aiModel: 'Modell-ID', aiModelPh: 'frei eintragen oder „Modelle abrufen“',
    aiConnectionChatGPTTitle: 'ChatGPT', aiConnectionOfficial: 'offizieller Zugang', aiConnectionChatGPTDesc: 'Berechtigtes ChatGPT-Abo direkt über OpenAI verbinden – ohne API-Key.', aiConnectionOpenAiApiTitle: 'OpenAI API', aiConnectionOpenAiApiDesc: 'Für die OpenAI-API wird ein separater API-Key benötigt; ein ChatGPT-Abo ist nicht automatisch ein API-Key.', aiConnectionOpenAiLink: 'OpenAI-Key öffnen', aiConnectionClaudeTitle: 'Claude', aiConnectionApiKey: 'API-Key erforderlich', aiConnectionClaudeDesc: 'Claude-Pro-Abos stellen für externe Apps keinen allgemeinen API-Zugang bereit.', aiConnectionClaudeLink: 'Claude-Key öffnen', aiConnectionGeminiTitle: 'Google Gemini', aiGoogleGemini: 'Google Gemini', aiConnectionGeminiDesc: 'Google-AI-Abos gelten nicht automatisch für externe Gemini-API-Anfragen. Einen Gemini-Key erstellst du bei Google AI Studio.', aiConnectionGoogleLink: 'Google AI Studio öffnen', aiConnectionLocalTitle: 'Lokale Modelle', aiConnectionLocalBadge: 'kein Konto nötig', aiConnectionLocalDesc: 'Ollama, LM Studio und vLLM laufen auf deinem Server oder im lokalen Netz.', aiConnectionLocalConfigure: 'Lokales Modell konfigurieren', aiConnectionConfigure: 'API-Key konfigurieren', aiConnectionSecurity: 'Servnix fragt niemals nach fremden KI-Passwörtern. Die Anmeldung findet beim Anbieter statt; nicht unterstützte Anbieter bleiben über API-Key oder lokal verfügbar.',
    aiFetchModels: 'Modelle abrufen', aiBaseUrl: 'Base-URL', aiBaseUrlHint: 'Nur HTTPS mit öffentlicher Adresse. Lokale Server nur auf 127.0.0.1, wenn auf dem Server freigeschaltet.',
    aiApiKey: 'API-Key (write-only)', aiKeyConfiguredPh: 'konfiguriert – leer lassen, um ihn zu behalten', aiKeyEmptyPh: 'nicht konfiguriert', aiKeyEnv: 'Key kommt aus der Umgebung des Agenten (hier nicht änderbar).',
    aiKeyHintSet: 'Status: konfiguriert. Der Key wird nie angezeigt.', aiKeyHintUnset: 'Status: nicht konfiguriert.', aiKeyOptional: 'Für lokale Server meist nicht nötig.',
    aiPrices: 'Preis je 1 Mio. Tokens (USD, Ein-/Ausgabe)', aiPricesHint: 'Ohne Preise sperrt das Kostenlimit Cloud-Anfragen (keine Schätzung möglich).',
    aiPrivacy: 'Privacy-Modus', aiPrivacyStrict: 'strict – Secrets und personenbezogene Daten', aiPrivacyStandard: 'standard – nur Secrets',
    aiInterval: 'Analyse-Intervall (Minuten)', aiMaxTokens: 'Tokenlimit je Anfrage', aiDailyTokens: 'Tokenlimit pro Tag', aiReqHour: 'Anfragen pro Stunde', aiCostLimit: 'Kostenlimit pro Monat (USD, Schätzung)',
    aiTimeout: 'Timeout (Sekunden)', aiRetries: 'Wiederholungen', aiEnabled: 'KI-Analysen aktivieren (nur mit erfolgreich getestetem Modell wirksam)', aiScheduled: 'Geplante Copilot-Analysen (nur neue relevante Incidents, im Analyse-Intervall)',
    aiSchedNever: 'Zeitplan: noch kein Lauf. Braucht zusätzlich AI_ENABLED=true in der Server-Umgebung des Agenten.', aiSchedLast: 'Zeitplan: {o} ({r}) · letzter Lauf {l} · analysiert {n} · übersprungen (unverändert) {d}', aiSchedNext: ' · nächster Lauf {t}',
    aiSave: 'Speichern', aiTest: 'Verbindung testen', aiRemove: 'Provider entfernen', aiCancel: 'Abbrechen', aiRemoveConfirm: 'Provider {p} entfernen? Konfiguration und gespeicherter Key werden gelöscht.',
    aiReauthTitle: 'Identität bestätigen', aiReauthText: 'Änderungen an KI-Providern erfordern dein Passwort und – falls aktiv – deinen MFA-Code. Gilt 5 Minuten.',
    aiReauthPassword: 'Passwort', aiReauthMfa: 'MFA-Code', aiReauthConfirm: 'Bestätigen', aiReauthFailed: 'Passwort falsch.', aiMfaRequired: 'Bitte MFA-Code eingeben.', aiMfaInvalid: 'MFA-Code falsch.', aiMfaReplay: 'Dieser Code wurde bereits verwendet – bitte den nächsten Code abwarten.', aiReauthLocked: 'Zu viele Fehlversuche – bitte später erneut versuchen.',
    aiModeAi: 'KI aktiv', aiModeRules: 'rules-only', aiActive: 'Aktiver Provider', aiNone: 'keiner', aiCopilotOff: 'Servnix Copilot: nur lesend, Analyse nur auf Anforderung',
    aiColProvider: 'Provider', aiColModel: 'Modell', aiColKey: 'Key', aiColStatus: 'Modellstatus', aiColTest: 'Letzter Test',
    aiKeyYes: 'konfiguriert', aiKeyNo: 'nicht konfiguriert', aiKeyNotNeeded: 'nicht nötig', aiStAvailable: 'verfügbar', aiStUnavailable: 'nicht verfügbar', aiStUntested: 'ungetestet',
    aiNeverTested: 'nie getestet', aiOutdated: 'veraltet (Konfiguration geändert)', aiUsage: 'Nutzung', aiUsageText: '{h} Anfragen in der letzten Stunde · {d} Tokens heute · ca. {c} USD diesen Monat (Schätzung)',
    aiNoUsage: 'Noch keine Nutzungsdaten.', aiSaved: 'Gespeichert.', aiKeyPending: 'Key übergeben – Agent hat noch nicht bestätigt.', aiKeyRejected: 'Key vom Agenten abgelehnt.',
    aiTesting: 'Test läuft…', aiTestOk: 'Verbindung erfolgreich – Modell verfügbar.', aiTestFail: 'Test fehlgeschlagen: {r}', aiModelsOk: '{n} Modelle abgerufen.', aiModelsFail: 'Modelle konnten nicht abgerufen werden: {r}',
    aiRemoved: 'Provider entfernt.', aiAgentNotReady: 'Agent nicht erreichbar – läuft servnix-agent?', aiHandoffNotReady: 'Agent-Übergabe nicht bereit ({r}) – Key und Modelltests werden nicht verarbeitet.', aiTimeoutWait: 'Keine Antwort vom Agenten.',
    aiMgmtSession: 'Verwaltung nur mit AUTH_MODE=session (Rollen, MFA, CSRF). Recovery: node server/cli-ai.js auf dem Server.', aiMgmtLocked: 'Verwaltung auf dem Server gesperrt (AI_MANAGEMENT_LOCKED).', aiMgmtAdmin: 'Nur Administratoren können KI-Provider ändern.', aiMgmtReadonly: 'Read-only-Modus: keine Änderungen.',
    aiReason_disabled: 'deaktiviert', 'aiReason_force-disabled': 'auf dem Server hart deaktiviert (AI_FORCE_DISABLED)', 'aiReason_no-provider': 'kein Provider gewählt', 'aiReason_model-missing': 'kein Modell eingetragen',
    'aiReason_key-missing': 'kein Key', 'aiReason_chatgpt-login-required': 'ChatGPT-Konto nicht verbunden', 'aiReason_chatgpt-plan-not-authorized': 'ChatGPT-Abo-Nutzung nicht freigegeben', aiReason_untested: 'Modell noch nicht erfolgreich getestet', 'aiReason_model-unavailable': 'Modell nicht verfügbar', 'aiReason_ollama-not-allowed': 'Ollama auf dem Server nicht freigeschaltet (AI_OLLAMA_ALLOWED)', 'aiReason_local-not-allowed': 'lokaler Server nicht freigeschaltet',
    aiError: 'Fehler: {e}',
    navCopilot: 'Copilot', cpTitle: 'Servnix Copilot', cpIntro: 'Erklärt Sentinel-Incidents anhand der gespeicherten Belege. Nur lesend: der Copilot führt nichts aus – jede Empfehlung braucht deine manuelle Freigabe.',
    cpLoading: 'Incidents werden geladen…', cpEmpty: 'Keine offenen Sentinel-Incidents.', cpError: 'Incidents konnten nicht geladen werden.', cpRulesOnly: 'KI ist nicht aktiv ({r}) – Analysen liefern nur „rules-only“.', cpAiOn: 'KI aktiv: {p}',
    cpAnalyze: 'Mit Copilot analysieren', cpAnalyzing: 'Analyse läuft…', cpNoAnalysis: 'Noch keine Analyse.', cpReadonly: 'Analysen anfordern dürfen nur Administratoren (Session-Modus).',
    cpSummary: 'Zusammenfassung', cpSeverity: 'Schwere (Modell / Regel)', cpConfidence: 'Konfidenz (begrenzt auf Regel)', cpEvidence: 'Belege', cpImpact: 'Mögliche Auswirkung', cpNext: 'Empfohlener nächster Schritt',
    cpApproval: 'Manuelle Freigabe erforderlich – nichts wird automatisch ausgeführt.', cpOffline: 'Kann die Website offline nehmen', cpRollback: 'Rollback verfügbar', cpExpires: 'Gültig bis', cpSources: 'Datenquellen', cpUncertainty: 'Unsicherheit', cpBasis: 'Grundlage',
    cpBasis_measured: 'gemessen', cpBasis_suspected: 'vermutet', cpBasis_not_verifiable: 'nicht überprüfbar', cpInjection: 'Achtung: Die Belege enthalten Text, der Anweisungen geben will (mögliche Prompt-Injection). Er wurde als Fremdtext behandelt.',
    cpNotes: 'Leitplanken', cpSource_ai: 'KI-Analyse', 'cpSource_rules-only': 'rules-only (keine KI-Antwort)', cpAt: 'Analysiert', cpYes: 'ja', cpNo: 'nein', cpFailed: 'Analyse fehlgeschlagen: {r}',
    navDecisions: 'Entscheidungen', decTitle: 'Entscheidungen', decIntro: 'Jede Änderung beginnt mit einer Vorschau. Ausgeführt wird erst, wenn du sie ausdrücklich freigibst – mit Passwort und, falls aktiv, MFA-Code. Sentinel und Copilot führen nie etwas aus.',
    decLoading: 'Entscheidungen werden geladen…', decEmpty: 'Noch keine Entscheidungen. Vorschläge entstehen aus Sentinel-Incidents oder hier manuell.', decError: 'Entscheidungen konnten nicht geladen werden.',
    decIp: 'IP-Adresse sperren', decIpPh: 'z. B. 203.0.113.10', decTtl: 'Dauer', decTtl15m: '15 Minuten', decTtl1h: '1 Stunde', decTtl6h: '6 Stunden', decTtl24h: '24 Stunden', decPreviewBtn: 'Vorschau erstellen',
    decManageOk: 'Du kannst Vorschauen erstellen und freigeben (Admin).', 'decManage_admin-required': 'Nur Administratoren können Vorschauen erstellen und freigeben – du kannst hier nur lesen.',
    'decManage_decisions-require-session-mode': 'Freigaben sind nur im Session-Modus (AUTH_MODE=session) mit Benutzerkonten möglich.', 'decManage_read-only': 'Readonly-Modus: Es können keine Änderungen freigegeben werden.',
    decStatus_proposed: 'Dry-Run – wartet auf Freigabe', decStatus_blocked: 'Abgewiesen (geschützt)', decStatus_applying: 'Freigegeben – wird ausgeführt…', decStatus_applied: 'Angewendet (aktiv)', decStatus_rolledback: 'Zurückgenommen', decStatus_expired: 'Abgelaufen (automatisch zurückgenommen)',
    'decStatus_preview-expired': 'Vorschau abgelaufen', decStatus_rejected: 'Verworfen', decStatus_failed: 'Fehlgeschlagen (nichts geändert)', 'decStatus_rollback-failed': 'Rollback fehlgeschlagen – bitte prüfen',
    decKind_block_ip: 'IP sperren', decBy: 'von {u}', decExpires: 'läuft ab {d}', decExpiryDue: 'Ablauf fällig – der Agent nimmt die Sperre zurück', decAgentPending: 'App-Sperre aktiv; nftables-Bestätigung durch den Agenten steht noch aus.',
    decOpen: 'Vorschau prüfen', decReject: 'Verwerfen', decRollback: 'Zurücknehmen', decDetails: 'Details', decSource_sentinel: 'Sentinel', decSource_copilot: 'Copilot (Hinweis)', decSource_manual: 'manuell',
    decChange: 'Änderung', decService: 'Betroffener Dienst', decRisk: 'Risiko', decOffline: 'Offline-Auswirkung', decTtlLabel: 'Ablaufzeit', decRollbackLabel: 'Rollback', decBackup: 'Backup', decChecks: 'Healthchecks nach der Änderung',
    decRollbackAuto: 'automatisch: {a}', decRollbackExpiry: 'nach Ablauf: {a}', decRollbackManual: 'manuell: {a}', decIfNow: 'bei Freigabe jetzt bis {d}', decOfflineNone: 'Website, Dashboard, SSH und Mail bleiben erreichbar.',
    decGuardBlocked: 'Diese Aktion ist nicht erlaubt: {r}', decPreviewValid: 'Vorschau gültig bis {d}.', decDialogTitle: 'Vorschau prüfen und freigeben', decRollbackTitle: 'Änderung zurücknehmen',
    decMfa: 'MFA-Code (falls aktiv)', decReason: 'Begründung (optional)', decConfirm: 'Ich habe die Vorschau geprüft und gebe genau diese Änderung frei.', decApprove: 'Freigeben und ausführen', decDoRollback: 'Zurücknehmen',
    decNeedConfirm: 'Bitte bestätige, dass du die Vorschau geprüft hast.', decNeedPassword: 'Bitte Passwort eingeben.', decResult_applied: 'Freigegeben und ausgeführt. Healthchecks bestanden.',
    decResult_rolledback: 'Healthcheck fehlgeschlagen – automatisch zurückgenommen: {r}', decResult_failed: 'Ausführung fehlgeschlagen – nichts geändert.', decResult_blocked: 'Pre-Apply-Guard hat die Aktion abgewiesen.', decRolledBackOk: 'Zurückgenommen.',
    'decErr_invalid-ip': 'Ungültige IP-Adresse.', 'decErr_preview-mismatch': 'Die Vorschau hat sich geändert – bitte neu laden.', 'decErr_preview-expired': 'Die Vorschau ist abgelaufen – bitte neu erstellen.',
    'decErr_not-approvable': 'Diese Entscheidung kann nicht mehr freigegeben werden.', 'decErr_not-rollbackable': 'Diese Entscheidung kann nicht zurückgenommen werden.', 'decErr_kind-not-allowed': 'Diese Aktion wird über den Freigabe-Workflow nicht angeboten.',
    decCheck_ok: 'bestanden', decCheck_fail: 'fehlgeschlagen', decCheck_soft: 'ausstehend', decReach: 'Erreichbarkeit vorher → nachher', decReach_ok: 'erreichbar', decReach_down: 'nicht erreichbar', decReach_not_configured: 'nicht konfiguriert',
    pmode_monitor: 'Monitor (nur beobachten)', pmode_recommend: 'Recommend (nur vorschlagen)', pmode_safe_auto: 'Safe Auto (sichere Aktionen)', pmode_full_auto: 'Full Auto (auch eingreifende Aktionen)', pmode_emergency: 'Emergency (Notfall)',
    skipLink: 'Zum Inhalt springen', navLabel: 'Bereiche', langToggleAria: 'Sprache wechseln (Deutsch/Englisch)', navAvailability: 'Verfügbarkeit', navIntel: 'Intelligence', navDetection: 'Erkennung', navAudit: 'Audit-Log', fAll: 'Alle',
    intelTitle: 'Intelligence · Sentinel', intelIntro: 'Regelbasierte Erkennung (rules-only) aus echten Logs. Nur lesend – Empfehlungen werden nie automatisch ausgeführt.', intelFilter: 'Incident-Filter', intelFStatus: 'Status', intelFScenario: 'Szenario',
    intelNoRun: 'Noch kein Sentinel-Lauf gespeichert. Der Sentinel läuft im Servnix-Agenten.', intelLastRun: 'Letzter Lauf {d} · {ms} ms · {n} Treffer', intelStale: 'Der letzte Lauf ist älter als drei Intervalle – läuft der Agent?', intelMode: 'Modus: {m}',
    intelSources: 'Datenquellen', srcSt_available: 'verfügbar', srcSt_not_configured: 'nicht eingerichtet', srcSt_unavailable: 'nicht verfügbar', intelEmpty: 'Keine Incidents für diesen Filter.', intelError: 'Sentinel-Daten konnten nicht geladen werden.',
    incSt_open: 'offen', incSt_acknowledged: 'bestätigt', incSt_resolved: 'gelöst', incSt_false_positive: 'Fehlalarm', colSeverity: 'Schwere', colScenario: 'Szenario', colTarget: 'Ziel', colService: 'Dienst', colLast: 'Zuletzt', colHits: 'Treffer', colStatus: 'Status',
    intelEvidence: 'Belege', intelRecommendation: 'Empfehlung (nur Vorschlag, auto: false)', intelConfidence: 'Konfidenz', intelActive: 'aktiv',
    detectTitle: 'Erkennung · Szenarien', detectIntro: 'Alle Detection-Szenarien mit Status aus dem letzten Sentinel-Lauf und die letzten Läufe.', detectRuns: 'Letzte Läufe', detectNoRuns: 'Noch kein Sentinel-Lauf.', detectError: 'Szenarien konnten nicht geladen werden.',
    colId: 'ID', colName: 'Name', colThreshold: 'Schwelle', colWindow: 'Zeitfenster', colTime: 'Zeit', colDuration: 'Dauer', colDetections: 'Treffer', colOpened: 'neu', colErrors: 'Fehler',
    scSt_active: 'aktiv', scSt_not_configured: 'nicht eingerichtet', scSt_unavailable: 'nicht verfügbar', scSt_unknown: 'unbekannt',
    auditTitle: 'Audit-Log', auditIntro: 'Alle protokollierten Ereignisse – ohne Passwörter, Codes oder Keys. Die Einträge sind über eine Hash-Kette verknüpft.', auditFilter: 'Audit-Filter', auditFSource: 'Quelle', auditFSeverity: 'Schwere',
    auditSrc_decisions: 'Entscheidungen', auditSrc_engine: 'Schutz-Engine', auditSrc_auth: 'Anmeldung', auditVerify: 'Hash-Kette prüfen', auditChainOk: 'Hash-Kette intakt ({n} Einträge geprüft).', auditChainBad: 'Hash-Kette unterbrochen bei Eintrag {i} – bitte prüfen.',
    auditEmpty: 'Keine Ereignisse für diesen Filter.', auditError: 'Audit-Log konnte nicht geladen werden.', colSource: 'Quelle', colType: 'Typ', colEvidence: 'Details',
    ddosTitle: 'DDoS-Lage', ddosIntro: 'Was lokal messbar ist – nur Beobachtung. Ein einzelner Server kann volumetrische Angriffe auf den Internetanschluss nicht abfangen.', ddosError: 'DDoS-Lage konnte nicht ermittelt werden.',
    patchTitle: 'Updates & Patches', patchIntro: 'Vom Agenten alle 6 Stunden geprüft. Servnix installiert keine Updates und startet nichts neu.', patchError: 'Patch-Stand konnte nicht geladen werden.', patchNotYet: 'Noch keine Prüfung – der Agent sammelt den Patch-Stand etwa 60 Sekunden nach dem Start und dann alle 6 Stunden.', patchAt: 'Geprüft {d}',
    chkSt_ok: 'OK', chkSt_warn: 'Warnung', chkSt_crit: 'Kritisch', chkSt_not_configured: 'nicht eingerichtet', chkSt_unavailable: 'nicht verfügbar',
    chk_syncookies: 'SYN-Cookies', chk_synRecv: 'Halboffene Verbindungen (SYN_RECV)', chk_conntrack: 'Connection-Tracking', chk_connPerIp: 'Verbindungen je IP', chk_reverseProxy: 'Reverse-Proxy', chk_opnsense: 'OPNsense', chk_externalProbe: 'Externe Erreichbarkeit', chk_upstream: 'Vorgelagerter DDoS-Schutz',
    chk_apt: 'Ubuntu-Updates', chk_kernel: 'Kernel', chk_nginx: 'nginx', chk_openssh: 'OpenSSH', chk_docker: 'Docker', chk_mailcow: 'Mailcow', chk_npm: 'npm-Abhängigkeiten (Servnix)', chk_trivy: 'Trivy / SBOM', chk_certificates: 'Zertifikatsablauf', chk_services: 'Dienste', chk_autoUpdates: 'Automatische Sicherheitsupdates',
    sum_syncookies: 'aktiv ({v})', sum_syncookiesOff: 'aus', sum_synRecv: '{v} Verbindungen', sum_conntrack: '{v} % belegt', sum_connPerIp: 'höchste: {n} von {ip}', sum_none: '–', sum_proxy: '{v} läuft', sum_upstream: '{v} erkannt', sum_upstreamNone: 'kein vorgelagerter Schutz erkannt',
    sum_apt: '{t} Updates, davon {s} Sicherheit', sum_aptLists: 'Paketlisten {d} Tage alt', sum_kernel: '{r}', sum_reboot: 'Neustart erforderlich', sum_pkgUpd: 'Update verfügbar', sum_pkgCur: 'aktuell laut Paketlisten', sum_mailcow: 'letzter Stand vor {d} Tagen', sum_npm: '{c} kritisch · {h} hoch · {m} mittel', sum_certs: 'nächster Ablauf in {d} Tagen', sum_services: '{f} fehlgeschlagen', sum_outdated: '{o} mit veralteten Bibliotheken', sum_autoOn: 'unattended-upgrades aktiv',
    ddosLimitation: 'Grenze: Volumetrische Angriffe, die den Internetanschluss füllen, kann kein einzelner Server abfangen – dafür braucht es Provider, CDN oder Scrubbing.', ddosRecs: 'Empfehlungen (nur Vorschläge – nichts wird automatisch ausgeführt)', recOffline: 'kann bei falschen Werten Besucher aussperren',
    rec_enable_syncookies: 'SYN-Cookies aktivieren', rec_conntrack_max: 'Connection-Tracking beobachten', rec_connection_limit: 'Verbindungen je IP begrenzen', rec_nginx_rate_limit: 'Rate-Limit in nginx einrichten', rec_external_probe: 'Externe Erreichbarkeitsprüfung einrichten', rec_upstream_ddos: 'Vorgelagerten DDoS-Schutz prüfen',
    decRiskBadge_low: 'gering',
    decChangeText: 'IP {ip} wird für {d} gesperrt (Servnix-Blockliste und nftables-Set über den Agenten).', decChangeAlready: 'IP {ip} ist bereits gesperrt – eine Freigabe ändert an der Firewall nichts.',
    decServiceText: 'Firewall des Servers (nftables) und Servnix-Blockliste', decServiceIncident: 'Auslöser betraf: {s}', decRiskLow: 'Gering – zielgerichtet, zeitlich begrenzt, jederzeit umkehrbar. Hinter einer IP können mehrere Nutzer stehen (NAT, Proxy, CDN).',
    decOfflineText: 'Nur Verbindungen von {ip} werden verworfen. Website, Dashboard, SSH und Mail bleiben für alle anderen erreichbar; geschützte Ports ({p}) werden nicht verändert.',
    decRbText: 'Automatisch bei fehlgeschlagenem Healthcheck · automatisch nach Ablauf durch den Agenten · jederzeit manuell über „Zurücknehmen“.', decBackupText: 'Der Vorzustand der Blockliste für diese IP wird vor der Änderung gesichert.',
    'decCheckName_management': 'Management-Allowlist intakt', 'decCheckName_admin-ip': 'Admin-IP nicht gesperrt', 'decCheckName_firewall-agent': 'Agent hat nftables gesetzt', decCheckName_reachability: 'Erreichbarkeit Website/Dashboard/SSH/Mail',
    decGuard_allowlist: 'steht auf der Management-Allowlist', 'decGuard_admin-ip': 'ist deine eigene IP-Adresse', 'decGuard_private-lan-loopback': 'ist eine private/LAN-/Loopback-Adresse', 'decGuard_trusted-proxy': 'ist ein vertrauenswürdiger Proxy', 'decGuard_server-ip': 'ist eine eigene Server-IP', 'decGuard_invalid-ip': 'ist keine gültige IP-Adresse',
    cpPropose: 'Freigabe-Vorschau erstellen', cpProposeNone: 'Keine freigebbare Aktion (beobachten/prüfen).', cpCopilotDown: 'Copilot nicht verfügbar – Vorschlag basiert auf der Sentinel-Regel.',
  },
  en: {
    soc: 'Security Operations Center', host: 'Host', time: 'Time', connecting: 'Connecting…', live: 'LIVE',
    scan: 'Run scan', noScan: 'No scan yet', noScanYet: 'No scan yet – start “Run scan”.', lastScan: 'Last scan', scanDone: 'Scan complete', scanFailed: 'Scan failed',
    sFailed: 'Failed SSH logins · 24h', sFailedFoot: 'per hour avg', sIps: 'Attacker IPs · 24h', sCountries: 'countries',
    sAccepted: 'Successful logins · 24h', sSessions: 'active sessions', sBlocked: 'Blocked IPs', sBlockedToday: 'new today',
    scoreLabel: 'Security Score', scoreCoverage: 'checked', scorePartial: 'Partially checked', scoreNotAssessable: 'Not assessable', scoreUnverified: 'Not checked',
    bAttack: 'ACTIVE', bHigh: 'HIGH', bMedium: 'MEDIUM', bInfo: 'NOTE',
    ftAttack: 'active attack', ftConfig: 'config gap', ftTool: 'tool missing', ftNotConf: 'not configured', ftNotAvail: 'not available',
    fCat: 'Category', fAffected: 'Service', fSource: 'Source', fChecked: 'checked', fEvidence: 'Evidence',
    openPoints: 'Open issues', noData: 'No data yet – run a scan.', noOpen: 'No open issues',
    cpu: 'CPU load', ram: 'RAM', disk: 'Disk /', swap: 'Swap', net: 'Net ↓/↑', uptime: 'Uptime', logsrc: 'Log source', stream: 'Stream',
    cores: 'cores', used: 'used', getting: 'disconnected', connLost: 'Connection lost – reconnecting…',
    netTraffic: 'Network traffic', throughput: 'Internet speed · current throughput', networkSpeedHint: 'Download and upload show current server throughput, not an external line-speed test.', incoming: 'Incoming', outgoing: 'Outgoing',
    connByState: 'Connections by state', synNote1: 'A sudden spike in', synNote2: 'indicates a SYN flood – ties directly into the DDoS hardening below.',
    topTalkers: 'Top talkers', activeConns: 'active connections', remoteGeo: 'Remote IP / origin', port: 'Port', conns: 'Conn.',
    nicTitle: 'Network interfaces · live', nicHint: 'Download and upload per physical network interface – current server throughput, not an external speed test.', nicWaiting: 'Waiting for the first measurement…', nicWaitingShort: 'waiting for measurement', nicUnavailable: 'Network data unavailable', nicDownload: 'Download', nicUpload: 'Upload', nicCombined: 'Combined', nicActive: 'Traffic', nicIdle: 'no current transfer',
    loadingConns: 'Loading connections…', noConns: 'No active connections', connOrigin: 'Connection origin', geoProj: 'Geo projection', geoCap: 'schematic · position from the IPs\' geo lookup',
    sshLive: 'SSH access in real time', fFailed: 'Failed', fAccepted: 'Successful', fPause: 'Pause', waiting: 'Waiting for events…', noSsh: 'No SSH events in the time window.',
    colType: 'Type', colUser: 'User', colMethod: 'Method', loginAttempts: 'Login attempts · last 24 hours', failed: 'Failed', accepted: 'Successful',
    topAttackers: 'Top attackers', noAttacks: 'No attacks in the time window.', usernames: 'usernames', lastSeen: 'last', blockBtn: 'Block', blockedBadge: 'blocked',
    topUsers: 'Most-tried usernames', activeSessions: 'Active sessions', noSessions: 'No active sessions', whoNa: '`who` not available', since: 'since',
    guardTitle: 'Servnix Guard · blocklist', serverwide: 'server-wide via nftables', guardDesc: 'Rule-based detection (no AI): counts real SSH failures and port-scan patterns from the server logs and blocks attackers across the whole server. Daemon:',
    blockPlaceholder: 'Enter an IP address to block manually', colOrigin: 'Origin', colReason: 'Reason', colSource: 'Source', colSync: 'Sync', loadingBlock: 'Loading blocklist…', noBlocked: 'No blocked IPs ',
    unblockBtn: 'Unblock', unblockConfirm: 'Really unblock IP {ip}?', secEvents: 'Security events', loadingEvents: 'Loading events…', noEvents: 'No events yet.',
    evBlock: 'Blocked', evUnblock: 'Unblocked', evUsb: 'USB device detected', evShieldOn: 'Lockdown engaged', evShieldOff: 'Lockdown lifted', evHpOn: 'Honeypot on', evHpOff: 'Honeypot off',
    sysCheck: 'System check', fw: 'Firewall', ddos: 'DDoS protection', ports: 'Open ports', tls: 'TLS/SSL', headers: 'HTTP security headers',
    webvuln: 'Website security', deps: 'Dependency audit', system: 'System', opnsense: 'OPNsense', servnixFw: 'Servnix firewall', hardening: 'Dashboard hardening',
    install: 'Install', enable: 'Enable', disable: 'Disable', status: 'Status',
    servnixFwDesc: 'Its own nftables ruleset with default-deny, rate limiting and port-scan detection.',
    opnHint: 'Not connected yet. Put host, API key and API secret into .env (create them under System → Access → Users → API Keys in OPNsense) and restart the server.',
    hardeningDesc: 'Protections of the dashboard app itself, on top of the network firewall.',
    fwCenter: 'Firewall rules & protection', fwRulesPorts: 'Firewall rules · Open ports', fwProtection: 'Protection controls',
    openPorts: 'Open ports', portPlaceholder: 'Port, e.g. 8080', openPortBtn: 'Open port', fwQuickTitle: 'Quick actions', fwQuickAuth: 'Every change requires admin, password and MFA if enabled.', fwOpenTcp: 'Public TCP', fwOpenUdp: 'Public UDP', fwOpenInternal: 'Internal only', fwQuickHint: 'Public means reachable from the Internet. Internal services require a private network.',
    fwProfilesTitle: 'Security profiles', fwProfilesHint: 'Suggestions only – every rule is reviewed separately.', fwProfileWeb: 'Web server', fwProfileWebDesc: 'Typical web ports for HTTP, HTTPS and optional HTTP/3.', fwProfileMail: 'Mailcow', fwProfileMailDesc: 'Common SMTP, IMAP, POP3 and Sieve ports for a mail server.', fwProfileWireguard: 'WireGuard', fwProfileWireguardDesc: 'Detected WireGuard ports are shown. An unknown port must be entered deliberately.', fwProfileDns: 'Public DNS', fwProfileDnsDesc: 'Only for an intentionally public DNS resolver. Loopback DNS is unaffected.', fwProfilePrepare: 'Prepare rule', fwProfileDetected: 'Detected', fwProfileNoDetected: 'No WireGuard port detected – enter the actual listening port.', fwProfileCustomPort: 'Another UDP port', fwProfileDnsWarn: 'Warning: DNS is opened publicly only if you explicitly approve this individual rule. Local DNS does not need it.', fwPolicyLabel: 'Firewall policy', fwExposureLabel: 'Public risks', fwPendingLabel: 'Open approvals', fwPolicyActive: 'active · default-deny', fwPolicyInactive: 'inactive', fwPolicyUnknown: 'not verifiable', fwExposureSafe: 'no unexpected ports', fwExposureWarn: '{n} unexpected ports', fwExposureUnknown: 'no port scan yet', fwPendingNone: 'none', fwPendingCount: '{n} open', fwRecentTitle: 'Recent firewall activity', fwRecentHint: 'from the action center', fwRecentEmpty: 'No firewall actions yet.', fwRecentUnknown: 'Loading actions…',
    noOpenPorts: 'No ports open', closePort: 'Close port', loadingPorts: 'Loading ports…',
    closePortConfirm: 'Really close port {p}?', portOpened: 'Port {p} opened', portClosed: 'Port {p} closed', invalidPort: 'Invalid port',
    dlSpeed: 'Download', ulSpeed: 'Upload',
    honeypotTitle: 'Honeypot trap', honeypotDesc: 'A convincing fake login page on its own port. Anyone who enters something or probes paths is blocked instantly and permanently.',
    honeypotOff: 'Off', honeypotOn: 'Active', honeypotEnable: 'Enable', honeypotDisable: 'Disable',
    honeypotPort: 'Port', honeypotCaught: 'Attackers caught', honeypotEnabled: 'Honeypot active', honeypotDisabled: 'Honeypot off',
    honeypotHint: 'When enabled, the configured honeypot port is made public after the pre-check. Disabling stops the lure and removes its rule unless another service needs that port.', nicLabel: 'Network card',
    hpActTitle: 'Honeypot activity & attacker IPs', hpActListen: 'Running on', hpActReach: 'Reachable at', hpActLast: 'Last catch',
    hpActHow: 'The lure poses as an admin login. Anyone who submits something or probes paths counts as an attacker and is blocked instantly and permanently — you see the IP below in real time.',
    hpColWhen: 'Time', hpColIp: 'Attacker IP', hpColWhat: 'Action', hpColStatus: 'Status', hpNone: 'No attackers caught yet.', hpBlocked: 'blocked',
    justNow: 'just now', minAgo: 'min ago', hAgo: 'h ago', hpFixedIp: 'fixed IP', hpAutoIp: 'auto-detected',
    protectionCenter: 'Automatic protection', protLoading: 'Loading status…', protSummaryTpl: '{active} of {total} protection layers active',
    protStrong: 'Server fully protected', protOk: 'Server protected', protWeak: 'Protection incomplete', protWarn: 'Warning: protection service down',
    protGuardOk: 'Guard service running', protGuardOff: 'Guard service off', protActive: 'active', protInactive: 'inactive', protUnknownState: 'unverifiable',
    protGuardDown: 'Protection service (Servnix Guard) is not running — SSH/username/web-attack protection are inactive! Start the Guard as a root service.',
    runsDashboard: 'Dashboard', runsGuard: 'Guard service', runsSystem: 'System',
    navOverview: 'Overview', navProtection: 'Protection', navFirewall: 'Firewall', navHoneypot: 'Honeypot', navNetwork: 'Network', navSettings: 'Settings',
    settingsTitle: 'Settings', settingsIntro: 'Configure all protections here. Changes are saved and applied immediately; a note appears where a restart is needed.',
    fwDisableConfirm: 'Really DISABLE the firewall? The server will be unprotected afterwards.',
    fwOpenConfirm: 'Open port {p} in the firewall?', closePortProtected: 'Caution: port {p} belongs to {svc}. Blocking it may affect reachability. Continue?',
    settingsLockedEnv: 'from the server environment (.env/systemd) – change it there', settingsSave: 'Save settings', settingsSaved: 'Settings saved', needsRestart: 'restart needed', needsGuardRestart: 'guard restart needed', restartNeededFor: 'please restart {what}',
    navIncidents: 'Incidents', navActions: 'Actions',
    shLoading: 'Loading status…', shAgent: 'Agent', shMode: 'Mode', shIncidents: 'Active incidents', shBlocked: 'Blocked IPs', shHeartbeat: 'Last heartbeat', shLastAction: 'Last action', shServer: 'Server', shUpdated: 'Updated',
    shRunning: 'running', shStopped: 'down', shNoAction: 'none',
    modeWarn_safe_auto: 'Warning: automatic blocking is on (mode “Safe Auto”). Servnix blocks single attacker IPs without asking – protected IPs and ports excluded. No automation: mode “Recommend”.', modeWarn_full_auto: 'Warning: mode “Full Auto” – Servnix also runs intrusive measures without asking. Not recommended.', modeWarn_emergency: 'Warning: emergency mode – all automatic measures are allowed. Use only briefly and deliberately.',
    navUpdates: 'Updates', navBackups: 'Backups', navDocs: 'Docs',
    bkTitle: 'Backups', bkIntro: 'Display only. Backups are created and verified by the CLI on the server – with checksums and a consistent database copy.', bkNone: 'No backup in {d} yet. Create one on the server: {c}', bkNoPerm: 'Backup folder {d} is not readable for the dashboard.', bkError: 'Could not load backups.', bkFile: 'File', bkSize: 'Size', bkWhen: 'Created', bkBefore: '{n} automatic safety backup(s) before restores.', bkHow: 'New backup: {c} · verify: node server/cli-backup.js verify <file>',
    docsTitle: 'Documentation', docsInstall: 'Installation, update and rollback (German)', docsReadiness: 'Production readiness, limits and test evidence (German)', docsSecurity: 'Security model and data flow (German)', docsApi: 'API reference (German)', docsAccess: 'Dashboard on your home network / VPN (German)',
    ofCritical: 'Critical incidents', ofCoverage: 'Check coverage', ofPorts: 'Open ports', ofUnexpected: 'Unexpected ports', ofFirewall: 'Firewall', ofTls: 'TLS', ofLoad: 'System load', ofDisk: 'Disk space', ofNet: 'Network', ofAi: 'AI', ofNext: 'Next Sentinel run',
    ofEmptyText: 'No data yet. Run a scan to determine the security status.', ofNa: 'unavailable', ofNcfg: 'not configured', ofNoData: 'no data', ofOn: 'active', ofOff: 'inactive', ofAiOff: 'off (rules only)', ofNotAssessable: 'not assessable', ofPortsVal: '{n} public · {t} total', ofLoadVal: 'CPU {c} % · RAM {r} %', ofNetVal: '{n} connections · SYN_RECV {s}', ofSentinelOff: 'disabled', ofDue: 'due', ofInMin: 'in {m} min', ofInSec: 'in {s} s', ofStatus_ok: 'OK', ofStatus_warning: 'warning', ofStatus_critical: 'critical',
    scoreSummary: 'Checked: {c} of {n} areas · open: {o} · not assessable: {u} · scan: {d}',
    shAgent_active: 'running', shAgent_down: 'down', shAgent_heartbeat_stale: 'heartbeat stale', shAgent_not_installed: 'not installed', shAgent_unreachable: 'unreachable', shAgent_unknown: 'unknown', shHbStale: 'stale',
    shSubAgentStale: 'Heartbeat stale — the agent has not reported for several minutes. Protection state uncertain.', shSubNotInstalled: 'No protection agent installed — Servnix shows dashboard data only (install: scripts/servnix-services.sh install).', shSubUnreachable: 'Agent heartbeat not readable (permissions or storage) — check the data folder and group permissions.', shSubUnknown: 'Agent state unknown (invalid heartbeat) — no statement about protection possible.',
    shSubProtected: 'Agent running, no active threats, data fresh.', shSubLimited: 'Agent running, but protection incomplete — check items below.', shSubAttack: 'Active high-severity incident — see incidents.', shSubEmergency: 'Emergency lockdown active: everything except allowlist blocked.', shSubDown: 'No fresh heartbeat — check the protection agent (systemctl status servnix-agent).', shSubStale: 'Data is stale — showing last known values.', shSubConn: 'No live connection to the agent — showing last state, reconnecting…',
    incidentsTitle: 'Active incidents', incidentTimeline: 'Live incident timeline', incidentsEmpty: 'No active incidents — Servnix correlates events in the background.', incActive: 'active', incNone: 'none active', incStatus: 'Status',
    actionsTitle: 'Action center', actionsRecent: 'Recent & active actions', actionsHint: 'Preview, backup, expiry & rollback', actionsEmpty: 'No automatic or manual actions yet.',
    acApplied: 'applied', acRolledBack: 'rolled back', acInactive: 'inactive', acTarget: 'Target', acMode: 'Mode', acExpires: 'expires', acBackup: 'backup available', acRollback: 'Roll back', acRollbackConfirm: 'Really roll back action "{kind}"?', acRolledBackOk: 'Action rolled back',
    attackMapTitle: 'Attack map', mapAll: 'All attacks', mapBlocked: 'Blocked only', mapSsh: 'SSH brute-force', mapPortscan: 'Port scans', mapWeb: 'Web attacks', mapLgBlocked: 'blocked', mapLgSus: 'suspicious', geoEstimate: 'Geo-IP is estimated only (approximate location)', geoOff: 'Geo lookup off – no IP addresses sent to third parties (enable: GEO_LOOKUP=true).', geoOn: 'Geo lookup active: public IP addresses are sent over HTTPS to the third party {h}.', geoInvalid: 'Geo lookup is on, but GEO_LOOKUP_URL is not allowed ({r}) – nothing is sent.', mapUnknownLoc: 'without geo location',
    mdLocation: 'Location', mdProvider: 'Provider/Org', mdType: 'Attack type', mdAttempts: 'Attempts', mdLast: 'Last', mdStatus: 'Status', mdBlocked: 'blocked', mdSuspicious: 'suspicious', mdReason: 'Reason', connLost: 'Connection lost',
    shProtSystem: 'Protection system', shSecState: 'Security state', shSecHint: 'Configuration & open findings — independent of whether the agent runs.',
    secUnknown: 'unknown', sec_good: 'Good', sec_medium: 'Fair', sec_critical: 'Critical', secOpenProblems: 'open security issues', secNoProblems: 'no open issues',
    mapViewWorld: 'World', mapViewEurope: 'Europe', mapViewServer: 'Server', mapSevAll: 'Any severity', mapSevHigh: 'High (blocked)', mapSevMed: 'Medium (suspicious)', mapFullscreen: '⛶ Fullscreen', mapSource: 'Source: local security events · estimated geo',
    mdReaction: 'Servnix reaction', mdReactBlocked: 'IP blocked (nftables)', mdReactWatch: 'watched', mdOpenIncident: 'Open incident',
    acfAll: 'All', acfProposed: 'Proposed', acfApplied: 'Applied', acfFailed: 'Failed', acfRolledback: 'Rolled back', acfExpired: 'Expired',
    acSearchPh: 'Search: action ID, IP or incident ID', acCollapseOld: 'Collapse older',
    acShowOlder: 'Show {n} older actions', acHideOlder: 'Hide older',
    acShowDetail: 'Details', acHideDetail: 'Hide details', acNoMatch: 'No action matches the filter/search.',
    actionsEmptyTitle: 'No actions yet', actionsEmptyHint: 'Once Servnix intervenes automatically or manually, actions appear here with backup and rollback.',
    acId: 'Action ID', acStatusLbl: 'Status', acIncident: 'Incident', acReason: 'Reason', acConfidence: 'Confidence',
    acEvidence: 'Evidence', acHealthcheck: 'Healthcheck', acHcOk: 'passed', acHcFail: 'failed', acHcNa: 'not checked',
    acBackupLbl: 'Backup', acNoBackup: 'no backup', acExpiry: 'Expiry', acNoExpiry: 'permanent', acNote: 'Note',
    acRiskWarn: 'Caution: rollback reverts this protection. A blocked IP would be allowed again afterwards.',
    acRollbackFail: 'Rollback not possible', acAlreadyRolled: 'Action was already rolled back',
    stLoading: 'Loading data …', stLoadingHint: 'Fetching data from the agent.',
    stError: 'Could not load data', stErrorHint: 'Dashboard API unreachable. Is the servnix-dashboard service running?',
    noEventsTitle: 'No security events yet', noEventsHint: 'Blocks, shield and honeypot events appear here as they happen.',
    evShowEach: 'Show {n} individual events', evHideEach: 'Hide individual events',
    avTitle: 'Availability', avMonitor: 'monitor only', avServer: 'Server', avWebsite: 'Website', avAgent: 'Protection agent', avExternal: 'External check',
    avRunning: 'running', avDown: 'down', avReachable: 'reachable (externally confirmed)', avUnreachable: 'unreachable', avExtMissing: 'external not set up',
    avActive: 'active', avStaleAgent: 'stale', avNoAgent: 'unreachable', avConfigured: 'configured',
    avOk: 'OK', avWarn: 'Warning', avCrit: 'Critical', avNa: 'Unavailable', avStale: 'Stale', avNcfg: 'Not configured', avNinst: 'Not installed',
    avRecoTitle: 'Recommended actions', avRecoReadonly: 'suggestion only · approval required',
    avRecoEvidence: 'Evidence', avRecoImpact: 'Expected impact', avRecoOffline: 'Could take website offline?',
    avRecoOfflineYes: 'yes – caution', avRecoOfflineNo: 'no', avRecoExpiry: 'Expiry', avRecoRollback: 'Backup · Rollback',
    avRecoBackupYes: 'Backup', avRecoBackupNo: 'no backup', avRecoRbYes: 'Rollback', avRecoRbNo: 'no rollback',
    avRecoApprovalNote: 'Recommendation only – not executed automatically. Approval required.',
    avDryRun: 'Dry-run / preview', avDryRunShown: 'Preview shown', avDryRunNone: 'No preview available.',
    avDryRunTitle: 'Preview (dry-run)', avDryRunNoExec: 'not executed', avDryRunChange: 'Planned change',
    avDryRunBackup: 'Backup · Healthcheck · Rollback', avDryRunProtected: 'Protected: target is an allowlist/management IP – no block.',
    avDryRunFoot: 'This is a preview only. Execution (with manual approval) comes in a later stage.',
    fwInvTitle: 'Port inventory', fwScanned: 'Scanned', fwNoRoot: 'no root — process names may be incomplete',
    fwSearchPh: 'Search: port, process, user, IP, service',
    fwCatAll: 'All categories', fwCatPublic: 'Public', fwCatLan: 'LAN only', fwCatLoopback: 'Local only', fwCatContainer: 'Container', fwCatUnexpected: 'Unexpected', fwCatBlocked: 'Blocked',
    fwRiskAll: 'Any risk', fwRiskHigh: 'High', fwRiskMed: 'Medium', fwRiskMedium: 'Medium', fwRiskLow: 'Low', fwRiskInfo: 'Info',
    fwProtoAll: 'TCP + UDP', fwSortPort: 'Sort: port', fwSortRisk: 'Sort: risk', fwSortProc: 'Sort: process', fwSortUser: 'Sort: user', fwSortCat: 'Sort: category',
    fwThPort: 'Port', fwThProto: 'Proto', fwThCat: 'Category', fwThProc: 'Process', fwThUser: 'User', fwThAddr: 'Listen address', fwThRisk: 'Risk',
    fwSum_total: 'Total ports', fwSum_public: 'Public', fwSum_loopback: 'Local only', fwSum_container: 'Container', fwSum_unexpected: 'Unexpected',
    fwUnverified: 'not verified', fwUnverifiedShort: 'not verified', fwUnverifiedNote: 'No process/service could be determined (root required). This entry is not verified.',
    fwUnavailTitle: 'Port scan unavailable', fwUnavailHint: 'The tool "ss" is unavailable on the server or returned no data. No ports are faked.',
    fwEmptyTitle: 'No listening ports found', fwEmptyHint: 'No service is currently listening — or the scan lacked permission.',
    fwNoMatch: 'No port matches the filter/search.',
    fwDetBinding: 'Binding', fwDetReach: 'Reachability', fwDetProc: 'Process', fwDetUser: 'User', fwDetUnit: 'Systemd unit', fwDetContainer: 'Container', fwDetAddr: 'Listen address', fwDetFamily: 'IP family', fwDetSource: 'Data source', fwDetScan: 'Last scan',
    fwBind_public: 'all interfaces (0.0.0.0 / ::)', fwBind_external: 'specific public address', fwBind_lan: 'LAN address', fwBind_loopback: 'loopback only',
    fwReach_public: 'publicly reachable', fwReach_lan: 'LAN only', fwReach_loopback: 'local only (not external)', fwReach_blocked: 'blocked by firewall', fwReach_container: 'container-internal',
    fwPurposeService: 'Port {port} is open because {svc} is listening for this service.', fwPurposeMgmt: 'Port {port} is the management/SSH access.', fwPurposeDash: 'Port {port} serves the Servnix dashboard.', fwPurposeLoopback: 'Port {port} listens locally only and is not reachable externally.', fwPurposeContainer: 'Port {port} belongs to a container.', fwPurposeUnverified: 'Port {port} is open — its service could not be verified.',
    fwClosePreview: 'Close port (preview)', fwCloseTitle: 'Close {proto} {port}?', fwRule: 'Rule', fwAffected: 'Affected service', fwDeps: 'Dependencies',
    fwCloseWarn: 'Caution: the service would no longer be reachable externally. Executed with backup, healthcheck and rollback via the safe agent API.',
    fwProtected: 'This port is protected (SSH/management/dashboard or local-only) and cannot be closed here.',
    fwCloseConfirm: 'Close via safe API', fwCloseApplied: 'Close requested via the safe API', fwNeedsHelper: 'Closing requires the privileged helper (to be enabled server-side).', fwCloseFail: 'Cannot close',
    cancel: 'Cancel', close: 'Close',
    updateAvailable: 'Update available', updateAvailableTpl: 'Update available: {n} new commits (→ {to})', updateApplyBtn: 'Update now',
    updateRunning: 'Updating…', updateRestart: 'Please restart', updateUpToDate: 'Servnix is up to date', updateDone: 'Updated: {from} → {to}', updateRestartNote: 'Restart required',
    fwServnix: 'Servnix firewall', fwActive: 'active', defaultDeny: 'Default-deny', rateLimit: 'Rate limiting', rules: 'Rules', fwNone: 'none active', fwUnknown: 'not verifiable', fwSource: 'Status source', fwSourceAgent: 'Root agent', notInstalled: 'not installed', jails: 'jail(s)',
    synCookies: 'SYN cookies', rpFilter: 'rp_filter (anti-spoofing)', icmpOff: 'ICMP redirects disabled', notAvail: 'Not available', unexpectedPorts: 'Unexpected ports',
    notReachable: 'Not reachable', grade: 'Grade', protocol: 'Protocol', expiresIn: 'Expires in', days: 'days', issuer: 'Issuer',
    exposedFiles: 'Sensitive files public', dangerMethods: 'Dangerous HTTP methods', corsMis: 'CORS misconfiguration', dirListing: 'Directory listing', versionLeak: 'Version banner in header', foundPaths: 'Found paths',
    vulns: 'vulns', kernel: 'Kernel', ramFreeTotal: 'RAM free/total', uidZero: 'UID-0 accounts',
    opnCheck: 'Checking connection…', opnNotConf: 'Not configured', opnConnected: 'Connected to', opnFailed: 'Connection failed', fwRules: 'Firewall rules',
    fwActionRun: 'Running "{a}"…', hint: 'Note', error: 'Error', loadingStatus: 'Loading status…', noResults: 'No matching commands.', commandRead: 'Read-only', commandChange: 'Change', commandNeedApproval: 'Explicit approval is required.', commandDone: 'Command completed.',
    commandCenterButton: 'Commands', commandCenterTitle: 'Servnix command palette', commandCenterIntro: 'Only verified Servnix actions. Firewall changes require an admin password and MFA if enabled.', commandCenterSearchLabel: 'Search commands', commandCenterSearchPh: 'Search command…', commandCenterRun: 'Run', commandCenterAuthHint: 'This action changes the firewall or honeypot. Review the pre-check first and explicitly approve the change.', commandCenterApprove: 'I reviewed this action and explicitly approve it.', commandProto: 'Protocol', commandPort: 'Port', commandNetwork: 'Allowed internal network', commandNetworkPh: 'e.g. 192.168.10.0/24',
    cmdFirewallStatus: 'Show firewall status', cmdFirewallStatusDesc: 'Shows the active nftables state. No change is made.', cmdFirewallPreflight: 'Refresh firewall pre-check', cmdFirewallPreflightDesc: 'Detects running services and checks whether the current plan is safe.', cmdFirewallPublicAdd: 'Allow a public port', cmdFirewallPublicAddDesc: 'Allows TCP or UDP from the Internet. Use only for an intentionally public service.', cmdFirewallPublicRemove: 'Remove a public port rule', cmdFirewallPublicRemoveDesc: 'Removes a public port rule; the pre-check must allow the change.', cmdFirewallInternalAdd: 'Allow a port internally only', cmdFirewallInternalAddDesc: 'Allows a port only from one network – never publicly.', cmdFirewallInternalRemove: 'Remove an internal port rule', cmdFirewallInternalRemoveDesc: 'Removes access for one internal network after checking running services.', cmdFirewallInstall: 'Install / apply firewall', cmdFirewallInstallDesc: 'Applies the checked ruleset and installs the boot service.', cmdFirewallEnable: 'Enable firewall', cmdFirewallEnableDesc: 'Enables the checked Servnix ruleset.', cmdFirewallDisable: 'Disable firewall', cmdFirewallDisableDesc: 'Disables only the Servnix table. The server loses this layer of protection.', cmdHoneypotEnable: 'Start honeypot and allow it publicly', cmdHoneypotEnableDesc: 'Starts the lure in the root agent and allows its TCP port from the Internet after the safety check.', cmdHoneypotDisable: 'Stop honeypot and remove its port rule', cmdHoneypotDisableDesc: 'Stops the lure and removes its own public port rule.',
    secHeaders: 'Security headers (Helmet)', dashPw: 'Dashboard password set', loginBf: 'Login brute-force protection', attempts: 'attempts', min: 'min', appRate: 'App rate limiting', reqs: 'req.',
    guardAllow: 'Guard allowlist set', hostBinding: 'Host binding',
    hardeningHint: 'Over the SSH tunnel the dashboard sees every request as 127.0.0.1 – so the login brute-force block mainly helps with a different HOST config (e.g. behind a reverse proxy). SSH access itself is protected by the Servnix Guard / fail2ban.',
    footer: 'Servnix · every value on this page comes from real, live system checks and server logs – no sample data.',
    tFailed: 'Failed', tInvalid: 'Invalid', tClosed: 'Aborted', tAccepted: 'Login OK',
    shieldReady: 'Shield ready', shieldLockdown: 'LOCKDOWN ACTIVE', shieldEngageBtn: 'Engage lockdown', shieldDisengageBtn: 'Lift lockdown',
    shieldReadyAllow: 'No attack detected. On DDoS/overload everything except your allowlist is blocked automatically.',
    shieldNoAllow: 'No management allowlist (GUARD_ALLOWLIST) set – auto-lockdown is disabled for self-protection.',
    shieldAuto: 'automatically', shieldManual: 'manually', shieldOnlyAllow: 'only allowlist + loopback get through', allowlist: 'Allowlist',
    shieldConfirm: 'Engage lockdown? ALL IPs will be blocked – except your management allowlist, loopback and existing connections.',
    shieldWarnText: 'Lockdown: only the allowlist keeps access. Website, mail, DNS and other public services go down for everyone else. It is never triggered automatically unless you explicitly turn that on.',
    fwPreTitle: 'Firewall pre-check', fwPreDesc: 'Before the Servnix firewall is enabled or changed, the agent checks every running service (TCP, UDP, Docker, Mailcow, WireGuard, DNS, website, SSH, dashboard). If an active service would become unreachable, nothing is applied.',
    fwPreB_port_not_allowed: '{s} ({p}) would no longer be reachable from outside after enabling.', fwPreB_lan_not_trusted: '{s} ({p}) listens on the LAN, but that network is not allowed.',
    fwPreB_container_forward_off: '{s} ({p}) runs in Docker, but container forwarding is off.', fwPreB_detection_unavailable: 'Services could not be detected (/proc/net not readable) – without detection the firewall is not enabled.',
    fwPreW_internal_only: '{s} ({p}) is only reachable from {d}.', fwPreW_mailcow_ports: 'Mailcow detected, but not published: {d}.', fwPreW_service_not_listening: '{s} is running, but not visibly listening on {p}.',
    fwPreW_wireguard_port_unknown: '{s}: port unknown (check as root: wg show).', fwPreW_partial_process_info: 'Process mapping incomplete (not root). The port check itself is complete.',
    fwPreW_docker_unavailable: 'Docker is running but cannot be queried. Published ports are detected via docker-proxy and sockets.', fwPreW_bridge_unknown: '{s}: Docker port {p}, but neither "docker0" nor "br-*" is forwarded.',
    fwPreThService: 'Service', fwPreThReach: 'Reachable from', fwPreThState: 'After enabling', fwPreLoading: 'Loading pre-check…',
    fwPreConfirmBtn: 'Keep new rules', fwPreRollbackBtn: 'Roll back', fwPrePropTitle: 'Proposal for manual review (not applied)', fwPrePropHash: 'Hash',
    fwPrePropCli: 'Review on the server: sudo ./scripts/servnix-firewall.sh dry-run-proposal', fwPrePassword: 'Password', fwPreMfa: 'MFA code (if enabled)',
    fwPreAck: 'I have reviewed the proposal. It is applied with a 120-second confirmation window; without confirmation it rolls back automatically.',
    fwPreApproveBtn: 'Approve proposal', fwPreRefreshBtn: 'Check again',
    fwPreOk: 'Safe to enable: no detected service loses reachability.', fwPreBlocked: 'Enabling blocked: {n} service(s) would become unreachable. Nothing is applied.',
    fwPreNone: 'No pre-check from the agent yet. Is the agent running?', fwPreStale: 'Pre-check is older than 15 minutes – please check again.',
    fwPreActive: 'Servnix firewall active', fwPreInactive: 'Servnix firewall not active', fwPrePlan: 'Planned public – SSH {ssh} · TCP {tcp} · UDP {udp}',
    fwPreState_open: 'reachable', fwPreState_local: 'local only', fwPreState_lan: 'LAN', fwPreState_internal: 'internal networks only', fwPreState_acknowledged: 'deliberately blocked', fwPreState_blocked: 'WOULD BE BLOCKED',
    fwPreExp_public: 'Internet', fwPreExp_lan: 'LAN', fwPreExp_loopback: 'server only',
    fwPreMissing: 'Missing rule', fwPreCmd: 'Allow individually', fwPrePendingText: 'New firewall rules are active. Without confirmation by {d} they roll back automatically.',
    fwPreApplied: 'Proposal applied – please confirm within 120 seconds.', fwPreConfirmed: 'New rules confirmed.', fwPreRolledBack: 'Rolled back.',
    fwPreReadonly: 'Only administrators in session mode can approve.', fwPreNeedPw: 'Enter your password and confirm the review.',
    lockdownTitle: 'Really engage lockdown?', lockdownWarn: 'In lockdown ONLY the management allowlist keeps access (plus loopback and existing connections). Public services are NOT reachable for anyone else. Servnix does not promise that website, mail or DNS stay reachable.',
    lockdownAffected: 'Affected public services:', lockdownNoAllow: 'No allowlist set – you may lock yourself out.',
    lockdownAck: 'I understand that website, mail, DNS and other public services may go down.', lockdownUnknownServices: 'Unknown (no current pre-check) – expect all public services to go down.',
    shieldWarnNoAllow: '\n\nWARNING: NO allowlist is set – without your own IP in GUARD_ALLOWLIST you will lock yourself out!',
    shieldEngaged: 'Lockdown engaged', shieldLifted: 'Lockdown lifted', blocked: 'blocked', unblocked: 'unblocked', blockFail: 'Block failed', unblockFail: 'Unblock failed', streamErr: 'Stream error',
    manualFeed: 'Manually blocked via dashboard (live feed)', manualDash: 'Manually blocked via dashboard', nftFail: 'nftables sync failed!', nftQueued: 'queued for the root agent',
    navAi: 'AI Providers', aiTitle: 'AI Providers', aiIntro: 'Optional. Without a provider Servnix runs fully rule-based (rules-only). Keys are only handed to the agent and are never displayed.',
    aiConnectTitle: 'Account connections', aiConnectIntro: 'Connect an officially supported account. Servnix never asks for passwords or browser cookies.', aiConnectChatGPT: 'Connect ChatGPT', aiDisconnectChatGPT: 'Disconnect ChatGPT', aiChatGPTConnected: 'ChatGPT plan connected', aiChatGPTNotConnected: 'Not connected', aiChatGPTAccount: 'Account: {e}', aiChatGPTPlanHint: 'An eligible ChatGPT plan can be used for Servnix analysis without an API key.', aiConnectRemoteHint: 'For a remote server, open the dashboard through a local SSH tunnel so the redirect can return to 127.0.0.1.', aiConnectLocalOnly: 'ChatGPT can only be connected while this dashboard is opened at http://127.0.0.1. Start an SSH tunnel first, then open http://127.0.0.1:3000 – using the server IP sends the callback to the wrong device.', aiConnectSuccess: 'ChatGPT plan connected. The credential remains stored by the agent.', aiConnectError: 'ChatGPT connection failed: {e}', aiConnectAgentNotReady: 'Sign-in succeeded, but the Servnix agent did not accept the credential. Check that servnix-agent is running.', aiConnectConsentDenied: 'Sign-in was cancelled or was not approved.', aiConnectInvalidState: 'The callback expired or came from another session. Start “Connect ChatGPT” again.', aiConnectPlanNotAuthorized: 'The signed-in ChatGPT account did not grant the required Servnix access.', aiConnectTokenExchange: 'OpenAI could not finish the sign-in. Please try again.', aiConnectGeneric: 'The connection could not be completed. Try again and check the audit log for the exact reason.', aiOAuthKey: 'ChatGPT plan', aiDisconnectConfirm: 'Disconnect the ChatGPT plan? The API-key fallback will be kept.',
    aiLoading: 'Loading AI status…', aiUnavailable: 'AI status unavailable.', aiProvider: 'Provider', aiCompat: 'OpenAI-compatible (LM Studio, vLLM, …)', aiModel: 'Model ID', aiModelPh: 'type freely or use “Fetch models”',
    aiConnectionChatGPTTitle: 'ChatGPT', aiConnectionOfficial: 'official connection', aiConnectionChatGPTDesc: 'Connect an eligible ChatGPT plan through OpenAI – without an API key.', aiConnectionOpenAiApiTitle: 'OpenAI API', aiConnectionOpenAiApiDesc: 'The OpenAI API requires a separate API key; a ChatGPT subscription is not automatically an API key.', aiConnectionOpenAiLink: 'Open OpenAI keys', aiConnectionClaudeTitle: 'Claude', aiConnectionApiKey: 'API key required', aiConnectionClaudeDesc: 'Claude Pro subscriptions do not provide a general API connection for external apps.', aiConnectionClaudeLink: 'Open Claude keys', aiConnectionGeminiTitle: 'Google Gemini', aiGoogleGemini: 'Google Gemini', aiConnectionGeminiDesc: 'Google AI subscriptions do not automatically cover external Gemini API requests. Create a Gemini key in Google AI Studio.', aiConnectionGoogleLink: 'Open Google AI Studio', aiConnectionLocalTitle: 'Local models', aiConnectionLocalBadge: 'no account needed', aiConnectionLocalDesc: 'Ollama, LM Studio and vLLM run on your server or local network.', aiConnectionLocalConfigure: 'Configure local model', aiConnectionConfigure: 'Configure API key', aiConnectionSecurity: 'Servnix never asks for passwords from other AI services. Sign-in happens at the provider; unsupported providers remain available by API key or locally.',
    aiFetchModels: 'Fetch models', aiBaseUrl: 'Base URL', aiBaseUrlHint: 'HTTPS with a public address only. Local servers only on 127.0.0.1 when enabled on the server.',
    aiApiKey: 'API key (write-only)', aiKeyConfiguredPh: 'configured – leave empty to keep it', aiKeyEmptyPh: 'not configured', aiKeyEnv: 'Key comes from the agent environment (cannot be changed here).',
    aiKeyHintSet: 'Status: configured. The key is never displayed.', aiKeyHintUnset: 'Status: not configured.', aiKeyOptional: 'Usually not needed for local servers.',
    aiPrices: 'Price per 1M tokens (USD, input/output)', aiPricesHint: 'Without prices the cost limit blocks cloud requests (no estimate possible).',
    aiPrivacy: 'Privacy mode', aiPrivacyStrict: 'strict – secrets and personal data', aiPrivacyStandard: 'standard – secrets only',
    aiInterval: 'Analysis interval (minutes)', aiMaxTokens: 'Token limit per request', aiDailyTokens: 'Token limit per day', aiReqHour: 'Requests per hour', aiCostLimit: 'Monthly cost limit (USD, estimate)',
    aiTimeout: 'Timeout (seconds)', aiRetries: 'Retries', aiEnabled: 'Enable AI analysis (only effective with a successfully tested model)', aiScheduled: 'Scheduled Copilot analyses (only new relevant incidents, at the analysis interval)',
    aiSchedNever: 'Schedule: no run yet. Also requires AI_ENABLED=true in the agent’s server environment.', aiSchedLast: 'Schedule: {o} ({r}) · last run {l} · analyzed {n} · skipped (unchanged) {d}', aiSchedNext: ' · next run {t}',
    aiSave: 'Save', aiTest: 'Test connection', aiRemove: 'Remove provider', aiCancel: 'Cancel', aiRemoveConfirm: 'Remove provider {p}? Its configuration and stored key will be deleted.',
    aiReauthTitle: 'Confirm your identity', aiReauthText: 'Changing AI providers requires your password and – if enabled – your MFA code. Valid for 5 minutes.',
    aiReauthPassword: 'Password', aiReauthMfa: 'MFA code', aiReauthConfirm: 'Confirm', aiReauthFailed: 'Wrong password.', aiMfaRequired: 'Please enter your MFA code.', aiMfaInvalid: 'Wrong MFA code.', aiMfaReplay: 'This code has already been used – please wait for the next one.', aiReauthLocked: 'Too many attempts – please try again later.',
    aiModeAi: 'AI active', aiModeRules: 'rules-only', aiActive: 'Active provider', aiNone: 'none', aiCopilotOff: 'Servnix Copilot: read-only, analysis on request only',
    aiColProvider: 'Provider', aiColModel: 'Model', aiColKey: 'Key', aiColStatus: 'Model status', aiColTest: 'Last test',
    aiKeyYes: 'configured', aiKeyNo: 'not configured', aiKeyNotNeeded: 'not needed', aiStAvailable: 'available', aiStUnavailable: 'unavailable', aiStUntested: 'untested',
    aiNeverTested: 'never tested', aiOutdated: 'outdated (configuration changed)', aiUsage: 'Usage', aiUsageText: '{h} requests in the last hour · {d} tokens today · approx. {c} USD this month (estimate)',
    aiNoUsage: 'No usage data yet.', aiSaved: 'Saved.', aiKeyPending: 'Key handed over – the agent has not confirmed yet.', aiKeyRejected: 'Key rejected by the agent.',
    aiTesting: 'Testing…', aiTestOk: 'Connection successful – model available.', aiTestFail: 'Test failed: {r}', aiModelsOk: '{n} models fetched.', aiModelsFail: 'Could not fetch models: {r}',
    aiRemoved: 'Provider removed.', aiAgentNotReady: 'Agent not reachable – is servnix-agent running?', aiHandoffNotReady: 'Agent handoff is not ready ({r}) – keys and model tests are not being processed.', aiTimeoutWait: 'No response from the agent.',
    aiMgmtSession: 'Management requires AUTH_MODE=session (roles, MFA, CSRF). Recovery: node server/cli-ai.js on the server.', aiMgmtLocked: 'Management is locked on the server (AI_MANAGEMENT_LOCKED).', aiMgmtAdmin: 'Only administrators can change AI providers.', aiMgmtReadonly: 'Read-only mode: no changes.',
    aiReason_disabled: 'disabled', 'aiReason_force-disabled': 'hard-disabled on the server (AI_FORCE_DISABLED)', 'aiReason_no-provider': 'no provider selected', 'aiReason_model-missing': 'no model set',
    'aiReason_key-missing': 'no key', 'aiReason_chatgpt-login-required': 'ChatGPT account not connected', 'aiReason_chatgpt-plan-not-authorized': 'ChatGPT plan use not authorized', aiReason_untested: 'model not successfully tested yet', 'aiReason_model-unavailable': 'model unavailable', 'aiReason_ollama-not-allowed': 'Ollama not enabled on the server (AI_OLLAMA_ALLOWED)', 'aiReason_local-not-allowed': 'local server not enabled',
    aiError: 'Error: {e}',
    navCopilot: 'Copilot', cpTitle: 'Servnix Copilot', cpIntro: 'Explains Sentinel incidents from the stored evidence. Read-only: the Copilot executes nothing – every recommendation needs your manual approval.',
    cpLoading: 'Loading incidents…', cpEmpty: 'No open Sentinel incidents.', cpError: 'Incidents could not be loaded.', cpRulesOnly: 'AI is not active ({r}) – analyses only return “rules-only”.', cpAiOn: 'AI active: {p}',
    cpAnalyze: 'Analyze with Copilot', cpAnalyzing: 'Analyzing…', cpNoAnalysis: 'No analysis yet.', cpReadonly: 'Only administrators (session mode) can request analyses.',
    cpSummary: 'Summary', cpSeverity: 'Severity (model / rule)', cpConfidence: 'Confidence (capped at rule)', cpEvidence: 'Evidence', cpImpact: 'Possible impact', cpNext: 'Recommended next step',
    cpApproval: 'Manual approval required – nothing is executed automatically.', cpOffline: 'Can take the website offline', cpRollback: 'Rollback available', cpExpires: 'Valid until', cpSources: 'Data sources', cpUncertainty: 'Uncertainty', cpBasis: 'Basis',
    cpBasis_measured: 'measured', cpBasis_suspected: 'suspected', cpBasis_not_verifiable: 'not verifiable', cpInjection: 'Warning: the evidence contains text that tries to give instructions (possible prompt injection). It was treated as untrusted text.',
    cpNotes: 'Guardrails', cpSource_ai: 'AI analysis', 'cpSource_rules-only': 'rules-only (no AI answer)', cpAt: 'Analyzed', cpYes: 'yes', cpNo: 'no', cpFailed: 'Analysis failed: {r}',
    navDecisions: 'Decisions', decTitle: 'Decisions', decIntro: 'Every change starts with a preview. Nothing runs until you explicitly approve it – with your password and, if enabled, your MFA code. Sentinel and Copilot never execute anything.',
    decLoading: 'Loading decisions…', decEmpty: 'No decisions yet. Proposals come from Sentinel incidents or can be created here manually.', decError: 'Could not load decisions.',
    decIp: 'Block IP address', decIpPh: 'e.g. 203.0.113.10', decTtl: 'Duration', decTtl15m: '15 minutes', decTtl1h: '1 hour', decTtl6h: '6 hours', decTtl24h: '24 hours', decPreviewBtn: 'Create preview',
    decManageOk: 'You can create and approve previews (admin).', 'decManage_admin-required': 'Only administrators can create and approve previews – you have read access only.',
    'decManage_decisions-require-session-mode': 'Approvals require session mode (AUTH_MODE=session) with user accounts.', 'decManage_read-only': 'Read-only mode: changes cannot be approved.',
    decStatus_proposed: 'Dry-run – waiting for approval', decStatus_blocked: 'Refused (protected)', decStatus_applying: 'Approved – applying…', decStatus_applied: 'Applied (active)', decStatus_rolledback: 'Rolled back', decStatus_expired: 'Expired (rolled back automatically)',
    'decStatus_preview-expired': 'Preview expired', decStatus_rejected: 'Discarded', decStatus_failed: 'Failed (nothing changed)', 'decStatus_rollback-failed': 'Rollback failed – please check',
    decKind_block_ip: 'Block IP', decBy: 'by {u}', decExpires: 'expires {d}', decExpiryDue: 'Expiry due – the agent removes the block', decAgentPending: 'App-level block active; nftables confirmation by the agent is still pending.',
    decOpen: 'Review preview', decReject: 'Discard', decRollback: 'Roll back', decDetails: 'Details', decSource_sentinel: 'Sentinel', decSource_copilot: 'Copilot (hint)', decSource_manual: 'manual',
    decChange: 'Change', decService: 'Affected service', decRisk: 'Risk', decOffline: 'Offline impact', decTtlLabel: 'Expiry', decRollbackLabel: 'Rollback', decBackup: 'Backup', decChecks: 'Health checks after the change',
    decRollbackAuto: 'automatic: {a}', decRollbackExpiry: 'on expiry: {a}', decRollbackManual: 'manual: {a}', decIfNow: 'if approved now, until {d}', decOfflineNone: 'Website, dashboard, SSH and mail stay reachable.',
    decGuardBlocked: 'This action is not allowed: {r}', decPreviewValid: 'Preview valid until {d}.', decDialogTitle: 'Review and approve preview', decRollbackTitle: 'Roll back change',
    decMfa: 'MFA code (if enabled)', decReason: 'Reason (optional)', decConfirm: 'I have reviewed the preview and approve exactly this change.', decApprove: 'Approve and apply', decDoRollback: 'Roll back',
    decNeedConfirm: 'Please confirm that you reviewed the preview.', decNeedPassword: 'Please enter your password.', decResult_applied: 'Approved and applied. Health checks passed.',
    decResult_rolledback: 'Health check failed – rolled back automatically: {r}', decResult_failed: 'Apply failed – nothing changed.', decResult_blocked: 'The pre-apply guard refused the action.', decRolledBackOk: 'Rolled back.',
    'decErr_invalid-ip': 'Invalid IP address.', 'decErr_preview-mismatch': 'The preview changed – please reload.', 'decErr_preview-expired': 'The preview expired – please create a new one.',
    'decErr_not-approvable': 'This decision can no longer be approved.', 'decErr_not-rollbackable': 'This decision cannot be rolled back.', 'decErr_kind-not-allowed': 'This action is not offered by the approval workflow.',
    decCheck_ok: 'passed', decCheck_fail: 'failed', decCheck_soft: 'pending', decReach: 'Reachability before → after', decReach_ok: 'reachable', decReach_down: 'unreachable', decReach_not_configured: 'not configured',
    pmode_monitor: 'Monitor (observe only)', pmode_recommend: 'Recommend (suggest only)', pmode_safe_auto: 'Safe Auto (safe actions)', pmode_full_auto: 'Full Auto (including intrusive actions)', pmode_emergency: 'Emergency',
    skipLink: 'Skip to content', navLabel: 'Sections', langToggleAria: 'Switch language (German/English)', navAvailability: 'Availability', navIntel: 'Intelligence', navDetection: 'Detection', navAudit: 'Audit log', fAll: 'All',
    intelTitle: 'Intelligence · Sentinel', intelIntro: 'Rules-only detection from real logs. Read-only – recommendations are never executed automatically.', intelFilter: 'Incident filter', intelFStatus: 'Status', intelFScenario: 'Scenario',
    intelNoRun: 'No Sentinel run stored yet. The Sentinel runs inside the Servnix agent.', intelLastRun: 'Last run {d} · {ms} ms · {n} detections', intelStale: 'The last run is older than three intervals – is the agent running?', intelMode: 'Mode: {m}',
    intelSources: 'Data sources', srcSt_available: 'available', srcSt_not_configured: 'not configured', srcSt_unavailable: 'unavailable', intelEmpty: 'No incidents for this filter.', intelError: 'Could not load Sentinel data.',
    incSt_open: 'open', incSt_acknowledged: 'acknowledged', incSt_resolved: 'resolved', incSt_false_positive: 'false positive', colSeverity: 'Severity', colScenario: 'Scenario', colTarget: 'Target', colService: 'Service', colLast: 'Last seen', colHits: 'Hits', colStatus: 'Status',
    intelEvidence: 'Evidence', intelRecommendation: 'Recommendation (proposal only, auto: false)', intelConfidence: 'Confidence', intelActive: 'active',
    detectTitle: 'Detection · Scenarios', detectIntro: 'All detection scenarios with their status from the last Sentinel run, plus the latest runs.', detectRuns: 'Latest runs', detectNoRuns: 'No Sentinel run yet.', detectError: 'Could not load scenarios.',
    colId: 'ID', colName: 'Name', colThreshold: 'Threshold', colWindow: 'Window', colTime: 'Time', colDuration: 'Duration', colDetections: 'Detections', colOpened: 'new', colErrors: 'Errors',
    scSt_active: 'active', scSt_not_configured: 'not configured', scSt_unavailable: 'unavailable', scSt_unknown: 'unknown',
    auditTitle: 'Audit log', auditIntro: 'All recorded events – without passwords, codes or keys. Entries are linked by a hash chain.', auditFilter: 'Audit filter', auditFSource: 'Source', auditFSeverity: 'Severity',
    auditSrc_decisions: 'Decisions', auditSrc_engine: 'Protection engine', auditSrc_auth: 'Sign-in', auditVerify: 'Verify hash chain', auditChainOk: 'Hash chain intact ({n} entries checked).', auditChainBad: 'Hash chain broken at entry {i} – please investigate.',
    auditEmpty: 'No events for this filter.', auditError: 'Could not load the audit log.', colSource: 'Source', colType: 'Type', colEvidence: 'Details',
    ddosTitle: 'DDoS posture', ddosIntro: 'What can be measured locally – observation only. A single server cannot absorb volumetric attacks on its internet connection.', ddosError: 'Could not assess the DDoS posture.',
    patchTitle: 'Updates & patches', patchIntro: 'Checked by the agent every 6 hours. Servnix installs no updates and restarts nothing.', patchError: 'Could not load the patch status.', patchNotYet: 'Not checked yet – the agent collects the patch status about 60 seconds after starting and then every 6 hours.', patchAt: 'Checked {d}',
    chkSt_ok: 'OK', chkSt_warn: 'Warning', chkSt_crit: 'Critical', chkSt_not_configured: 'not configured', chkSt_unavailable: 'unavailable',
    chk_syncookies: 'SYN cookies', chk_synRecv: 'Half-open connections (SYN_RECV)', chk_conntrack: 'Connection tracking', chk_connPerIp: 'Connections per IP', chk_reverseProxy: 'Reverse proxy', chk_opnsense: 'OPNsense', chk_externalProbe: 'External reachability', chk_upstream: 'Upstream DDoS protection',
    chk_apt: 'Ubuntu updates', chk_kernel: 'Kernel', chk_nginx: 'nginx', chk_openssh: 'OpenSSH', chk_docker: 'Docker', chk_mailcow: 'Mailcow', chk_npm: 'npm dependencies (Servnix)', chk_trivy: 'Trivy / SBOM', chk_certificates: 'Certificate expiry', chk_services: 'Services', chk_autoUpdates: 'Automatic security updates',
    sum_syncookies: 'on ({v})', sum_syncookiesOff: 'off', sum_synRecv: '{v} connections', sum_conntrack: '{v} % used', sum_connPerIp: 'highest: {n} from {ip}', sum_none: '–', sum_proxy: '{v} running', sum_upstream: '{v} detected', sum_upstreamNone: 'no upstream protection detected',
    sum_apt: '{t} updates, {s} security', sum_aptLists: 'package lists {d} days old', sum_kernel: '{r}', sum_reboot: 'reboot required', sum_pkgUpd: 'update available', sum_pkgCur: 'current per package lists', sum_mailcow: 'last update {d} days ago', sum_npm: '{c} critical · {h} high · {m} moderate', sum_certs: 'next expiry in {d} days', sum_services: '{f} failed', sum_outdated: '{o} with outdated libraries', sum_autoOn: 'unattended-upgrades active',
    ddosLimitation: 'Limit: no single server can absorb volumetric attacks that fill its internet connection – that needs your provider, a CDN or a scrubbing service.', ddosRecs: 'Recommendations (proposals only – nothing runs automatically)', recOffline: 'wrong values can lock out visitors',
    rec_enable_syncookies: 'Enable SYN cookies', rec_conntrack_max: 'Watch connection tracking', rec_connection_limit: 'Limit connections per IP', rec_nginx_rate_limit: 'Add a rate limit in nginx', rec_external_probe: 'Set up an external reachability check', rec_upstream_ddos: 'Review upstream DDoS protection',
    decRiskBadge_low: 'low',
    decChangeText: 'IP {ip} will be blocked for {d} (Servnix blocklist and nftables set via the agent).', decChangeAlready: 'IP {ip} is already blocked – approving changes nothing in the firewall.',
    decServiceText: 'Server firewall (nftables) and Servnix blocklist', decServiceIncident: 'Trigger concerned: {s}', decRiskLow: 'Low – targeted, time-limited, reversible at any time. Several users can share one IP (NAT, proxy, CDN).',
    decOfflineText: 'Only connections from {ip} are dropped. Website, dashboard, SSH and mail stay reachable for everyone else; protected ports ({p}) are not changed.',
    decRbText: 'Automatically if a health check fails · automatically on expiry by the agent · manually at any time via “Roll back”.', decBackupText: 'The previous blocklist state for this IP is saved before the change.',
    'decCheckName_management': 'Management allowlist intact', 'decCheckName_admin-ip': 'Admin IP not blocked', 'decCheckName_firewall-agent': 'Agent applied nftables', decCheckName_reachability: 'Reachability website/dashboard/SSH/mail',
    decGuard_allowlist: 'is on the management allowlist', 'decGuard_admin-ip': 'is your own IP address', 'decGuard_private-lan-loopback': 'is a private/LAN/loopback address', 'decGuard_trusted-proxy': 'is a trusted proxy', 'decGuard_server-ip': 'is one of the server’s own IPs', 'decGuard_invalid-ip': 'is not a valid IP address',
    cpPropose: 'Create approval preview', cpProposeNone: 'No approvable action (observe/review).', cpCopilotDown: 'Copilot unavailable – proposal is based on the Sentinel rule.',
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
  document.querySelectorAll('[data-i18n-aria]').forEach((el) => { el.setAttribute('aria-label', t(el.dataset.i18nAria)); });
  const lt = $('#langToggle');
  if (lt) { lt.textContent = lang === 'de' ? 'DE · EN' : 'EN · DE'; lt.setAttribute('aria-label', t('langToggleAria')); }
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

// Liest ein Cookie (fuer das CSRF-Double-Submit-Token im Session-Auth-Modus).
function readCookie(name) {
  const m = document.cookie.match(new RegExp('(?:^|; )' + name.replace(/([.*+?^${}()|[\]\\])/g, '\\$1') + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : null;
}
// Inaktivitaets-Timeout: nur echte Eingaben zaehlen als Aktivitaet, Hintergrund-Abfragen nicht.
let lastUserInput = Date.now();
for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart']) window.addEventListener(ev, () => { lastUserInput = Date.now(); }, { passive: true, capture: true });
const activityHeader = () => (Date.now() - lastUserInput < 60 * 1000 ? { 'X-Servnix-Activity': '1' } : {});

async function api(path, options = {}) {
  const opts = { ...options };
  const method = (opts.method || 'GET').toUpperCase();
  opts.headers = { ...activityHeader(), ...(opts.headers || {}) };
  // Bei Schreibzugriffen das CSRF-Token mitsenden (nur im Session-Auth-Modus
  // vorhanden; im Basic-Modus ignoriert der Server den Header einfach).
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = readCookie('sv_csrf');
    if (csrf) opts.headers = { ...(opts.headers || {}), 'X-CSRF-Token': csrf };
  }
  const res = await fetch(path, opts);
  if (res.status === 401) {
    // Session abgelaufen/nicht angemeldet -> zur Login-Seite
    try { const d = await res.clone().json(); if (d && d.login) { window.location.href = d.login; return; } } catch { /* egal */ }
  }
  if (!res.ok && res.status !== 404) {
    // Echte Server-Fehlermeldung (z.B. Validierungsfehler) durchreichen statt nur Statuscode
    let detail = '';
    try { const d = await res.clone().json(); if (d && d.error) detail = ': ' + d.error; } catch { /* kein JSON */ }
    throw new Error(`API-Fehler ${res.status}${detail}`);
  }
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
  renderAttackMap(); // echte Weltkarte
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
    .map((x) => `<div class="session"><span>${esc(x.user)} <span class="muted">${esc(x.tty)}</span></span><span>${esc(x.from)} <span class="muted">${t('since')} ${esc(x.since)}</span></span></div>`)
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
  area(rx, '#22d3ee', 'rgba(34,211,238,0.22)');
  area(tx, '#38bdf8', 'rgba(56,189,248,0.22)');
}

function renderInterfaceRates(tp) {
  const box = $('#netInterfaces');
  const meta = $('#netInterfacesMeta');
  if (!box) return;
  box.textContent = '';
  if (meta) meta.textContent = tp && tp.ts ? `${t('fwScanned')}: ${fmtAgo(tp.ts)}` : '';
  if (!tp || tp.available === false) { box.textContent = t('nicUnavailable'); return; }
  const ifaces = Array.isArray(tp.ifaces) ? tp.ifaces : [];
  if (!ifaces.length) { box.textContent = t('nicWaiting'); return; }
  for (const iface of ifaces) {
    const card = document.createElement('article'); card.className = 'net-interface-card';
    const head = document.createElement('div'); head.className = 'net-interface-head';
    const name = document.createElement('strong'); name.className = 'mono'; name.textContent = iface.name || '–';
    const total = (Number(iface.rxBps) || 0) + (Number(iface.txBps) || 0);
    const state = document.createElement('span'); state.className = total > 0 ? 'status-ok' : 'muted'; state.textContent = total > 0 ? t('nicActive') : t('nicIdle');
    head.appendChild(name); head.appendChild(state); card.appendChild(head);
    const rates = document.createElement('div'); rates.className = 'net-interface-rates';
    const rate = (label, value, cls) => { const row = document.createElement('div'); row.className = 'net-interface-rate'; const l = document.createElement('span'); l.className = 'muted tiny'; l.textContent = label; const v = document.createElement('strong'); v.className = cls; v.textContent = fmtRate(value); row.appendChild(l); row.appendChild(v); rates.appendChild(row); };
    rate(t('nicDownload'), iface.rxBps, 'net-interface-down');
    rate(t('nicUpload'), iface.txBps, 'net-interface-up');
    rate(t('nicCombined'), total, 'net-interface-total');
    card.appendChild(rates); box.appendChild(card);
  }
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
    body.innerHTML = `<tr><td colspan="3" class="muted">${t('noConns')}</td></tr>`;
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
/* =========================================================================
   Weltweite Angriffskarte (echte GeoJSON-Laendergrenzen, nur echte Geo-Daten)
   viewBox 0 0 360 180  (equirektangular: x = lon+180, y = 90-lat)
   ========================================================================= */
const SVGNS = 'http://www.w3.org/2000/svg';
let worldRendered = false;
let mapRange = '15m';
let mapType = 'all';
let mapSeverity = 'all';
let mapView = 'world';
// ungefaehre Server-Position (nur grob; keine private Adresse)
const SERVER_LONLAT = { lon: 10.0, lat: 51.0 }; // Deutschland, bewusst ungenau
// viewBox-Voreinstellungen (equirektangular x=lon+180, y=90-lat)
const MAP_VIEWS = {
  world: '0 0 360 180',
  europe: '165 15 62 48',
  server: '172 22 42 34',
};
function applyMapView() {
  const svg = $('#netMap');
  if (svg) svg.setAttribute('viewBox', MAP_VIEWS[mapView] || MAP_VIEWS.world);
}

function projLonLat(lon, lat) {
  return [lon + 180, 90 - lat];
}
function el(tag, attrs) {
  const n = document.createElementNS(SVGNS, tag);
  for (const k in attrs) n.setAttribute(k, attrs[k]);
  return n;
}
function pathFromRings(rings) {
  // rings: Array von Ring-Koordinatenlisten [[lon,lat],...]
  let d = '';
  for (const ring of rings) {
    for (let i = 0; i < ring.length; i++) {
      const [x, y] = projLonLat(ring[i][0], ring[i][1]);
      d += (i === 0 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1);
    }
    d += 'Z';
  }
  return d;
}

async function loadWorldMap() {
  if (worldRendered) return;
  const g = $('#mapCountries');
  if (!g) return;
  let geo;
  try {
    const res = await fetch('world-110m.geojson');
    if (!res.ok) throw new Error('geojson');
    geo = await res.json();
  } catch {
    return; // ohne Karte bleibt der Rest funktionsfaehig
  }
  const frag = document.createDocumentFragment();
  for (const f of geo.features || []) {
    const gm = f.geometry;
    if (!gm) continue;
    const polys = gm.type === 'Polygon' ? [gm.coordinates] : gm.type === 'MultiPolygon' ? gm.coordinates : [];
    for (const poly of polys) {
      frag.appendChild(el('path', { class: 'country', d: pathFromRings(poly) }));
    }
  }
  g.appendChild(frag);
  worldRendered = true;
  renderAttackMap();
}

function rangeSeconds(r) {
  return { '15m': 900, '1h': 3600, '24h': 86400, '7d': 604800 }[r] || 900;
}

/** Baut die Angreifer-Punkte NUR aus echten Daten (Geo-Lookup + Blockliste + Top-IPs). */
function buildAttackers() {
  const now = Date.now();
  const cutoff = now - rangeSeconds(mapRange) * 1000;
  const byIp = new Map();
  const consider = (ip, meta) => {
    if (!ip) return;
    const g = state.geo[ip];
    const e = byIp.get(ip) || { ip, count: 0, lastSeen: 0, blocked: false, type: null, geo: null };
    if (meta.count) e.count = Math.max(e.count, meta.count);
    if (meta.lastSeen) e.lastSeen = Math.max(e.lastSeen, meta.lastSeen);
    if (meta.blocked) e.blocked = true;
    if (meta.type && !e.type) e.type = meta.type;
    if (g && typeof g.lat === 'number' && typeof g.lon === 'number') e.geo = g;
    byIp.set(ip, e);
  };
  // Top-Angreifer (SSH): count + lastSeen
  (state.stats && state.stats.topIps ? state.stats.topIps : []).forEach((t) => {
    consider(t.ip, { count: t.count, lastSeen: t.lastSeen ? Date.parse(t.lastSeen) : now, type: 'ssh' });
  });
  // Blockliste: blockiert + Typ aus Quelle
  for (const ip in (state.blocked || {})) {
    const b = state.blocked[ip];
    const src = (b && b.source) || '';
    const type = src.includes('portscan') ? 'portscan' : src.includes('web') ? 'web' : src.includes('honeypot') ? 'honeypot' : 'ssh';
    consider(ip, { blocked: true, type, lastSeen: b && b.blockedAt ? Date.parse(b.blockedAt) : now });
  }
  const withGeo = [];
  const noGeo = [];
  for (const e of byIp.values()) {
    if (e.lastSeen && e.lastSeen < cutoff) continue; // Zeitfilter
    if (mapType === 'blocked' && !e.blocked) continue;
    if (mapType !== 'all' && mapType !== 'blocked' && e.type !== mapType) continue;
    if (mapSeverity === 'high' && !e.blocked) continue; // Schweregrad: hoch = blockiert
    if (mapSeverity === 'medium' && e.blocked) continue; // mittel = verdächtig (nicht blockiert)
    (e.geo ? withGeo : noGeo).push(e);
  }
  return { withGeo, noGeo };
}

function renderAttackMap() {
  const arcs = $('#mapArcs');
  const markers = $('#mapMarkers');
  const srvG = $('#mapServer');
  if (!arcs || !markers || !srvG) return;
  arcs.textContent = '';
  markers.textContent = '';
  srvG.textContent = '';

  const { withGeo, noGeo } = buildAttackers();
  const [sx, sy] = projLonLat(SERVER_LONLAT.lon, SERVER_LONLAT.lat);

  // Clustering: Gitter 8x8 Grad -> ein Marker pro Zelle, Groesse nach Anzahl.
  const cells = new Map();
  for (const a of withGeo) {
    const key = Math.round(a.geo.lon / 8) + '_' + Math.round(a.geo.lat / 8);
    const c = cells.get(key) || { lon: 0, lat: 0, n: 0, count: 0, blocked: false, items: [] };
    c.lon += a.geo.lon; c.lat += a.geo.lat; c.n++; c.count += a.count || 1;
    if (a.blocked) c.blocked = true;
    c.items.push(a);
    cells.set(key, c);
  }

  const now = Date.now();
  const rangeMs = rangeSeconds(mapRange) * 1000;
  for (const c of cells.values()) {
    const lon = c.lon / c.n, lat = c.lat / c.n;
    const [x, y] = projLonLat(lon, lat);
    // Alte Angriffe ausblenden: Deckkraft nach Alter des juengsten Ereignisses.
    const newest = Math.max(...c.items.map((a) => a.lastSeen || 0), 0);
    const ageFrac = newest ? Math.min((now - newest) / rangeMs, 1) : 1;
    const op = (0.9 - ageFrac * 0.65).toFixed(2); // frisch ~0.9, alt ~0.25
    const isRecent = newest && now - newest < 60000; // letzte Minute = Live
    // gebogene, klickbare Angriffslinie zum Server
    const mx = (x + sx) / 2, my = Math.min(y, sy) - 14;
    const arcLabel = c.n > 1 ? `${c.n} Angreifer-IPs (${c.count} Versuche)` : `Angriff von ${c.items[0].ip}`;
    const arc = el('path', { class: 'atk-arc' + (c.blocked ? ' blocked' : '') + (isRecent ? ' live' : ''), d: `M${x.toFixed(1)} ${y.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${sx.toFixed(1)} ${sy.toFixed(1)}`, opacity: op, tabindex: '0', role: 'button', 'aria-label': arcLabel });
    arc.addEventListener('click', () => showAttackDetail(c));
    arc.addEventListener('keydown', (e) => { if (e.key === 'Enter') showAttackDetail(c); });
    arcs.appendChild(arc);
    const r = Math.min(2 + Math.log2(1 + c.count) * 1.1, 7);
    const cls = c.blocked ? 'atk red' : 'atk orange';
    // Pulsring nur bei frischen (Live-)Angriffen - Neon-Effekt sparsam einsetzen.
    if (isRecent) {
      const ring = el('circle', { class: 'atk-ring' + (c.blocked ? ' red' : ' orange'), cx: x.toFixed(1), cy: y.toFixed(1), r: r.toFixed(1) });
      ring.appendChild(el('animate', { attributeName: 'r', values: `${r};${r + 4};${r}`, dur: '2.4s', repeatCount: 'indefinite' }));
      ring.appendChild(el('animate', { attributeName: 'opacity', values: '0.5;0;0.5', dur: '2.4s', repeatCount: 'indefinite' }));
      markers.appendChild(ring);
    }
    const label = c.n > 1 ? `${c.n} IPs (${c.count} Versuche)` : `${c.items[0].ip}`;
    const dot = el('circle', { class: cls, cx: x.toFixed(1), cy: y.toFixed(1), r: r.toFixed(1), opacity: op, tabindex: '0', role: 'button', 'aria-label': label });
    dot.appendChild(el('title', {})).textContent = label;
    dot.addEventListener('click', () => showAttackDetail(c));
    dot.addEventListener('keydown', (e) => { if (e.key === 'Enter') showAttackDetail(c); });
    markers.appendChild(dot);
    if (c.n > 1) {
      const txt = el('text', { class: 'atk-count', x: x.toFixed(1), y: (y + 1.3).toFixed(1), 'text-anchor': 'middle' });
      txt.textContent = String(c.n);
      markers.appendChild(txt);
    }
  }

  // Server als leuchtendes Schild
  const halo = el('circle', { class: 'srv-halo', cx: sx.toFixed(1), cy: sy.toFixed(1), r: '4' });
  halo.appendChild(el('animate', { attributeName: 'r', values: '4;9;4', dur: '2.6s', repeatCount: 'indefinite' }));
  halo.appendChild(el('animate', { attributeName: 'opacity', values: '0.6;0;0.6', dur: '2.6s', repeatCount: 'indefinite' }));
  srvG.appendChild(halo);
  srvG.appendChild(el('circle', { class: 'srv-node', cx: sx.toFixed(1), cy: sy.toFixed(1), r: '3' }));
  const st = el('text', { class: 'srv-label', x: sx.toFixed(1), y: (sy + 7).toFixed(1), 'text-anchor': 'middle' });
  st.textContent = 'SERVER';
  srvG.appendChild(st);

  // "Standort unbekannt"
  const u = $('#mapUnknown');
  if (u) {
    u.textContent = '';
    if (noGeo.length) {
      const span = document.createElement('span');
      span.className = 'muted tiny';
      span.textContent = `${noGeo.length} ${t('mapUnknownLoc')}: ${noGeo.slice(0, 5).map((a) => a.ip).join(', ')}${noGeo.length > 5 ? ' …' : ''}`;
      u.appendChild(span);
    }
  }
  const chip = $('#mapLiveChip');
  if (chip) chip.classList.toggle('stale', state.mapStale === true);
}

function showAttackDetail(cluster) {
  const box = $('#mapDetail');
  if (!box) return;
  box.textContent = '';
  box.classList.remove('hidden');
  const close = document.createElement('button');
  close.className = 'map-detail-close';
  close.textContent = '×';
  close.setAttribute('aria-label', 'schließen');
  close.addEventListener('click', () => box.classList.add('hidden'));
  box.appendChild(close);
  const items = cluster.items || [cluster];
  const head = document.createElement('div');
  head.className = 'md-head';
  head.textContent = items.length > 1 ? `${items.length} Angreifer in dieser Region` : items[0].ip;
  box.appendChild(head);
  for (const a of items.slice(0, 6)) {
    const g = a.geo || {};
    const b = (state.blocked || {})[a.ip];
    const row = document.createElement('div');
    row.className = 'md-row';
    const addKV = (k, v) => {
      const kv = document.createElement('div');
      kv.className = 'md-kv';
      const ks = document.createElement('span'); ks.className = 'md-k'; ks.textContent = k;
      const vs = document.createElement('span'); vs.className = 'md-v'; vs.textContent = v;
      kv.appendChild(ks); kv.appendChild(vs); row.appendChild(kv);
    };
    addKV('IP', a.ip);
    addKV(t('mdLocation'), g.city || g.country ? `${g.city ? g.city + ', ' : ''}${g.country || ''}` : t('mapUnknownLoc'));
    addKV(t('mdProvider'), g.org || g.isp || '–');
    addKV(t('mdType'), a.type || '–');
    addKV(t('mdAttempts'), a.count ? String(a.count) : '–');
    addKV(t('mdLast'), a.lastSeen ? fmtDateTime(new Date(a.lastSeen).toISOString()) : '–');
    addKV(t('mdStatus'), a.blocked ? t('mdBlocked') : t('mdSuspicious'));
    if (b && b.reason) addKV(t('mdReason'), b.reason);
    // Servnix-Reaktion: was wurde ausgeloest? + Verknuepfung zum passenden Incident.
    addKV(t('mdReaction'), a.blocked ? t('mdReactBlocked') : t('mdReactWatch'));
    const inc = (state.incidents || []).find((i) => i.entityType === 'sourceIp' && i.entityKey === a.ip);
    if (inc) {
      const link = document.createElement('button');
      link.className = 'btn btn-sm md-inc-link';
      link.textContent = `${t('mdOpenIncident')}: ${inc.ruleKey}`;
      link.addEventListener('click', () => {
        box.classList.add('hidden');
        const sec = document.getElementById('incidentSection');
        if (sec) sec.scrollIntoView({ behavior: 'smooth' });
      });
      row.appendChild(link);
    }
    box.appendChild(row);
    // Entsperren-Button (manuell, mit Bestaetigung) wenn blockiert
    if (a.blocked) {
      const ub = document.createElement('button');
      ub.className = 'btn btn-sm';
      ub.textContent = t('unblockBtn');
      ub.addEventListener('click', () => mapUnblockIp(a.ip));
      box.appendChild(ub);
    }
  }
  const note = document.createElement('div');
  note.className = 'muted tiny';
  note.textContent = t('geoEstimate');
  box.appendChild(note);
}

async function mapUnblockIp(ip) {
  if (!window.confirm(t('unblockConfirm', { ip }))) return;
  try {
    const r = await api('/api/blocklist/' + encodeURIComponent(ip), { method: 'DELETE' });
    toast(r && r.ok ? `${ip} ${t('unblocked')}` : (r && r.error) || t('unblockFail'), r && r.ok ? 'ok' : 'danger');
  } catch (e) { toast(`${t('error')}: ${e.message}`, 'danger'); }
}

/* =========================================================================
   Grosser Schutzstatus (Agent) - /api/v1/agent/status
   ========================================================================= */
const STATUS_TEXT = {
  protected: ['Geschützt', 'Protected'], limited: ['Schutz eingeschränkt', 'Limited protection'],
  attack: ['Angriff erkannt', 'Attack detected'], emergency: ['Notfall-Lockdown', 'Emergency lockdown'],
  agent_down: ['Agent ausgefallen', 'Agent down'], stale: ['Daten veraltet', 'Data stale'],
  agent_stale: ['Heartbeat veraltet', 'Heartbeat stale'], agent_not_installed: ['Agent nicht installiert', 'Agent not installed'],
  agent_unreachable: ['Agent nicht erreichbar', 'Agent unreachable'], agent_unknown: ['Agent-Zustand unbekannt', 'Agent state unknown'],
  connlost: ['Verbindung zum Agent verloren', 'Connection to agent lost'], unknown: ['Status unbekannt', 'Status unknown'],
};
function fmtAgo(iso) {
  if (!iso) return '–';
  const d = Date.parse(iso);
  if (!Number.isFinite(d)) return '–';
  const s = Math.round((Date.now() - d) / 1000);
  if (s < 60) return t('justNow');
  if (s < 3600) return `${Math.floor(s / 60)} ${t('minAgo')}`;
  if (s < 86400) return `${Math.floor(s / 3600)} ${t('hAgo')}`;
  return new Date(d).toLocaleString(lang === 'de' ? 'de-DE' : 'en-GB');
}
function renderAgentStatus(s) {
  const hero = $('#statusHero');
  if (!hero || !s) return;
  state.lastStatus = s;
  hero.dataset.agentStatus = s.status || 'unknown';
  applyHeroFrame();
  const protCard = $('#shProtCard');
  if (protCard) protCard.dataset.state = s.status || 'unknown';
  const txt = (STATUS_TEXT[s.status] || STATUS_TEXT.unknown)[lang === 'de' ? 0 : 1];
  $('#shHeadline').textContent = txt;
  const sub = {
    protected: t('shSubProtected'), limited: t('shSubLimited'), attack: t('shSubAttack'),
    emergency: t('shSubEmergency'), agent_down: t('shSubDown'), stale: t('shSubStale'), connlost: t('shSubConn'),
    agent_stale: t('shSubAgentStale'), agent_not_installed: t('shSubNotInstalled'), agent_unreachable: t('shSubUnreachable'), agent_unknown: t('shSubUnknown'),
  }[s.status] || '';
  $('#shSub').textContent = sub;
  { const k = `shAgent_${s.agentState}`; $('#shAgent').textContent = s.agentState && t(k) !== k ? t(k) : (s.agentRunning ? t('shRunning') : t('shStopped')); }
  { const k = `pmode_${s.protectionMode}`; $('#shMode').textContent = s.protectionMode && t(k) !== k ? t(k) : (s.protectionModeLabel || s.protectionMode || '–'); }
  { const w = $('#shModeWarn'); if (w) { const k = `modeWarn_${s.protectionMode}`; const on = t(k) !== k; w.hidden = !on; w.textContent = on ? t(k) : ''; } }
  $('#shIncidents').textContent = s.activeIncidents != null ? s.activeIncidents : '–';
  { const c = $('#ofCritical'); if (c) c.textContent = s.seriousIncidents != null ? s.seriousIncidents : '–'; }
  $('#shBlocked').textContent = s.blockedIps != null ? s.blockedIps : '–';
  $('#shHeartbeat').textContent = s.agentRunning ? fmtAgo(s.lastHeartbeat)
    : (s.lastHeartbeat ? `${fmtAgo(s.lastHeartbeat)} (${t('shHbStale')})` : (s.agentState ? t(`shAgent_${s.agentState}`) : t('shStopped')));
  const la = s.lastAction;
  $('#shLastAction').textContent = la ? `${la.kind}${la.rolledBack ? ' ↩' : ''}` : t('shNoAction');
  $('#shServer').textContent = (s.serverId || '–') + (s.publicIp ? ` · ${s.publicIp}` : '');
  $('#shUpdated').textContent = fmtAgo(s.at);
}
// Kombiniert Agent-Risiko und Konfigurations-Risiko zu EINEM ehrlichen Rahmen.
// Rot (attack/emergency) nur bei echtem, vom Agenten erkanntem Angriff/Notfall.
// Konfigurationsprobleme (niedriger Score) kappen bei Orange (Warnung), nie Rot.
function applyHeroFrame() {
  const hero = $('#statusHero');
  if (!hero) return;
  const agent = hero.dataset.agentStatus || 'unknown';
  const cfg = hero.dataset.cfgLevel || '';
  let frame;
  if (agent === 'attack' || agent === 'emergency') frame = agent;                 // echter Angriff -> rot
  else if (agent === 'agent_down' || agent === 'stale' || agent === 'connlost') frame = agent; // grau/neutral
  else if (/^agent_(stale|not_installed|unreachable|unknown)$/.test(agent)) frame = agent === 'agent_stale' ? 'stale' : 'agent_down'; // nie gruen
  else if (agent === 'limited') frame = 'limited';                                // Agent meldet Einschränkung
  else if (cfg === 'critical' || cfg === 'medium') frame = 'limited';             // Config-Risiko -> Warnung (orange)
  else if (agent === 'protected') frame = 'protected';
  else frame = 'unknown';
  hero.dataset.status = frame;
}
function markStatusStale(kind) {
  const hero = $('#statusHero');
  if (!hero) return;
  const agent = hero.dataset.agentStatus || 'unknown';
  // bei Verbindungsverlust NIE gruen zeigen, aber echten Angriff nicht ueberschreiben
  if (!['attack', 'emergency'].includes(agent)) {
    hero.dataset.agentStatus = kind || 'stale';
    applyHeroFrame();
    $('#shHeadline').textContent = (STATUS_TEXT[kind || 'stale'] || STATUS_TEXT.stale)[lang === 'de' ? 0 : 1];
    $('#shSub').textContent = kind === 'connlost' ? t('shSubConn') : t('shSubStale');
  }
  state.mapStale = true;
}
async function loadAgentStatus() {
  try {
    renderAgentStatus(await api('/api/v1/agent/status'));
    state.mapStale = false;
  } catch {
    markStatusStale('connlost');
  }
}

/* Sicherheitszustand (aus dem Security-Score) - klar GETRENNT vom Schutzsystem-
   Status: ein laufender Agent bedeutet nicht, dass der Server sicher ist. */
function renderSecurityState(score) {
  const card = $('#shSecCard');
  if (!card || !score) return;
  const parsed = Number(score.scoreOutOf10);
  const hasScore = Number.isFinite(parsed);
  const v = hasScore ? parsed : 0;
  const n = (score.findings || []).length;
  const complete = score.assessmentStatus === 'complete';
  // Ein teilweiser Scan darf niemals als vollstaendig gruen erscheinen.
  const level = complete && v >= 8 ? 'good' : v >= 5 || !hasScore ? 'medium' : 'critical';
  card.dataset.state = level;
  const hl = $('#shSecHeadline');
  if (hl) hl.textContent = `${t('sec_' + level)} · ${hasScore ? v.toFixed(1) : '–'}/10`;
  const sub = $('#shSecSub');
  const unknown = Array.isArray(score.unverified) ? score.unverified.length : 0;
  if (sub) {
    const findingsText = n > 0 ? `${n} ${t('secOpenProblems')}` : t('secNoProblems');
    sub.textContent = unknown > 0 ? `${findingsText} · ${unknown} ${t('scoreUnverified')}` : findingsText;
  }
  // Rahmen aus höchstem tatsächlichen Risiko ableiten: Config-Probleme erzeugen
  // höchstens eine Warnung (orange), nie einen roten Angriffsrahmen.
  const hero = $('#statusHero');
  if (hero) { hero.dataset.cfgLevel = level; applyHeroFrame(); }
}

/* ===== Aktive Incidents / Timeline ===== */
const SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
async function loadIncidents() {
  try { renderIncidents((await api('/api/v1/incidents?limit=40')).incidents || []); } catch { /* ignorieren */ }
}
function renderIncidents(list) {
  state.incidents = list || [];
  const box = $('#incidentList');
  const countEl = $('#incidentCount');
  if (!box) return;
  const active = list.filter((i) => ['open', 'investigating'].includes(i.status));
  if (countEl) countEl.textContent = active.length ? `${active.length} ${t('incActive')}` : t('incNone');
  box.textContent = '';
  if (!list.length) {
    const p = document.createElement('p');
    p.className = 'muted small empty-state';
    p.textContent = t('incidentsEmpty');
    box.appendChild(p);
    return;
  }
  for (const inc of list.slice(0, 30)) {
    const row = document.createElement('div');
    row.className = 'incident-row sev-' + (inc.severity || 'info') + (['resolved', 'false-positive'].includes(inc.status) ? ' done' : '');
    const dot = document.createElement('span');
    dot.className = 'inc-sev-dot';
    row.appendChild(dot);
    const body = document.createElement('div');
    body.className = 'inc-body';
    const line1 = document.createElement('div');
    line1.className = 'inc-line1';
    const title = document.createElement('strong');
    title.textContent = inc.ruleKey || 'incident';
    const sev = document.createElement('span');
    sev.className = 'inc-badge';
    sev.textContent = (inc.severity || 'info') + ' · ' + Math.round((inc.confidence || 0) * 100) + '%';
    line1.appendChild(title); line1.appendChild(sev);
    body.appendChild(line1);
    const line2 = document.createElement('div');
    line2.className = 'inc-line2 muted small';
    line2.textContent = `${inc.entityType || ''}: ${inc.entityKey || ''} · ${fmtAgo(inc.updatedAt || inc.createdAt)} · ${t('incStatus')}: ${inc.status}`;
    body.appendChild(line2);
    if (inc.reasoning) {
      const why = document.createElement('div');
      why.className = 'inc-why muted tiny';
      why.textContent = inc.reasoning;
      body.appendChild(why);
    }
    row.appendChild(body);
    box.appendChild(row);
  }
}

/* ===== Maßnahmen-Center (Aktionen + Rollback) ===== */
// --- Massnahmen-Center: Filter/Suche/Einklappen/Detail (nur Darstellung) ---
let actionStatusFilter = 'all';
let actionQuery = '';
let actionCollapseOld = true;
const AC_RECENT = 5; // so viele juengste Aktionen immer offen; aeltere werden eingeklappt
const AC_CRITICAL = new Set(['failed', 'rolledback']); // kritisch: nie einklappen

async function loadActions() {
  if (!state.actions) { state.actionsState = 'loading'; renderActions(); }
  try {
    state.actions = (await api('/api/v1/actions?limit=100')).actions || [];
    state.actionsState = 'ok';
    renderActions();
    renderFirewallControlStatus();
  } catch {
    state.actionsState = 'error';
    renderActions();
    renderFirewallControlStatus();
  }
}

// Ordnet einer Aktion die zum Ziel (IP) passende Incident-ID zu – fuer Suche/Detail.
function incidentIdForAction(a) {
  const ip = a.target || (a.params && a.params.ip);
  if (!ip) return null;
  const inc = (state.incidents || []).find((i) => i.entityType === 'sourceIp' && i.entityKey === ip);
  return inc ? inc.incidentId : null;
}

function actionMatchesQuery(a, q) {
  if (!q) return true;
  const ip = a.target || (a.params && a.params.ip) || '';
  const incId = incidentIdForAction(a) || '';
  return [a.actionId, ip, incId, a.kind].filter(Boolean).some((v) => String(v).toLowerCase().includes(q));
}

function acStatusLabel(s) {
  return { proposed: t('acfProposed'), applied: t('acfApplied'), failed: t('acfFailed'), rolledback: t('acfRolledback'), expired: t('acfExpired') }[s] || s;
}

function emptyState(box, variant, titleKey, hintKey) {
  const d = document.createElement('div');
  d.className = 'empty-state es-' + variant;
  const tt = document.createElement('div'); tt.className = 'es-title'; tt.textContent = t(titleKey);
  d.appendChild(tt);
  if (hintKey) { const h = document.createElement('div'); h.className = 'es-hint muted small'; h.textContent = t(hintKey); d.appendChild(h); }
  box.appendChild(d);
}

function renderActions() {
  const box = $('#actionsList');
  if (!box) return;
  box.textContent = '';
  if (state.actionsState === 'loading' && !state.actions) { emptyState(box, 'loading', 'stLoading', 'stLoadingHint'); return; }
  if (state.actionsState === 'error') { emptyState(box, 'error', 'stError', 'stErrorHint'); return; }
  const all = state.actions || [];
  const q = actionQuery.trim().toLowerCase();
  // Filtern (Status + Suche). Es wird NICHTS geloescht – nur die Anzeige gefiltert.
  const filtered = all.filter((a) => (actionStatusFilter === 'all' || a.status === actionStatusFilter) && actionMatchesQuery(a, q));
  if (!filtered.length) {
    if (all.length) emptyState(box, 'nomatch', 'acNoMatch', null);
    else emptyState(box, 'empty', 'actionsEmptyTitle', 'actionsEmptyHint');
    return;
  }
  // Einklappen: juengste AC_RECENT + alle kritischen offen; der Rest hinter Toggle.
  let shownCount = 0;
  const older = [];
  for (const a of filtered) {
    const isCritical = AC_CRITICAL.has(a.status);
    if (actionCollapseOld && !isCritical && shownCount >= AC_RECENT) { older.push(a); continue; }
    box.appendChild(actionCard(a));
    shownCount++;
  }
  if (older.length) {
    const wrap = document.createElement('div');
    wrap.className = 'ac-older-wrap';
    const toggle = document.createElement('button');
    toggle.className = 'btn btn-sm ac-older-toggle';
    toggle.textContent = t('acShowOlder', { n: older.length });
    const olderBox = document.createElement('div');
    olderBox.className = 'ac-older hidden';
    older.forEach((a) => olderBox.appendChild(actionCard(a)));
    toggle.addEventListener('click', () => {
      olderBox.classList.toggle('hidden');
      toggle.textContent = olderBox.classList.contains('hidden') ? t('acShowOlder', { n: older.length }) : t('acHideOlder');
    });
    wrap.appendChild(toggle); wrap.appendChild(olderBox);
    box.appendChild(wrap);
  }
}

function actionCard(a) {
  const card = document.createElement('div');
  card.className = 'action-card st-' + a.status;
  const h = document.createElement('div');
  h.className = 'ac-head';
  const kind = document.createElement('strong');
  kind.textContent = a.kind;
  const badge = document.createElement('span');
  badge.className = 'ac-badge ' + a.status;
  badge.textContent = acStatusLabel(a.status);
  h.appendChild(kind); h.appendChild(badge);
  card.appendChild(h);
  const meta = document.createElement('div');
  meta.className = 'ac-meta muted small';
  meta.textContent = [
    a.target ? `${t('acTarget')}: ${a.target}` : null,
    a.mode ? `${t('acMode')}: ${a.mode}` : null,
    a.status === 'applied' && a.expiresAt ? `${t('acExpires')}: ${fmtAgo(a.expiresAt)}` : null,
    fmtAgo(a.timestamp),
  ].filter(Boolean).join(' · ');
  card.appendChild(meta);
  // Detail-Umschalter
  const detailBtn = document.createElement('button');
  detailBtn.className = 'btn btn-sm ac-detail-btn';
  detailBtn.textContent = t('acShowDetail');
  detailBtn.setAttribute('aria-label', `${t('acShowDetail')}: ${a.kind}`);
  detailBtn.setAttribute('aria-expanded', 'false');
  const detail = buildActionDetail(a);
  detail.classList.add('hidden');
  detailBtn.addEventListener('click', () => {
    const hidden = detail.classList.toggle('hidden');
    detailBtn.textContent = hidden ? t('acShowDetail') : t('acHideDetail');
    detailBtn.setAttribute('aria-expanded', String(!hidden));
  });
  card.appendChild(detailBtn);
  card.appendChild(detail);
  return card;
}

function buildActionDetail(a) {
  const d = document.createElement('div');
  d.className = 'ac-detailbox';
  const kv = (k, v) => {
    const row = document.createElement('div');
    row.className = 'ac-kv';
    const kk = document.createElement('span'); kk.className = 'ac-k'; kk.textContent = k;
    const vv = document.createElement('span'); vv.className = 'ac-v'; vv.textContent = v;
    row.appendChild(kk); row.appendChild(vv); d.appendChild(row);
  };
  kv(t('acId'), a.actionId);
  kv(t('acStatusLbl'), acStatusLabel(a.status));
  const incId = incidentIdForAction(a);
  if (incId) kv(t('acIncident'), incId);
  if (a.reason) kv(t('acReason'), a.reason);
  if (typeof a.confidence === 'number') kv(t('acConfidence'), Math.round(a.confidence * 100) + '%');
  // Beweise
  if (Array.isArray(a.evidence) && a.evidence.length) {
    const row = document.createElement('div'); row.className = 'ac-kv ac-ev';
    const kk = document.createElement('span'); kk.className = 'ac-k'; kk.textContent = t('acEvidence');
    const ul = document.createElement('ul'); ul.className = 'ac-ev-list';
    a.evidence.forEach((e) => { const li = document.createElement('li'); li.textContent = typeof e === 'string' ? e : JSON.stringify(e); ul.appendChild(li); });
    row.appendChild(kk); row.appendChild(ul); d.appendChild(row);
  }
  kv(t('acHealthcheck'), a.healthcheck === 'ok' ? t('acHcOk') : a.healthcheck === 'failed' ? t('acHcFail') : t('acHcNa'));
  kv(t('acBackupLbl'), a.backup ? JSON.stringify(a.backup) : t('acNoBackup'));
  kv(t('acExpiry'), a.expiresAt ? fmtDateTime(a.expiresAt) : t('acNoExpiry'));
  if (a.detail) kv(t('acNote'), a.detail);
  // Rollback nur fuer angewandte, nicht zurueckgerollte Aktionen
  if (a.status === 'applied') {
    const warn = document.createElement('p');
    warn.className = 'ac-risk';
    warn.textContent = t('acRiskWarn');
    d.appendChild(warn);
    const rb = document.createElement('button');
    rb.className = 'btn btn-sm btn-danger';
    rb.textContent = t('acRollback');
    rb.setAttribute('aria-label', `${t('acRollback')}: ${a.kind} ${a.target || ''}`.trim());
    rb.addEventListener('click', () => doRollback(a));
    d.appendChild(rb);
  }
  return d;
}

async function doRollback(a) {
  // Manuelles Rollback: Bestaetigung inkl. Risikohinweis.
  if (!window.confirm(t('acRollbackConfirm', { kind: a.kind }) + '\n\n' + t('acRiskWarn'))) return;
  try {
    const r = await api('/api/v1/actions/' + encodeURIComponent(a.actionId) + '/rollback', { method: 'POST' });
    if (r && r.ok) {
      toast(r.alreadyRolledBack ? t('acAlreadyRolled') : t('acRolledBackOk'), 'ok');
    } else {
      // Sichtbare Fehlermeldung, wenn ein Rollback nicht moeglich ist.
      toast(`${t('acRollbackFail')}: ${(r && r.error) || (r && r.detail) || t('error')}`, 'danger');
    }
    loadActions();
    loadAgentStatus();
  } catch (e) {
    toast(`${t('acRollbackFail')}: ${e.message}`, 'danger');
  }
}

/* =====================================================================
   Firewall-Ansicht: Port-Inventar (echte, serverseitig klassifizierte Daten)
   Das Frontend filtert/sortiert/zeigt nur an - keine Sicherheitslogik hier.
   ===================================================================== */
const fwFilters = { query: '', category: 'all', risk: 'all', proto: 'all', sort: 'port' };
const FW_CAT = { public: 'fwCatPublic', lan: 'fwCatLan', loopback: 'fwCatLoopback', container: 'fwCatContainer', unexpected: 'fwCatUnexpected', blocked: 'fwCatBlocked' };
const FW_RISK_RANK = { info: 0, low: 1, medium: 2, high: 3 };
const FW_PURPOSE = {
  service: 'fwPurposeService', management: 'fwPurposeMgmt', dashboard: 'fwPurposeDash',
  loopback: 'fwPurposeLoopback', container: 'fwPurposeContainer', unverified: 'fwPurposeUnverified',
};

// Sichere, bewusst kleine Profile. Sie erzeugen keine Regel und fuehren keinen
// Befehl aus; jede einzelne Freigabe landet erst im normalen Command-Center mit
// Vorpruefung, Passwort/MFA und expliziter Bestaetigung.
const FW_PROFILES = Object.freeze([
  { id: 'web', labelKey: 'fwProfileWeb', descKey: 'fwProfileWebDesc', ports: [{ proto: 'tcp', port: 80 }, { proto: 'tcp', port: 443 }, { proto: 'udp', port: 443 }] },
  { id: 'mail', labelKey: 'fwProfileMail', descKey: 'fwProfileMailDesc', ports: [25, 110, 143, 465, 587, 993, 995, 4190].map((port) => ({ proto: 'tcp', port })) },
  { id: 'wireguard', labelKey: 'fwProfileWireguard', descKey: 'fwProfileWireguardDesc', ports: [] },
  { id: 'dns', labelKey: 'fwProfileDns', descKey: 'fwProfileDnsDesc', warningKey: 'fwProfileDnsWarn', ports: [{ proto: 'tcp', port: 53 }, { proto: 'udp', port: 53 }, { proto: 'tcp', port: 853 }] },
]);
let fwProfileId = null;

function detectedWireguardPorts() {
  const ports = (state.fw && Array.isArray(state.fw.ports)) ? state.fw.ports : [];
  return [...new Map(ports
    .filter((p) => p.proto === 'udp' && /wireguard|\bwg\b/i.test([p.process, p.unit, p.service, p.container].filter(Boolean).join(' ')))
    .map((p) => [`udp:${p.port}`, { proto: 'udp', port: Number(p.port), detected: true }])).values()];
}

function profileButton(label, active, onClick) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'btn btn-sm fw-profile-button' + (active ? ' active' : '');
  button.textContent = label;
  button.setAttribute('aria-pressed', String(active));
  button.addEventListener('click', onClick);
  return button;
}

function prepareProfileRule(proto, port) {
  const n = Number(port);
  if (!Number.isInteger(n) || n < 1 || n > 65535) { toast(t('invalidPort'), 'danger'); return; }
  openCommandCenter('firewall-public-add', { proto, port: String(n) });
}

function renderFirewallProfiles() {
  const buttons = $('#fwProfileButtons');
  const detail = $('#fwProfileDetail');
  if (!buttons || !detail) return;
  buttons.textContent = '';
  for (const profile of FW_PROFILES) {
    buttons.appendChild(profileButton(t(profile.labelKey), fwProfileId === profile.id, () => {
      fwProfileId = fwProfileId === profile.id ? null : profile.id;
      renderFirewallProfiles();
    }));
  }
  if (!fwProfileId) { detail.classList.add('hidden'); return; }
  const profile = FW_PROFILES.find((p) => p.id === fwProfileId);
  if (!profile) { fwProfileId = null; detail.classList.add('hidden'); return; }
  detail.classList.remove('hidden');
  $('#fwProfileName').textContent = t(profile.labelKey);
  $('#fwProfileDescription').textContent = t(profile.descKey);
  const warning = $('#fwProfileWarning');
  if (profile.warningKey) { warning.textContent = t(profile.warningKey); warning.classList.remove('hidden'); }
  else { warning.textContent = ''; warning.classList.add('hidden'); }
  const list = $('#fwProfilePorts');
  list.textContent = '';
  let entries = profile.id === 'wireguard' ? detectedWireguardPorts() : profile.ports;
  if (!entries.length && profile.id === 'wireguard') {
    const empty = document.createElement('p'); empty.className = 'muted small'; empty.textContent = t('fwProfileNoDetected'); list.appendChild(empty);
  }
  for (const entry of entries) {
    const row = document.createElement('div'); row.className = 'fw-profile-port';
    const label = document.createElement('span'); label.className = 'mono'; label.textContent = `${entry.proto.toUpperCase()} ${entry.port}`;
    if (entry.detected) { const badge = document.createElement('span'); badge.className = 'fw-profile-detected'; badge.textContent = t('fwProfileDetected'); row.appendChild(label); row.appendChild(badge); }
    else row.appendChild(label);
    const button = document.createElement('button'); button.type = 'button'; button.className = 'btn btn-sm'; button.textContent = t('fwProfilePrepare');
    button.addEventListener('click', () => prepareProfileRule(entry.proto, entry.port));
    row.appendChild(button); list.appendChild(row);
  }
  if (profile.id === 'wireguard') {
    const custom = document.createElement('div'); custom.className = 'fw-profile-custom';
    const input = document.createElement('input'); input.type = 'number'; input.min = '1'; input.max = '65535'; input.inputMode = 'numeric'; input.placeholder = '51820'; input.setAttribute('aria-label', t('fwProfileCustomPort'));
    const button = document.createElement('button'); button.type = 'button'; button.className = 'btn btn-sm'; button.textContent = t('fwProfilePrepare');
    button.addEventListener('click', () => prepareProfileRule('udp', input.value));
    custom.appendChild(input); custom.appendChild(button); list.appendChild(custom);
  }
}

function isFirewallAction(action) {
  return /firewall|port|honeypot|nftables|block[_-]?ip/i.test(`${action && action.kind || ''} ${action && action.reason || ''}`);
}

function renderFirewallControlStatus() {
  const policy = $('#fwPolicyState');
  const exposure = $('#fwExposureState');
  const pending = $('#fwPendingState');
  const recent = $('#fwRecentActions');
  const fw = state.fw;
  if (policy) {
    const active = fw && typeof fw.firewallActive === 'boolean' ? fw.firewallActive : null;
    policy.textContent = active === true ? t('fwPolicyActive') : active === false ? t('fwPolicyInactive') : t('fwPolicyUnknown');
    policy.className = active === true ? 'status-ok' : active === false ? 'status-bad' : 'status-warn';
  }
  if (exposure) {
    const n = fw && fw.summary && Number.isFinite(Number(fw.summary.unexpected)) ? Number(fw.summary.unexpected) : null;
    exposure.textContent = n == null ? t('fwExposureUnknown') : n ? t('fwExposureWarn', { n }) : t('fwExposureSafe');
    exposure.className = n == null ? 'status-warn' : n ? 'status-warn' : 'status-ok';
  }
  const actions = (state.actions || []).filter(isFirewallAction);
  const open = actions.filter((a) => a.status === 'proposed').length;
  if (pending) { pending.textContent = open ? t('fwPendingCount', { n: open }) : t('fwPendingNone'); pending.className = open ? 'status-warn' : 'status-ok'; }
  if (!recent) return;
  recent.textContent = '';
  if (!state.actions) { recent.textContent = t('fwRecentUnknown'); return; }
  if (!actions.length) { recent.textContent = t('fwRecentEmpty'); return; }
  actions.slice(0, 4).forEach((a) => {
    const row = document.createElement('div'); row.className = 'fw-recent-row';
    const kind = document.createElement('strong'); kind.textContent = a.kind || 'firewall';
    const meta = document.createElement('span'); meta.className = 'muted small'; meta.textContent = `${acStatusLabel(a.status)} · ${fmtAgo(a.timestamp)}`;
    row.appendChild(kind); row.appendChild(meta); recent.appendChild(row);
  });
}

async function loadFirewall() {
  if (!state.fw) { state.fwState = 'loading'; renderFirewall(); }
  try {
    const r = await api('/api/v1/firewall/ports');
    state.fw = r;
    state.fwState = r.available ? 'ok' : 'unavailable';
    renderFirewall();
  } catch {
    state.fwState = 'error';
    renderFirewall();
  }
}

function fwFilterSort(list) {
  const q = fwFilters.query.trim().toLowerCase();
  let out = (list || []).filter((p) => {
    if (fwFilters.category !== 'all' && p.category !== fwFilters.category) return false;
    if (fwFilters.risk !== 'all' && p.risk !== fwFilters.risk) return false;
    if (fwFilters.proto !== 'all' && p.proto !== fwFilters.proto) return false;
    if (!q) return true;
    return [p.port, p.process, p.user, p.unit, p.host, p.container, p.pid, p.service]
      .filter((v) => v != null).some((v) => String(v).toLowerCase().includes(q));
  });
  const key = fwFilters.sort;
  out = out.slice().sort((a, b) => {
    if (key === 'risk') return (FW_RISK_RANK[b.risk] - FW_RISK_RANK[a.risk]) || (a.port - b.port);
    if (key === 'process') return String(a.process || '').localeCompare(String(b.process || '')) || a.port - b.port;
    if (key === 'user') return String(a.user || '').localeCompare(String(b.user || '')) || a.port - b.port;
    if (key === 'category') return String(a.category).localeCompare(String(b.category)) || a.port - b.port;
    return a.port - b.port;
  });
  return out;
}

function fwRiskBadge(risk) {
  const span = document.createElement('span');
  span.className = 'fw-risk fw-risk-' + risk;
  span.textContent = t('fwRisk' + risk.charAt(0).toUpperCase() + risk.slice(1));
  return span;
}
function fwCatBadge(cat) {
  const span = document.createElement('span');
  span.className = 'fw-cat fw-cat-' + cat;
  span.textContent = t(FW_CAT[cat] || cat);
  return span;
}

function renderFirewall() {
  const body = $('#fwPortsBody');
  const stateBox = $('#fwPortsState');
  const sumBox = $('#fwSummary');
  const info = $('#fwScanInfo');
  if (!body || !stateBox) return;
  renderFirewallProfiles();
  renderFirewallControlStatus();
  body.textContent = '';
  stateBox.textContent = '';
  if (sumBox) sumBox.textContent = '';

  // Echte Zustände: Laden / Fehler / nicht verfügbar / keine Daten / ok
  if (state.fwState === 'loading' && !state.fw) { emptyState(stateBox, 'loading', 'stLoading', 'stLoadingHint'); return; }
  if (state.fwState === 'error') { emptyState(stateBox, 'error', 'stError', 'stErrorHint'); return; }
  if (state.fwState === 'unavailable') {
    emptyState(stateBox, 'empty', 'fwUnavailTitle', 'fwUnavailHint');
    if (info) info.textContent = '';
    return;
  }
  const fw = state.fw || {};
  const ports = fw.ports || [];
  if (info) {
    const age = fw.scannedAt ? fmtAgo(fw.scannedAt) : '';
    info.textContent = [age ? `${t('fwScanned')}: ${age}` : '', fw.privileged === false ? t('fwNoRoot') : ''].filter(Boolean).join(' · ');
  }
  // Übersicht
  if (sumBox && fw.summary) {
    const tiles = [
      ['total', fw.summary.total], ['public', fw.summary.public], ['loopback', fw.summary.loopback],
      ['container', fw.summary.container], ['unexpected', fw.summary.unexpected],
    ];
    for (const [k, v] of tiles) {
      const tile = document.createElement('div');
      tile.className = 'fw-sum-tile fw-sum-' + k;
      const num = document.createElement('div'); num.className = 'fw-sum-n'; num.textContent = v != null ? v : '0';
      const lbl = document.createElement('div'); lbl.className = 'fw-sum-l'; lbl.textContent = t('fwSum_' + k);
      tile.appendChild(num); tile.appendChild(lbl); sumBox.appendChild(tile);
    }
  }
  if (!ports.length) { emptyState(stateBox, 'empty', 'fwEmptyTitle', 'fwEmptyHint'); return; }
  const rows = fwFilterSort(ports);
  if (!rows.length) { emptyState(stateBox, 'nomatch', 'fwNoMatch', null); return; }
  for (const p of rows) {
    const tr = document.createElement('tr');
    tr.className = 'fw-row risk-' + p.risk;
    tr.tabIndex = 0;
    tr.setAttribute('role', 'button');
    tr.setAttribute('aria-label', `Port ${p.port} ${p.proto}, ${t(FW_CAT[p.category] || p.category)}`);
    const td = (child) => { const c = document.createElement('td'); if (typeof child === 'string') c.textContent = child; else c.appendChild(child); tr.appendChild(c); };
    td(String(p.port));
    td(p.proto.toUpperCase() + (p.family === 6 ? ' · IPv6' : ''));
    td(fwCatBadge(p.category));
    td(p.verified ? (p.process || '–') : t('fwUnverifiedShort'));
    td(p.user || '–');
    td(p.host);
    td(fwRiskBadge(p.risk));
    tr.addEventListener('click', () => showPortDetail(p));
    tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') showPortDetail(p); });
    body.appendChild(tr);
  }
}

function showPortDetail(p) {
  const box = $('#fwDetail');
  if (!box) return;
  box.textContent = '';
  box.classList.remove('hidden');
  const head = document.createElement('div'); head.className = 'fw-detail-head';
  const title = document.createElement('strong'); title.textContent = `${p.proto.toUpperCase()} ${p.port}`;
  head.appendChild(title); head.appendChild(fwCatBadge(p.category)); head.appendChild(fwRiskBadge(p.risk));
  const close = document.createElement('button'); close.className = 'fw-detail-close'; close.setAttribute('aria-label', t('close')); close.textContent = '✕';
  close.addEventListener('click', () => box.classList.add('hidden'));
  head.appendChild(close);
  box.appendChild(head);
  const kv = (k, v) => { const r = document.createElement('div'); r.className = 'fw-kv'; const a = document.createElement('span'); a.className = 'fw-k'; a.textContent = k; const b = document.createElement('span'); b.className = 'fw-v'; b.textContent = v; r.appendChild(a); r.appendChild(b); box.appendChild(r); };
  // Warum offen
  const purpose = document.createElement('p'); purpose.className = 'fw-why';
  purpose.textContent = t(FW_PURPOSE[p.purposeKey] || 'fwPurposeService', { port: p.port, svc: p.service || p.process || '?' });
  box.appendChild(purpose);
  kv(t('fwDetBinding'), t('fwBind_' + p.binding));
  kv(t('fwDetReach'), t('fwReach_' + p.reachability));
  kv(t('fwDetProc'), p.verified ? `${p.process || '?'}${p.pid ? ' (PID ' + p.pid + ')' : ''}` : t('fwUnverified'));
  kv(t('fwDetUser'), p.user || '–');
  kv(t('fwDetUnit'), p.unit || '–');
  kv(t('fwDetContainer'), p.container || '–');
  kv(t('fwDetAddr'), p.host);
  kv(t('fwDetFamily'), 'IPv' + p.family);
  kv(t('fwDetSource'), 'ss -tulnp · /proc');
  kv(t('fwDetScan'), state.fw && state.fw.scannedAt ? fmtDateTime(state.fw.scannedAt) : '–');
  if (!p.verified) { const w = document.createElement('p'); w.className = 'fw-unverified-note'; w.textContent = t('fwUnverifiedNote'); box.appendChild(w); }
  // Schließen-Vorschau (nur für erreichbare, nicht geschützte Ports sinnvoll)
  const closeBtn = document.createElement('button');
  closeBtn.className = 'btn btn-sm btn-danger fw-close-btn';
  closeBtn.textContent = t('fwClosePreview');
  closeBtn.addEventListener('click', () => closePortFlow(p));
  box.appendChild(closeBtn);
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function closePortFlow(p) {
  try {
    const r = await api('/api/v1/firewall/close/preview', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ port: p.port, proto: p.proto }) });
    if (!r || !r.available) { toast(`${t('fwCloseFail')}: ${(r && r.error) || t('error')}`, 'danger'); return; }
    showClosePreview(p, r.preview);
  } catch (e) { toast(`${t('fwCloseFail')}: ${e.message}`, 'danger'); }
}

function showClosePreview(p, prev) {
  // Modal: zeigt NUR die Vorschau. Ausführung nur nach Bestätigung über die
  // sichere Aktions-/Helper-API; geschützte Ports (SSH/Management/Dashboard) werden verweigert.
  const overlay = document.createElement('div');
  overlay.className = 'fw-modal-overlay';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  const modal = document.createElement('div'); modal.className = 'fw-modal';
  const h = document.createElement('h3'); h.textContent = t('fwCloseTitle', { port: prev.port, proto: String(prev.proto).toUpperCase() });
  modal.appendChild(h);
  const addP = (cls, txt) => { const el = document.createElement('p'); el.className = cls; el.textContent = txt; modal.appendChild(el); };
  const kv = (k, v) => { const r = document.createElement('div'); r.className = 'fw-kv'; const a = document.createElement('span'); a.className = 'fw-k'; a.textContent = k; const b = document.createElement('span'); b.className = 'fw-v'; b.textContent = v; r.appendChild(a); r.appendChild(b); modal.appendChild(r); };
  kv(t('fwRule'), prev.rule);
  kv(t('fwAffected'), prev.affectedService || prev.affectedUnit || '–');
  if (prev.dependencies && prev.dependencies.length) kv(t('fwDeps'), prev.dependencies.join(', '));
  addP('fw-impact', prev.impact);
  const btns = document.createElement('div'); btns.className = 'fw-modal-btns';
  const cancel = document.createElement('button'); cancel.className = 'btn btn-sm'; cancel.textContent = t('cancel');
  cancel.addEventListener('click', () => overlay.remove());
  btns.appendChild(cancel);
  if (prev.protected) {
    addP('fw-protected', t('fwProtected'));
  } else {
    const warn = document.createElement('p'); warn.className = 'ac-risk'; warn.textContent = t('fwCloseWarn'); modal.appendChild(warn);
    const confirm = document.createElement('button'); confirm.className = 'btn btn-sm btn-danger'; confirm.textContent = t('fwCloseConfirm');
    confirm.addEventListener('click', () => applyClosePort(p, overlay));
    btns.appendChild(confirm);
  }
  modal.appendChild(btns);
  overlay.appendChild(modal);
  overlay.addEventListener('click', (e) => { if (e.target === overlay) overlay.remove(); });
  document.body.appendChild(overlay);
  cancel.focus();
}

async function applyClosePort(p, overlay) {
  // Ausführung läuft über die bestehende sichere Aktions-API (Helper-gated,
  // Backup/Healthcheck/Rollback). Fehler werden sichtbar gemeldet.
  try {
    const r = await api('/api/v1/actions/apply', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'close_port', params: { port: p.port, proto: p.proto }, reason: 'manuell über Firewall-Ansicht' }),
    });
    if (overlay) overlay.remove();
    if (r && r.ok) { toast(t('fwCloseApplied'), 'ok'); loadActions(); loadFirewall(); }
    else if (r && r.requiresHelper) { toast(t('fwNeedsHelper'), 'warn'); loadActions(); }
    else { toast(`${t('fwCloseFail')}: ${(r && (r.error || r.detail)) || t('error')}`, 'danger'); }
  } catch (e) { toast(`${t('fwCloseFail')}: ${e.message}`, 'danger'); }
}

/* =====================================================================
   Verfügbarkeit (Monitor-Modus, nur echte Daten, keine falschen grünen Zustände)
   ===================================================================== */
const AV_STATUS = { ok: 'ok', warning: 'warn', critical: 'crit', unavailable: 'na', stale: 'stale', not_configured: 'ncfg', not_installed: 'ninst' };
const AV_LABEL = {
  ok: 'avOk', warning: 'avWarn', critical: 'avCrit', unavailable: 'avNa', stale: 'avStale', not_configured: 'avNcfg', not_installed: 'avNinst',
};
async function loadAvailability() {
  const box = $('#avStates');
  if (!box) return;
  try {
    const a = await api('/api/v1/availability');
    renderAvailability(a);
  } catch {
    box.textContent = '';
    emptyState(box, 'error', 'stError', 'stErrorHint');
  }
  try {
    renderRecommendations(await api('/api/v1/availability/recommendations'));
  } catch { /* Empfehlungen optional */ }
}

// Read-only Handlungsempfehlungen: zeigt alle Felder an, fuehrt NICHTS aus.
function renderRecommendations(data) {
  const box = $('#avReco');
  const head = $('#avRecoHead');
  if (!box) return;
  box.textContent = '';
  const recs = (data && data.recommendations) || [];
  if (head) head.hidden = recs.length === 0;
  if (!recs.length) return;
  for (const r of recs) {
    const card = document.createElement('div');
    card.className = 'av-reco-card' + (r.couldTakeWebsiteOffline ? ' offline-risk' : '');
    const top = document.createElement('div'); top.className = 'av-reco-top';
    const act = document.createElement('strong'); act.textContent = r.action;
    const svc = document.createElement('span'); svc.className = 'av-reco-svc'; svc.textContent = r.affectedService;
    const conf = document.createElement('span'); conf.className = 'av-reco-conf'; conf.textContent = Math.round((r.confidence || 0) * 100) + '%';
    top.appendChild(act); top.appendChild(svc); top.appendChild(conf);
    card.appendChild(top);
    const reason = document.createElement('p'); reason.className = 'av-reco-reason'; reason.textContent = r.reason;
    card.appendChild(reason);
    const kv = (k, v) => { const row = document.createElement('div'); row.className = 'av-reco-kv'; const a = document.createElement('span'); a.className = 'av-reco-k'; a.textContent = k; const b = document.createElement('span'); b.className = 'av-reco-v'; b.textContent = v; row.appendChild(a); row.appendChild(b); card.appendChild(row); };
    if (Array.isArray(r.evidence) && r.evidence.length) kv(t('avRecoEvidence'), r.evidence.join(' · '));
    kv(t('avRecoImpact'), r.expectedImpact);
    kv(t('avRecoOffline'), r.couldTakeWebsiteOffline ? t('avRecoOfflineYes') : t('avRecoOfflineNo'));
    kv(t('avRecoExpiry'), r.expirySec ? Math.round(r.expirySec / 60) + ' min' : '–');
    kv(t('avRecoRollback'), (r.hasBackup ? t('avRecoBackupYes') : t('avRecoBackupNo')) + ' · ' + (r.hasRollback ? t('avRecoRbYes') : t('avRecoRbNo')));
    const note = document.createElement('p'); note.className = 'av-reco-note muted'; note.textContent = t('avRecoApprovalNote');
    card.appendChild(note);
    // Dry-Run/Vorschau nur fuer umsetzbare Empfehlungen – KEIN Ausfuehren-Button.
    if (r.actionable) {
      const btn = document.createElement('button');
      btn.className = 'btn btn-sm av-dryrun-btn';
      btn.textContent = t('avDryRun');
      const slot = document.createElement('div'); slot.className = 'av-dryrun-slot';
      btn.addEventListener('click', () => showDryRun(r.id, slot, btn));
      card.appendChild(btn); card.appendChild(slot);
    }
    box.appendChild(card);
  }
}

async function showDryRun(recId, slot, btn) {
  slot.textContent = '';
  btn.disabled = true;
  try {
    const data = await api('/api/v1/availability/dry-run');
    const dr = (data.previews || []).find((p) => p.recommendationId === recId);
    if (!dr) { slot.textContent = t('avDryRunNone'); btn.disabled = false; return; }
    const box = document.createElement('div');
    box.className = 'av-dryrun';
    const head = document.createElement('div'); head.className = 'av-dryrun-head';
    head.textContent = t('avDryRunTitle') + ' — ' + t('avDryRunNoExec');
    box.appendChild(head);
    const kv = (k, v) => { const row = document.createElement('div'); row.className = 'av-reco-kv'; const a = document.createElement('span'); a.className = 'av-reco-k'; a.textContent = k; const b = document.createElement('span'); b.className = 'av-reco-v'; b.textContent = v; row.appendChild(a); row.appendChild(b); box.appendChild(row); };
    if (dr.protected) {
      const p = document.createElement('p'); p.className = 'fw-protected'; p.textContent = t('avDryRunProtected');
      box.appendChild(p);
    }
    if (dr.preview) {
      kv(t('avDryRunChange'), dr.preview.effect || dr.preview.kind || '–');
      if (dr.preview.note) kv(t('acNote'), dr.preview.note);
    }
    kv(t('acId'), dr.actionKind + (dr.params ? ' · ' + JSON.stringify(dr.params) : ''));
    kv(t('avDryRunBackup'), (dr.backupPlanned ? t('avRecoBackupYes') : t('avRecoBackupNo')) + ' · ' + (dr.healthcheckPlanned ? 'Healthcheck' : '–') + ' · ' + (dr.rollbackPlanned ? t('avRecoRbYes') : t('avRecoRbNo')));
    kv(t('acExpiry'), dr.expirySec ? Math.round(dr.expirySec / 60) + ' min' : '–');
    const recheck = document.createElement('p'); recheck.className = 'av-reco-note muted'; recheck.textContent = dr.reachabilityRecheckPlan || '';
    box.appendChild(recheck);
    const foot = document.createElement('p'); foot.className = 'av-dryrun-foot'; foot.textContent = t('avDryRunFoot');
    box.appendChild(foot);
    slot.appendChild(box);
    btn.disabled = true; // Vorschau geladen
    btn.textContent = t('avDryRunShown');
  } catch (e) {
    slot.textContent = t('error') + ': ' + e.message;
    btn.disabled = false;
  }
}
function avChip(labelKey, status, extra) {
  const chip = document.createElement('div');
  chip.className = 'av-chip av-' + (AV_STATUS[status] || 'na');
  const dot = document.createElement('span'); dot.className = 'av-dot';
  const lbl = document.createElement('span'); lbl.className = 'av-chip-l'; lbl.textContent = t(labelKey);
  const val = document.createElement('span'); val.className = 'av-chip-v'; val.textContent = extra || t(AV_LABEL[status] || 'avNa');
  chip.appendChild(dot); chip.appendChild(lbl); chip.appendChild(val);
  return chip;
}
function renderAvailability(a) {
  const box = $('#avStates');
  const checksBox = $('#avChecks');
  const upd = $('#avUpdated');
  if (!box) return;
  box.textContent = '';
  if (checksBox) checksBox.textContent = '';
  if (upd) upd.textContent = a.generatedAt ? `${t('fwScanned')}: ${fmtAgo(a.generatedAt)}` : '';
  // Getrennte, ehrliche Zustände:
  box.appendChild(avChip('avServer', a.serverUp ? 'ok' : 'critical', a.serverUp ? t('avRunning') : t('avDown')));
  // Webseite erreichbar NUR wenn extern bestätigt; sonst nie grün
  const web = a.website || {};
  const webStatus = web.reachable === true ? 'ok' : (web.reachable === false ? 'critical' : 'not_configured');
  const webText = web.reachable === true ? t('avReachable') : (web.reachable === false ? t('avUnreachable') : t('avExtMissing'));
  box.appendChild(avChip('avWebsite', webStatus, webText));
  // Agent: veraltet/fehlt -> nie "aktiv"
  const ag = a.agent || {};
  const agStatus = ag.active ? 'ok' : (ag.status === 'stale' ? 'stale' : 'unavailable');
  box.appendChild(avChip('avAgent', agStatus, ag.active ? t('avActive') : (ag.status === 'stale' ? t('avStaleAgent') : t('avNoAgent'))));
  // Externe Prüfung
  box.appendChild(avChip('avExternal', a.externalConfigured ? 'ok' : 'not_configured', a.externalConfigured ? t('avConfigured') : t('avExtMissing')));

  // Einzel-Checks (echte Werte)
  if (checksBox && Array.isArray(a.checks)) {
    for (const c of a.checks) {
      const row = document.createElement('div');
      row.className = 'av-check av-' + (AV_STATUS[c.status] || 'na');
      const dot = document.createElement('span'); dot.className = 'av-dot';
      const name = document.createElement('span'); name.className = 'av-check-n'; name.textContent = c.name;
      const st = document.createElement('span'); st.className = 'av-check-s'; st.textContent = t(AV_LABEL[c.status] || 'avNa');
      row.appendChild(dot); row.appendChild(name); row.appendChild(st);
      if (c.error) { const e = document.createElement('span'); e.className = 'av-check-e muted'; e.textContent = c.error; row.appendChild(e); }
      checksBox.appendChild(row);
    }
  }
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
    // Lockdown nur mit ausdruecklicher Bestaetigung, dass oeffentliche Dienste ausfallen
    const body = engage ? JSON.stringify({ confirm: true, acknowledge: 'public-services-unavailable' }) : undefined;
    const res = await api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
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

function setHoneypot(enable) {
  const port = Number($('#hpPort')?.textContent);
  openCommandCenter(enable ? 'honeypot-enable' : 'honeypot-disable', enable && Number.isInteger(port) && port > 0 ? { port } : {});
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
      } else if (spec.type === 'enum' && Array.isArray(spec.values)) {
        // Enum als Dropdown -> keine ungültigen Freitext-Werte (verhindert 400)
        input = document.createElement('select');
        input.className = 'settings-input';
        for (const v of spec.values) {
          const opt = document.createElement('option');
          opt.value = v; opt.textContent = v;
          if (v === spec.value) opt.selected = true;
          input.appendChild(opt);
        }
      } else {
        input = document.createElement('input');
        input.type = spec.type === 'int' ? 'number' : 'text';
        if (spec.type === 'int') { if (spec.min != null) input.min = spec.min; if (spec.max != null) input.max = spec.max; }
        input.value = spec.value || '';
        input.className = 'settings-input';
      }
      if (spec.locked) {
        // Von der Server-Umgebung (.env/systemd) gesetzt: Vorrang, hier nicht aenderbar.
        input.disabled = true;
        input.setAttribute('aria-describedby', `lock-${key}`);
        const lockNote = document.createElement('small');
        lockNote.className = 'settings-lock muted';
        lockNote.id = `lock-${key}`;
        lockNote.textContent = t('settingsLockedEnv');
        name.appendChild(lockNote);
      } else {
        input.dataset.key = key;
      }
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
    if (el.dataset.type === 'bool') { patch[el.dataset.key] = el.checked; return; }
    const v = el.value;
    // Leere Zahlen-/Enum-Felder NICHT senden – sonst scheitert der ganze Save an
    // einem einzelnen nicht gesetzten Wert. Strings dürfen leer sein (z.B. USB_ALLOW).
    if ((el.dataset.type === 'int' || el.dataset.type === 'enum' || el.dataset.type === 'iplist') && String(v).trim() === '') return;
    patch[el.dataset.key] = v;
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
  if (ifaceEl) ifaceEl.textContent = tp.ifaces && tp.ifaces[0] ? tp.ifaces[0].name : tp.available ? t('nicWaitingShort') : 'n/a';
  renderInterfaceRates(tp);
  drawThroughput();

  const conn = data.connections || {};
  renderConnStates(conn.states);
  state.netTalkers = conn.talkers || [];
  renderNetTalkers(state.netTalkers);
  renderAttackMap();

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
    state.mapStale = false;
    loadAgentStatus(); // frischen Status nach (Wieder-)Verbindung holen
  };
  es.onerror = () => {
    pill.classList.add('off');
    $('#liveLabel').textContent = t('connLost');
    $('#pulseStream').textContent = t('getting');
    markStatusStale('connlost'); // Karte/Status als veraltet markieren, nicht grün
    es.close();
    setTimeout(connectLive, reconnectDelay); // automatische Wiederverbindung
    reconnectDelay = Math.min(reconnectDelay * 1.5, 20000);
  };

  es.addEventListener('ssh', (ev) => {
    const data = JSON.parse(ev.data);
    Object.assign(state.geo, data.geo || {});
    const warn = $('#feedWarning');
    warn.textContent = data.warning ? `${data.warning}` : '';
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
    body.innerHTML = `<tr><td colspan="6" class="muted">${t('noBlocked')}</td></tr>`;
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

// Kritische Event-Typen werden NIE gruppiert - immer einzeln nachvollziehbar.
const EV_CRITICAL = new Set(['usb-detected', 'shield-engage', 'shield-disengage', 'lockdown']);
function evLabel(type) {
  return { block: t('evBlock'), unblock: t('evUnblock'), 'usb-detected': t('evUsb'), 'shield-engage': t('evShieldOn'), 'shield-disengage': t('evShieldOff'), 'honeypot-on': t('evHpOn'), 'honeypot-off': t('evHpOff') }[type] || type;
}
function renderSecurityEvents(events) {
  const list = $('#securityEventsList');
  if (!list) return;
  list.textContent = '';
  if (!events || !events.length) {
    const li = document.createElement('li');
    li.className = 'ev-empty';
    const d = document.createElement('div'); d.className = 'es-title'; d.textContent = t('noEventsTitle');
    const h = document.createElement('div'); h.className = 'es-hint muted small'; h.textContent = t('noEventsHint');
    li.appendChild(d); li.appendChild(h); list.appendChild(li);
    return;
  }
  // Nur die DARSTELLUNG gruppiert aufeinanderfolgende gleiche, nicht-kritische
  // Events (gleicher Typ + gleiche IP/Detail). Es wird kein Event entfernt;
  // gruppierte Eintraege sind per Aufklappen einzeln nachvollziehbar.
  const groups = [];
  for (const e of events) {
    const key = e.type + '|' + (e.ip || e.detail || '');
    const last = groups[groups.length - 1];
    if (last && !EV_CRITICAL.has(e.type) && last.key === key) { last.items.push(e); }
    else { groups.push({ key, type: e.type, items: [e] }); }
  }
  for (const g of groups) {
    const e = g.items[0];
    const li = document.createElement('li');
    const time = document.createElement('time');
    time.title = fmtDateTime(e.timestamp);
    time.textContent = fmtTime(e.timestamp);
    li.appendChild(time);
    const body = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'ev-title';
    title.textContent = evLabel(e.type);
    if (g.items.length > 1) {
      const c = document.createElement('span'); c.className = 'ev-count'; c.textContent = '×' + g.items.length;
      title.appendChild(document.createTextNode(' ')); title.appendChild(c);
    }
    body.appendChild(title);
    const det = document.createElement('div');
    det.className = 'ev-detail muted small';
    det.textContent = e.ip ? `${e.ip}${e.reason ? ' – ' + e.reason : ''}` : (e.detail || '');
    body.appendChild(det);
    // Aufklappbare Einzelereignisse bei Gruppen (einzeln nachvollziehbar).
    if (g.items.length > 1) {
      const toggle = document.createElement('button');
      toggle.className = 'ev-expand';
      toggle.textContent = t('evShowEach', { n: g.items.length });
      const sub = document.createElement('ul'); sub.className = 'ev-sub hidden';
      g.items.forEach((it) => {
        const s = document.createElement('li');
        s.textContent = `${fmtDateTime(it.timestamp)} · ${it.ip || ''}${it.reason ? ' – ' + it.reason : ''}`;
        sub.appendChild(s);
      });
      toggle.addEventListener('click', () => {
        sub.classList.toggle('hidden');
        toggle.textContent = sub.classList.contains('hidden') ? t('evShowEach', { n: g.items.length }) : t('evHideEach');
      });
      body.appendChild(toggle); body.appendChild(sub);
    }
    li.appendChild(body);
    list.appendChild(li);
  }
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
    const nftNote = res.nft?.pending ? ` (${t('nftQueued')})` : (res.nft && res.nft.ok === false ? ` (${t('nftFail')})` : '');
    toast(`${ip} ${t('blocked')}${nftNote}`, 'ok');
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

// Eigener Name: frueher hiess diese Funktion ebenfalls renderFirewall und
// ueberschrieb (Hoisting) die Firewall-Ansicht -> TypeError ohne Scan-Daten und
// eine nie gerenderte Port-Liste. test/frontend-integrity.test.js verhindert
// doppelte Funktionsnamen.
function renderFirewallCard(fw) {
  const el = $('#card-firewall .body');
  if (!fw || typeof fw !== 'object') { el.innerHTML = `<p class="muted">${esc(t('noScanYet'))}</p>`; return; }
  const parts = [];
  const servnix = fw.servnix || {};
  const ufw = fw.ufw || {};
  const unknown = servnix.active === null || ufw.active === null || fw.permissionDenied === true;
  const active = servnix.active === true || ufw.active === true;
  if (servnix.active === true) {
    parts.push(kv(t('fwServnix'), `${icon(true)} ${t('fwActive')}`));
    parts.push(kv(t('defaultDeny'), icon(servnix.defaultDeny)));
    parts.push(kv(t('rateLimit'), icon(servnix.rateLimiting)));
    parts.push(kv(t('rules'), servnix.ruleCount));
  } else if (ufw.active === true) {
    parts.push(kv('ufw', `${icon(true)} ${t('fwActive')} (${(ufw.rules || []).length} ${t('rules')})`));
  } else if (unknown) {
    parts.push(kv('Firewall', `${icon(null)} ${t('fwUnknown')}`));
  } else {
    parts.push(kv('Firewall', `${icon(false)} ${t('fwNone')}`));
  }
  parts.push(
    kv(
      'fail2ban',
      fw.fail2ban && fw.fail2ban.available
        ? fw.fail2ban.running
          ? `${icon(true)} ${(fw.fail2ban.jails || []).length} ${t('jails')}`
          : icon(false)
        : `<span class="muted">${t('notInstalled')}</span>`,
    ),
  );
  if (fw.firewallStatusSource === 'servnix-agent') {
    const age = Number.isFinite(Number(fw.firewallStatusAgeSeconds)) ? ` · ${fw.firewallStatusAgeSeconds}s` : '';
    parts.push(kv(t('fwSource'), `${t('fwSourceAgent')}${age}`));
  }
  el.innerHTML = parts.join('');
  setCardState('#card-firewall', active ? true : unknown ? null : false);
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
  const parsed = Number(score.scoreOutOf10);
  const hasScore = Number.isFinite(parsed);
  const v = hasScore ? parsed : 0;
  $('#scoreValue').textContent = hasScore ? parsed.toFixed(1) : '–';
  const ring = $('#ringFg');
  const circ = 2 * Math.PI * 52;
  ring.style.strokeDashoffset = circ - (v / 10) * circ;
  const complete = score.assessmentStatus === 'complete';
  const color = complete && v >= 8 ? 'var(--ok)' : v >= 5 || !hasScore ? 'var(--warn)' : 'var(--danger)';
  ring.style.stroke = color;
  ring.style.color = color;
  $('#scoreValue').style.color = color;
  const coverage = Number.isFinite(Number(score.coveragePercent)) ? Number(score.coveragePercent) : 0;
  const hint = $('#scoreHint');
  if (hint) {
    hint.textContent = score.assessmentStatus === 'not_assessable'
      ? t('scoreNotAssessable')
      : `${complete ? coverage + '% ' + t('scoreCoverage') : t('scorePartial') + ' · ' + coverage + '% ' + t('scoreCoverage')}`;
  }
  { const c = $('#ofCoverage'); if (c) c.textContent = score.assessmentStatus === 'not_assessable' ? t('ofNotAssessable') : `${coverage} %`; }
  { const e = $('#ofEmpty'); if (e) e.hidden = true; }
  // Geprueft / offen / nicht auswertbar / Zeitpunkt – aus den echten Score-Feldern
  const sum = $('#scoreSummary');
  if (sum) {
    const parts = score.parts && typeof score.parts === 'object' ? Object.values(score.parts) : [];
    const checked = parts.filter((p) => p && p.measured).length;
    const open = Array.isArray(score.classifiedFindings) ? score.classifiedFindings.length : (Array.isArray(score.findings) ? score.findings.length : 0);
    const na = Array.isArray(score.unverified) ? score.unverified.length : 0;
    sum.textContent = parts.length
      ? t('scoreSummary', { c: checked, n: parts.length, o: open, u: na, d: score.checkedAt ? fmtDateTime(score.checkedAt) : '–' })
      : '';
  }
  const list = $('#findingsList');
  // Scan-Vergleich (Vorher/Nachher) als Banner ueber der Findings-Liste.
  let compare = $('#scoreCompare');
  if (score.comparison && score.comparison.available) {
    if (!compare && list && list.parentNode) {
      compare = document.createElement('div');
      compare.id = 'scoreCompare';
      compare.className = 'score-compare';
      list.parentNode.insertBefore(compare, list);
    }
    if (compare) {
      compare.dataset.dir = score.comparison.direction;
      compare.textContent = score.comparison.reason;
    }
  } else if (compare) {
    compare.remove();
  }

  const classified = Array.isArray(score.classifiedFindings) ? score.classifiedFindings : null;
  if (classified && classified.length) {
    renderClassifiedFindings(list, classified);
  } else if (classified) {
    list.textContent = '';
    const li = document.createElement('li');
    li.className = 'status-ok';
    li.textContent = t('noOpen');
    list.appendChild(li);
  } else {
    // Fallback auf das alte String-Format.
    const findings = Array.isArray(score.findings) ? score.findings : [];
    const unknown = Array.isArray(score.unverified) ? score.unverified : [];
    const rows = findings.map((f) => `<li>${esc(f)}</li>`).join('')
      + unknown.map((f) => `<li class="score-unverified">${esc(t('scoreUnverified'))}: ${esc(f.reason || f)}</li>`).join('');
    list.innerHTML = rows || `<li class="status-ok">${t('noOpen')}</li>`;
  }
  state.securityScore = score;
  renderSecurityState(score);
}

const FINDING_BUCKET = { 1: 'bAttack', 2: 'bHigh', 3: 'bMedium', 4: 'bInfo' };
const FINDING_TYPE_KEY = { active_attack: 'ftAttack', config_gap: 'ftConfig', missing_tool: 'ftTool', not_configured: 'ftNotConf', not_available: 'ftNotAvail' };

// DOM-sicher: keine Log-/Scan-Daten als HTML einsetzen (textContent only).
function renderClassifiedFindings(list, findings) {
  list.textContent = '';
  for (const f of findings) {
    const li = document.createElement('li');
    li.className = 'finding';
    li.dataset.bucket = String(f.bucket);
    li.dataset.type = f.type;
    const head = document.createElement('div');
    head.className = 'finding-head';
    const badge = document.createElement('span');
    badge.className = 'finding-badge b' + f.bucket;
    badge.textContent = t(FINDING_BUCKET[f.bucket] || 'bInfo');
    head.appendChild(badge);
    const typeTag = document.createElement('span');
    typeTag.className = 'finding-type';
    typeTag.textContent = t(FINDING_TYPE_KEY[f.type] || f.type);
    head.appendChild(typeTag);
    const txt = document.createElement('span');
    txt.className = 'finding-text';
    txt.textContent = f.text;
    head.appendChild(txt);
    li.appendChild(head);
    const meta = document.createElement('div');
    meta.className = 'finding-meta';
    const bits = [];
    if (f.id) bits.push(`ID: ${f.id}`);
    if (f.category) bits.push(`${t('fCat')}: ${f.category}`);
    if (f.affectedService) bits.push(`${t('fAffected')}: ${f.affectedService}`);
    if (f.source) bits.push(`${t('fSource')}: ${f.source}`);
    if (f.checkedAt) bits.push(`${t('fChecked')}: ${fmtDateTime(f.checkedAt)}`);
    meta.textContent = bits.join(' · ');
    li.appendChild(meta);
    if (Array.isArray(f.evidence) ? f.evidence.length : f.evidence != null) {
      const ev = document.createElement('div');
      ev.className = 'finding-ev';
      ev.textContent = `${t('fEvidence')}: ${Array.isArray(f.evidence) ? f.evidence.join(', ') : f.evidence}`;
      li.appendChild(ev);
    }
    if (f.recommendation) {
      const rec = document.createElement('div');
      rec.className = 'finding-rec';
      rec.textContent = `→ ${f.recommendation}`;
      li.appendChild(rec);
    }
    list.appendChild(li);
  }
}

function renderScan(result) {
  $('#lastScan').textContent = `${t('lastScan')}: ${fmtDateTime(result.timestamp)}`;
  renderFirewallCard(result.firewall);
  renderDdos(result.firewall);
  renderPorts(result.firewall);
  renderSsl(result.ssl);
  renderHeaders(result.headers);
  renderWebVuln(result.webVulnerabilities);
  renderDeps(result.dependencies);
  renderSystem(result.system);
  renderScore(result.score);
}

/** Ehrlicher Leerzustand: noch kein Scan -> keine Werte, kein Gruen, keine Beispieldaten. */
const SCAN_CARDS = ['firewall', 'ddos', 'ports', 'ssl', 'headers', 'webvuln', 'deps', 'system'];
function renderNoScan() {
  const last = $('#lastScan'); if (last) last.textContent = t('noScan');
  for (const c of SCAN_CARDS) {
    const body = $(`#card-${c} .body`);
    if (body) body.innerHTML = `<p class="muted empty-state">${esc(t('noScanYet'))}</p>`;
    const card = $(`#card-${c}`);
    if (card) { card.classList.remove('pulse-ok', 'pulse-bad'); card.dataset.state = 'empty'; }
  }
}

async function loadLatest() {
  try {
    // Erst fragen, ob es einen Scan gibt (immer 200) – kein 404 in der Konsole.
    const st = await api('/api/scan/status');
    if (!st || !st.available) { renderNoScan(); return; }
    const data = await api('/api/scan/latest');
    if (data && !data.error) renderScan(data); else renderNoScan();
  } catch {
    renderNoScan();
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
      const command = ({ install: 'firewall-install', enable: 'firewall-enable', disable: 'firewall-disable', status: 'firewall-status' })[action];
      if (command) openCommandCenter(command);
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
    // Nur die versionierte Vorprüfung ist die Quelle für Regeln. Der alte
    // Alias-Endpunkt wird nicht mehr zum Ändern der Firewall verwendet.
    const d = await api('/api/v1/firewall/preflight');
    const plan = d && d.snapshot && d.snapshot.plan;
    const rawPorts = plan ? [
      ...(plan.sshPorts || []).map((p) => ({ proto: 'tcp', port: p })),
      ...(plan.tcpPublic || []).map((p) => ({ proto: 'tcp', port: p })),
      ...(plan.udpPublic || []).map((p) => ({ proto: 'udp', port: p })),
    ] : [];
    const ports = [...new Map(rawPorts.map((p) => [`${p.proto}:${p.port}`, p])).values()];
    el.innerHTML = ports.length
      ? ports.map((p) => `<span class="port-chip">${p.proto.toUpperCase()} ${p.port}<button data-close-port="${p.port}" data-close-proto="${p.proto}" title="${esc(t('closePort'))}">×</button></span>`).join('')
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
  const proto = $('#fwPortProto')?.value === 'udp' ? 'udp' : 'tcp';
  openCommandCenter('firewall-public-add', { proto, port });
}
// Delegierter Klick für die Schließen-Buttons der Port-Chips
document.addEventListener('click', async (ev) => {
  const b = ev.target.closest('[data-close-port]');
  if (!b) return;
  const p = b.dataset.closePort;
  const proto = b.dataset.closeProto || 'tcp';
  // Schutz kritischer Dienst-Ports: deutliche Warnung, welcher Dienst betroffen wäre.
  const FW_PROTECTED = { 22: 'SSH (Management)', 25: 'Mail (SMTP)', 80: 'Web (HTTP)', 443: 'Web (HTTPS)', 465: 'Mail (SMTPS)', 587: 'Mail (Submission)', 993: 'Mail (IMAPS)', 995: 'Mail (POP3S)' };
  const svc = FW_PROTECTED[Number(p)];
  const msg = svc ? t('closePortProtected', { p, svc }) : t('closePortConfirm', { p });
  if (!confirm(msg)) return;
  openCommandCenter('firewall-public-remove', { proto, port: p });
});

/* =========================================================================
   Sichere Befehlsleiste (fester Katalog, keine Shell)
   ========================================================================= */
let commandCenterCatalog = [];
let commandCenterSelected = null;
let commandCenterInitial = {};

function commandLabel(c) { return t(c.labelKey || c.id); }
function commandDescription(c) { return t(c.descriptionKey || 'commandCenterIntro'); }

function renderCommandCenterList() {
  const list = $('#commandCenterList');
  if (!list) return;
  const q = ($('#commandCenterSearch')?.value || '').trim().toLowerCase();
  const rows = commandCenterCatalog.filter((c) => `${commandLabel(c)} ${commandDescription(c)}`.toLowerCase().includes(q));
  list.textContent = '';
  if (!rows.length) {
    const empty = document.createElement('p'); empty.className = 'muted small'; empty.textContent = t('noResults'); list.appendChild(empty); return;
  }
  for (const c of rows) {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'command-item'; b.setAttribute('role', 'option');
    b.setAttribute('aria-selected', commandCenterSelected && commandCenterSelected.id === c.id ? 'true' : 'false');
    const kind = document.createElement('span'); kind.className = 'command-kind'; kind.textContent = c.kind === 'mutation' ? t('commandChange') : t('commandRead');
    const title = document.createElement('strong'); title.textContent = commandLabel(c);
    const desc = document.createElement('span'); desc.textContent = commandDescription(c);
    b.append(kind, title, desc);
    b.addEventListener('click', () => selectCommand(c.id));
    list.appendChild(b);
  }
}

function selectCommand(id, initial = {}) {
  const c = commandCenterCatalog.find((x) => x.id === id);
  if (!c) return;
  commandCenterSelected = c;
  commandCenterInitial = initial || {};
  const params = $('#commandCenterParams');
  const auth = $('#commandCenterAuth');
  const protoField = $('#commandProtoField');
  const portField = $('#commandPortField');
  const networkField = $('#commandNetworkField');
  if (params) params.classList.remove('hidden');
  $('#commandCenterSelected').textContent = commandLabel(c);
  $('#commandCenterDescription').textContent = commandDescription(c);
  const fields = new Set(c.fields || []);
  if (protoField) protoField.hidden = !fields.has('proto');
  if (portField) portField.hidden = !fields.has('port');
  if (networkField) networkField.hidden = !fields.has('network');
  if (auth) auth.classList.toggle('hidden', c.kind !== 'mutation');
  if (fields.has('proto')) $('#commandProto').value = initial.proto === 'udp' ? 'udp' : 'tcp';
  if (fields.has('port')) $('#commandPort').value = initial.port || '';
  if (fields.has('network')) $('#commandNetwork').value = initial.network || '';
  $('#commandPassword').value = ''; $('#commandMfa').value = ''; $('#commandApprove').checked = false;
  renderCommandCenterList();
}

async function loadCommandCenterCatalog() {
  try {
    const r = await api('/api/v1/command-center/catalog');
    commandCenterCatalog = Array.isArray(r.commands) ? r.commands : [];
    renderCommandCenterList();
  } catch (e) {
    commandCenterCatalog = [];
    const list = $('#commandCenterList');
    if (list) list.textContent = `${t('error')}: ${e.message}`;
  }
}

function openCommandCenter(commandId = null, initial = {}) {
  const dlg = $('#commandCenterDialog');
  if (!dlg) return;
  commandCenterInitial = initial || {};
  const list = $('#commandCenterList');
  const searchWrap = $('#commandCenterSearchWrap');
  // Direkte Aktionen (z. B. "Installieren" oder "TCP öffentlich") zeigen
  // sofort ihre Eingabe- und Bestätigungsfelder. Die vollständige Liste bleibt
  // über die globale Befehlsleiste erreichbar und verdeckt mobil nichts.
  const direct = Boolean(commandId);
  if (list) list.hidden = direct;
  if (searchWrap) searchWrap.hidden = direct;
  if (!dlg.open) dlg.showModal();
  const search = $('#commandCenterSearch');
  if (search) { search.value = ''; search.focus(); }
  loadCommandCenterCatalog().then(() => {
    if (commandId) selectCommand(commandId, commandCenterInitial);
    else if (commandCenterCatalog[0]) selectCommand(commandCenterCatalog[0].id);
  });
}

async function executeCommandCenter() {
  const c = commandCenterSelected;
  if (!c) return;
  const fields = new Set(c.fields || []);
  const params = {};
  if (fields.has('proto')) params.proto = $('#commandProto').value;
  if (fields.has('port')) params.port = $('#commandPort').value.trim();
  if (fields.has('network')) params.network = $('#commandNetwork').value.trim();
  const body = { command: c.id, params };
  if (c.kind === 'mutation') {
    if (!$('#commandApprove').checked) { toast(t('commandNeedApproval'), 'danger'); return; }
    body.approve = true; body.password = $('#commandPassword').value; body.mfa = $('#commandMfa').value.trim() || undefined;
    if (!body.password) { toast(t('fwPreNeedPw'), 'danger'); return; }
  }
  const out = $('#commandCenterOutput');
  if (out) out.textContent = `${t('fwActionRun', { a: commandLabel(c) })}`;
  try {
    const r = await api('/api/v1/command-center/execute', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (out) out.textContent = r.output || t('commandDone');
    toast(t('commandDone'), 'ok');
    if (c.kind === 'mutation') { $('#commandPassword').value = ''; $('#commandMfa').value = ''; $('#commandApprove').checked = false; }
    loadFirewall(); loadPreflight(); loadPorts();
    if (c.id === 'honeypot-enable' || c.id === 'honeypot-disable') loadHoneypot();
  } catch (e) {
    if (out) out.textContent = `${t('error')}: ${e.message}`;
    toast(`${t('error')}: ${e.message}`, 'danger');
  }
}

function bindCommandCenter() {
  $('#commandCenterButton')?.addEventListener('click', () => openCommandCenter());
  $('#commandCenterClose')?.addEventListener('click', () => $('#commandCenterDialog')?.close());
  $('#commandCenterCancel')?.addEventListener('click', () => $('#commandCenterDialog')?.close());
  $('#fwProfileClose')?.addEventListener('click', () => { fwProfileId = null; renderFirewallProfiles(); });
  $('#commandCenterRun')?.addEventListener('click', executeCommandCenter);
  $('#commandCenterSearch')?.addEventListener('input', renderCommandCenterList);
  document.querySelectorAll('[data-fw-command]').forEach((button) => {
    button.addEventListener('click', () => {
      const initial = {};
      if (button.dataset.fwProto) initial.proto = button.dataset.fwProto;
      openCommandCenter(button.dataset.fwCommand, initial);
    });
  });
  window.addEventListener('keydown', (ev) => {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') { ev.preventDefault(); openCommandCenter(); }
  });
}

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
bindCommandCenter();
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
/* =========================================================================
   Firewall-Vorpruefung (Snapshot des Agenten; Freigabe nur mit Re-Auth/MFA)
   ========================================================================= */
let preflightSnap = null;
/** Bezeichnungen vom Server (deutsch) fuer die englische Oberflaeche uebersetzen. */
function fwLabel(l) {
  const s = String(l || '');
  if (lang === 'de') return s;
  return s.replace(/\bProzess /g, 'process ').replace(/\btypisch: /g, 'typically ').replace(/unbekannter (TCP|UDP)-Dienst/g, 'unknown $1 service')
    .replace('Kernel-Socket (z. B. WireGuard/VXLAN)', 'kernel socket (e.g. WireGuard/VXLAN)');
}
function fwKey(prefix, code) { return `${prefix}${String(code || '').replace(/-/g, '_')}`; }
function fwText(prefix, code, vars, fallback) {
  const k = fwKey(prefix, code);
  return (I18N[lang] && I18N[lang][k]) || I18N.en[k] ? t(k, vars) : fallback;
}
const fwPort = (o) => (o.proto && o.port ? `${String(o.proto).toUpperCase()} ${o.port}` : '');
async function loadPreflight() {
  const box = $('#fwPreflight');
  if (!box) return;
  let d;
  try { d = await api('/api/v1/firewall/preflight'); } catch (e) { $('#fwPreSummary').textContent = `${t('error')}: ${e.message}`; return; }
  const s = d && d.snapshot;
  preflightSnap = s;
  const mgmt = (d && d.management) || { allowed: false };
  const chip = $('#fwPreChip');
  const body = $('#fwPreBody');
  if (!s) {
    box.dataset.state = 'unknown'; chip.textContent = '–'; chip.className = 'chip';
    $('#fwPreSummary').textContent = t('fwPreNone');
    body.innerHTML = `<tr><td colspan="5" class="muted small">${esc(t('fwPreNone'))}</td></tr>`;
    $('#fwPreBlockers').innerHTML = ''; $('#fwPreWarnings').innerHTML = '';
    $('#fwPreProposal').classList.add('hidden'); $('#fwPrePending').classList.add('hidden');
    return;
  }
  box.dataset.state = s.ok ? 'ok' : 'blocked';
  chip.textContent = s.ok ? 'OK' : `${s.blockers.length} ✗`;
  chip.className = `chip ${s.ok ? 'chip-ok' : 'chip-bad'}`;
  const plan = s.plan || { sshPorts: [], tcpPublic: [], udpPublic: [] };
  $('#fwPreSummary').innerHTML = [
    `<strong>${esc(s.ok ? t('fwPreOk') : t('fwPreBlocked', { n: s.blockers.length }))}</strong>`,
    esc(s.active ? t('fwPreActive') : t('fwPreInactive')),
    esc(t('fwPrePlan', { ssh: plan.sshPorts.join(', '), tcp: plan.tcpPublic.join(', '), udp: plan.udpPublic.join(', ') })),
    s.stale ? `<span class="status-warn">${esc(t('fwPreStale'))}</span>` : '',
  ].filter(Boolean).map((x) => `<div>${x}</div>`).join('');
  $('#fwPreBlockers').innerHTML = (s.blockers || []).map((b) => `
    <div class="fw-pre-blocker">
      <div>✗ ${esc(fwText('fwPreB_', b.reason, { s: fwLabel(b.service), p: fwPort(b) }, b.message))}</div>
      ${b.suggestion ? `<div class="small">${esc(t('fwPreMissing'))}: <code>${esc(JSON.stringify(b.suggestion))}</code></div>` : ''}
      ${b.command ? `<div class="small">${esc(t('fwPreCmd'))}: <code>${esc(b.command)}</code></div>` : ''}
    </div>`).join('');
  body.innerHTML = (s.endpoints || []).length ? s.endpoints.map((e) => `
    <tr class="fw-pre-row fw-pre-${esc(e.status)}">
      <td>${esc(fwLabel(e.label))}</td><td>${esc(e.proto.toUpperCase())}</td><td class="mono">${esc(e.port)}</td>
      <td>${esc(t(`fwPreExp_${e.exposure}`))}</td>
      <td><span class="fw-pre-state">${esc(t(`fwPreState_${e.status}`))}</span></td>
    </tr>`).join('') : `<tr><td colspan="5" class="muted small">–</td></tr>`;
  $('#fwPreWarnings').innerHTML = (s.warnings || []).map((w) => `<li>${esc(fwText('fwPreW_', w.code, { s: fwLabel(w.service), p: fwPort(w), d: w.detail || '' }, w.message))}</li>`).join('');
  const pend = $('#fwPrePending');
  if (s.pendingConfirm) {
    pend.classList.remove('hidden');
    $('#fwPrePendingText').textContent = t('fwPrePendingText', { d: new Date(s.pendingConfirm.deadline).toLocaleTimeString(lang === 'de' ? 'de-DE' : 'en-GB') });
  } else pend.classList.add('hidden');
  const prop = $('#fwPreProposal');
  if (s.proposal && !s.pendingConfirm) {
    prop.classList.remove('hidden');
    $('#fwPrePropHash').textContent = s.proposal.hash;
    $('#fwPrePropConfig').textContent = JSON.stringify(s.proposal.config, null, 2);
    $('#fwPrePropForm').classList.toggle('hidden', !mgmt.allowed);
    prop.dataset.readonly = mgmt.allowed ? '0' : '1';
    if (!mgmt.allowed) $('#fwPrePropCli').textContent = `${t('fwPrePropCli')} · ${t('fwPreReadonly')}`;
  } else prop.classList.add('hidden');
}

function bindPreflight() {
  if (!$('#fwPreflight')) return;
  $('#fwPreRefresh').addEventListener('click', async () => {
    try { await api('/api/v1/firewall/preflight/refresh', { method: 'POST' }); } catch (e) { toast(`${t('error')}: ${e.message}`, 'danger'); }
    loadPreflight();
  });
  $('#fwPrePropForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!preflightSnap || !preflightSnap.proposal) return;
    const password = $('#fwPrePw').value; const mfa = $('#fwPreMfa').value.trim();
    if (!password || !$('#fwPreAck').checked) { toast(t('fwPreNeedPw'), 'danger'); return; }
    try {
      await api('/api/v1/firewall/proposal/apply', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hash: preflightSnap.proposal.hash, approve: true, password, mfa: mfa || undefined }) });
      toast(t('fwPreApplied'), 'ok');
    } catch (e) { toast(`${t('error')}: ${e.message}`, 'danger'); }
    $('#fwPrePw').value = ''; $('#fwPreMfa').value = ''; $('#fwPreAck').checked = false;
    loadPreflight();
  });
  $('#fwPreConfirm').addEventListener('click', async () => {
    try { await api('/api/v1/firewall/confirm', { method: 'POST' }); toast(t('fwPreConfirmed'), 'ok'); } catch (e) { toast(`${t('error')}: ${e.message}`, 'danger'); }
    loadPreflight();
  });
  $('#fwPreRollback').addEventListener('click', async () => {
    const password = window.prompt(t('fwPrePassword')) || '';
    if (!password) return;
    try { await api('/api/v1/firewall/rollback', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password }) }); toast(t('fwPreRolledBack'), 'ok'); } catch (e) { toast(`${t('error')}: ${e.message}`, 'danger'); }
    loadPreflight();
  });
}

function openLockdownDialog() {
  const dlg = $('#lockdownDialog');
  const list = $('#lockdownServices');
  const s = preflightSnap;
  const pub = s && !s.stale ? (s.endpoints || []).filter((e) => e.exposure === 'public') : null;
  list.innerHTML = pub && pub.length
    ? pub.map((e) => `<li>${esc(fwLabel(e.label))} – ${esc(e.proto.toUpperCase())} ${esc(e.port)}</li>`).join('')
    : `<li>${esc(t('lockdownUnknownServices'))}</li>`;
  const allow = ($('#shieldAllow').textContent || '').replace(/^[^:]*:\s*/, '');
  $('#lockdownAllow').textContent = allow || '–';
  $('#lockdownNoAllow').classList.toggle('hidden', !!allow);
  $('#lockdownAck').checked = false;
  $('#lockdownGo').disabled = true;
  if (typeof dlg.showModal === 'function') dlg.showModal(); else dlg.setAttribute('open', '');
}

function bindLockdownDialog() {
  const dlg = $('#lockdownDialog');
  if (!dlg) return;
  const close = () => { if (typeof dlg.close === 'function') dlg.close(); else dlg.removeAttribute('open'); };
  $('#lockdownAck').addEventListener('change', () => { $('#lockdownGo').disabled = !$('#lockdownAck').checked; });
  $('#lockdownCancel').addEventListener('click', close);
  $('#lockdownGo').addEventListener('click', () => { if (!$('#lockdownAck').checked) return; close(); setShield(true); });
}

bindPreflight();
bindLockdownDialog();
loadPreflight();
setInterval(loadPreflight, 60000);
loadHardeningStatus();
loadShield();
$('#shieldEngage').addEventListener('click', () => openLockdownDialog());
$('#shieldDisengage').addEventListener('click', () => setShield(false));
connectLive();
setInterval(loadLatest, 60000);
window.addEventListener('resize', drawThroughput);

/* ===== SOC: Statusbereich, Karte, Incidents, Maßnahmen ===== */
loadWorldMap();
loadAgentStatus();
loadIncidents();
loadActions();
loadFirewall();
loadAvailability();
// Live-Aktualisierung (unabhaengig von SSE; falls SSE abbricht, bleibt es aktuell)
setInterval(loadAgentStatus, 10000);
setInterval(loadIncidents, 20000);
setInterval(loadActions, 30000);
setInterval(loadFirewall, 60000);
setInterval(loadAvailability, 30000);
// Firewall-Filter/Suche/Sortierung
const fwSearch = $('#fwSearch');
if (fwSearch) fwSearch.addEventListener('input', () => { fwFilters.query = fwSearch.value; renderFirewall(); });
[['#fwCatFilter', 'category'], ['#fwRiskFilter', 'risk'], ['#fwProtoFilter', 'proto'], ['#fwSort', 'sort']].forEach(([sel, key]) => {
  const el = $(sel);
  if (el) el.addEventListener('change', () => { fwFilters[key] = el.value; renderFirewall(); });
});
// Kartenfilter: Zeitraum
document.querySelectorAll('#mapTimeFilter .map-btn').forEach((b) => {
  b.addEventListener('click', () => {
    document.querySelectorAll('#mapTimeFilter .map-btn').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    mapRange = b.dataset.range;
    renderAttackMap();
  });
});
// Massnahmen-Center: Filter/Suche/Einklappen
const acFilter = $('#actionFilter');
if (acFilter) acFilter.querySelectorAll('.chip').forEach((c) => c.addEventListener('click', () => {
  acFilter.querySelectorAll('.chip').forEach((x) => x.classList.remove('active'));
  c.classList.add('active');
  actionStatusFilter = c.dataset.status;
  renderActions();
}));
const acSearch = $('#actionSearch');
if (acSearch) acSearch.addEventListener('input', () => { actionQuery = acSearch.value; renderActions(); });
const acCollapse = $('#actionCollapseOld');
if (acCollapse) acCollapse.addEventListener('change', () => { actionCollapseOld = acCollapse.checked; renderActions(); });

const mapTypeSel = $('#mapTypeFilter');
if (mapTypeSel) mapTypeSel.addEventListener('change', () => { mapType = mapTypeSel.value; renderAttackMap(); });
const mapSevSel = $('#mapSevFilter');
if (mapSevSel) mapSevSel.addEventListener('change', () => { mapSeverity = mapSevSel.value; renderAttackMap(); });
// Ansichten: Welt / Europa / Server
document.querySelectorAll('#mapViewFilter .map-btn').forEach((b) => {
  b.addEventListener('click', () => {
    document.querySelectorAll('#mapViewFilter .map-btn').forEach((x) => x.classList.remove('active'));
    b.classList.add('active');
    mapView = b.dataset.view;
    applyMapView();
  });
});
applyMapView();
// Vollbildmodus (echte Fullscreen-API, Fallback CSS-Klasse)
const fsBtn = $('#mapFullscreen');
if (fsBtn) {
  fsBtn.addEventListener('click', () => {
    const panel = document.querySelector('.attack-map-panel');
    if (!panel) return;
    if (document.fullscreenElement) {
      document.exitFullscreen && document.exitFullscreen();
    } else if (panel.requestFullscreen) {
      panel.requestFullscreen().catch(() => panel.classList.toggle('map-fs-fallback'));
    } else {
      panel.classList.toggle('map-fs-fallback');
    }
  });
}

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
    for (const t of targets) {
      t.a.classList.toggle('active', t === active);
      if (t === active) t.a.setAttribute('aria-current', 'location'); else t.a.removeAttribute('aria-current');
    }
  }
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();
})();

/* =========================================================================
   KI-Provider ("AI Providers") – write-only Keys, Admin + Re-Auth/MFA.
   Der Server sendet nie einen Key; dieses Modul zeigt nur Status-Codes.
   ========================================================================= */
const ai = { status: null, busy: false };

/** Wie api(), aber liefert Status + JSON (fuer 401 reauth-required usw.). */
async function aiFetch(path, { method = 'GET', body } = {}) {
  const headers = { 'Content-Type': 'application/json', ...activityHeader() };
  if (method !== 'GET') { const c = readCookie('sv_csrf'); if (c) headers['X-CSRF-Token'] = c; }
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch { /* kein JSON */ }
  if (res.status === 401 && json && json.login) { window.location.href = json.login; }
  return { status: res.status, json: json || {} };
}

function aiReasonText(r) { const k = `aiReason_${r}`; const s = t(k); return s === k ? r : s; }

function aiMgmtText(reason) {
  return { 'ai-management-requires-session-mode': t('aiMgmtSession'), 'ai-management-locked': t('aiMgmtLocked'), 'admin-required': t('aiMgmtAdmin'), 'read-only': t('aiMgmtReadonly') }[reason] || reason;
}

function aiStatusLabel(p) {
  if (p.modelStatus === 'available') return `<span class="ai-badge ok">${esc(t('aiStAvailable'))}</span>`;
  if (p.modelStatus === 'unavailable') return `<span class="ai-badge crit">${esc(t('aiStUnavailable'))}</span>`;
  return `<span class="ai-badge muted">${esc(t('aiStUntested'))}</span>`;
}

function renderAiConnections(s) {
  const box = $('#aiConnections');
  if (!box) return;
  const allowed = !!(s.management && s.management.allowed);
  box.hidden = !allowed;
  if (!allowed) return;
  const p = s.providers && s.providers.openai;
  const auth = p && p.auth;
  const connected = !!(auth && auth.mode === 'chatgpt-plan' && auth.connected);
  const state = $('#aiChatGPTState');
  if (state) {
    state.textContent = connected
      ? t('aiChatGPTConnected') + (auth.email ? ' · ' + t('aiChatGPTAccount', { e: auth.email }) : '')
      : t('aiChatGPTNotConnected');
  }
  const connectionCard = document.querySelector('[data-ai-connection="chatgpt"]');
  if (connectionCard) connectionCard.dataset.state = connected ? 'connected' : 'idle';
  const button = $('#aiConnectChatGPT');
  if (button) {
    button.textContent = connected ? t('aiDisconnectChatGPT') : t('aiConnectChatGPT');
    button.dataset.connected = connected ? '1' : '0';
    button.disabled = false;
  }
}

function renderAiStatus(s) {
  const box = $('#aiStatus');
  if (!box) return;
  renderAiConnections(s);
  const modeAi = s.mode === 'ai';
  const reasons = (s.reasons || []).map(aiReasonText).join(' · ');
  const handoff = s.handoff && s.handoff.ready === false
    ? t('aiHandoffNotReady', { r: s.handoff.problem || 'startup' })
    : '';
  const u = s.usage;
  const usageLine = u ? t('aiUsageText', { h: u.hourRequests, d: u.dayTokens.toLocaleString(LOCALE), c: u.monthCostEstimate.toLocaleString(LOCALE, { maximumFractionDigits: 4 }) }) : t('aiNoUsage');
  const rows = Object.values(s.providers).map((p) => {
    const oauth = p.auth && p.auth.mode === 'chatgpt-plan';
    const key = oauth ? t('aiOAuthKey') : (!p.needsKey && p.id !== 'openai-compatible' ? t('aiKeyNotNeeded') : (p.key.configured ? t('aiKeyYes') + (p.key.source === 'environment' ? ' (env)' : '') : t('aiKeyNo')));
    const test = p.test ? `${new Date(p.test.at).toLocaleString(LOCALE)}${p.test.current ? '' : ' · ' + t('aiOutdated')}${p.test.ok ? '' : ' · ' + esc(p.test.reason || p.test.status)}` : t('aiNeverTested');
    const active = s.activeProvider === p.id ? ' aria-current="true" class="ai-row-active"' : '';
    return `<tr${active}><th scope="row">${esc(p.label)}</th><td data-label="${esc(t('aiColModel'))}">${esc(p.model || '–')}</td><td data-label="${esc(t('aiColKey'))}">${esc(key)}</td><td data-label="${esc(t('aiColStatus'))}">${aiStatusLabel(p)}</td><td class="muted small" data-label="${esc(t('aiColTest'))}">${esc(test)}</td></tr>`;
  }).join('');
  box.innerHTML = `
    <div class="ai-mode ${modeAi ? 'ok' : 'rules'}">
      <strong>${esc(modeAi ? t('aiModeAi') : t('aiModeRules'))}</strong>
      <span class="muted small">${esc(t('aiActive'))}: ${esc(s.activeProvider || t('aiNone'))}${reasons ? ' · ' + esc(reasons) : ''}</span>
      ${handoff ? `<span class="muted small ai-handoff-warning" role="status">${esc(handoff)}</span>` : ''}
      <span class="muted small">${esc(t('aiCopilotOff'))}</span>
    </div>
    <div class="table-wrap"><table class="data-table ai-table">
      <thead><tr><th scope="col">${esc(t('aiColProvider'))}</th><th scope="col">${esc(t('aiColModel'))}</th><th scope="col">${esc(t('aiColKey'))}</th><th scope="col">${esc(t('aiColStatus'))}</th><th scope="col">${esc(t('aiColTest'))}</th></tr></thead>
      <tbody>${rows}</tbody></table></div>
    <p class="muted small">${esc(t('aiUsage'))}: ${esc(usageLine)}</p>`;
}

function fillAiForm(s, providerId) {
  const p = s.providers[providerId];
  $('#aiProvider').value = providerId;
  $('#aiModel').value = p.model || '';
  $('#aiBaseUrlRow').hidden = providerId !== 'openai-compatible';
  $('#aiBaseUrl').value = p.baseUrl || '';
  const oauth = p.auth && p.auth.mode === 'chatgpt-plan';
  const keyless = providerId === 'ollama' || oauth;
  $('#aiKeyRow').hidden = keyless;
  $('#aiPriceRow').hidden = keyless;
  const keyInput = $('#aiApiKey');
  keyInput.value = ''; // nie vorausgefuellt
  keyInput.disabled = p.key.source === 'environment' || oauth;
  keyInput.placeholder = oauth ? t('aiOAuthKey') : (p.key.configured ? t('aiKeyConfiguredPh') : t('aiKeyEmptyPh'));
  $('#aiKeyState').textContent = oauth ? t('aiChatGPTPlanHint') : (p.key.source === 'environment' ? t('aiKeyEnv') : (p.key.configured ? t('aiKeyHintSet') : t('aiKeyHintUnset')) + (providerId === 'openai-compatible' ? ' ' + t('aiKeyOptional') : ''));
  $('#aiPriceIn').value = p.priceInputPerMTok ?? '';
  $('#aiPriceOut').value = p.priceOutputPerMTok ?? '';
  const list = $('#aiModelList');
  list.innerHTML = (p.models && p.models.ids ? p.models.ids : []).map((m) => `<option value="${esc(m)}"></option>`).join('');
  $('#aiRemove').disabled = !p.configured && !p.key.configured && !oauth;
}

function renderAiForm(s, keepProvider) {
  const form = $('#aiForm'); const note = $('#aiManageNote');
  if (!form) return;
  if (!s.management || !s.management.allowed) {
    form.hidden = true;
    note.hidden = false;
    note.textContent = aiMgmtText(s.management ? s.management.reason : 'admin-required');
    return;
  }
  note.hidden = true; form.hidden = false;
  const st = s.settings;
  $('#aiEnabled').checked = !!s.enabled;
  $('#aiScheduled').checked = !!st.scheduledAnalysis;
  const sc = s.schedule;
  $('#aiScheduleState').textContent = !sc ? t('aiSchedNever')
    : t('aiSchedLast', { o: sc.outcome || '–', r: sc.reason || '–', l: sc.lastRunAt ? new Date(sc.lastRunAt).toLocaleString(LOCALE) : '–', n: sc.analyzed || 0, d: sc.skippedDuplicates || 0 })
      + (sc.nextRunAt ? t('aiSchedNext', { t: new Date(sc.nextRunAt).toLocaleString(LOCALE) }) : '');
  $('#aiPrivacy').value = s.privacyMode;
  $('#aiInterval').value = st.analysisIntervalMinutes;
  $('#aiMaxTokens').value = st.maxTokensPerRequest;
  $('#aiDailyTokens').value = st.dailyTokenLimit;
  $('#aiReqHour').value = st.maxRequestsPerHour;
  $('#aiCostLimit').value = st.monthlyCostLimit;
  $('#aiTimeout').value = st.timeoutSeconds;
  $('#aiRetries').value = st.maxRetries;
  fillAiForm(s, keepProvider || s.activeProvider || 'openai');
}

async function loadAi(keepProvider) {
  try {
    const r = await aiFetch('/api/v1/ai/status');
    if (r.status !== 200) throw new Error(String(r.status));
    ai.status = r.json;
    renderAiStatus(ai.status);
    renderAiForm(ai.status, keepProvider);
    const query = new URLSearchParams(window.location.search);
    const connect = query.get('ai_connect');
    if (connect === 'success') {
      aiConnectionNotice(t('aiConnectSuccess'), 'ok');
      history.replaceState(null, '', `${window.location.pathname}#aiSection`);
    } else if (connect === 'error') {
      const code = query.get('code') || 'unknown';
      aiConnectionNotice(`${t('aiConnectError', { e: code })} ${aiConnectReason(code)}`, 'danger');
      history.replaceState(null, '', `${window.location.pathname}#aiSection`);
    } else if (!isLoopbackDashboard() && !(ai.status.providers.openai && ai.status.providers.openai.auth && ai.status.providers.openai.auth.connected)) {
      aiConnectionNotice(aiConnectLocalMessage(), 'danger');
    }
  } catch {
    const box = $('#aiStatus'); if (box) box.innerHTML = `<p class="muted small">${esc(t('aiUnavailable'))}</p>`;
  }
}

function aiHint(msg, kind = '') { const h = $('#aiHint'); if (h) { h.textContent = msg; h.dataset.kind = kind; } }

function aiConnectionNotice(msg, kind = '') {
  const notice = $('#aiConnectionNotice');
  if (notice) {
    notice.textContent = msg || '';
    notice.dataset.kind = kind;
    notice.hidden = !msg;
  }
  aiHint(msg, kind);
  if (msg) $('#aiConnections')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function aiConnectReason(code) {
  const key = {
    'agent-not-ready': 'aiConnectAgentNotReady',
    'consent-denied': 'aiConnectConsentDenied',
    'invalid-oauth-state': 'aiConnectInvalidState',
    'chatgpt-plan-not-authorized': 'aiConnectPlanNotAuthorized',
    'token-exchange-failed': 'aiConnectTokenExchange',
    'token-response-incomplete': 'aiConnectTokenExchange',
    'oauth-store-failed': 'aiConnectAgentNotReady',
  }[code];
  return t(key || 'aiConnectGeneric');
}

function isLoopbackDashboard() {
  const host = String(window.location.hostname || '').toLowerCase();
  // The registered OAuth callback is exactly 127.0.0.1. Accepting localhost
  // or ::1 here would start a flow with a host-only session cookie that the
  // callback cannot receive, which looks like an immediate logout.
  return host === '127.0.0.1';
}

function aiConnectLocalMessage() {
  const port = window.location.port || '3000';
  return t('aiConnectLocalOnly').replace('127.0.0.1:3000', `127.0.0.1:${port}`);
}

/** Re-Auth-Dialog: Passwort (+ MFA, falls verlangt). -> true bei Erfolg. */
function aiReauth() {
  const dlg = $('#aiReauth');
  const pw = $('#aiReauthPassword'); const mfa = $('#aiReauthMfa'); const err = $('#aiReauthError');
  pw.value = ''; mfa.value = ''; err.textContent = ''; $('#aiReauthMfaRow').hidden = true;
  return new Promise((resolve) => {
    const form = $('#aiReauthForm');
    const cleanup = (ok) => { form.onsubmit = null; $('#aiReauthCancel').onclick = null; dlg.oncancel = null; pw.value = ''; mfa.value = ''; if (dlg.open) dlg.close(); resolve(ok); };
    form.onsubmit = async (e) => {
      e.preventDefault();
      const r = await aiFetch('/api/v1/ai/reauth', { method: 'POST', body: { password: pw.value, ...(mfa.value ? { mfa: mfa.value } : {}) } });
      if (r.status === 200) return cleanup(true);
      const code = r.json.error;
      if (code === 'mfa-required') { $('#aiReauthMfaRow').hidden = false; err.textContent = t('aiMfaRequired'); mfa.focus(); return; }
      err.textContent = code === 'mfa-invalid' ? t('aiMfaInvalid') : code === 'mfa-replay' ? t('aiMfaReplay') : (code === 'reauth-locked' || code === 'mfa-locked') ? t('aiReauthLocked') : code === 'reauth-failed' ? t('aiReauthFailed') : aiMgmtText(code);
      if (code === 'mfa-invalid' || code === 'mfa-replay') { mfa.value = ''; mfa.focus(); } else { pw.value = ''; pw.focus(); }
    };
    $('#aiReauthCancel').onclick = () => cleanup(false);
    dlg.oncancel = () => cleanup(false);
    dlg.showModal();
    pw.focus();
  });
}

/** Fuehrt eine Aenderung aus; bei 401 reauth-required einmal Re-Auth und erneut. */
async function aiChange(path, opts) {
  // Ohne gueltige Re-Auth gleich den Dialog zeigen (statt erst eine 401 zu provozieren).
  const until = ai.status && ai.status.reauthValidUntil ? Date.parse(ai.status.reauthValidUntil) : 0;
  if (!(until > Date.now() + 5000)) {
    if (!(await aiReauth())) return null;
    if (ai.status) ai.status.reauthValidUntil = new Date(Date.now() + 4.5 * 60 * 1000).toISOString();
  }
  let r = await aiFetch(path, opts);
  if (r.status === 401 && r.json.error === 'reauth-required') {
    if (!(await aiReauth())) return null;
    r = await aiFetch(path, opts);
  }
  return r;
}

const aiNum = (id) => { const v = $(id).value; return v === '' ? undefined : Number(v); };

async function saveAi(e) {
  if (e) e.preventDefault();
  if (ai.busy) return;
  ai.busy = true; $('#aiSave').disabled = true;
  const id = $('#aiProvider').value;
  const keyInput = $('#aiApiKey');
  const apiKey = keyInput.value.trim();
  keyInput.value = ''; // Key sofort aus dem Formular entfernen
  try {
    const prov = { model: $('#aiModel').value.trim() || null };
    if (id === 'openai-compatible') prov.baseUrl = $('#aiBaseUrl').value.trim() || null;
    if (id !== 'ollama') { prov.priceInputPerMTok = aiNum('#aiPriceIn') ?? null; prov.priceOutputPerMTok = aiNum('#aiPriceOut') ?? null; }
    if (apiKey) prov.apiKey = apiKey;
    const r1 = await aiChange(`/api/v1/ai/providers/${encodeURIComponent(id)}`, { method: 'PUT', body: prov });
    if (!r1) return;
    if (r1.status !== 200) { aiHint(t('aiError', { e: r1.json.reason || r1.json.error || r1.status }), 'danger'); return; }
    const settings = {
      activeProvider: id, enabled: $('#aiEnabled').checked, scheduledAnalysis: $('#aiScheduled').checked, privacyMode: $('#aiPrivacy').value,
      analysisIntervalMinutes: aiNum('#aiInterval'), maxTokensPerRequest: aiNum('#aiMaxTokens'), dailyTokenLimit: aiNum('#aiDailyTokens'),
      maxRequestsPerHour: aiNum('#aiReqHour'), monthlyCostLimit: aiNum('#aiCostLimit'), timeoutSeconds: aiNum('#aiTimeout'), maxRetries: aiNum('#aiRetries'),
    };
    for (const k of Object.keys(settings)) if (settings[k] === undefined) delete settings[k];
    const r2 = await aiChange('/api/v1/ai/settings', { method: 'PUT', body: settings });
    if (!r2) return;
    if (r2.status !== 200) { aiHint(t('aiError', { e: r2.json.field || r2.json.error || r2.status }), 'danger'); return; }
    const keyMsg = r1.json.key === 'pending' ? ' ' + t('aiKeyPending') : r1.json.key === 'rejected' ? ' ' + t('aiKeyRejected') : '';
    aiHint(t('aiSaved') + keyMsg, r1.json.key === 'rejected' ? 'danger' : 'ok');
    await loadAi(id);
  } catch (err) {
    aiHint(t('aiError', { e: err.message }), 'danger');
  } finally { ai.busy = false; $('#aiSave').disabled = false; }
}

async function aiAgentJob(kind) {
  const id = $('#aiProvider').value;
  const btn = kind === 'test' ? $('#aiTest') : $('#aiFetchModels');
  btn.disabled = true;
  aiHint(t('aiTesting'));
  try {
    const r = await aiFetch(`/api/v1/ai/providers/${encodeURIComponent(id)}/${kind === 'test' ? 'test' : 'models'}`, { method: 'POST' });
    if (r.status !== 202) { aiHint(r.json.error === 'agent-not-ready' ? t('aiAgentNotReady') : t('aiError', { e: r.json.error || r.status }), 'danger'); return; }
    const requestId = r.json && r.json.requestId;
    if (!/^[a-f0-9]{32}$/.test(String(requestId || ''))) {
      aiHint(t('aiError', { e: 'invalid-request-id' }), 'danger');
      return;
    }
    // Polling mit Backoff (1 s -> 3 s, max. ca. 150 s): bleibt deutlich unter dem
    // App-Rate-Limit, auch wenn ein Test mit Wiederholungen laenger dauert.
    let res = null;
    const deadline = Date.now() + 150000;
    for (let wait = 1000; !res && Date.now() < deadline; wait = Math.min(3000, wait + 500)) {
      await new Promise((ok) => setTimeout(ok, wait));
      const q = await aiFetch(`/api/v1/ai/requests/${requestId}`);
      if (q.status === 401) { aiHint(t('aiAgentNotReady'), 'danger'); return; }
      if (q.status >= 400) { aiHint(t('aiError', { e: q.json.error || q.status }), 'danger'); return; }
      if (q.json.state === 'done') res = q.json.result;
      else if (q.json.state === 'unknown') { aiHint(t('aiAgentNotReady'), 'danger'); return; }
    }
    if (!res) { aiHint(t('aiTimeoutWait'), 'danger'); return; }
    if (kind === 'test') aiHint(res.ok ? t('aiTestOk') : t('aiTestFail', { r: res.reason || res.status }), res.ok ? 'ok' : 'danger');
    else aiHint(res.ok ? t('aiModelsOk', { n: res.count }) : t('aiModelsFail', { r: res.reason }), res.ok ? 'ok' : 'danger');
    await loadAi(id);
  } catch (err) {
    aiHint(t('aiError', { e: err && err.message ? err.message : 'network' }), 'danger');
  } finally { btn.disabled = false; }
}

async function connectChatGPT() {
  if (!isLoopbackDashboard()) {
    aiConnectionNotice(aiConnectLocalMessage(), 'danger');
    return;
  }
  const r = await aiChange('/api/v1/ai/connect/openai/start', { method: 'POST' });
  if (!r) return;
  if (r.status !== 200 || !r.json.authorizationUrl) {
    const code = r.json.error || String(r.status);
    aiConnectionNotice(`${t('aiConnectError', { e: code })} ${aiConnectReason(code)}`, 'danger');
    return;
  }
  aiConnectionNotice(t('aiConnectRemoteHint'), '');
  window.location.assign(r.json.authorizationUrl);
}

async function disconnectChatGPT() {
  if (!window.confirm(t('aiDisconnectConfirm'))) return;
  const r = await aiChange('/api/v1/ai/connect/openai/disconnect', { method: 'POST' });
  if (!r) return;
  aiConnectionNotice(r.status === 200 ? t('aiSaved') : t('aiConnectError', { e: r.json.error || r.status }), r.status === 200 ? 'ok' : 'danger');
  await loadAi('openai');
}

async function removeAi() {
  const id = $('#aiProvider').value;
  if (!window.confirm(t('aiRemoveConfirm', { p: id }))) return;
  const r = await aiChange(`/api/v1/ai/providers/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (!r) return;
  aiHint(r.status === 200 ? t('aiRemoved') : t('aiError', { e: r.json.error || r.status }), r.status === 200 ? 'ok' : 'danger');
  await loadAi(id);
}

(function initAi() {
  const form = $('#aiForm');
  if (!form) return;
  form.addEventListener('submit', saveAi);
  $('#aiProvider').addEventListener('change', (e) => { if (ai.status) fillAiForm(ai.status, e.target.value); });
  $('#aiTest').addEventListener('click', () => aiAgentJob('test'));
  $('#aiFetchModels').addEventListener('click', () => aiAgentJob('models'));
  $('#aiRemove').addEventListener('click', removeAi);
  $('#aiConnectChatGPT').addEventListener('click', () => {
    const connected = $('#aiConnectChatGPT').dataset.connected === '1';
    if (connected) disconnectChatGPT(); else connectChatGPT();
  });
  document.querySelectorAll('[data-ai-select-provider]').forEach((button) => {
    button.addEventListener('click', () => {
      const provider = button.dataset.aiSelectProvider;
      if (!ai.status || !ai.status.providers[provider]) return;
      $('#aiProvider').value = provider;
      fillAiForm(ai.status, provider);
      $('#aiForm').scrollIntoView({ behavior: 'smooth', block: 'center' });
      $('#aiModel').focus();
    });
  });
  loadAi();
})();

/* =========================================================================
   Servnix Copilot – nur lesend. Zeigt gespeicherte, validierte Analysen.
   ========================================================================= */
function cpAnalysisHtml(a) {
  if (!a || !a.result) return `<p class="muted small">${esc(t('cpNoAnalysis'))}</p>`;
  const r = a.result;
  const yn = (v) => esc(v ? t('cpYes') : t('cpNo'));
  const basisKey = `cpBasis_${r.basis}`;
  const ev = (r.evidence || []).map((e) => `<li><strong>${esc(e.ref)}</strong> ${esc(e.text || '')}${e.note ? ` – <span class="muted">${esc(e.note)}</span>` : ''}</li>`).join('');
  const step = r.recommendedNextStep || {};
  return `
    <dl class="cp-result">
      <dt>${esc(t('cpAt'))}</dt><dd>${esc(new Date(a.at).toLocaleString(LOCALE))} · ${esc(t(`cpSource_${r.source}`))}${a.model ? ` · ${esc(a.provider)}/${esc(a.model)}` : ''}</dd>
      <dt>${esc(t('cpSummary'))}</dt><dd>${esc(r.summary)}</dd>
      <dt>${esc(t('cpSeverity'))}</dt><dd>${esc(r.modelSeverity || '–')} / ${esc(r.ruleSeverity || '–')}</dd>
      <dt>${esc(t('cpConfidence'))}</dt><dd>${esc(String(r.confidence))}</dd>
      <dt>${esc(t('cpBasis'))}</dt><dd>${esc(t(basisKey) === basisKey ? r.basis : t(basisKey))}</dd>
      <dt>${esc(t('cpEvidence'))}</dt><dd>${ev ? `<ul class="cp-ev">${ev}</ul>` : '–'}</dd>
      <dt>${esc(t('cpImpact'))}</dt><dd>${esc(r.possibleImpact || '–')}</dd>
      <dt>${esc(t('cpNext'))}</dt><dd><code>${esc(step.type || '–')}</code>${step.target ? ` <code>${esc(step.target)}</code>` : ''} – ${esc(step.description || '')}<br><span class="cp-approval">${esc(t('cpApproval'))}</span></dd>
      <dt>${esc(t('cpUncertainty'))}</dt><dd>${esc(r.uncertainty || '–')}</dd>
      <dt>${esc(t('cpOffline'))}</dt><dd>${yn(r.canTakeWebsiteOffline)}</dd>
      <dt>${esc(t('cpRollback'))}</dt><dd>${yn(r.rollbackAvailable)}</dd>
      <dt>${esc(t('cpExpires'))}</dt><dd>${esc(new Date(r.expiration).toLocaleString(LOCALE))}</dd>
      <dt>${esc(t('cpSources'))}</dt><dd>${esc((r.dataSources || []).join(', ') || '–')}</dd>
      ${r.notes && r.notes.length ? `<dt>${esc(t('cpNotes'))}</dt><dd><ul class="cp-ev">${r.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul></dd>` : ''}
    </dl>
    ${r.injectionSuspected ? `<p class="small cp-warn" role="note">${esc(t('cpInjection'))}</p>` : ''}`;
}

async function loadCopilot() {
  const list = $('#cpList'); const mode = $('#cpMode');
  if (!list) return;
  try {
    const [inc, st] = await Promise.all([aiFetch('/api/v1/intelligence/incidents?status=open&limit=20'), aiFetch('/api/v1/ai/status')]);
    if (inc.status !== 200) throw new Error(String(inc.status));
    const s = st.status === 200 ? st.json : null;
    if (s) mode.textContent = s.mode === 'ai' ? t('cpAiOn', { p: s.activeProvider }) : t('cpRulesOnly', { r: (s.reasons || []).map(aiReasonText).join(', ') });
    const canAnalyze = !!(s && s.management && s.management.allowed);
    const incidents = inc.json.incidents || [];
    if (!incidents.length) { list.innerHTML = `<p class="muted small">${esc(t('cpEmpty'))}</p>`; return; }
    const analyses = await Promise.all(incidents.map((i) => aiFetch(`/api/v1/ai/copilot/incidents/${encodeURIComponent(i.incidentId)}`).then((r) => (r.status === 200 ? r.json.analysis : null)).catch(() => null)));
    list.innerHTML = incidents.map((i, k) => `
      <article class="cp-item" data-incident="${esc(i.incidentId)}">
        <header class="cp-head"><strong>${esc(i.scenarioId)}</strong> <span class="ai-badge">${esc(i.severity)}</span> <span class="muted small">${esc(i.entityKey || '')} · ${esc(i.affectedService || '')}</span></header>
        <div class="cp-body">${cpAnalysisHtml(analyses[k])}</div>
        <div class="cp-actions">
          ${canAnalyze ? `<button type="button" class="btn cp-analyze" data-incident="${esc(i.incidentId)}">${esc(t('cpAnalyze'))}</button>` : `<p class="muted small">${esc(t('cpReadonly'))}</p>`}
          ${dec.management && dec.management.allowed && i.recommendation && i.recommendation.type === 'block_ip' && i.recommendation.target
            ? `<button type="button" class="btn cp-propose" data-incident="${esc(i.incidentId)}">${esc(t('cpPropose'))}</button>` : ''}
        </div>
      </article>`).join('');
    list.querySelectorAll('.cp-analyze').forEach((b) => b.addEventListener('click', () => cpAnalyze(b)));
    list.querySelectorAll('.cp-propose').forEach((b) => b.addEventListener('click', () => decFromIncident(b)));
  } catch {
    list.innerHTML = `<p class="muted small">${esc(t('cpError'))}</p>`;
  }
}

async function cpAnalyze(btn) {
  const id = btn.dataset.incident;
  btn.disabled = true; const label = btn.textContent; btn.textContent = t('cpAnalyzing');
  try {
    const r = await aiFetch(`/api/v1/ai/copilot/incidents/${encodeURIComponent(id)}/analyze`, { method: 'POST' });
    if (r.status !== 202) { toast(r.json.error === 'agent-not-ready' ? t('aiAgentNotReady') : t('cpFailed', { r: r.json.error || r.status }), 'danger'); return; }
    const deadline = Date.now() + 150000;
    for (let wait = 1000; Date.now() < deadline; wait = Math.min(3000, wait + 500)) {
      await new Promise((ok) => setTimeout(ok, wait));
      const q = await aiFetch(`/api/v1/ai/requests/${r.json.requestId}`);
      if (q.json.state === 'done') { if (!q.json.result.ok) toast(t('cpFailed', { r: q.json.result.reason || q.json.result.status }), 'danger'); break; }
      if (q.json.state === 'unknown') break;
    }
    await loadCopilot();
  } finally { btn.disabled = false; btn.textContent = label; }
}

/* =========================================================================
   Entscheidungen (Etappe 4) – Vorschau -> ausdrueckliche Admin-Freigabe mit
   Passwort/MFA -> Backup -> Guard -> Ausfuehrung ueber den Agenten ->
   Healthcheck -> Rollback. Diese Ansicht fuehrt selbst nie etwas aus, ohne
   dass ein Admin im Dialog bestaetigt.
   ========================================================================= */
const dec = { management: null, protectedPorts: [], list: [] };

function decStatusText(st) { const k = `decStatus_${st}`; const v = t(k); return v === k ? st : v; }
function decStatusClass(st) { return st === 'applied' ? 'ok' : (st === 'rollback-failed' || st === 'failed') ? 'crit' : st === 'proposed' ? 'warn' : 'muted'; }
function decDur(sec) { return sec % 3600 === 0 ? `${sec / 3600} h` : `${Math.round(sec / 60)} min`; }
function decWhen(iso) { try { return new Date(iso).toLocaleString(LOCALE); } catch { return iso || '–'; } }
function decErrText(code) { const k = `decErr_${code}`; const v = t(k); return v !== k ? v : t('aiError', { e: code }); }
function decGuardText(codes) { return (codes || []).map((c) => { const k = `decGuard_${c}`; const v = t(k); return v === k ? c : v; }).join(', '); }
function decCheckName(c) { const k = `decCheckName_${c}`; const v = t(k); return v === k ? c : v; }

/** Vorschau als Definitionsliste – Texte aus strukturierten Feldern, DE/EN. */
function decPreviewHtml(d) {
  const p = d.preview || {};
  const ports = (dec.protectedPorts || []).join(', ');
  const checks = ['management', 'admin-ip', 'firewall-agent', 'reachability'].map((c) => `<li>${esc(decCheckName(c))}</li>`).join('');
  return `
    <dl class="cp-result dec-preview">
      <dt>${esc(t('decChange'))}</dt><dd>${esc(p.alreadyBlocked ? t('decChangeAlready', { ip: d.target }) : t('decChangeText', { ip: d.target, d: decDur(d.ttlSeconds) }))}</dd>
      <dt>${esc(t('decService'))}</dt><dd>${esc(t('decServiceText'))}${p.affectedService ? ` · ${esc(t('decServiceIncident', { s: p.affectedService }))}` : ''}</dd>
      <dt>${esc(t('decRisk'))}</dt><dd><span class="ai-badge">${esc(t(`decRiskBadge_${p.risk}`) === `decRiskBadge_${p.risk}` ? (p.risk || '–') : t(`decRiskBadge_${p.risk}`))}</span> ${esc(t('decRiskLow'))}</dd>
      <dt>${esc(t('decOffline'))}</dt><dd>${esc(t('decOfflineText', { ip: d.target, p: ports }))}</dd>
      <dt>${esc(t('decTtlLabel'))}</dt><dd>${esc(decDur(d.ttlSeconds))}${d.status === 'proposed' && p.expiresIfApprovedNow ? ` – ${esc(t('decIfNow', { d: decWhen(p.expiresIfApprovedNow) }))}` : ''}${d.expiresAt ? ` – ${esc(t('decExpires', { d: decWhen(d.expiresAt) }))}` : ''}</dd>
      <dt>${esc(t('decRollbackLabel'))}</dt><dd>${esc(t('decRbText'))}</dd>
      <dt>${esc(t('decBackup'))}</dt><dd>${esc(t('decBackupText'))}</dd>
      <dt>${esc(t('decChecks'))}</dt><dd><ul class="cp-ev">${checks}</ul></dd>
    </dl>
    ${d.guard && d.guard.ok === false ? `<p class="small cp-warn" role="note">${esc(t('decGuardBlocked', { r: decGuardText(d.guard.codes) || d.guard.reason || '' }))}</p>` : ''}
    ${d.status === 'proposed' ? `<p class="muted small">${esc(t('decPreviewValid', { d: decWhen(d.approvalExpiresAt) }))}</p>` : ''}`;
}

function decResultHtml(d) {
  const hc = (d.healthchecks || []).map((h) => `<li>${esc(decCheckName(h.check))}: <strong class="${h.ok ? 'dec-ok' : h.soft ? 'dec-warn' : 'dec-bad'}">${esc(t(h.ok ? 'decCheck_ok' : h.soft ? 'decCheck_soft' : 'decCheck_fail'))}</strong></li>`).join('');
  const r = d.reachability || {};
  const st = (x) => esc(t(`decReach_${x && x.status ? x.status : 'not_configured'}`));
  let reach = '';
  if (r.before) {
    reach = ['website', 'dashboard', 'ssh'].map((k) => `<li>${esc(k)}: ${st(r.before[k])} → ${r.after ? st(r.after[k]) : '–'}</li>`).join('')
      + Object.keys(r.before.mail || {}).filter((p) => r.before.mail[p].status === 'ok')
        .map((p) => `<li>mail ${esc(p)}: ${st(r.before.mail[p])} → ${r.after && r.after.mail ? st(r.after.mail[p]) : '–'}</li>`).join('');
  }
  return `${hc ? `<p class="small"><strong>${esc(t('decChecks'))}</strong></p><ul class="cp-ev small">${hc}</ul>` : ''}${reach ? `<p class="small"><strong>${esc(t('decReach'))}</strong></p><ul class="cp-ev small">${reach}</ul>` : ''}`;
}

function decItemHtml(d) {
  const can = dec.management && dec.management.allowed;
  const meta = [esc(t(`decKind_${d.kind}`)), `<code class="dec-ip">${esc(d.target)}</code>`, esc(t(`decSource_${d.source}`)), esc(t('decBy', { u: d.approvedBy || d.requestedBy })), esc(decWhen(d.createdAt))].join(' · ');
  const btns = can ? [
    d.status === 'proposed' ? `<button type="button" class="btn btn-primary dec-open" data-id="${esc(d.decisionId)}">${esc(t('decOpen'))}</button>` : '',
    d.status === 'proposed' || d.status === 'blocked' ? `<button type="button" class="btn dec-reject" data-id="${esc(d.decisionId)}">${esc(t('decReject'))}</button>` : '',
    d.status === 'applied' ? `<button type="button" class="btn dec-rollback" data-id="${esc(d.decisionId)}">${esc(t('decRollback'))}</button>` : '',
  ].join('') : '';
  return `
    <article class="cp-item dec-item" data-decision="${esc(d.decisionId)}">
      <header class="cp-head"><span class="ai-badge ${decStatusClass(d.status)}">${esc(decStatusText(d.status))}</span> <span class="small dec-meta">${meta}</span></header>
      ${d.agentPending && d.status === 'applied' ? `<p class="small cp-warn">${esc(t('decAgentPending'))}</p>` : ''}
      ${d.expiryPending ? `<p class="muted small">${esc(t('decExpiryDue'))}</p>` : ''}
      ${d.status === 'blocked' && d.guard ? `<p class="small cp-warn">${esc(t('decGuardBlocked', { r: decGuardText(d.guard.codes) }))}</p>` : ''}
      ${d.status === 'rolledback' && d.rollbackReason ? `<p class="small cp-warn">${esc(t('decResult_rolledback', { r: d.rollbackReason }))}</p>` : ''}
      <details class="dec-details"><summary>${esc(t('decDetails'))}</summary>${decPreviewHtml(d)}${decResultHtml(d)}</details>
      ${btns ? `<div class="cp-actions">${btns}</div>` : ''}
    </article>`;
}

async function loadDecisions() {
  const list = $('#decList'); const mode = $('#decMode');
  if (!list) return;
  try {
    const r = await aiFetch('/api/v1/decisions?limit=30');
    if (r.status !== 200) throw new Error(String(r.status));
    dec.management = r.json.management; dec.protectedPorts = r.json.protectedPorts || []; dec.list = r.json.decisions || [];
    const m = dec.management || {};
    const key = `decManage_${m.reason}`;
    mode.textContent = m.allowed ? t('decManageOk') : (t(key) === key ? String(m.reason || '') : t(key));
    $('#decNew').hidden = !m.allowed;
    list.innerHTML = dec.list.length ? dec.list.map(decItemHtml).join('') : `<p class="muted small">${esc(t('decEmpty'))}</p>`;
    list.querySelectorAll('.dec-open').forEach((b) => b.addEventListener('click', () => decOpen(b.dataset.id, 'approve')));
    list.querySelectorAll('.dec-rollback').forEach((b) => b.addEventListener('click', () => decOpen(b.dataset.id, 'rollback')));
    list.querySelectorAll('.dec-reject').forEach((b) => b.addEventListener('click', () => decReject(b)));
  } catch {
    list.innerHTML = `<p class="muted small">${esc(t('decError'))}</p>`;
  }
}

function decHint(msg, kind = '') { const h = $('#decHint'); if (h) { h.textContent = msg; h.dataset.kind = kind; } }

async function decCreate(body) {
  const r = await aiFetch('/api/v1/decisions/preview', { method: 'POST', body });
  if (r.status !== 201) { decHint(decErrText(r.json.error || r.status), 'danger'); return null; }
  decHint('');
  await loadDecisions();
  if (r.json.status === 'proposed') decOpen(r.json.decisionId, 'approve');
  else decHint(t('decGuardBlocked', { r: decGuardText(r.json.guard && r.json.guard.codes) }), 'danger');
  return r.json;
}

async function decFromIncident(btn) {
  btn.disabled = true;
  try {
    const s = await aiFetch(`/api/v1/decisions/incidents/${encodeURIComponent(btn.dataset.incident)}/suggestions`);
    if (s.status !== 200) { toast(decErrText(s.json.error || s.status), 'danger'); return; }
    if (!s.json.proposal) { toast(t('cpProposeNone')); return; }
    if (!s.json.copilot.available) toast(t('cpCopilotDown'));
    const p = s.json.proposal;
    await decCreate({ kind: p.kind, params: p.params, ttlSeconds: p.ttlSeconds, incidentId: btn.dataset.incident, source: p.source, ...(p.analysisId ? { analysisId: p.analysisId } : {}) });
  } finally { btn.disabled = false; }
}

async function decReject(btn) {
  btn.disabled = true;
  try {
    const r = await aiFetch(`/api/v1/decisions/${encodeURIComponent(btn.dataset.id)}/reject`, { method: 'POST' });
    if (r.status !== 200) decHint(decErrText(r.json.error || r.status), 'danger');
    await loadDecisions();
  } finally { btn.disabled = false; }
}

/** Dialog: Vorschau + Passwort/MFA + ausdrueckliche Bestaetigung. */
function decOpen(id, mode) {
  const d = dec.list.find((x) => x.decisionId === id);
  const dlg = $('#decDialog');
  if (!d || !dlg) return;
  const pw = $('#decPassword'); const mfa = $('#decMfa'); const err = $('#decError'); const confirmBox = $('#decConfirm');
  pw.value = ''; mfa.value = ''; $('#decReason').value = ''; err.textContent = ''; confirmBox.checked = false;
  const approve = mode === 'approve';
  $('#decDialogTitle').textContent = t(approve ? 'decDialogTitle' : 'decRollbackTitle');
  $('#decDialogBody').innerHTML = decPreviewHtml(d);
  $('#decReasonRow').hidden = !approve; $('#decConfirmRow').hidden = !approve;
  const submit = $('#decSubmit');
  submit.textContent = t(approve ? 'decApprove' : 'decDoRollback');
  const form = $('#decDialogForm');
  const cleanup = () => { form.onsubmit = null; $('#decCancel').onclick = null; dlg.oncancel = null; pw.value = ''; mfa.value = ''; if (dlg.open) dlg.close(); };
  form.onsubmit = async (e) => {
    e.preventDefault();
    if (approve && !confirmBox.checked) { err.textContent = t('decNeedConfirm'); confirmBox.focus(); return; }
    if (!pw.value) { err.textContent = t('decNeedPassword'); pw.focus(); return; }
    submit.disabled = true;
    try {
      const auth = { password: pw.value, ...(mfa.value.trim() ? { mfa: mfa.value.trim() } : {}) };
      const body = approve ? { approve: true, confirmHash: d.previewHash, ...auth, ...($('#decReason').value ? { reason: $('#decReason').value } : {}) } : auth;
      const r = await aiFetch(`/api/v1/decisions/${encodeURIComponent(d.decisionId)}/${approve ? 'approve' : 'rollback'}`, { method: 'POST', body });
      if (r.status !== 200) {
        const code = r.json.error;
        err.textContent = code === 'mfa-required' ? t('aiMfaRequired') : code === 'mfa-invalid' ? t('aiMfaInvalid') : code === 'mfa-replay' ? t('aiMfaReplay')
          : (code === 'reauth-locked' || code === 'mfa-locked') ? t('aiReauthLocked') : code === 'reauth-failed' ? t('aiReauthFailed') : decErrText(code || r.status);
        if (code === 'mfa-required' || code === 'mfa-invalid' || code === 'mfa-replay') { mfa.value = ''; mfa.focus(); } else { pw.value = ''; pw.focus(); }
        return;
      }
      cleanup();
      const st = r.json.status;
      if (!approve) decHint(t('decRolledBackOk'), 'ok');
      else if (st === 'applied') decHint(r.json.agentPending ? t('decAgentPending') : t('decResult_applied'), r.json.agentPending ? '' : 'ok');
      else if (st === 'rolledback') decHint(t('decResult_rolledback', { r: r.json.rollbackReason || '' }), 'danger');
      else if (st === 'blocked') decHint(t('decResult_blocked'), 'danger');
      else decHint(t('decResult_failed'), 'danger');
      await loadDecisions();
    } finally { submit.disabled = false; }
  };
  $('#decCancel').onclick = cleanup;
  dlg.oncancel = cleanup;
  dlg.showModal();
  (approve ? confirmBox : pw).focus();
}

(function initDecisions() {
  const form = $('#decNew');
  if (!form) return;
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const ip = $('#decIp').value.trim();
    if (!ip) { decHint(t('decErr_invalid-ip'), 'danger'); return; }
    decCreate({ kind: 'block_ip', params: { ip }, ttlSeconds: Number($('#decTtl').value), source: 'manual' });
  });
})();

loadDecisions().then(loadCopilot);

/* =========================================================================
   Intelligence, Erkennung, Audit-Log – nur lesend. Ehrliche Zustaende:
   Laden, leer, Fehler; nichts wird gruen dargestellt, was nicht gemessen ist.
   ========================================================================= */
const sevClass = (s) => ({ critical: 'crit', high: 'crit', medium: 'warn', low: 'muted', info: 'muted' }[s] || 'muted');
function dtTable(cols, rows) {
  // cols: [{key, label}], rows: [[html,...]] – mobil gestapelt ueber data-label
  return `<div class="dt-wrap"><table class="dt"><thead><tr>${cols.map((c) => `<th scope="col">${esc(c)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((cell, i) => `<td data-label="${esc(cols[i])}">${cell}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
function stateMsg(el, key, kind = '') { el.innerHTML = `<p class="small ${kind ? `state-${kind}` : 'muted'}">${esc(t(key))}</p>`; }

const intel = { scenarios: [] };
async function loadIntelStatus() {
  const box = $('#intelStatus');
  if (!box) return;
  const r = await aiFetch('/api/v1/intelligence/status').catch(() => ({ status: 0, json: {} }));
  if (r.status !== 200) { stateMsg(box, 'intelError', 'error'); return; }
  const s = r.json;
  const run = s.lastRun;
  const srcs = Object.entries(s.sources || {});
  box.innerHTML = `
    <p class="small"><span class="ai-badge">${esc(t('intelMode', { m: s.mode || 'rules-only' }))}</span>
      ${run ? esc(t('intelLastRun', { d: decWhen(run.at), ms: run.durationMs ?? '–', n: run.detections ?? 0 })) : `<span class="muted">${esc(t('intelNoRun'))}</span>`}</p>
    ${s.stale ? `<p class="small state-warn" role="alert">${esc(t('intelStale'))}</p>` : ''}
    ${srcs.length ? `<p class="small muted">${esc(t('intelSources'))}:</p><ul class="chip-list">${srcs.map(([id, v]) => {
    const st = v && v.status; const cls = st === 'available' ? 'ok' : st === 'unavailable' ? 'warn' : 'muted';
    return `<li><span class="ai-badge ${cls}">${esc(id)} · ${esc(t(`srcSt_${st}`) === `srcSt_${st}` ? (st || '–') : t(`srcSt_${st}`))}</span></li>`;
  }).join('')}</ul>` : ''}`;
}

async function loadIntelIncidents() {
  const list = $('#intelList');
  if (!list) return;
  const q = new URLSearchParams({ limit: '50' });
  if ($('#intelFStatus').value) q.set('status', $('#intelFStatus').value);
  if ($('#intelFScenario').value) q.set('scenarioId', $('#intelFScenario').value);
  stateMsg(list, 'loadingStatus');
  const r = await aiFetch(`/api/v1/intelligence/incidents?${q}`).catch(() => ({ status: 0, json: {} }));
  if (r.status !== 200) { stateMsg(list, 'intelError', 'error'); return; }
  const inc = r.json.incidents || [];
  if (!inc.length) { stateMsg(list, 'intelEmpty'); return; }
  list.innerHTML = inc.map((i) => `
    <details class="intel-item">
      <summary>
        <span class="ai-badge ${sevClass(i.severity)}">${esc(i.severity)}</span>
        <strong>${esc(i.scenarioId)}</strong>
        <code class="dec-ip">${esc(i.entityKey || '–')}</code>
        <span class="muted small">${esc(i.affectedService || '')} · ${esc(t(`incSt_${i.status}`))} · ${esc(t('colHits'))} ${esc(String(i.lastCount ?? i.detections ?? 0))} · ${esc(decWhen(i.lastSeen))}${i.active ? ` · <span class="state-warn">${esc(t('intelActive'))}</span>` : ''}</span>
      </summary>
      <dl class="cp-result">
        <dt>${esc(t('intelConfidence'))}</dt><dd>${esc(String(i.confidence ?? '–'))}</dd>
        <dt>${esc(t('intelEvidence'))}</dt><dd>${(i.evidence || []).length ? `<ul class="cp-ev">${i.evidence.slice(0, 20).map((e) => `<li>${esc(typeof e === 'string' ? e : (e.text || JSON.stringify(e)))}</li>`).join('')}</ul>` : '–'}</dd>
        <dt>${esc(t('intelRecommendation'))}</dt><dd><code>${esc((i.recommendation && i.recommendation.type) || 'observe')}</code>${i.recommendation && i.recommendation.target ? ` <code class="dec-ip">${esc(i.recommendation.target)}</code>` : ''} ${i.recommendation && i.recommendation.text ? `– ${esc(i.recommendation.text)}` : ''}</dd>
      </dl>
    </details>`).join('');
}

async function loadDetection() {
  const sc = $('#detectScenarios'); const runs = $('#detectRuns');
  if (!sc) return;
  const [a, b] = await Promise.all([aiFetch('/api/v1/intelligence/scenarios'), aiFetch('/api/v1/intelligence/runs?limit=10')].map((p) => p.catch(() => ({ status: 0, json: {} }))));
  if (a.status !== 200) stateMsg(sc, 'detectError', 'error');
  else {
    intel.scenarios = a.json.scenarios || [];
    const sel = $('#intelFScenario');
    if (sel && sel.options.length <= 1) for (const s of intel.scenarios) { const o = document.createElement('option'); o.value = s.id; o.textContent = `${s.id} – ${s.name}`; sel.appendChild(o); }
    sc.innerHTML = intel.scenarios.length ? dtTable([t('colId'), t('colName'), t('colStatus'), t('colThreshold'), t('colWindow'), t('colSeverity')], intel.scenarios.map((s) => {
      const st = s.status || 'unknown'; const cls = st === 'active' ? 'ok' : st === 'unavailable' ? 'warn' : 'muted';
      const th = s.threshold && typeof s.threshold === 'object' ? `${s.threshold.value ?? '–'} ${s.threshold.unit || ''}` : String(s.threshold ?? '–');
      return [`<code>${esc(s.id)}</code>`, esc(s.name), `<span class="ai-badge ${cls}" title="${esc(s.statusReason || '')}">${esc(t(`scSt_${st}`) === `scSt_${st}` ? st : t(`scSt_${st}`))}</span>`, esc(th), s.windowSec ? esc(`${Math.round(s.windowSec / 60)} min`) : '–', `<span class="ai-badge ${sevClass(s.severity)}">${esc(s.severity || '–')}</span>`];
    })) : `<p class="muted small">${esc(t('detectError'))}</p>`;
  }
  if (b.status !== 200) stateMsg(runs, 'detectError', 'error');
  else {
    const rs = b.json.runs || [];
    runs.innerHTML = rs.length ? dtTable([t('colTime'), t('colDuration'), t('colDetections'), t('colOpened'), t('colErrors')], rs.map((x) => [
      esc(decWhen(x.finishedAt || x.startedAt)), esc(`${x.durationMs ?? '–'} ms`), esc(String(x.detections ?? 0)), esc(String(x.opened ?? 0)),
      (Array.isArray(x.errors) ? x.errors.length : Number(x.errors) || 0) ? `<span class="state-warn">${esc(String(Array.isArray(x.errors) ? x.errors.length : x.errors))}</span>` : '0',
    ])) : `<p class="muted small">${esc(t('detectNoRuns'))}</p>`;
  }
}

async function loadAudit() {
  const list = $('#auditList');
  if (!list) return;
  const q = new URLSearchParams({ limit: '100' });
  if ($('#auditFSource').value) q.set('source', $('#auditFSource').value);
  if ($('#auditFSeverity').value) q.set('severity', $('#auditFSeverity').value);
  stateMsg(list, 'loadingEvents');
  const r = await aiFetch(`/api/v1/events?${q}`).catch(() => ({ status: 0, json: {} }));
  if (r.status !== 200) { stateMsg(list, 'auditError', 'error'); return; }
  const ev = r.json.events || [];
  if (!ev.length) { stateMsg(list, 'auditEmpty'); return; }
  list.innerHTML = dtTable([t('colTime'), t('colSource'), t('colType'), t('colSeverity'), t('colEvidence')], ev.map((e) => [
    esc(decWhen(e.timestamp)), esc(e.source || '–'), `<code>${esc(e.type || '–')}</code>`, `<span class="ai-badge ${sevClass(e.severity)}">${esc(e.severity || '–')}</span>`,
    `<span class="dt-evidence">${esc((Array.isArray(e.evidence) ? e.evidence : []).join(' · ').slice(0, 300) || (e.sourceIp ? e.sourceIp : '–'))}</span>`,
  ]));
}

async function verifyAudit(btn) {
  const out = $('#auditChain'); btn.disabled = true;
  try {
    const r = await aiFetch('/api/v1/events/verify');
    if (r.status !== 200) { out.className = 'small state-error'; out.textContent = t('auditError'); return; }
    const ok = r.json.ok === true || r.json.valid === true;
    out.className = `small ${ok ? 'state-ok' : 'state-error'}`;
    out.textContent = ok ? t('auditChainOk', { n: r.json.checked ?? r.json.count ?? r.json.total ?? '–' }) : t('auditChainBad', { i: r.json.brokenAt ?? r.json.index ?? '?' });
  } finally { btn.disabled = false; }
}

(function initReadonlyViews() {
  if (!$('#intelList')) return;
  $('#intelFStatus').addEventListener('change', loadIntelIncidents);
  $('#intelFScenario').addEventListener('change', loadIntelIncidents);
  $('#auditFSource').addEventListener('change', loadAudit);
  $('#auditFSeverity').addEventListener('change', loadAudit);
  $('#auditVerify').addEventListener('click', (e) => verifyAudit(e.currentTarget));
  loadIntelStatus(); loadDetection().then(loadIntelIncidents); loadAudit();
})();

/* =========================================================================
   DDoS-Lage (Etappe 10) und Patch-Stand (Etappe 11) – nur Beobachtung.
   Kurztexte werden aus strukturierten Feldern lokalisiert; Gruen nur bei
   gemessenem OK, "nicht eingerichtet"/"nicht verfuegbar" bleiben grau.
   ========================================================================= */
const chkCls = (st) => ({ ok: 'ok', warn: 'warn', crit: 'crit' }[st] || 'muted');
function chkSummary(c) {
  const v = c.value; const d = c.data || {};
  switch (c.id) {
    case 'syncookies': return v == null ? t('sum_none') : v >= 1 ? t('sum_syncookies', { v }) : t('sum_syncookiesOff');
    case 'synRecv': return v == null ? t('sum_none') : t('sum_synRecv', { v });
    case 'conntrack': return v == null ? t('sum_none') : t('sum_conntrack', { v });
    case 'connPerIp': return Array.isArray(v) && v.length ? t('sum_connPerIp', { n: v[0].connections, ip: v[0].ip }) : t('sum_none');
    case 'reverseProxy': return v ? t('sum_proxy', { v }) : t('sum_none');
    case 'upstream': return v ? t('sum_upstream', { v }) : c.status === 'warn' ? t('sum_upstreamNone') : t('sum_none');
    case 'apt': return d.total == null ? t('sum_none') : t('sum_apt', { t: d.total, s: d.security }) + (d.listsAgeDays > 7 ? ` · ${t('sum_aptLists', { d: d.listsAgeDays })}` : '');
    case 'kernel': return (d.running ? t('sum_kernel', { r: d.running }) : t('sum_none')) + (d.rebootRequired ? ` · ${t('sum_reboot')}` : '');
    case 'nginx': case 'openssh': case 'docker': return d.installed ? `${Object.entries(d.installed).map(([k, x]) => `${k} ${x}`).join(', ')} · ${(d.updates || []).length ? t('sum_pkgUpd') : t('sum_pkgCur')}` : t('sum_none');
    case 'mailcow': return d.lastUpdateDays != null ? t('sum_mailcow', { d: d.lastUpdateDays }) : t('sum_none');
    case 'npm': return d.critical != null ? t('sum_npm', { c: d.critical || 0, h: d.high || 0, m: d.moderate || 0 }) : t('sum_none');
    case 'trivy': return d.CRITICAL != null || d.HIGH != null ? t('sum_npm', { c: d.CRITICAL || 0, h: d.HIGH || 0, m: d.MEDIUM || 0 }) : t('sum_none');
    case 'certificates': return Array.isArray(d) && d.length ? t('sum_certs', { d: d[0].days }) : t('sum_none');
    case 'services': { const parts = []; if (Array.isArray(d.failed)) parts.push(t('sum_services', { f: d.failed.length })); if (Array.isArray(d.outdated)) parts.push(t('sum_outdated', { o: d.outdated.length })); return parts.join(' · ') || t('sum_none'); }
    case 'autoUpdates': return d.unattendedUpgrades ? t('sum_autoOn') : t('sum_none');
    default: return t('sum_none');
  }
}
function chkListHtml(items) {
  return dtTable([t('colName'), t('colStatus'), t('colEvidence')], items.map((c) => {
    const k = `chk_${c.id}`; const sk = `chkSt_${c.status}`;
    return [esc(t(k) === k ? c.id : t(k)), `<span class="ai-badge ${chkCls(c.status)}">${esc(t(sk) === sk ? c.status : t(sk))}</span>`,
      `<span class="dt-evidence"${lang === 'de' && c.detail ? ` title="${esc(c.detail)}"` : ''}>${esc(chkSummary(c))}</span>`];
  }));
}
async function loadDdos() {
  const box = $('#ddosBody'); if (!box) return;
  const r = await aiFetch('/api/v1/availability/ddos').catch(() => ({ status: 0, json: {} }));
  if (r.status !== 200) { stateMsg(box, 'ddosError', 'error'); return; }
  const recs = r.json.recommendations || [];
  box.innerHTML = chkListHtml(r.json.checks || [])
    + `<p class="small state-warn" role="note">${esc(t('ddosLimitation'))}</p>`
    + (recs.length ? `<p class="small"><strong>${esc(t('ddosRecs'))}</strong></p><ul class="cp-ev small">${recs.map((x) => {
      const k = `rec_${x.id.replace(/-/g, '_')}`;
      return `<li>${esc(t(k) === k ? x.title : t(k))}${x.targets ? ` <code class="dec-ip">${esc(x.targets.join(', '))}</code>` : ''}${x.websiteOfflineRisk ? ` <span class="state-warn">(${esc(t('recOffline'))})</span>` : ''}</li>`;
    }).join('')}</ul>` : '');
}
async function loadPatches() {
  const box = $('#patchBody'); if (!box) return;
  const r = await aiFetch('/api/v1/patches').catch(() => ({ status: 0, json: {} }));
  if (r.status !== 200) { stateMsg(box, 'patchError', 'error'); return; }
  if (!r.json.available) { stateMsg(box, 'patchNotYet'); return; }
  box.innerHTML = `<p class="muted small">${esc(t('patchAt', { d: decWhen(r.json.at) }))}</p>` + chkListHtml((r.json.items || []).map((i) => ({ ...i, value: null })));
}
loadDdos(); loadPatches();

/* =========================================================================
   Uebersicht: weitere Kennzahlen aus echten Endpunkten. Fehlt eine Quelle,
   steht dort ehrlich "nicht verfuegbar"/"nicht konfiguriert" – nie ein Wert.
   ========================================================================= */
function ofSet(id, text, title) { const el = $(`#${id}`); if (!el) return; el.textContent = text; if (title) el.title = title; else el.removeAttribute('title'); }
const ofStatusText = (st) => { const k = `ofStatus_${st}`; return t(k) === k ? (st === 'not_configured' ? t('ofNcfg') : t('ofNa')) : t(k); };
async function loadOverviewFacts() {
  const get = (u) => api(u).catch(() => null);
  const [ports, av, ai, intel] = await Promise.all([get('/api/v1/firewall/ports'), get('/api/v1/availability'), get('/api/v1/ai/status'), get('/api/v1/intelligence/status')]);
  // Ports + Firewall
  if (ports && ports.available && ports.summary) {
    ofSet('ofPorts', t('ofPortsVal', { n: ports.summary.public || 0, t: ports.summary.total || 0 }));
    ofSet('ofUnexpected', String(ports.summary.unexpected || 0));
  } else { ofSet('ofPorts', t('ofNa'), ports && ports.error); ofSet('ofUnexpected', t('ofNa')); }
  if (ports && typeof ports.firewallActive === 'boolean') ofSet('ofFirewall', ports.firewallActive ? t('ofOn') : t('ofOff'));
  else ofSet('ofFirewall', t('ofNa'));
  // TLS, Last, Speicher, Netzwerk aus den Verfuegbarkeits-Checks
  const checks = av && Array.isArray(av.checks) ? av.checks : [];
  const tls = checks.find((c) => c.name === 'tls');
  ofSet('ofTls', tls ? ofStatusText(tls.status) : t('ofNa'), tls && typeof tls.detail === 'string' ? tls.detail : null);
  const res = checks.find((c) => c.name === 'resources');
  const d = res && res.detail && typeof res.detail === 'object' ? res.detail : null;
  const num = (v) => (Number.isFinite(Number(v)) ? Math.round(Number(v)) : null);
  if (d && num(d.cpuPct) != null && num(d.ramPct) != null) ofSet('ofLoad', t('ofLoadVal', { c: num(d.cpuPct), r: num(d.ramPct) })); else ofSet('ofLoad', t('ofNa'));
  if (d && num(d.diskPct) != null) ofSet('ofDisk', `${num(d.diskPct)} % ${lang === 'de' ? 'belegt' : 'used'}`); else ofSet('ofDisk', t('ofNa'));
  if (d && num(d.connections) != null) ofSet('ofNet', t('ofNetVal', { n: num(d.connections), s: num(d.synRecv) != null ? num(d.synRecv) : '–' })); else ofSet('ofNet', t('ofNa'));
  // KI
  if (ai && ai.mode) ofSet('ofAi', ai.enabled && ai.activeProvider && ai.mode !== 'rules-only' ? ai.activeProvider : t('ofAiOff'));
  else ofSet('ofAi', t('ofNa'));
  // Naechster Sentinel-Lauf = letzter Lauf + Intervall (nur wenn ein Lauf existiert)
  if (intel && intel.enabled === false) ofSet('ofNext', t('ofSentinelOff'));
  else if (intel && intel.lastRun && intel.lastRun.at && intel.intervalSeconds) {
    const due = Date.parse(intel.lastRun.at) + intel.intervalSeconds * 1000 - Date.now();
    ofSet('ofNext', due <= 0 ? t('ofDue') : due < 60000 ? t('ofInSec', { s: Math.round(due / 1000) }) : t('ofInMin', { m: Math.round(due / 60000) }));
  } else ofSet('ofNext', t('ofNoData'), intel && intel.statusReason);
  // Leerzustand: weder Score noch Ports noch Checks
  const empty = $('#ofEmpty');
  if (empty) empty.hidden = Boolean(state.securityScore) || Boolean(ports && ports.available) || checks.length > 0;
}
loadOverviewFacts();
setInterval(loadOverviewFacts, 30000);

/* Backups: nur Metadaten aus /api/v1/backups (kein Erstellen, kein Download). */
async function loadBackups() {
  const box = $('#backupBody'); if (!box) return;
  const r = await aiFetch('/api/v1/backups').catch(() => ({ status: 0, json: {} }));
  if (r.status !== 200) { stateMsg(box, 'bkError', 'error'); return; }
  const b = r.json;
  if (!b.available) { box.innerHTML = `<p class="muted small">${esc(t('bkNoPerm', { d: b.dir || '–' }))}</p>`; return; }
  const kb = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
  const how = `<p class="muted small">${esc(t('bkHow', { c: b.create }))}</p>`;
  if (!b.items.length) { box.innerHTML = `<p class="muted small">${esc(t('bkNone', { d: b.dir, c: b.create }))}</p>`; return; }
  box.innerHTML = dtTable([t('bkFile'), t('bkSize'), t('bkWhen')], b.items.map((i) => [`<code>${esc(i.name)}</code>`, esc(kb(i.size)), esc(fmtDateTime(i.at))]))
    + (b.beforeRestore ? `<p class="muted small">${esc(t('bkBefore', { n: b.beforeRestore }))}</p>` : '') + how;
}
loadBackups();

/* Geo-Lookup: Datenschutz-Hinweis an der Angriffskarte (Status ohne Anfrage nach aussen). */
async function loadGeoPrivacy() {
  const el = $('#geoPrivacy'); if (!el) return;
  try {
    const g = await api('/api/v1/geo/status');
    el.textContent = g.active ? t('geoOn', { h: g.provider }) : (g.enabled ? t('geoInvalid', { r: g.reason || '–' }) : t('geoOff'));
    el.classList.toggle('state-warn', Boolean(g.active || g.enabled));
  } catch { el.textContent = ''; }
}
loadGeoPrivacy();
