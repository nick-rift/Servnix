Warning: truncated output (original token count: 69817)
Total output lines: 4220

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
    netTraffic: 'Netzwerk-Verkehr', throughput: 'Durchsatz · Echtzeit', incoming: 'Eingehend', outgoing: 'Ausgehend',
    connByState: 'Verbindungen nach Status', synNote1: 'Ein plötzlicher Anstieg bei', synNote2: 'deutet auf einen SYN-Flood hin – passt direkt zur DDoS-Härtung weiter unten.',
    topTalkers: 'Top-Talker', activeConns: 'aktive Verbindungen', remoteGeo: 'Remote-IP / Herkunft', port: 'Port', conns: 'Verb.',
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
    openPorts: 'Offene Ports', portPlaceholder: 'Port, z. B. 8080', openPortBtn: 'Port öffnen',
    noOpenPorts: 'Keine Ports offen', closePort: 'Port schließen', loadingPorts: 'Lade Ports…',
    closePortConfirm: 'Port {p} wirklich schließen?', portOpened: 'Port {p} geöffnet', portClosed: 'Port {p} geschlossen', invalidPort: 'Ungültiger Port',
    dlSpeed: 'Download', ulSpeed: 'Upload',
    honeypotTitle: 'Honeypot-Falle', honeypotDesc: 'Täuschend echte Fake-Login-Seite auf einem eigenen Port. Wer dort etwas eingibt oder Pfade abklappert, wird sofort und dauerhaft gesperrt.',
    honeypotOff: 'Aus', honeypotOn: 'Aktiv', honeypotEnable: 'Einschalten', honeypotDisable: 'Ausschalten',
    honeypotPort: 'Port', honeypotCaught: 'Gefangene Angreifer', honeypotEnabled: 'Honeypot aktiv', honeypotDisabled: 'Honeypot aus',
    honeypotHint: 'Tipp: Honeypot-Port oben in der Firewall öffnen, damit Angreifer den Köder erreichen.', nicLabel: 'Netzwerkkarte',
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
    fwActionRun: 'Führe "{a}" aus…', hint: 'Hinweis', error: 'Fehler', loadingStatus: 'Lade Status…',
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
    aiRemoved: 'Provider entfernt.', aiAgentNotReady: 'Agent nicht erreichbar – läuft servnix-agent?', aiTimeoutWait: 'Keine Antwort vom Agenten.',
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
    cpNotes: 'Leitplanken', cpSource_ai: 'KI-Analyse', 'cpSource_rules-only': 'rules-only (keine KI-Antwort)', cpAt: 'Analysiert', cpYes:…49817 tokens truncated…2) return;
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
    // Polling mit Backoff (1 s -> 3 s, max. ca. 150 s): bleibt deutlich unter dem
    // App-Rate-Limit, auch wenn ein Test mit Wiederholungen laenger dauert.
    let res = null;
    const deadline = Date.now() + 150000;
    for (let wait = 1000; !res && Date.now() < deadline; wait = Math.min(3000, wait + 500)) {
      await new Promise((ok) => setTimeout(ok, wait));
      const q = await aiFetch(`/api/v1/ai/requests/${r.json.requestId}`);
      if (q.json.state === 'done') res = q.json.result;
      else if (q.json.state === 'unknown') break;
    }
    if (!res) { aiHint(t('aiTimeoutWait'), 'danger'); return; }
    if (kind === 'test') aiHint(res.ok ? t('aiTestOk') : t('aiTestFail', { r: res.reason || res.status }), res.ok ? 'ok' : 'danger');
    else aiHint(res.ok ? t('aiModelsOk', { n: res.count }) : t('aiModelsFail', { r: res.reason }), res.ok ? 'ok' : 'danger');
    await loadAi(id);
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
