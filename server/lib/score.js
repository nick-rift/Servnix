'use strict';

/**
 * score.js - berechnet einen nachvollziehbaren Security-Score aus echten
 * Scan-Ergebnissen.
 *
 * Wichtig: Nicht pruefbar ist nicht dasselbe wie sicher und auch nicht
 * dasselbe wie eine Schwachstelle. Nicht messbare Bereiche werden daher aus
 * dem Messwert herausgenommen, aber separat als "unverified" und in der
 * coverage ausgewiesen. Ein vollstaendiger Score ist nur bei 100% Abdeckung
 * moeglich.
 *
 * Zusaetzlich wird jedes Finding klassifiziert (classifiedFindings): mit
 * eindeutiger ID, Kategorie, Schweregrad, Beweis, Quelle, Pruefzeitpunkt,
 * betroffenem Dienst, Empfehlung und Typ:
 *   active_attack | config_gap | missing_tool | not_configured | not_available
 * Die klassifizierten Findings werden nach Prioritaet sortiert (1 aktiv
 * gefaehrlich .. 4 nicht eingerichtet/nicht verfuegbar). Die alten Felder
 * `findings` (Strings) und `unverified` ({category, reason}) bleiben fuer
 * bestehende Consumer unveraendert erhalten.
 */

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// Prioritaets-Bucket: 1 aktiv gefaehrlich · 2 hohe Konfigurationsluecke ·
// 3 mittlere Empfehlung · 4 nicht eingerichtet / nicht verfuegbar.
function bucketOf(f) {
  if (f.type === 'active_attack') return 1;
  if (f.type === 'config_gap') return (f.severity === 'critical' || f.severity === 'high') ? 2 : 3;
  return 4; // missing_tool / not_configured / not_available
}

function round1(value) {
  return Math.round(value * 10) / 10;
}

// part() haelt die gemessenen Punkte UND die strukturierten Items.
// `items`        : echte Findings (config_gap/active_attack) als Objekte
// `unknownItems` : nicht messbare Checks als Objekte (not_*/missing_tool)
// Die Strings `findings`/`unknown` werden daraus abgeleitet (Rueckwaertskompat.)
function part({ points = 0, possibleMax, scoredMax: requestedMax, items = [], unknownItems = [], status = 'measured' }) {
  const measured = status === 'measured' || status === 'partial';
  const scoredMax = measured ? Math.max(0, Math.min(requestedMax ?? possibleMax, possibleMax)) : 0;
  return {
    points: measured ? Math.max(0, Math.min(points, scoredMax)) : 0,
    max: scoredMax,
    scoredMax,
    possibleMax,
    measured,
    status,
    items,
    unknownItems,
    findings: items.map((i) => i.text),
    unknown: unknownItems.map((i) => i.text),
  };
}

// Finding-Objekt. category wird spaeter aus dem Part-Namen gefuellt, falls leer.
function F(id, text, o = {}) {
  return {
    id,
    text,
    category: o.category || null,
    severity: o.severity || 'medium',
    type: o.type || 'config_gap',
    evidence: o.evidence != null ? o.evidence : null,
    source: o.source || null,
    affectedService: o.affectedService || null,
    recommendation: o.recommendation || null,
  };
}

function scoreFirewall(fw) {
  const items = [];
  const unknownItems = [];
  let points = 0;
  let scoredMax = 0;
  const possibleMax = 40;
  const src = 'nft/ufw/sysctl';

  const servnix = fw && fw.servnix;
  const ufw = fw && fw.ufw;
  const knownServnix = servnix && typeof servnix.active === 'boolean';
  const knownUfw = ufw && typeof ufw.active === 'boolean';
  const active = servnix?.active === true || ufw?.active === true;
  const engineKnown = knownServnix || knownUfw;

  if (engineKnown) {
    if (active) {
      points += 15;
      scoredMax += 15;
      const activeFw = servnix?.active === true ? servnix : ufw;
      if (typeof activeFw?.defaultDeny === 'boolean') {
        scoredMax += 5;
        if (activeFw.defaultDeny) points += 5;
        else items.push(F('fw-default-deny', 'Aktive Firewall hat keine default-deny Policy', { category: 'firewall', severity: 'high', type: 'config_gap', source: src, affectedService: 'firewall', recommendation: 'Default-Deny-Policy aktivieren (servnix-firewall.sh install).' }));
      } else unknownItems.push(F('fw-defaultdeny-unknown', 'Default-deny-Status der aktiven Firewall nicht pruefbar', { category: 'firewall', severity: 'info', type: 'not_available', source: src, affectedService: 'firewall', recommendation: 'Root-Agent prueft die Firewall; servnix-services.sh install.' }));
      if (typeof activeFw?.rateLimiting === 'boolean') {
        scoredMax += 5;
        if (activeFw.rateLimiting) points += 5;
        else items.push(F('fw-ratelimit', 'Kein Rate-Limiting in der aktiven Firewall', { category: 'firewall', severity: 'medium', type: 'config_gap', source: src, affectedService: 'firewall', recommendation: 'Rate-Limiting in der nftables-Regel aktivieren.' }));
      } else unknownItems.push(F('fw-ratelimit-unknown', 'Rate-Limiting der aktiven Firewall nicht pruefbar', { category: 'firewall', severity: 'info', type: 'not_available', source: src, affectedService: 'firewall', recommendation: 'Root-Agent prueft die Firewall; servnix-services.sh install.' }));
    } else {
      scoredMax += 25;
      items.push(F('fw-none', 'Keine aktive Firewall gefunden (weder Servnix-nftables noch ufw)', { category: 'firewall', severity: 'high', type: 'config_gap', source: src, affectedService: 'firewall', recommendation: 'Firewall installieren/aktivieren (servnix-firewall.sh install).' }));
    }
  } else {
    unknownItems.push(F('fw-engine-unknown', 'Firewall-Status nicht pruefbar (Root/sudo erforderlich)', { category: 'firewall', severity: 'info', type: 'not_available', source: src, affectedService: 'firewall', recommendation: 'servnix-services.sh install: der root-Agent prueft die Firewall ueber die Command-Queue; alternativ passwortloses sudo fuer servnix-firewall.sh.' }));
  }

  const ddos = fw && fw.ddos;
  const ddosKnown = ddos && [ddos.synCookiesOn, ddos.rpFilterOn, ddos.redirectsOff].every((v) => typeof v === 'boolean');
  if (ddosKnown) {
    scoredMax += 10;
    if (ddos.synCookiesOn) points += 5; else items.push(F('fw-syn-cookies', 'SYN-Cookies sind deaktiviert (anfaellig fuer SYN-Flood)', { category: 'ddos', severity: 'medium', type: 'config_gap', source: 'sysctl', affectedService: 'kernel', recommendation: 'net.ipv4.tcp_syncookies=1 setzen.' }));
    if (ddos.rpFilterOn) points += 3; else items.push(F('fw-rp-filter', 'rp_filter deaktiviert (Spoofing-Schutz fehlt)', { category: 'ddos', severity: 'medium', type: 'config_gap', source: 'sysctl', affectedService: 'kernel', recommendation: 'net.ipv4.conf.all.rp_filter=1 setzen.' }));
    if (ddos.redirectsOff) points += 2; else items.push(F('fw-icmp-redirects', 'ICMP-Redirects sind aktiviert', { category: 'ddos', severity: 'low', type: 'config_gap', source: 'sysctl', affectedService: 'kernel', recommendation: 'accept_redirects=0 setzen.' }));
  } else {
    unknownItems.push(F('fw-ddos-unknown', 'DDoS-/Kernel-Schutz nicht vollstaendig pruefbar', { category: 'ddos', severity: 'info', type: 'not_available', source: 'sysctl', affectedService: 'kernel', recommendation: 'sysctl-Werte lesbar machen.' }));
  }

  // fail2ban ist ein OPTIONALER Zusatz-Layer. Der Check ist messbar (installiert
  // ja/nein), zaehlt also zur Abdeckung. Aber:
  //  - nicht installiert  -> neutral (voller Punkt, KEIN Abzug), als missing_tool
  //    gemeldet; SSH-Bruteforce-Schutz leistet bereits der Servnix Guard. Punkte
  //    nur fuer besseren Score zu entfernen waere unehrlich – ein fehlendes
  //    optionales Tool ist keine Luecke.
  //  - installiert aber nicht aktiv -> echtes config_gap (Abzug), denn hier wurde
  //    ein Dienst eingerichtet, der nicht laeuft.
  const f2b = fw && fw.fail2ban;
  const f2bKnown = f2b && typeof f2b.available === 'boolean' && (f2b.available === false || typeof f2b.running === 'boolean');
  if (f2bKnown) {
    scoredMax += 5;
    if (f2b.available === false) {
      points += 5; // neutral: optionaler Layer fehlt, Guard uebernimmt den Schutz
      unknownItems.push(F('fail2ban-missing', 'fail2ban ist nicht installiert (optionaler Zusatzschutz; Servnix Guard uebernimmt SSH-Bruteforce-Schutz)', { category: 'bruteforce', severity: 'info', type: 'missing_tool', source: 'fail2ban-client', affectedService: 'ssh', recommendation: 'Optional: fail2ban installieren. Nicht erforderlich – der Servnix Guard schuetzt bereits vor SSH-Bruteforce.' }));
    } else if (f2b.running && Array.isArray(f2b.jails) && f2b.jails.length > 0) {
      points += 5;
    } else {
      items.push(F('fail2ban-inactive', 'fail2ban laeuft nicht oder hat keine aktiven Jails (installiert, aber inaktiv)', { category: 'bruteforce', severity: 'medium', type: 'config_gap', source: 'fail2ban-client', affectedService: 'ssh', recommendation: 'fail2ban starten und Jails aktivieren – oder deinstallieren, falls nicht genutzt.' }));
    }
  } else {
    unknownItems.push(F('fail2ban-unknown', 'fail2ban-Status nicht pruefbar', { category: 'bruteforce', severity: 'info', type: 'not_available', source: 'fail2ban-client', affectedService: 'ssh', recommendation: 'fail2ban-Status lesbar machen.' }));
  }

  if (fw && fw.ports && fw.ports.available === true && fw.ports.unexpectedCount > 0) {
    items.push(F('fw-unexpected-ports', `${fw.ports.unexpectedCount} unerwartete offene Port(s) gefunden`, { category: 'firewall', severity: 'medium', type: 'config_gap', source: 'ss', affectedService: 'network', evidence: (fw.ports.unexpected || []).map((p) => p.port || p), recommendation: 'Im Port-Inventar pruefen und nicht benoetigte Dienste schliessen.' }));
  } else if (fw && fw.ports && fw.ports.available === false) {
    unknownItems.push(F('fw-ports-unknown', 'Port-Inventar nicht verfuegbar', { category: 'firewall', severity: 'info', type: 'not_available', source: 'ss', affectedService: 'network', recommendation: 'Port-Inventar (ss) verfuegbar machen.' }));
  }

  const status = scoredMax === 0 ? 'unverified' : scoredMax === possibleMax ? 'measured' : 'partial';
  return part({ points, possibleMax, scoredMax, items, unknownItems, status });
}

function scoreSsl(ssl, opts = {}) {
  const possibleMax = 20;
  const src = 'tls';
  if (!ssl || ssl.reachable !== true) {
    const type = opts.targetConfigured ? 'not_available' : 'not_configured';
    const text = opts.targetConfigured
      ? 'TLS-Endpunkt nicht erreichbar – TLS wurde nicht bewertet (kein Beweis fuer fehlendes TLS)'
      : 'Kein TLS-Pruefziel konfiguriert – TLS wurde nicht bewertet';
    return part({ possibleMax, status: 'unverified', unknownItems: [F('tls-unverified', text, { category: 'tls', severity: 'info', type, source: src, affectedService: 'web', recommendation: opts.targetConfigured ? 'Erreichbarkeit des Zielhosts pruefen.' : 'SCAN_TARGET_URL/SCAN_TARGET_HOST auf die echte Seite setzen.' })] });
  }
  const items = [];
  const gradePoints = { 'A+': 20, A: 17, B: 13, C: 8, D: 4, F: 0 };
  const points = gradePoints[ssl.grade] ?? 0;
  (Array.isArray(ssl.reasons) ? ssl.reasons : []).filter((r) => r !== 'Keine Auffaelligkeiten gefunden').forEach((r, i) =>
    items.push(F('tls-' + (i + 1), r, { category: 'tls', severity: 'high', type: 'config_gap', source: src, affectedService: 'web', recommendation: 'TLS-Konfiguration/Zertifikat korrigieren.' })));
  return part({ points, possibleMax, items });
}

function scoreHeaders(headers, opts = {}) {
  const possibleMax = 15;
  const src = 'http';
  if (!headers || headers.reachable !== true || !Array.isArray(headers.findings) || headers.findings.length === 0) {
    const type = opts.targetConfigured ? 'not_available' : 'not_configured';
    const text = opts.targetConfigured
      ? 'HTTP-Endpunkt/Header nicht erreichbar oder ohne pruefbare Ergebnisse'
      : 'Kein Web-Pruefziel konfiguriert – Security-Header nicht geprueft';
    return part({ possibleMax, status: 'unverified', unknownItems: [F('headers-unverified', text, { category: 'headers', severity: 'info', type, source: src, affectedService: 'web', recommendation: opts.targetConfigured ? 'Erreichbarkeit der Seite pruefen.' : 'SCAN_TARGET_URL auf die echte Seite setzen.' })] });
  }
  const present = headers.findings.filter((f) => f.present).length;
  const points = Math.round((present / headers.findings.length) * possibleMax);
  const items = headers.findings.filter((f) => !f.present).map((f) =>
    F('header-' + String(f.name).toLowerCase().replace(/[^a-z0-9]+/g, '-'), `Header fehlt: ${f.name}`, { category: 'headers', severity: 'medium', type: 'config_gap', source: src, affectedService: 'web', recommendation: `${f.name} im Webserver setzen.` }));
  return part({ points, possibleMax, items });
}

function scoreDependencies(deps) {
  const possibleMax = 15;
  const npm = deps && deps.npm;
  if (!npm || npm.available !== true || typeof npm.total !== 'number') {
    return part({ possibleMax, status: 'unverified', unknownItems: [F('deps-unverified', 'Dependency-Scan nicht verfuegbar oder nicht auswertbar', { category: 'dependencies', severity: 'info', type: 'missing_tool', source: 'npm audit', affectedService: 'dashboard', recommendation: 'Node/npm verfuegbar machen (npm audit).' })] });
  }
  const items = [];
  let points = possibleMax;
  if (npm.total > 0) {
    points -= Math.min(possibleMax, npm.total * 2);
    items.push(F('deps-npm', `${npm.total} npm-Vulnerabilities gefunden`, { category: 'dependencies', severity: npm.total >= 3 ? 'high' : 'medium', type: 'config_gap', source: 'npm audit', affectedService: 'dashboard', evidence: npm.total, recommendation: 'Gezielte Updates / npm ci; npm audit pruefen (nicht --force).' }));
  }
  const pip = deps.pip;
  if (pip && pip.available === true && typeof pip.total === 'number' && pip.total > 0) {
    points -= Math.min(points, pip.total * 2);
    items.push(F('deps-pip', `${pip.total} Python-Vulnerabilities gefunden`, { category: 'dependencies', severity: 'medium', type: 'config_gap', source: 'pip-audit', affectedService: 'system', evidence: pip.total, recommendation: 'Betroffene Python-Pakete aktualisieren.' }));
  }
  return part({ points, possibleMax, items });
}

function scoreSystem(system) {
  const possibleMax = 10;
  if (!system || !Array.isArray(system.unexpectedRootAccounts)) {
    return part({ possibleMax, status: 'unverified', unknownItems: [F('system-unverified', 'System-/UID-0-Check nicht verfuegbar', { category: 'system', severity: 'info', type: 'not_available', source: '/etc/passwd', affectedService: 'system', recommendation: '/etc/passwd lesbar machen.' })] });
  }
  const items = [];
  let points = possibleMax;
  if (system.unexpectedRootAccounts.length > 0) {
    points -= possibleMax;
    items.push(F('sys-root-accounts', `Unerwartete UID-0-Accounts: ${system.unexpectedRootAccounts.join(', ')}`, { category: 'system', severity: 'critical', type: 'config_gap', source: '/etc/passwd', affectedService: 'system', evidence: system.unexpectedRootAccounts, recommendation: 'Unerwartete Root-Accounts pruefen und entfernen.' }));
  }
  return part({ points, possibleMax, items });
}

function scoreWeb(web, opts = {}) {
  const possibleMax = 15;
  const src = 'http';
  if (!web || web.reachable !== true) {
    const type = opts.targetConfigured ? 'not_available' : 'not_configured';
    const text = opts.targetConfigured
      ? 'Website nicht erreichbar – Web-Schwachstellen-Check wurde nicht ausgefuehrt'
      : 'Kein Web-Pruefziel konfiguriert – Web-Schwachstellen-Check wurde nicht ausgefuehrt';
    return part({ possibleMax, status: 'unverified', unknownItems: [F('web-unverified', text, { category: 'web', severity: 'info', type, source: src, affectedService: 'web', recommendation: opts.targetConfigured ? 'Erreichbarkeit der Seite pruefen.' : 'SCAN_TARGET_URL auf die echte Seite setzen.' })] });
  }
  const items = [];
  let points = possibleMax;
  if (web.exposedFiles && web.exposedFiles.length > 0) { points -= 8; items.push(F('web-exposed-files', `Oeffentlich erreichbare sensible Dateien: ${web.exposedFiles.join(', ')}`, { category: 'web', severity: 'high', type: 'config_gap', source: src, affectedService: 'web', evidence: web.exposedFiles, recommendation: 'Zugriff auf .env/.git/Backups serverseitig sperren.' })); }
  if (web.methods && web.methods.dangerous && web.methods.dangerous.length > 0) { points -= 3; items.push(F('web-methods', `Gefaehrliche HTTP-Methoden erlaubt: ${web.methods.dangerous.join(', ')}`, { category: 'web', severity: 'medium', type: 'config_gap', source: src, affectedService: 'web', evidence: web.methods.dangerous, recommendation: 'TRACE/PUT/DELETE im Webserver deaktivieren.' })); }
  if (web.cors && web.cors.wildcardWithCredentials) { points -= 2; items.push(F('web-cors', 'CORS-Fehlkonfiguration (Wildcard mit Credentials)', { category: 'web', severity: 'medium', type: 'config_gap', source: src, affectedService: 'web', recommendation: 'Access-Control-Allow-Origin nicht auf * mit Credentials setzen.' })); }
  if (web.directoryListing) { points -= 3; items.push(F('web-dirlist', 'Directory-Listing aktiviert', { category: 'web', severity: 'medium', type: 'config_gap', source: src, affectedService: 'web', recommendation: 'Directory-Listing im Webserver deaktivieren.' })); }
  if (web.banner && web.banner.versionLeak) { points -= 1; items.push(F('web-banner', 'Versions-Banner wird preisgegeben', { category: 'web', severity: 'low', type: 'config_gap', source: src, affectedService: 'web', recommendation: 'Server-/X-Powered-By-Header unterdruecken.' })); }
  // Zusaetzliche Roh-Findings (Strings) aus dem Web-Scanner uebernehmen, die
  // keiner festen Regel entsprechen.
  if (Array.isArray(web.findings)) {
    const known = new Set(items.map((i) => i.text));
    web.findings.filter((s) => typeof s === 'string' && !known.has(s)).forEach((s, i) =>
      items.push(F('web-extra-' + (i + 1), s, { category: 'web', severity: 'low', type: 'config_gap', source: src, affectedService: 'web', recommendation: 'Siehe Web-Scanner-Detail.' })));
  }
  return part({ points: Math.max(0, points), possibleMax, items });
}

function sortFindings(list) {
  return list.slice().sort((a, b) => (a.bucket - b.bucket) || (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || String(a.id).localeCompare(String(b.id)));
}

function computeScore(input = {}) {
  const { firewall, ssl, headers, dependencies, system, webVulnerabilities, targetConfigured = false, checkedAt } = input;
  const at = checkedAt || new Date().toISOString();
  const opts = { targetConfigured };
  const parts = {
    firewall: scoreFirewall(firewall || {}),
    ssl: scoreSsl(ssl, opts),
    headers: scoreHeaders(headers, opts),
    dependencies: scoreDependencies(dependencies || {}),
    system: scoreSystem(system || {}),
    web: scoreWeb(webVulnerabilities, opts),
  };
  const names = Object.keys(parts);
  const values = Object.values(parts);
  const totalPoints = values.reduce((sum, p) => sum + p.points, 0);
  const totalMax = values.reduce((sum, p) => sum + p.max, 0);
  const possibleMax = values.reduce((sum, p) => sum + p.possibleMax, 0);
  const scoreOutOf10 = totalMax > 0 ? round1((totalPoints / totalMax) * 10) : null;
  const coveragePercent = possibleMax > 0 ? Math.round((totalMax / possibleMax) * 100) : 0;

  // Rueckwaertskompatible Felder (Strings / {category, reason}).
  const findings = values.flatMap((p) => p.findings);
  const unverified = values.flatMap((p, index) => p.unknown.map((reason) => ({ category: names[index], reason })));

  // Klassifizierte, priorisierte Findings (echte Probleme + nicht messbar).
  const classifiedFindings = sortFindings(
    values.flatMap((p, index) => [...p.items, ...p.unknownItems].map((it) => {
      const f = { ...it, category: it.category || names[index], checkedAt: at };
      f.bucket = bucketOf(f);
      return f;
    })),
  );
  const summary = {
    active: classifiedFindings.filter((f) => f.type === 'active_attack').length,
    highConfig: classifiedFindings.filter((f) => f.type === 'config_gap' && (f.severity === 'high' || f.severity === 'critical')).length,
    mediumConfig: classifiedFindings.filter((f) => f.type === 'config_gap' && !(f.severity === 'high' || f.severity === 'critical')).length,
    notMeasured: classifiedFindings.filter((f) => ['missing_tool', 'not_configured', 'not_available'].includes(f.type)).length,
  };

  const assessmentStatus = totalMax === 0 ? 'not_assessable' : coveragePercent === 100 ? 'complete' : 'partial';

  return {
    scoreOutOf10,
    measuredScoreOutOf10: scoreOutOf10,
    totalPoints,
    totalMax,
    scoredMax: totalMax,
    possibleMax,
    coveragePercent,
    assessmentStatus,
    complete: assessmentStatus === 'complete',
    checkedAt: at,
    parts,
    findings,
    unverified,
    classifiedFindings,
    summary,
  };
}

/** Vergleicht zwei Scans: Delta, geloeste und neue Findings, Begruendung. */
function compareScans(prev, curr) {
  const pv = prev && (typeof prev.scoreOutOf10 === 'number' ? prev.scoreOutOf10 : null);
  const cv = curr && (typeof curr.scoreOutOf10 === 'number' ? curr.scoreOutOf10 : null);
  if (pv == null || cv == null) return { available: false, reason: 'Kein vergleichbarer Vorscan vorhanden.' };
  const idList = (s) => (s.classifiedFindings || []).map((f) => f.id)
    .concat(((s.classifiedFindings ? [] : s.findings) || []).map((f) => (f && f.id) || f));
  const delta = Math.round((cv - pv) * 10) / 10;
  const prevIds = new Set(idList(prev));
  const currIds = new Set(idList(curr));
  const added = (curr.classifiedFindings || []).filter((f) => !prevIds.has(f.id));
  const resolved = (prev.classifiedFindings || []).filter((f) => !currIds.has(f.id));
  const direction = delta > 0 ? 'gestiegen' : delta < 0 ? 'gefallen' : 'unveraendert';
  const covNote = (prev.coveragePercent != null && curr.coveragePercent != null && prev.coveragePercent !== curr.coveragePercent)
    ? ` Abdeckung ${prev.coveragePercent}% → ${curr.coveragePercent}%.` : '';
  let reason;
  if (delta < 0) reason = `Score ${direction} um ${Math.abs(delta)}` + (added.length ? `: neue Findings (${added.map((f) => f.id).join(', ')})` : '') + '.' + covNote + ' Nicht durchfuehrbare Checks senken den Score nicht.';
  else if (delta > 0) reason = `Score ${direction} um ${delta}` + (resolved.length ? `: geloeste Findings (${resolved.map((f) => f.id).join(', ')})` : '') + '.' + covNote;
  else reason = 'Score unveraendert.' + covNote;
  return { available: true, delta, direction, added, resolved, reason };
}

module.exports = { computeScore, compareScans, sortFindings, bucketOf, SEV_RANK };
