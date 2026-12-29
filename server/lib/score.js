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
 */

function round1(value) {
  return Math.round(value * 10) / 10;
}

function part({ points = 0, possibleMax, scoredMax: requestedMax, findings = [], unknown = [], status = 'measured' }) {
  const measured = status === 'measured' || status === 'partial';
  const scoredMax = measured ? Math.max(0, Math.min(requestedMax ?? possibleMax, possibleMax)) : 0;
  return {
    points: measured ? Math.max(0, Math.min(points, scoredMax)) : 0,
    // `max` bleibt der bewertete Nenner fuer die Rueckwaertskompatibilitaet.
    max: scoredMax,
    scoredMax,
    possibleMax,
    measured,
    status,
    findings,
    unknown,
  };
}

function scoreFirewall(fw) {
  const findings = [];
  const unknown = [];
  let points = 0;
  let scoredMax = 0;
  const possibleMax = 40;

  // 25 Punkte: Firewall-Engine und zentrale Eigenschaften.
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
        else findings.push('Aktive Firewall hat keine default-deny Policy');
      } else unknown.push('Default-deny-Status der aktiven Firewall nicht pruefbar');
      if (typeof activeFw?.rateLimiting === 'boolean') {
        scoredMax += 5;
        if (activeFw.rateLimiting) points += 5;
        else findings.push('Kein Rate-Limiting in der aktiven Firewall');
      } else unknown.push('Rate-Limiting der aktiven Firewall nicht pruefbar');
    } else {
      scoredMax += 25;
      findings.push('Keine aktive Firewall gefunden (weder Servnix-nftables noch ufw)');
    }
  } else {
    unknown.push('Firewall-Status nicht pruefbar (Root/sudo erforderlich)');
  }

  // 10 Punkte: Kernel-Schutz gegen typische SYN-/Spoofing-Probleme.
  const ddos = fw && fw.ddos;
  const ddosKnown = ddos && [ddos.synCookiesOn, ddos.rpFilterOn, ddos.redirectsOff]
    .every((v) => typeof v === 'boolean');
  if (ddosKnown) {
    scoredMax += 10;
    if (ddos.synCookiesOn) points += 5;
    else findings.push('SYN-Cookies sind deaktiviert (anfaellig fuer SYN-Flood)');
    if (ddos.rpFilterOn) points += 3;
    else findings.push('rp_filter deaktiviert (Spoofing-Schutz fehlt)');
    if (ddos.redirectsOff) points += 2;
    else findings.push('ICMP-Redirects sind aktiviert');
  } else {
    unknown.push('DDoS-/Kernel-Schutz nicht vollstaendig pruefbar');
  }

  // 5 Punkte: fail2ban ist ein zusaetzlicher, aber nicht zwingender Layer.
  const f2b = fw && fw.fail2ban;
  const f2bKnown = f2b && typeof f2b.available === 'boolean'
    && (f2b.available === false || typeof f2b.running === 'boolean');
  if (f2bKnown) {
    scoredMax += 5;
    if (f2b.running && Array.isArray(f2b.jails) && f2b.jails.length > 0) points += 5;
    else findings.push('fail2ban laeuft nicht oder hat keine aktiven Jails (Brute-Force-Zusatzschutz fehlt)');
  } else {
    unknown.push('fail2ban-Status nicht pruefbar');
  }

  if (fw && fw.ports && fw.ports.available === true && fw.ports.unexpectedCount > 0) {
    findings.push(`${fw.ports.unexpectedCount} unerwartete offene Port(s) gefunden`);
  } else if (fw && fw.ports && fw.ports.available === false) {
    unknown.push('Port-Inventar nicht verfuegbar');
  }

  const status = scoredMax === 0 ? 'unverified' : scoredMax === possibleMax ? 'measured' : 'partial';
  return part({ points, possibleMax, scoredMax, findings, unknown, status });
}

function scoreSsl(ssl) {
  const possibleMax = 20;
  if (!ssl || ssl.reachable !== true) {
    return part({
      possibleMax,
      status: 'unverified',
      unknown: ['TLS-Endpunkt nicht erreichbar – TLS wurde nicht bewertet (kein Beweis fuer fehlendes TLS)'],
    });
  }
  const findings = [];
  const gradePoints = { 'A+': 20, A: 17, B: 13, C: 8, D: 4, F: 0 };
  const points = gradePoints[ssl.grade] ?? 0;
  if (Array.isArray(ssl.reasons)) findings.push(...ssl.reasons.filter((r) => r !== 'Keine Auffaelligkeiten gefunden'));
  return part({ points, possibleMax, findings });
}

function scoreHeaders(headers) {
  const possibleMax = 15;
  if (!headers || headers.reachable !== true || !Array.isArray(headers.findings) || headers.findings.length === 0) {
    return part({
      possibleMax,
      status: 'unverified',
      unknown: ['HTTP-Endpunkt/Header nicht erreichbar oder ohne pruefbare Ergebnisse'],
    });
  }
  const present = headers.findings.filter((f) => f.present).length;
  const points = Math.round((present / headers.findings.length) * possibleMax);
  const findings = headers.findings
    .filter((f) => !f.present)
    .map((f) => `Header fehlt: ${f.name}`);
  return part({ points, possibleMax, findings });
}

function scoreDependencies(deps) {
  const possibleMax = 15;
  const npm = deps && deps.npm;
  if (!npm || npm.available !== true || typeof npm.total !== 'number') {
    return part({
      possibleMax,
      status: 'unverified',
      unknown: ['Dependency-Scan nicht verfuegbar oder nicht auswertbar'],
    });
  }
  const findings = [];
  let points = possibleMax;
  if (npm.total > 0) {
    points -= Math.min(possibleMax, npm.total * 2);
    findings.push(`${npm.total} npm-Vulnerabilities gefunden`);
  }
  const pip = deps.pip;
  if (pip && pip.available === true && typeof pip.total === 'number' && pip.total > 0) {
    points -= Math.min(points, pip.total * 2);
    findings.push(`${pip.total} Python-Vulnerabilities gefunden`);
  }
  return part({ points, possibleMax, findings });
}

function scoreSystem(system) {
  const possibleMax = 10;
  if (!system || !Array.isArray(system.unexpectedRootAccounts)) {
    return part({
      possibleMax,
      status: 'unverified',
      unknown: ['System-/UID-0-Check nicht verfuegbar'],
    });
  }
  const findings = [];
  let points = possibleMax;
  if (system.unexpectedRootAccounts.length > 0) {
    points -= possibleMax;
    findings.push(`Unerwartete UID-0-Accounts: ${system.unexpectedRootAccounts.join(', ')}`);
  }
  return part({ points, possibleMax, findings });
}

function scoreWeb(web) {
  const possibleMax = 15;
  if (!web || web.reachable !== true) {
    return part({
      possibleMax,
      status: 'unverified',
      unknown: ['Website nicht erreichbar – Web-Schwachstellen-Check wurde nicht ausgefuehrt'],
    });
  }
  const findings = Array.isArray(web.findings) ? [...web.findings] : [];
  let points = possibleMax;
  if (web.exposedFiles && web.exposedFiles.length > 0) points -= 8;
  if (web.methods && web.methods.dangerous && web.methods.dangerous.length > 0) points -= 3;
  if (web.cors && web.cors.wildcardWithCredentials) points -= 2;
  if (web.directoryListing) points -= 3;
  if (web.banner && web.banner.versionLeak) points -= 1;
  return part({ points: Math.max(0, points), possibleMax, findings });
}

function computeScore({ firewall, ssl, headers, dependencies, system, webVulnerabilities }) {
  const parts = {
    firewall: scoreFirewall(firewall || {}),
    ssl: scoreSsl(ssl),
    headers: scoreHeaders(headers),
    dependencies: scoreDependencies(dependencies || {}),
    system: scoreSystem(system || {}),
    web: scoreWeb(webVulnerabilities),
  };
  const names = Object.keys(parts);
  const values = Object.values(parts);
  const totalPoints = values.reduce((sum, p) => sum + p.points, 0);
  const totalMax = values.reduce((sum, p) => sum + p.max, 0);
  const possibleMax = values.reduce((sum, p) => sum + p.possibleMax, 0);
  const scoreOutOf10 = totalMax > 0 ? round1((totalPoints / totalMax) * 10) : null;
  const coveragePercent = possibleMax > 0 ? Math.round((totalMax / possibleMax) * 100) : 0;
  const findings = values.flatMap((p) => p.findings);
  const unverified = values.flatMap((p, index) => p.unknown.map((reason) => ({
    category: names[index],
    reason,
  })));
  const assessmentStatus = totalMax === 0 ? 'not_assessable' : coveragePercent === 100 ? 'complete' : 'partial';

  return {
    scoreOutOf10,
    measuredScoreOutOf10: scoreOutOf10,
    totalPoints,
    // Existing consumers use totalMax as the denominator of the measured score.
    totalMax,
    scoredMax: totalMax,
    possibleMax,
    coveragePercent,
    assessmentStatus,
    complete: assessmentStatus === 'complete',
    parts,
    findings,
    unverified,
  };
}

module.exports = { computeScore };
