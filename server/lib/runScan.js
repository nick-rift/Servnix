'use strict';

/**
 * runScan.js - orchestriert alle Einzel-Scanner zu einem Gesamtergebnis.
 * Dient sowohl der API (server/index.js) als auch dem CLI-Report (cli-scan.js).
 */

const { scanFirewall } = require('./firewall');
const { scanSsl } = require('./ssl');
const { scanHttpHeaders } = require('./httpHeaders');
const { scanDependencies } = require('./dependencyAudit');
const { scanSystem } = require('./system');
const { scanWebVulnerabilities } = require('./webVulnScan');
const { computeScore, compareScans } = require('./score');

async function runFullScan(options = {}) {
  const sslHost = options.sslHost || process.env.SCAN_TARGET_HOST || 'localhost';
  const targetUrl = options.targetUrl || process.env.SCAN_TARGET_URL || `https://${sslHost}`;
  const cwd = options.cwd || process.cwd();
  // "Konfiguriert" = der Betreiber hat bewusst ein externes Pruefziel gesetzt.
  // Nur dann ist Nicht-Erreichbarkeit ein echtes Signal (not_available);
  // ohne gesetztes Ziel ist sie not_configured und senkt den Score NICHT.
  const targetConfigured = Boolean(
    options.targetUrl || options.sslHost || process.env.SCAN_TARGET_URL || process.env.SCAN_TARGET_HOST,
  );

  const [firewall, ssl, headers, dependencies, system, webVulnerabilities] = await Promise.all([
    scanFirewall(),
    scanSsl(sslHost).catch((e) => ({ reachable: false, error: e.message })),
    scanHttpHeaders(targetUrl).catch((e) => ({ reachable: false, error: e.message })),
    scanDependencies(cwd),
    scanSystem(),
    scanWebVulnerabilities(targetUrl).catch((e) => ({ reachable: false, error: e.message })),
  ]);

  const timestamp = new Date().toISOString();
  const score = computeScore({ firewall, ssl, headers, dependencies, system, webVulnerabilities, targetConfigured, checkedAt: timestamp });

  // Vorher/Nachher-Vergleich, wenn ein Vorscan uebergeben wird.
  const previous = options.previousScore || (options.previousScan && options.previousScan.score) || null;
  if (previous) score.comparison = compareScans(previous, score);

  return {
    timestamp,
    target: { sslHost, targetUrl, targetConfigured },
    firewall,
    ssl,
    headers,
    dependencies,
    system,
    webVulnerabilities,
    score,
  };
}

module.exports = { runFullScan };
