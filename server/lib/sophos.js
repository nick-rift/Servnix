'use strict';

/**
 * sophos.js - Client fuer die Sophos Firewall (SFOS) XML-API.
 *
 * Sophos bietet zwei Schnittstellen:
 *   - XML-API (alle SFOS-Versionen): POST an https://<host>:4444/webconsole/APIController
 *     mit einem <Request>, das einen <Login>-Block (Admin-Zugangsdaten) plus die
 *     eigentliche Operation enthaelt. Genau das nutzt dieses Modul, weil es
 *     versionsuebergreifend funktioniert.
 *   - REST-API (ab SFOS 21, ausgereift in 23): /api/firewall-config/v1 mit
 *     Bearer-Token. Kann spaeter als zweiter Modus ergaenzt werden.
 *
 * Blocken passiert sauber ueber ein IP-Host-Objekt + eine IP-Hostgruppe
 * (Default: "SERVNIX_BLOCKLIST"), die der Admin EINMALIG in einer Drop-
 * Firewall-Regel referenziert - analog zum OPNsense-Alias. Nichts wird
 * vorgetaeuscht: schlaegt ein Schritt fehl, wird der echte Sophos-Fehler
 * zurueckgegeben.
 *
 * WICHTIG: Dieser Adapter ist originalgetreu nach der dokumentierten XML-API
 * gebaut, konnte hier aber nicht gegen ein echtes Sophos-Geraet getestet
 * werden. Vor Produktivnutzung gegen deine Appliance verifizieren.
 */

const https = require('https');
const { URL } = require('url');

function loadConfig() {
  return {
    host: process.env.SOPHOS_HOST || '',
    port: Number(process.env.SOPHOS_PORT) || 4444,
    user: process.env.SOPHOS_API_USER || '',
    password: process.env.SOPHOS_API_PASSWORD || '',
    group: process.env.SOPHOS_BLOCKLIST_GROUP || 'SERVNIX_BLOCKLIST',
    // Firewalls nutzen oft selbstsignierte Zertifikate -> Verify standardmaessig
    // AN, aber bewusst abschaltbar (SOPHOS_VERIFY_TLS=false).
    verifyTls: process.env.SOPHOS_VERIFY_TLS !== 'false',
  };
}

function isConfigured(cfg = loadConfig()) {
  return Boolean(cfg.host && cfg.user && cfg.password);
}

function xmlEscape(s) {
  return String(s).replace(/[<>&'"]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' }[c]));
}

/** Baut das vollstaendige <Request> inkl. Login-Block. */
function buildRequest(cfg, inner) {
  return (
    `<Request>` +
    `<Login><Username>${xmlEscape(cfg.user)}</Username><Password>${xmlEscape(cfg.password)}</Password></Login>` +
    inner +
    `</Request>`
  );
}

/** Sendet ein XML-Request per multipart/form-data (Feld "reqxml") an den APIController. */
function postXml(cfg, xml) {
  return new Promise((resolve) => {
    if (!isConfigured(cfg)) {
      resolve({ ok: false, error: 'Sophos ist nicht konfiguriert (Host/User/Passwort fehlen)' });
      return;
    }
    let base;
    try {
      base = new URL(cfg.host.startsWith('http') ? cfg.host : `https://${cfg.host}`);
    } catch {
      resolve({ ok: false, error: 'Ungueltiger Sophos-Host' });
      return;
    }

    const boundary = '----servnix' + Date.now().toString(16);
    const body = Buffer.from(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="reqxml"\r\n\r\n` +
        `${xml}\r\n` +
        `--${boundary}--\r\n`,
      'utf8',
    );

    const req = https.request(
      {
        hostname: base.hostname,
        port: base.port || cfg.port || 4444,
        path: '/webconsole/APIController',
        method: 'POST',
        rejectUnauthorized: cfg.verifyTls,
        timeout: 10000,
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': body.length,
        },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve(parseXmlResponse(res.statusCode, data)));
      },
    );
    req.on('timeout', () => {
      req.destroy();
      resolve({ ok: false, error: 'Timeout beim Verbinden mit Sophos' });
    });
    req.on('error', (err) => resolve({ ok: false, error: err.message }));
    req.write(body);
    req.end();
  });
}

/**
 * Wertet die XML-Antwort ohne externe Abhaengigkeit per RegExp aus.
 * Sophos liefert u.a. einen <Login>-Status und je Operation einen <Status
 * code="200">-Block. Ein fehlgeschlagener Login meldet "Authentication Failure".
 */
function parseXmlResponse(httpStatus, xml) {
  if (httpStatus && (httpStatus < 200 || httpStatus >= 300)) {
    return { ok: false, httpStatus, error: `HTTP ${httpStatus}`, raw: xml };
  }
  if (/Authentication Failure/i.test(xml)) {
    return { ok: false, error: 'Sophos-Login fehlgeschlagen (API-User/Passwort oder API-Zugriff pruefen)', raw: xml };
  }
  // Statuscodes aus allen <Status code="..."> einsammeln (Login + Operation).
  const codes = [...xml.matchAll(/<Status\s+code="(\d+)"/g)].map((m) => Number(m[1]));
  // 200 = Success, 216 = "Record already exists" (bei erneutem Blocken ok).
  const allOk = codes.length > 0 && codes.every((c) => c === 200 || c === 216);
  return { ok: allOk || (codes.length === 0 && httpStatus === 200), codes, raw: xml };
}

/** Verbindungstest: ruft die Firmware-/Geraeteinfo ab und prueft den Login. */
async function testConnection(cfg = loadConfig()) {
  const res = await postXml(cfg, buildRequest(cfg, '<Get><IPHostGroup></IPHostGroup></Get>'));
  if (res.ok) return { connected: true };
  return { connected: false, error: res.error || `Status ${JSON.stringify(res.codes || [])}` };
}

/** Liest die aktuellen Mitglieder der Blocklisten-Hostgruppe aus. */
async function getGroupHosts(cfg) {
  const res = await postXml(
    cfg,
    buildRequest(cfg, `<Get><IPHostGroup><Name>${xmlEscape(cfg.group)}</Name></IPHostGroup></Get>`),
  );
  if (!res.ok) return [];
  const hosts = [...(res.raw || '').matchAll(/<Host>([^<]+)<\/Host>/g)].map((m) => m[1].trim()).filter(Boolean);
  return hosts;
}

function hostName(ip) {
  return `servnix_${ip.replace(/[.:]/g, '_')}`;
}

/**
 * Sperrt eine IP: legt ein IP-Host-Objekt an und fuegt es der Blocklisten-
 * Hostgruppe hinzu. Die Gruppe muss der Admin EINMALIG in einer Drop-Regel
 * referenzieren (siehe docs). Gibt den echten Sophos-Status zurueck.
 */
async function blockIpViaGroup(ip, cfg = loadConfig()) {
  const family = ip.includes(':') ? 'IPv6' : 'IPv4';
  const name = hostName(ip);
  // 1. IP-Host anlegen (216 = existiert bereits -> ok)
  const add = await postXml(
    cfg,
    buildRequest(
      cfg,
      `<Set operation="add"><IPHost><Name>${xmlEscape(name)}</Name>` +
        `<IPFamily>${family}</IPFamily><HostType>IP</HostType>` +
        `<IPAddress>${xmlEscape(ip)}</IPAddress></IPHost></Set>`,
    ),
  );
  if (!add.ok) return add;

  // 2. Host der Gruppe hinzufuegen (bestehende Mitglieder beibehalten)
  const existing = await getGroupHosts(cfg);
  const members = Array.from(new Set([...existing, name]));
  const hostList = members.map((h) => `<Host>${xmlEscape(h)}</Host>`).join('');
  const update = await postXml(
    cfg,
    buildRequest(
      cfg,
      `<Set operation="update"><IPHostGroup><Name>${xmlEscape(cfg.group)}</Name>` +
        `<IPFamily>IPv4</IPFamily><HostList>${hostList}</HostList></IPHostGroup></Set>`,
    ),
  );
  return update.ok ? { ok: true, provider: 'sophos' } : update;
}

/** Entsperrt eine IP: entfernt sie aus der Hostgruppe. */
async function unblockIp(ip, cfg = loadConfig()) {
  const name = hostName(ip);
  const existing = await getGroupHosts(cfg);
  const members = existing.filter((h) => h !== name);
  const hostList = members.map((h) => `<Host>${xmlEscape(h)}</Host>`).join('');
  const update = await postXml(
    cfg,
    buildRequest(
      cfg,
      `<Set operation="update"><IPHostGroup><Name>${xmlEscape(cfg.group)}</Name>` +
        `<IPFamily>IPv4</IPFamily><HostList>${hostList}</HostList></IPHostGroup></Set>`,
    ),
  );
  return update.ok ? { ok: true, provider: 'sophos' } : update;
}

module.exports = { loadConfig, isConfigured, testConnection, blockIpViaGroup, unblockIp, getGroupHosts };
