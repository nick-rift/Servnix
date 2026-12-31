'use strict';

/**
 * patchStatus.js – Etappe 11: Sicherheitsupdates und Patch-Stand, NUR BEOBACHTEN.
 *
 * Laeuft im Agenten (root, alle 6 h) und schreibt <Datenordner>/patch-status.json;
 * das Dashboard liest nur diese Datei. Servnix installiert KEINE Pakete, startet
 * nichts neu, rebootet nie und fuehrt kein `apt update` aus. Automatische Updates
 * sind nicht umgesetzt (siehe docs/PRODUCTION-READINESS.md).
 *
 * Gepruefte Punkte (Befehle ohne Shell, nur lesend/simulierend):
 *   apt          `apt-get -s dist-upgrade` (Simulation): offene Updates, davon Sicherheitsupdates;
 *                Alter der Paketlisten (/var/lib/apt/lists)
 *   kernel       laufender vs. neuester installierter Kernel, /var/run/reboot-required
 *   packages     nginx, OpenSSH, Docker: installierte Version (dpkg-query) und ob ein Update ansteht
 *   mailcow      /opt/mailcow-dockerized: Alter des letzten Updates (kein Netzwerkabruf)
 *   npm          `npm audit --omit=dev --json` im Servnix-Verzeichnis
 *   trivy        `trivy fs` (falls installiert, optional)
 *   certificates Ablauf der Zertifikate unter /etc/letsencrypt/live/* (X.509, ohne Netzwerk)
 *   services     `needrestart -b` (falls installiert) und fehlgeschlagene systemd-Units
 *   autoUpdates  ist unattended-upgrades konfiguriert? (nur Anzeige)
 */

const fsDefault = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const FILE = 'patch-status.json';
const OK = 'ok'; const WARN = 'warn'; const CRIT = 'crit'; const NC = 'not_configured'; const NA = 'unavailable';
const PKGS = { nginx: ['nginx', 'nginx-core'], openssh: ['openssh-server'], docker: ['docker-ce', 'docker.io', 'containerd.io', 'containerd'] };

/** apt-get -s Ausgabe -> [{ pkg, from, to, security }] */
function parseAptSim(text) {
  const out = [];
  for (const line of String(text || '').split('\n')) {
    const m = /^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^)]*)\)/.exec(line);
    if (m) out.push({ pkg: m[1], from: m[2] || null, to: m[3], security: /-security/.test(m[4]) });
  }
  return out;
}

function versionCmp(a, b) {
  const pa = String(a).split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  const pb = String(b).split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i]; const y = pb[i];
    if (x === undefined) return -1; if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x - y;
    return String(x) < String(y) ? -1 : 1;
  }
  return 0;
}

function certDays(pem, now) {
  try { const c = new crypto.X509Certificate(pem); return { days: Math.floor((Date.parse(c.validTo) - now) / 86400000), subject: c.subject.replace(/\n/g, ', ').slice(0, 120) }; } catch { return null; }
}

/** Sammeln. deps: { run, fs, env, now, repoDir } -> { at, items[], auto:false, installs:false } */
async function collect(deps = {}) {
  const fs = deps.fs || fsDefault;
  const run = deps.run || require('./exec').run;
  const env = deps.env || process.env;
  const now = deps.now || Date.now();
  const repoDir = deps.repoDir || path.join(__dirname, '..', '..');
  const items = [];
  const add = (id, status, detail, data = null) => items.push({ id, status, detail, data });

  // --- apt (Simulation) ---
  let upgrades = [];
  const sim = await run('apt-get', ['-s', '-o', 'Debug::NoLocking=1', 'dist-upgrade'], { timeout: 60000 });
  if (!sim.available) add('apt', NA, 'apt-get nicht verfuegbar (kein Debian/Ubuntu?).');
  else if (!sim.ok) add('apt', NA, 'apt-Simulation fehlgeschlagen.');
  else {
    upgrades = parseAptSim(sim.stdout);
    const sec = upgrades.filter((u) => u.security);
    let listsAgeDays = null;
    try { listsAgeDays = Math.floor((now - fs.statSync('/var/lib/apt/lists').mtimeMs) / 86400000); } catch { /* egal */ }
    add('apt', sec.length ? CRIT : upgrades.length ? WARN : listsAgeDays != null && listsAgeDays > 7 ? WARN : OK,
      `${upgrades.length} Update(s) verfuegbar, davon ${sec.length} Sicherheitsupdate(s).${listsAgeDays != null && listsAgeDays > 7 ? ` Paketlisten ${listsAgeDays} Tage alt – erst \`sudo apt update\`, sonst fehlen neue Updates in dieser Zaehlung.` : ''}`,
      { total: upgrades.length, security: sec.length, securityPackages: sec.slice(0, 50).map((u) => u.pkg), listsAgeDays });
  }

  // --- Kernel ---
  const running = (deps.kernelRelease || os.release)();
  let newest = null;
  try {
    const ks = fs.readdirSync('/boot').filter((f) => /^vmlinuz-/.test(f)).map((f) => f.slice(8)).sort(versionCmp);
    newest = ks[ks.length - 1] || null;
  } catch { /* /boot nicht lesbar */ }
  const rebootReq = fs.existsSync('/var/run/reboot-required');
  let rebootPkgs = [];
  try { rebootPkgs = fs.readFileSync('/var/run/reboot-required.pkgs', 'utf8').split('\n').filter(Boolean).slice(0, 20); } catch { /* egal */ }
  const kernelUpd = upgrades.filter((u) => /^linux-(image|generic|headers)/.test(u.pkg)).length;
  add('kernel', rebootReq || (newest && newest !== running) ? WARN : kernelUpd ? WARN : OK,
    `Laufender Kernel ${running}${newest ? `, neuester installiert ${newest}` : ''}.${rebootReq ? ' Neustart erforderlich (reboot-required) – Servnix rebootet nie selbst.' : ''}${kernelUpd ? ` ${kernelUpd} Kernel-Paket(e) mit Update.` : ''}`,
    { running, newestInstalled: newest, rebootRequired: rebootReq, rebootPackages: rebootPkgs, kernelUpdates: kernelUpd });

  // --- nginx / OpenSSH / Docker ---
  const q = await run('dpkg-query', ['-W', '-f', '${Package} ${Version} ${db:Status-Status}\\n', ...Object.values(PKGS).flat()], { timeout: 15000 });
  const installed = {};
  for (const l of String(q.stdout || '').split('\n')) { const [p, v, st] = l.trim().split(/\s+/); if (p && st === 'installed') installed[p] = v; }
  for (const [id, names] of Object.entries(PKGS)) {
    const have = names.filter((n) => installed[n]);
    if (!have.length) { add(id, NC, `${id} nicht installiert.`); continue; }
    const upd = upgrades.filter((u) => names.includes(u.pkg));
    add(id, upd.some((u) => u.security) ? CRIT : upd.length ? WARN : OK,
      `${have.map((n) => `${n} ${installed[n]}`).join(', ')}${upd.length ? ` – Update verfuegbar: ${upd.map((u) => `${u.pkg} ${u.to}${u.security ? ' (Sicherheit)' : ''}`).join(', ')}` : ' – aktuell laut Paketlisten'}.`,
      { installed: Object.fromEntries(have.map((n) => [n, installed[n]])), updates: upd });
  }

  // --- Mailcow ---
  const mc = env.MAILCOW_DIR || '/opt/mailcow-dockerized';
  if (!fs.existsSync(mc)) add('mailcow', NC, 'Mailcow nicht gefunden (optional).');
  else {
    const g = await run('git', ['-C', mc, 'log', '-1', '--format=%ct'], { timeout: 10000 });
    const ts = Number(String(g.stdout || '').trim());
    if (!g.ok || !ts) add('mailcow', NA, 'Mailcow gefunden, Update-Stand nicht lesbar.');
    else {
      const days = Math.floor((now / 1000 - ts) / 86400);
      add('mailcow', days > 60 ? WARN : OK, `Letzter Mailcow-Stand vor ${days} Tagen. Ob es neuere Versionen gibt, prueft Servnix nicht (kein Netzwerkabruf) – update.sh von Mailcow verwenden.`, { lastUpdateDays: days });
    }
  }

  // --- npm audit (Servnix selbst) ---
  const na = await run('npm', ['audit', '--omit=dev', '--json'], { timeout: 90000, cwd: repoDir });
  let audit = null; try { audit = JSON.parse(na.stdout || 'null'); } catch { audit = null; }
  const v = audit && audit.metadata && audit.metadata.vulnerabilities;
  if (!na.available) add('npm', NA, 'npm nicht verfuegbar.');
  else if (!v) add('npm', NA, 'npm audit ohne Ergebnis (Registry nicht erreichbar?).');
  else {
    const hi = (v.high || 0) + (v.critical || 0);
    add('npm', v.critical ? CRIT : hi ? WARN : (v.moderate || v.low) ? WARN : OK, `Servnix-Abhaengigkeiten: ${v.critical || 0} kritisch, ${v.high || 0} hoch, ${v.moderate || 0} mittel, ${v.low || 0} niedrig.`, v);
  }

  // --- Trivy (optional) ---
  const tr = await run('trivy', ['fs', '--quiet', '--format', 'json', '--scanners', 'vuln', repoDir], { timeout: 180000 });
  if (!tr.available) add('trivy', NC, 'Trivy nicht installiert (optional; liefert Schwachstellen-Scan/SBOM).');
  else {
    let j = null; try { j = JSON.parse(tr.stdout || 'null'); } catch { j = null; }
    if (!j) add('trivy', NA, 'Trivy ohne verwertbares Ergebnis (Datenbank fehlt oder nicht erreichbar?).');
    else {
      const sev = {}; for (const r of j.Results || []) for (const x of r.Vulnerabilities || []) sev[x.Severity] = (sev[x.Severity] || 0) + 1;
      add('trivy', sev.CRITICAL ? CRIT : sev.HIGH ? WARN : OK, `Trivy: ${sev.CRITICAL || 0} kritisch, ${sev.HIGH || 0} hoch, ${sev.MEDIUM || 0} mittel.`, sev);
    }
  }

  // --- Zertifikate (lokal, ohne Netzwerk) ---
  const live = env.LETSENCRYPT_LIVE_DIR || '/etc/letsencrypt/live';
  const certs = [];
  try {
    for (const d of fs.readdirSync(live)) {
      const f = path.join(live, d, 'cert.pem');
      try { const c = certDays(fs.readFileSync(f, 'utf8'), now); if (c) certs.push({ name: d, ...c }); } catch { /* fehlt */ }
    }
  } catch { /* kein Let's Encrypt */ }
  if (!certs.length) add('certificates', NC, `Keine Zertifikate unter ${live} gefunden (TLS der Website: Bereich Verfuegbarkeit).`);
  else {
    const min = Math.min(...certs.map((c) => c.days));
    add('certificates', min < 7 ? CRIT : min < 21 ? WARN : OK, `${certs.length} Zertifikat(e); naechster Ablauf in ${min} Tagen.`, certs.sort((a, b) => a.days - b.days).slice(0, 20));
  }

  // --- Dienste mit veralteten Bibliotheken / fehlgeschlagene Units ---
  const nr = await run('needrestart', ['-b', '-r', 'l'], { timeout: 60000 });
  const failed = await run('systemctl', ['list-units', '--state=failed', '--no-legend', '--plain', '--no-pager'], { timeout: 15000 });
  // systemctl nicht lesbar (z. B. ohne systemd) = unbekannt, nicht "0 fehlgeschlagen".
  const failedUnits = failed.ok ? String(failed.stdout || '').split('\n').map((l) => l.trim().split(/\s+/)[0]).filter((u) => u && u.endsWith('.service')) : null;
  const nFailed = failedUnits ? failedUnits.length : 0;
  let outdated = null;
  if (nr.available) outdated = String(nr.stdout || '').split('\n').filter((l) => /^NEEDRESTART-SVC:/.test(l)).map((l) => l.split(':')[1].trim());
  add('services', nFailed ? CRIT : outdated && outdated.length ? WARN : (failedUnits && outdated) || (failedUnits && !nr.available) ? OK : NA,
    `${failedUnits ? `${nFailed} fehlgeschlagene Dienste${nFailed ? `: ${failedUnits.slice(0, 5).join(', ')}` : ''}.` : 'Fehlgeschlagene Dienste nicht pruefbar (systemctl nicht lesbar).'} ${outdated == null ? 'needrestart nicht installiert – veraltete Dienste nicht pruefbar.' : `${outdated.length} Dienst(e) mit veralteten Bibliotheken${outdated.length ? `: ${outdated.slice(0, 5).join(', ')}` : ''}.`}`,
    { failed: failedUnits ? failedUnits.slice(0, 20) : null, outdated: outdated ? outdated.slice(0, 30) : null });

  // --- unattended-upgrades (nur Anzeige) ---
  let auto = null;
  try { auto = /Unattended-Upgrade\s+"1"/.test(fs.readFileSync('/etc/apt/apt.conf.d/20auto-upgrades', 'utf8')); } catch { auto = null; }
  add('autoUpdates', auto ? OK : NC, auto ? 'unattended-upgrades ist aktiv (Ubuntu installiert Sicherheitsupdates selbst; Servnix steuert das nicht).' : 'unattended-upgrades nicht aktiv. Servnix installiert selbst keine Updates.', { unattendedUpgrades: auto });

  return { at: new Date(now).toISOString(), items, auto: false, installs: false };
}

function dataFile(env = process.env) { return path.join(require('./dataDir').resolveDataDir(env), FILE); }

/** Im Agenten: sammeln und atomar speichern (0640). */
async function collectAndStore(deps = {}) {
  const r = await collect(deps);
  const f = dataFile(deps.env);
  const tmp = `${f}.tmp-${process.pid}`;
  fsDefault.writeFileSync(tmp, JSON.stringify(r), { mode: 0o640 });
  fsDefault.renameSync(tmp, f);
  return r;
}

/** Im Dashboard: nur lesen. */
function read(env = process.env) {
  try { return JSON.parse(fsDefault.readFileSync(dataFile(env), 'utf8')); } catch { return null; }
}

module.exports = { collect, collectAndStore, read, parseAptSim, versionCmp, certDays, FILE, STATUS: { OK, WARN, CRIT, NC, NA } };
