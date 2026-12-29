'use strict';

/**
 * updater.js - echte Auto-Update-Funktion fuer Servnix.
 *
 * Vergleicht den lokalen Git-Stand mit dem Remote (GitHub) und kann ein Update
 * einspielen (git pull --ff-only + npm install). Es wird NICHTS vorgetaeuscht:
 * ist das Verzeichnis kein Git-Checkout oder git fehlt, wird das ehrlich
 * gemeldet. Das eigentliche Einspielen laeuft nur auf ausdrueckliche Aktion
 * (Dashboard-Button) bzw. automatisch nur bei AUTO_UPDATE=true.
 */

const path = require('path');
const { run, commandExists } = require('./exec');

const REPO_DIR = path.join(__dirname, '..', '..');

async function git(args) {
  return run('git', ['-C', REPO_DIR, ...args], { timeout: 60000 });
}

/** Aktuellen Branch und Upstream (Tracking-Branch) ermitteln. */
async function upstreamRef() {
  const r = await git(['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']);
  if (r.ok && r.stdout.trim()) return r.stdout.trim();
  return 'origin/main';
}

/**
 * Prueft, ob ein Update verfuegbar ist. Macht ein leises git fetch und
 * vergleicht HEAD mit dem Upstream.
 */
async function checkForUpdate() {
  if (!(await commandExists('git'))) {
    return { ok: false, reason: 'git ist nicht installiert' };
  }
  const inside = await git(['rev-parse', '--is-inside-work-tree']);
  if (!inside.ok || inside.stdout.trim() !== 'true') {
    return { ok: false, reason: 'Kein Git-Checkout (Update nur bei git-Installation moeglich)' };
  }
  const fetch = await git(['fetch', '--quiet']);
  if (!fetch.ok) {
    return { ok: false, reason: `git fetch fehlgeschlagen: ${(fetch.stderr || fetch.error || '').slice(0, 200)}` };
  }
  const upstream = await upstreamRef();
  const local = (await git(['rev-parse', 'HEAD'])).stdout.trim();
  const remote = (await git(['rev-parse', upstream])).stdout.trim();
  const behindRes = await git(['rev-list', '--count', `HEAD..${upstream}`]);
  const behind = Number((behindRes.stdout || '0').trim()) || 0;
  // Betreff der neuesten Commits fuer die Anzeige (ohne sensible Daten).
  const logRes = await git(['log', '--oneline', '-5', `HEAD..${upstream}`]);
  const newCommits = (logRes.stdout || '')
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  return {
    ok: true,
    upstream,
    currentCommit: local,
    currentShort: local.slice(0, 7),
    latestCommit: remote,
    latestShort: remote.slice(0, 7),
    behind,
    updateAvailable: behind > 0 && local !== remote,
    newCommits,
  };
}

/**
 * Spielt das Update ein: git pull --ff-only + npm install. Gibt den echten
 * Output zurueck. Ein Neustart ist Sache von systemd bzw. des Nutzers (wird im
 * Ergebnis vermerkt), damit nichts unkontrolliert den Prozess beendet.
 */
async function applyUpdate() {
  const check = await checkForUpdate();
  if (!check.ok) return { ok: false, reason: check.reason };
  if (!check.updateAvailable) return { ok: true, applied: false, message: 'Bereits aktuell' };

  const pull = await git(['pull', '--ff-only']);
  if (!pull.ok) {
    return { ok: false, applied: false, reason: `git pull fehlgeschlagen: ${(pull.stderr || pull.error || '').slice(0, 300)}` };
  }
  let npmOut = 'npm nicht ausgefuehrt';
  if (await commandExists('npm')) {
    const install = await run('npm', ['install', '--omit=dev'], { cwd: REPO_DIR, timeout: 180000 });
    npmOut = install.ok ? 'npm install ok' : `npm install Warnung: ${(install.stderr || '').slice(0, 200)}`;
  }
  return {
    ok: true,
    applied: true,
    from: check.currentShort,
    to: check.latestShort,
    pull: (pull.stdout || '').slice(0, 400),
    npm: npmOut,
    restartRequired: true,
    message: 'Update eingespielt - bitte Servnix neu starten (bzw. systemd startet automatisch neu).',
  };
}

module.exports = { checkForUpdate, applyUpdate, REPO_DIR };
