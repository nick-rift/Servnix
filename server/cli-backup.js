#!/usr/bin/env node
'use strict';

/**
 * cli-backup.js – Backup und Wiederherstellung einer Servnix-Instanz.
 *
 *   node server/cli-backup.js create [--out <ordner>] [--with-secrets]
 *   node server/cli-backup.js list   [--out <ordner>]
 *   node server/cli-backup.js verify <datei>
 *   node server/cli-backup.js restore <datei> [--force]
 *
 * Inhalt: Datenordner (SERVNIX_DATA_DIR; Datenbank konsistent per VACUUM INTO,
 * auch bei laufenden Diensten), die .env des Repositories und ein Manifest mit
 * SHA-256 je Datei, Servnix-Version (Git-Commit) und Migrationsstand.
 * KI-Provider-Keys (Agent-Secrets) NUR mit --with-secrets – das Archiv ist dann
 * so schuetzenswert wie die Keys selbst. Archive werden mit 0600 angelegt.
 *
 * restore: prueft alle Pruefsummen, verweigert bei laufenden Diensten (ausser
 * --force), sichert vorher den aktuellen Stand, stellt Dateien mit den Rechten
 * des Datenordners wieder her. Die .env wird nur ersetzt, wenn sie im Backup
 * liegt; die bisherige bleibt als .env.before-restore-<zeit> erhalten.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
require('dotenv').config({ path: path.join(ROOT, '.env') });
const { resolveDataDir } = require('./lib/dataDir');

const SKIP = /(^|\/)(servnix\.db(-wal|-shm|-journal)?|.*\.lock|.*\.tmp(-\w+)?|ai-handoff(\/.*)?)$/;
const sha256 = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const stamp = () => new Date().toISOString().replace(/[:.]/g, '-').replace('T', '_').slice(0, 19);

function args(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out') out.out = argv[++i];
    else if (a === '--with-secrets') out.withSecrets = true;
    else if (a === '--force') out.force = true;
    else out._.push(a);
  }
  return out;
}

function walk(dir, base = dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name); const rel = path.relative(base, p);
    if (e.isSymbolicLink()) continue;
    if (e.isDirectory()) { if (e.name !== 'agent-secrets' && e.name !== 'ai-handoff') walk(p, base, acc); continue; }
    if (e.isFile() && !SKIP.test(rel)) acc.push(rel);
  }
  return acc;
}

function gitCommit() {
  try { return execFileSync('git', ['-C', ROOT, 'rev-parse', '--short', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { return null; }
}

function secretsDir() {
  if (process.env.SERVNIX_AGENT_SECRETS_DIR) return path.resolve(process.env.SERVNIX_AGENT_SECRETS_DIR);
  return process.getuid && process.getuid() === 0 ? '/var/lib/servnix/agent-secrets' : path.join(resolveDataDir(), 'agent-secrets');
}

function servicesActive() {
  try {
    const out = execFileSync('systemctl', ['is-active', 'servnix-agent', 'servnix-dashboard'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out.split('\n').some((l) => l.trim() === 'active');
  } catch (e) { return String((e && e.stdout) || '').split('\n').some((l) => l.trim() === 'active'); }
}

const { backupDir } = require('./lib/backupDir');

/** Backup anlegen. -> { file, manifest } */
function create({ out, withSecrets = false } = {}) {
  const dataDir = resolveDataDir();
  const outDir = path.resolve(out || backupDir());
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-backup-'));
  try {
    const stage = path.join(work, 'servnix-backup'); fs.mkdirSync(path.join(stage, 'data'), { recursive: true });
    const files = [];
    // Datenbank konsistent kopieren (WAL-sicher, auch bei laufendem Agenten)
    const dbFile = path.join(dataDir, 'servnix.db');
    let migrations = null;
    if (fs.existsSync(dbFile)) {
      const { DatabaseSync } = require('node:sqlite');
      const src = new DatabaseSync(dbFile, { readOnly: true });
      try {
        src.exec(`VACUUM INTO '${path.join(stage, 'data', 'servnix.db').replace(/'/g, "''")}'`);
        try { migrations = src.prepare('SELECT COUNT(*) AS n FROM schema_migrations').get().n; } catch { migrations = null; }
      } finally { src.close(); }
      files.push('data/servnix.db');
    }
    for (const rel of walk(dataDir)) {
      const dst = path.join(stage, 'data', rel); fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(path.join(dataDir, rel), dst); files.push(`data/${rel}`);
    }
    if (fs.existsSync(path.join(ROOT, '.env'))) { fs.copyFileSync(path.join(ROOT, '.env'), path.join(stage, 'env')); files.push('env'); }
    let secrets = false;
    if (withSecrets) {
      const sd = secretsDir();
      if (!fs.existsSync(sd)) throw new Error(`Agent-Secrets nicht gefunden: ${sd}`);
      for (const rel of walk(sd)) { const dst = path.join(stage, 'secrets', rel); fs.mkdirSync(path.dirname(dst), { recursive: true }); fs.copyFileSync(path.join(sd, rel), dst); files.push(`secrets/${rel}`); }
      secrets = true;
    }
    const manifest = { format: 1, createdAt: new Date().toISOString(), servnixCommit: gitCommit(), node: process.versions.node, dataDir, migrations, secrets,
      files: Object.fromEntries(files.map((f) => [f, sha256(path.join(stage, f))])) };
    fs.writeFileSync(path.join(stage, 'manifest.json'), JSON.stringify(manifest, null, 2));
    // nie ein vorhandenes Archiv ueberschreiben (zwei Backups in derselben Sekunde)
    const base = `servnix-backup-${stamp()}${secrets ? '-with-secrets' : ''}`;
    let file = path.join(outDir, `${base}.tar.gz`);
    for (let n = 2; fs.existsSync(file); n++) file = path.join(outDir, `${base}-${n}.tar.gz`);
    const old = process.umask(0o077);
    try { execFileSync('tar', ['-czf', file, '-C', work, 'servnix-backup']); } finally { process.umask(old); }
    fs.chmodSync(file, 0o600);
    return { file, manifest };
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

function extract(file) {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-restore-'));
  // Nur regulaere Pfade unterhalb von servnix-backup/ zulassen
  const list = execFileSync('tar', ['-tzf', file], { encoding: 'utf8' }).split('\n').filter(Boolean);
  for (const n of list) if (!/^servnix-backup(\/[\w.@-]+)*\/?$/.test(n) || n.includes('..')) throw new Error(`Unerwarteter Pfad im Archiv: ${n.slice(0, 80)}`);
  execFileSync('tar', ['-xzf', file, '-C', work, '--no-same-owner', '--no-same-permissions']);
  return { work, stage: path.join(work, 'servnix-backup') };
}

/** Archiv pruefen. -> { ok, manifest, problems[] } */
function verify(file) {
  const { work, stage } = extract(file);
  try {
    const manifest = JSON.parse(fs.readFileSync(path.join(stage, 'manifest.json'), 'utf8'));
    const problems = [];
    for (const [f, h] of Object.entries(manifest.files || {})) {
      const p = path.join(stage, f);
      if (!fs.existsSync(p)) problems.push(`fehlt: ${f}`); else if (sha256(p) !== h) problems.push(`Pruefsumme falsch: ${f}`);
    }
    const extra = walk(stage).filter((f) => f !== 'manifest.json' && !(f in (manifest.files || {})));
    for (const f of extra) problems.push(`nicht im Manifest: ${f}`);
    return { ok: problems.length === 0, manifest, problems };
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

// Rechte wiederhergestellter Daten: Konten/Sitzungen nur fuer den Eigentuemer, die
// Datenbank wie db.js (0660 im gemeinsamen setgid-Ordner, sonst 0600), Rest 0640.
function dataMode(rel, dirMode) {
  if (/^(identity|sessions)\.json$/.test(rel)) return 0o600;
  if (rel === 'servnix.db') return (dirMode & 0o2000) ? 0o660 : 0o600;
  return 0o640;
}

function restore(file, { force = false } = {}) {
  const v = verify(file);
  if (!v.ok) throw new Error(`Backup ist beschaedigt oder veraendert:\n  ${v.problems.join('\n  ')}`);
  if (!force && servicesActive()) throw new Error('servnix-agent/servnix-dashboard laufen. Erst stoppen: sudo systemctl stop servnix-dashboard servnix-agent (oder --force).');
  const dataDir = resolveDataDir();
  const before = fs.existsSync(dataDir) ? create({ out: path.join(path.dirname(path.resolve(file)), 'before-restore') }) : null;
  const { work, stage } = extract(file);
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    const st = fs.statSync(dataDir);
    for (const f of ['servnix.db-wal', 'servnix.db-shm']) fs.rmSync(path.join(dataDir, f), { force: true });
    const restored = [];
    for (const f of Object.keys(v.manifest.files)) {
      let dst;
      if (f.startsWith('data/')) dst = path.join(dataDir, f.slice(5));
      else if (f === 'env') {
        const envFile = path.join(ROOT, '.env');
        if (fs.existsSync(envFile)) { const keep = `${envFile}.before-restore-${stamp()}`; fs.copyFileSync(envFile, keep); fs.chmodSync(keep, 0o600); }
        dst = envFile;
      } else if (f.startsWith('secrets/')) dst = path.join(secretsDir(), f.slice(8));
      else continue;
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(path.join(stage, f), dst);
      if (f.startsWith('data/')) { try { fs.chownSync(dst, st.uid, st.gid); } catch { /* ohne root: eigener Benutzer */ } fs.chmodSync(dst, dataMode(f.slice(5), st.mode)); }
      if (f.startsWith('secrets/')) fs.chmodSync(dst, 0o600);
      if (f === 'env') {
        const owner = fs.statSync(ROOT);
        try { fs.chownSync(dst, owner.uid, owner.gid); } catch { /* ohne root */ }
        fs.chmodSync(dst, 0o600);
      }
      restored.push(f);
    }
    return { restored, before: before ? before.file : null, manifest: v.manifest };
  } finally { fs.rmSync(work, { recursive: true, force: true }); }
}

function list(out) {
  const dir = path.resolve(out || backupDir());
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) => /^servnix-backup-.*\.tar\.gz$/.test(f)).sort().map((f) => ({ file: path.join(dir, f), size: fs.statSync(path.join(dir, f)).size }));
}

if (require.main === module) {
  const a = args(process.argv.slice(2));
  const cmd = a._[0];
  try {
    if (cmd === 'create') {
      const r = create(a);
      console.log(`✓ Backup: ${r.file}`);
      console.log(`  Dateien: ${Object.keys(r.manifest.files).length} · Commit: ${r.manifest.servnixCommit || 'unbekannt'} · Migrationen: ${r.manifest.migrations ?? '–'}${r.manifest.secrets ? ' · ENTHAELT KI-KEYS (sicher aufbewahren)' : ''}`);
    } else if (cmd === 'list') {
      for (const b of list(a.out)) console.log(`${b.file}  ${(b.size / 1024).toFixed(0)} KB`);
    } else if (cmd === 'verify' && a._[1]) {
      const v = verify(a._[1]);
      console.log(v.ok ? `✓ intakt (${Object.keys(v.manifest.files).length} Dateien, ${v.manifest.createdAt}, Commit ${v.manifest.servnixCommit || '?'})` : `✖ ${v.problems.join('; ')}`);
      process.exitCode = v.ok ? 0 : 1;
    } else if (cmd === 'restore' && a._[1]) {
      const r = restore(a._[1], a);
      console.log(`✓ Wiederhergestellt: ${r.restored.length} Dateien (Stand ${r.manifest.createdAt}, Commit ${r.manifest.servnixCommit || '?'})`);
      if (r.before) console.log(`  Vorheriger Stand gesichert: ${r.before}`);
      console.log('  Danach starten: sudo systemctl start servnix-agent servnix-dashboard');
    } else {
      console.log('Verwendung: node server/cli-backup.js create [--out DIR] [--with-secrets] | list [--out DIR] | verify <datei> | restore <datei> [--force]');
      process.exitCode = 2;
    }
  } catch (e) {
    console.error(`✖ ${e.message}`);
    process.exitCode = 1;
  }
}

module.exports = { create, verify, restore, list, backupDir, dataMode };
