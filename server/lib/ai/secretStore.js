'use strict';

/**
 * ai/secretStore.js – API-Keys der KI-Provider. AUSSCHLIESSLICH im Agenten
 * (und in der Recovery-CLI als Agent-Benutzer) verwenden – das Dashboard
 * benutzt dieses Modul nie (Test prueft das). Das Dashboard uebergibt Keys
 * write-only ueber ai/handoff.js.
 *
 * Quellen (in dieser Reihenfolge):
 *   1. Umgebung des Agenten: AI_OPENAI_API_KEY, AI_ANTHROPIC_API_KEY,
 *      AI_OPENAI_COMPATIBLE_API_KEY
 *   2. <Secrets-Ordner>/ai-secrets.json
 *
 * Secrets-Ordner: SERVNIX_AGENT_SECRETS_DIR, sonst als root
 * /var/lib/servnix/agent-secrets, sonst <Datenordner>/agent-secrets.
 *   - Ordner 0700, Datei 0600, Eigentuemer = Agent-Prozess, kein Symlink,
 *     kein Hardlink. Andernfalls gilt der Key als NICHT konfiguriert
 *     (fail-closed -> rules-only).
 *   - Schreiben atomar unter Sperre; die alte Datei wird vor dem Ersetzen und
 *     beim Entfernen ueberschrieben (best effort, auf SSD/CoW nicht garantiert).
 *
 * Statusfunktionen liefern nie den Key, auch nicht teilweise. keyVersion ist
 * eine Zufalls-ID je gesetztem Key (kein Hash des Keys) – damit erkennt der
 * Verbindungstest, dass ein Key ersetzt wurde.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const sfs = require('./fsSecure');

const KEY_PROVIDERS = Object.freeze(['openai', 'anthropic', 'google-gemini', 'openai-compatible']);
const ENV_NAMES = Object.freeze({
  openai: 'AI_OPENAI_API_KEY',
  anthropic: 'AI_ANTHROPIC_API_KEY',
  'google-gemini': 'AI_GOOGLE_GEMINI_API_KEY',
  'openai-compatible': 'AI_OPENAI_COMPATIBLE_API_KEY',
});
const FILE_NAME = 'ai-secrets.json';
const KEY_RE = /^[\x21-\x7e]{8,512}$/; // druckbar, ohne Leerzeichen

class SecretStoreError extends Error {
  constructor(code) { super(code); this.code = code; }
}

function secretsDir(env = process.env) {
  if (env.SERVNIX_AGENT_SECRETS_DIR) return env.SERVNIX_AGENT_SECRETS_DIR;
  if (sfs.uid() === 0) return '/var/lib/servnix/agent-secrets';
  return path.join(sfs.dataDir(env), 'agent-secrets');
}
function filePath(env) { return path.join(secretsDir(env), FILE_NAME); }

/** Ordner pruefen (und auf Wunsch anlegen). -> problem|null */
function checkDir(env, { create = false } = {}) {
  const dir = secretsDir(env);
  let st;
  try { st = fs.lstatSync(dir); } catch (e) {
    if (e.code !== 'ENOENT') return e.code === 'EACCES' ? 'permission-denied' : 'unreadable';
    if (!create) return null; // noch kein Key gespeichert
    if (sfs.readOnly(env)) return 'read-only';
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700); // kein geerbtes setgid aus dem Datenordner
    st = fs.lstatSync(dir);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) return 'insecure-dir';
  if (sfs.uid() !== null && st.uid !== sfs.uid()) return 'foreign-owner';
  if (st.mode & 0o7077) {
    if (!create) { if (st.mode & 0o077) return 'insecure-dir'; }
    else fs.chmodSync(dir, 0o700); // eigener Ordner mit zu offenen Rechten/Sonderbits -> haerten
  }
  return null;
}

function readFile(env) {
  const dirProblem = checkDir(env);
  if (dirProblem) return { data: null, problem: dirProblem };
  const me = sfs.uid();
  return sfs.readJsonChecked(filePath(env), { owners: me === null ? null : new Set([me]), forbiddenMode: 0o077, singleLink: true, maxBytes: 64 * 1024 });
}

function fileEntries(env) {
  const r = readFile(env);
  const out = {};
  const src = r.data && r.data.keys && typeof r.data.keys === 'object' ? r.data.keys : {};
  for (const p of KEY_PROVIDERS) {
    const e = src[p];
    if (e && typeof e === 'object' && typeof e.key === 'string' && KEY_RE.test(e.key)) out[p] = { key: e.key, version: String(e.version || '').slice(0, 32), updatedAt: e.updatedAt || null };
  }
  return { entries: out, problem: r.problem };
}

function envKey(provider, env) {
  const v = env[ENV_NAMES[provider]];
  return typeof v === 'string' && KEY_RE.test(v.trim()) ? v.trim() : null;
}

/** Key fuer den Provider-Aufruf (oder null). Nie loggen, nie zurueckgeben. */
function getKey(provider, { env = process.env } = {}) {
  if (!KEY_PROVIDERS.includes(provider)) return null;
  const e = envKey(provider, env);
  if (e) return e;
  const f = fileEntries(env).entries[provider];
  return f ? f.key : null;
}

/** Nur Status – nie der Key. */
function status(provider, { env = process.env } = {}) {
  if (!KEY_PROVIDERS.includes(provider)) return { required: false, configured: true, source: null, version: null, updatedAt: null, problem: null };
  if (envKey(provider, env)) return { required: true, configured: true, source: 'environment', version: 'env', updatedAt: null, problem: null };
  const f = fileEntries(env);
  const e = f.entries[provider];
  if (f.problem) return { required: true, configured: false, source: null, version: null, updatedAt: null, problem: f.problem };
  return { required: true, configured: !!e, source: e ? 'agent-store' : null, version: e ? e.version : null, updatedAt: e ? e.updatedAt : null, problem: null };
}

function allStatus({ env = process.env } = {}) {
  const out = {};
  for (const p of KEY_PROVIDERS) out[p] = status(p, { env });
  return out;
}

/** Alle bekannten Key-Werte – ausschliesslich fuer die Schwaerzung. */
function knownSecrets({ env = process.env } = {}) {
  const out = new Set();
  for (const p of KEY_PROVIDERS) { const e = envKey(p, env); if (e) out.add(e); }
  for (const e of Object.values(fileEntries(env).entries)) out.add(e.key);
  return [...out];
}

function writeEntries(env, entries) {
  const file = filePath(env);
  if (Object.keys(entries).length === 0) { sfs.removeWiped(file, { env }); return; }
  sfs.atomicWrite(file, JSON.stringify({ version: 2, keys: entries }), { mode: 0o600, wipeOld: true, env });
}

function mutate(env, fn) {
  if (sfs.readOnly(env)) throw new SecretStoreError('read-only');
  const problem = checkDir(env, { create: true });
  if (problem) throw new SecretStoreError(problem);
  return sfs.withLock(path.join(secretsDir(env), '.lock'), () => {
    const cur = fileEntries(env);
    // Unsichere/defekte Datei: Inhalt wird NICHT uebernommen, sondern ersetzt.
    return fn(cur.problem ? {} : { ...cur.entries });
  });
}

/** Key setzen (Agent nach Dashboard-Uebergabe oder Recovery-CLI). */
function setKey(provider, key, { env = process.env, now = Date.now() } = {}) {
  if (!KEY_PROVIDERS.includes(provider)) throw new SecretStoreError('unknown-provider');
  const k = typeof key === 'string' ? key.trim() : '';
  if (!KEY_RE.test(k)) throw new SecretStoreError('invalid-key-format');
  mutate(env, (entries) => {
    entries[provider] = { key: k, version: crypto.randomBytes(8).toString('hex'), updatedAt: new Date(now).toISOString() };
    writeEntries(env, entries);
  });
  return status(provider, { env });
}

/** Key entfernen; leere Datei wird ueberschrieben und geloescht. */
function removeKey(provider, { env = process.env } = {}) {
  if (!KEY_PROVIDERS.includes(provider)) throw new SecretStoreError('unknown-provider');
  let removed = false;
  mutate(env, (entries) => {
    removed = Object.prototype.hasOwnProperty.call(entries, provider);
    delete entries[provider];
    writeEntries(env, entries);
  });
  return { removed };
}

module.exports = {
  KEY_PROVIDERS, ENV_NAMES, FILE_NAME, KEY_RE, SecretStoreError,
  secretsDir, getKey, status, allStatus, knownSecrets, setKey, removeKey, _filePath: filePath,
};
