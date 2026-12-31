'use strict';

/**
 * .env laden – unabhaengig vom Arbeitsverzeichnis. Frueher suchte dotenv die Datei im
 * aktuellen Verzeichnis; ein Start von woanders (`node /opt/servnix/server/index.js`)
 * hat die Konfiguration dann still ignoriert. Reihenfolge:
 *   SERVNIX_ENV_FILES (kommagetrennt, z. B. in Tests) – sonst <repo>/.env.
 * Bereits gesetzte Umgebungsvariablen haben Vorrang (wie bei systemd EnvironmentFile).
 */
const path = require('path');

function loadEnv(env = process.env) {
  const explicit = String(env.SERVNIX_ENV_FILES || '').split(',').map((x) => x.trim()).filter(Boolean);
  const files = explicit.length ? explicit : [path.join(__dirname, '..', '..', '.env')];
  const dotenv = require('dotenv');
  for (const f of files) dotenv.config({ path: f, quiet: true });
  return files;
}

module.exports = { loadEnv };
