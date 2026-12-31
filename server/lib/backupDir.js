'use strict';

/** Standard-Backupordner: SERVNIX_BACKUP_DIR, sonst <repo>/backups. Ohne Seiteneffekte. */
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
function backupDir(env = process.env) {
  return env.SERVNIX_BACKUP_DIR ? path.resolve(env.SERVNIX_BACKUP_DIR) : path.join(ROOT, 'backups');
}

module.exports = { backupDir };
