'use strict';

/**
 * dataDir.js – die EINZIGE Stelle, die den Servnix-Datenordner bestimmt.
 *
 *   SERVNIX_DATA_DIR gesetzt (nicht leer) -> dieser Pfad (relativ: gegen das
 *   Arbeitsverzeichnis aufgeloest, wie bisher)
 *   sonst                                 -> <Repository>/server/data
 *
 * Alle Module (Dashboard, Agent, Guard, CLIs) verwenden diese Funktion – fuer
 * Scans, Status-, Datenbank-, Identitaets-, Blocklisten-, KI- und alle anderen
 * Persistenzdateien. test/data-dir.test.js verhindert neue fest codierte Pfade.
 */

const path = require('path');

const DEFAULT_DATA_DIR = path.join(__dirname, '..', 'data');

function resolveDataDir(env = process.env) {
  const v = env && typeof env.SERVNIX_DATA_DIR === 'string' ? env.SERVNIX_DATA_DIR.trim() : '';
  return v ? path.resolve(v) : DEFAULT_DATA_DIR;
}

module.exports = { resolveDataDir, DEFAULT_DATA_DIR };
