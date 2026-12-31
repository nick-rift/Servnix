'use strict';

/**
 * Etappe 12: Upgrade alter Datenbanken. Fuer jeden frueheren Stand (nach 1 … n-1
 * Migrationen) wird eine Datenbank exakt mit den damaligen Migrationen gebaut und
 * mit Daten gefuellt; danach oeffnet der aktuelle Code sie. Erwartet: alle
 * Migrationen nachgezogen, alte Zeilen unveraendert, erneutes Oeffnen idempotent,
 * Dateirechte nicht weltlesbar.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { test, after } = require('node:test');
const assert = require('node:assert');

let DatabaseSync = null;
try { ({ DatabaseSync } = require('node:sqlite')); } catch { /* aelteres Node */ }
const ROOT = path.join(__dirname, '..');
const DB_LIB = path.join(ROOT, 'server', 'lib', 'db.js');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'servnix-mig-'));
after(() => fs.rmSync(TMP, { recursive: true, force: true }));

// Migrationsliste lesen, ohne eine Datenbank zu oeffnen (db.get() wird hier nie aufgerufen).
const MIGRATIONS = require(DB_LIB)._migrations;
const N = MIGRATIONS.length;

function buildOldDb(file, upTo) {
  const db = new DatabaseSync(file);
  db.exec('CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, appliedAt TEXT NOT NULL)');
  for (let i = 0; i < upTo; i++) {
    MIGRATIONS[i]((sql) => db.exec(sql));
    db.prepare('INSERT INTO schema_migrations (id, appliedAt) VALUES (?, ?)').run(i + 1, '2026-01-01T00:00:00.000Z');
  }
  // In jede vorhandene Tabelle eine Zeile mit allen Spalten (Typ-gerechte Werte).
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations'").all().map((r) => r.name);
  const snapshot = {};
  for (const t of tables) {
    const cols = db.prepare(`PRAGMA table_info("${t}")`).all().filter((c) => !(c.pk && /INT/i.test(c.type) && c.name === 'rowid'));
    const val = (c) => (/INT|REAL|NUM/i.test(c.type) ? 7 : `alt-${t}-${c.name}`);
    const row = Object.fromEntries(cols.map((c) => [c.name, val(c)]));
    db.prepare(`INSERT INTO "${t}" (${cols.map((c) => `"${c.name}"`).join(',')}) VALUES (${cols.map(() => '?').join(',')})`).run(...cols.map(val));
    snapshot[t] = row;
  }
  db.close();
  return snapshot;
}

function openWithCurrentCode(dir) {
  const code = `
    const db = require(${JSON.stringify(DB_LIB)}).get();
    const raw = db._raw;
    const migrations = raw.prepare('SELECT id FROM schema_migrations ORDER BY id').all().map((r) => r.id);
    const tables = raw.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all().map((r) => r.name);
    const rows = {}; for (const t of tables) rows[t] = raw.prepare('SELECT * FROM "' + t + '"').all();
    process.stdout.write(JSON.stringify({ backend: db.backend, migrations, rows }));`;
  const env = { ...process.env, SERVNIX_DATA_DIR: dir, SERVNIX_ENV_FILES: path.join(dir, 'none.env') };
  return JSON.parse(execFileSync(process.execPath, ['--no-warnings', '-e', code], { env, cwd: ROOT }).toString());
}

test('Migrationsliste ist fuer den Upgrade-Test lesbar und vollstaendig', () => {
  assert.ok(N >= 9, `mindestens 9 Migrationen erwartet, gefunden ${N}`);
  assert.strictEqual(N, require(DB_LIB).MIGRATIONS_COUNT);
  assert.ok(Object.isFrozen(MIGRATIONS));
});

for (let upTo = 1; upTo < N; upTo++) {
  test(`Upgrade von Stand ${upTo} auf ${N}: Daten bleiben, alle Migrationen nachgezogen`, { skip: !DatabaseSync && 'node:sqlite fehlt' }, () => {
    const dir = path.join(TMP, `s${upTo}`); fs.mkdirSync(dir, { mode: 0o700 });
    const snapshot = buildOldDb(path.join(dir, 'servnix.db'), upTo);
    assert.ok(Object.keys(snapshot).length > 0);

    const r = openWithCurrentCode(dir);
    assert.strictEqual(r.backend, 'sqlite');
    assert.deepStrictEqual(r.migrations, Array.from({ length: N }, (_, i) => i + 1));
    for (const [t, old] of Object.entries(snapshot)) {
      assert.ok(r.rows[t], `Tabelle ${t} fehlt nach dem Upgrade`);
      assert.strictEqual(r.rows[t].length, 1, `Zeilen in ${t} veraendert`);
      for (const [c, v] of Object.entries(old)) assert.strictEqual(r.rows[t][0][c], v, `${t}.${c} veraendert`);
    }
    // zweites Oeffnen: nichts doppelt, nichts veraendert
    const again = openWithCurrentCode(dir);
    assert.deepStrictEqual(again.migrations, r.migrations);
    assert.deepStrictEqual(again.rows, r.rows);
    // Rechte: nie weltlesbar
    const mode = fs.statSync(path.join(dir, 'servnix.db')).mode & 0o777;
    assert.strictEqual(mode & 0o007, 0, `servnix.db ist weltlesbar (${mode.toString(8)})`);
  });
}
