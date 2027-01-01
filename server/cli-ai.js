#!/usr/bin/env node
'use strict';

/**
 * cli-ai.js – Recovery-CLI fuer KI-Provider (auf dem Server, als Agent-Benutzer,
 * in der Regel: sudo). Fuer den Fall, dass das Dashboard nicht nutzbar ist.
 *
 *   node server/cli-ai.js status
 *   node server/cli-ai.js set-key <openai|anthropic|google-gemini|openai-compatible>   # Key verdeckt eingeben oder per stdin
 *   node server/cli-ai.js remove-key <provider>
 *   node server/cli-ai.js set-provider <provider> [--model ID] [--base-url URL] [--price-in USD] [--price-out USD]
 *   node server/cli-ai.js remove-provider <provider>
 *   node server/cli-ai.js enable <provider> | disable
 *   node server/cli-ai.js test <provider>        # echter Verbindungstest (sendet eine Anfrage!)
 *   node server/cli-ai.js models <provider>      # Modell-Liste abrufen (sendet eine Anfrage!)
 *   node server/cli-ai.js copilot <incidentId>   # Copilot-Analyse (nur lesend; sendet eine Anfrage, wenn KI aktiv)
 *   node server/cli-ai.js schedule on|off        # geplante Copilot-Analysen ein/aus (Standard: aus)
 *   node server/cli-ai.js schedule run           # einen Lauf sofort (alle Bedingungen gelten weiter)
 *
 * Keys werden NIE als Argument angenommen (Shell-History, ps) und nie ausgegeben.
 */

// .env laden, BEVOR ein Modul den Datenordner aufloest (SERVNIX_DATA_DIR) –
// sonst wuerde die CLI einen anderen Ordner als Dashboard und Agent benutzen.
require('dotenv').config({ path: require('path').join(__dirname, '..', '.env') });

const configStore = require('./lib/ai/configStore');
const secretStore = require('./lib/ai/secretStore');
const worker = require('./lib/ai/agentWorker');
const urlGuard = require('./lib/ai/urlGuard');

const PROVIDERS = ['openai', 'anthropic', 'google-gemini', 'ollama', 'openai-compatible'];
const out = (s = '') => process.stdout.write(`${s}\n`);
const fail = (msg, code = 1) => { process.stderr.write(`Fehler: ${msg}\n`); process.exit(code); };

function audit(type, provider, action) { worker.defaultAudit({ type, evidence: [`provider=${provider || 'none'}`, `action=${action}`] }); }

function flags(args) {
  const f = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('--')) fail(`Unerwartetes Argument (Keys nie als Argument!): ${a.length > 6 ? a.slice(0, 3) + '…' : a}`, 2);
    const v = args[i + 1];
    if (v === undefined || v.startsWith('--')) fail(`Wert fehlt fuer ${a}`, 2);
    f[a.slice(2)] = v; i++;
  }
  return f;
}

/** Key verdeckt lesen: TTY ohne Echo, sonst die erste Zeile von stdin. */
function readSecret(prompt) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      let buf = '';
      stdin.setEncoding('utf8');
      stdin.on('data', (d) => { buf += d; if (buf.length > 4096) buf = buf.slice(0, 4096); });
      stdin.on('end', () => resolve(buf.split(/\r?\n/)[0].trim()));
      return;
    }
    process.stderr.write(prompt);
    stdin.setRawMode(true); stdin.resume(); stdin.setEncoding('utf8');
    let v = '';
    const onData = (ch) => {
      if (ch === '\u0003') { stdin.setRawMode(false); process.stderr.write('\n'); process.exit(130); }
      if (ch === '\r' || ch === '\n') { stdin.setRawMode(false); stdin.pause(); stdin.removeListener('data', onData); process.stderr.write('\n'); resolve(v.trim()); return; }
      if (ch === '\u007f') { v = v.slice(0, -1); return; }
      if (v.length < 4096) v += ch;
    };
    stdin.on('data', onData);
  });
}

function needProvider(p, { keyOnly = false } = {}) {
  const list = keyOnly ? secretStore.KEY_PROVIDERS : PROVIDERS;
  if (!list.includes(p)) fail(`Provider muss einer von: ${list.join(', ')}`, 2);
  return p;
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  switch (cmd) {
    case 'status': {
      if (rest.length) fail('status erwartet keine Argumente', 2);
      const cfg = configStore.load();
      out(`KI: ${cfg.forceDisabled ? 'hart deaktiviert (AI_FORCE_DISABLED)' : cfg.enabled ? 'aktiviert' : 'deaktiviert (rules-only)'}`);
      out(`Aktiver Provider: ${cfg.activeProvider || '–'}  ·  Privacy: ${cfg.privacyMode}  ·  Konfiguration: ${cfg.source}${cfg.fileProblem ? ` (${cfg.fileProblem})` : ''}`);
      for (const p of PROVIDERS) {
        const pr = cfg.providers[p];
        const k = secretStore.KEY_PROVIDERS.includes(p) ? secretStore.status(p) : null;
        out(`  ${p.padEnd(18)} Modell: ${(pr && pr.model) || '–'}${pr && pr.baseUrl ? `  URL: ${pr.baseUrl}` : ''}  Key: ${k ? (k.configured ? `konfiguriert (${k.source})` : `nicht konfiguriert${k.problem ? ` – ${k.problem}` : ''}`) : 'nicht noetig'}`);
      }
      out('Keys werden nie angezeigt.');
      return;
    }
    case 'set-key': {
      if (rest.length !== 1) fail('Aufruf: set-key <provider>  (Key verdeckt eingeben oder per stdin, nie als Argument)', 2);
      const p = needProvider(rest[0], { keyOnly: true });
      const key = await readSecret(`API-Key fuer ${p} (Eingabe unsichtbar): `);
      if (!secretStore.KEY_RE.test(key)) fail('Ungueltiges Key-Format (8–512 druckbare Zeichen, keine Leerzeichen).');
      try { secretStore.setKey(p, key); } catch (e) { fail(e.code || 'Speichern fehlgeschlagen'); }
      worker.publish(process.env);
      audit('ai-set-key', p, 'cli-set-key');
      out(`Key fuer ${p} gespeichert (Agent-Secret-Store, 0600). Bitte "test ${p}" ausfuehren.`);
      return;
    }
    case 'remove-key': {
      if (rest.length !== 1) fail('Aufruf: remove-key <provider>', 2);
      const p = needProvider(rest[0], { keyOnly: true });
      const r = secretStore.removeKey(p);
      worker.publish(process.env);
      audit('ai-remove-key', p, 'cli-remove-key');
      out(r.removed ? `Key fuer ${p} entfernt.` : `Fuer ${p} war kein Key gespeichert.`);
      return;
    }
    case 'set-provider': {
      const p = needProvider(rest[0]);
      const f = flags(rest.slice(1));
      const unknown = Object.keys(f).filter((k) => !['model', 'base-url', 'price-in', 'price-out'].includes(k));
      if (unknown.length) fail(`Unbekannte Option: --${unknown[0]}`, 2);
      const patch = {};
      if (f.model !== undefined) patch.model = f.model;
      if (f['price-in'] !== undefined) patch.priceInputPerMTok = f['price-in'];
      if (f['price-out'] !== undefined) patch.priceOutputPerMTok = f['price-out'];
      if (f['base-url'] !== undefined) {
        if (p !== 'openai-compatible') fail('--base-url nur fuer openai-compatible', 2);
        let host = '';
        try { host = new URL(f['base-url']).hostname; } catch { fail('Ungueltige URL', 2); }
        const kind = host === '127.0.0.1' ? 'local-openai-compatible' : 'cloud';
        const chk = kind === 'cloud' ? await urlGuard.resolveAndCheck(f['base-url'], { kind }) : urlGuard.checkUrl(f['base-url'], { kind });
        if (!chk.ok) fail(`URL nicht erlaubt: ${chk.reason}`);
        patch.baseUrl = f['base-url'];
      }
      try { configStore.upsertProvider(p, patch); } catch (e) { fail(`${e.code}${e.field ? ` (${e.field})` : ''}`); }
      audit('ai-provider-update', p, 'cli-set-provider');
      out(`Provider ${p} gespeichert. Status bleibt "ungetestet", bis "test ${p}" erfolgreich war.`);
      return;
    }
    case 'remove-provider': {
      const p = needProvider(rest[0]);
      configStore.removeProvider(p);
      if (secretStore.KEY_PROVIDERS.includes(p)) secretStore.removeKey(p);
      worker.publish(process.env);
      audit('ai-provider-remove', p, 'cli-remove-provider');
      out(`Provider ${p} entfernt (inkl. Key).`);
      return;
    }
    case 'enable': {
      const p = needProvider(rest[0]);
      configStore.applySettings({ activeProvider: p, enabled: true });
      audit('ai-settings-update', p, 'cli-enable');
      out(`KI mit ${p} aktiviert – wirksam erst nach erfolgreichem "test ${p}".`);
      return;
    }
    case 'disable': {
      configStore.applySettings({ enabled: false });
      audit('ai-settings-update', null, 'cli-disable');
      out('KI deaktiviert – Servnix arbeitet rules-only.');
      return;
    }
    case 'test':
    case 'models': {
      const p = needProvider(rest[0]);
      const gateway = require('./lib/ai/gateway');
      const r = cmd === 'test' ? await gateway.testConnection(p) : await gateway.listModels(p);
      if (cmd === 'test') out(`Test ${p}: ${r.status}${r.reason ? ` (${r.reason})` : ''}${r.latencyMs != null ? `, ${r.latencyMs} ms` : ''}`);
      else out(r.ok ? `${r.count} Modelle: ${r.models.slice(0, 50).join(', ')}` : `Abruf fehlgeschlagen: ${r.reason}`);
      process.exitCode = r.ok ? 0 : 1;
      return;
    }
    case 'copilot': {
      if (rest.length !== 1) fail('Aufruf: copilot <incidentId>', 2);
      const r = await require('./lib/ai/copilotJob').analyzeAndStore(rest[0]);
      if (!r.analysisId) fail(r.reason || 'Analyse fehlgeschlagen');
      const a = require('./lib/db').get().latestCopilotAnalysis(rest[0]);
      const x = a.result;
      out(`Copilot ${rest[0]}: ${x.status} (${x.source}${x.reason ? `, ${x.reason}` : ''})`);
      out(`  ${x.summary}`);
      out(`  Naechster Schritt: ${x.recommendedNextStep.type}${x.recommendedNextStep.target ? ` ${x.recommendedNextStep.target}` : ''} – manuelle Freigabe erforderlich, nichts wird ausgefuehrt.`);
      out(`  Konfidenz ${x.confidence} · Grundlage ${x.basis} · Unsicherheit: ${x.uncertainty}`);
      process.exitCode = r.ok ? 0 : 1;
      return;
    }
    case 'schedule': {
      const sub = rest[0];
      if (sub === 'on' || sub === 'off') {
        configStore.applySettings({ scheduledAnalysis: sub === 'on' });
        audit('ai-settings-update', null, sub === 'on' ? 'cli-schedule-on' : 'cli-schedule-off');
        out(sub === 'on' ? 'Geplante Analysen an – wirksam nur mit AI_ENABLED=true in der Agent-Umgebung, aktivierter KI und getestetem Modell.' : 'Geplante Analysen aus.');
        return;
      }
      if (sub === 'run') {
        const r = await require('./lib/ai/copilotSchedule').runOnce({ force: true });
        out(`Zeitplan: ${r.outcome}${r.reason ? ` (${r.reason})` : ''} · analysiert ${r.analyzed} · unveraendert uebersprungen ${r.skippedDuplicates}`);
        process.exitCode = r.outcome === 'error' ? 1 : 0;
        return;
      }
      fail('Aufruf: schedule on|off|run', 2);
      return;
    }
    default:
      out('Servnix KI-Provider (Recovery-CLI). Befehle: status | set-key <p> | remove-key <p> | set-provider <p> [--model ID] [--base-url URL] [--price-in USD] [--price-out USD] | remove-provider <p> | enable <p> | disable | test <p> | models <p> | copilot <incidentId> | schedule on|off|run');
      process.exitCode = cmd ? 2 : 0;
  }
}

main().catch((e) => fail((e && e.code) || 'unerwarteter Fehler'));
