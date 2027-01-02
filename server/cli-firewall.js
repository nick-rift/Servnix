#!/usr/bin/env node
'use strict';
/**
 * cli-firewall.js – sichere Steuerung der Servnix-Firewall (wird von scripts/servnix-firewall.sh
 * aufgerufen; Aenderungen brauchen root).
 *
 *   preflight [--json]                  Vorpruefung: erkannte Dienste gegen geplantes Regelwerk
 *   dry-run [--json]                    Vorpruefung + erzeugtes Regelwerk, keine Aenderung
 *   apply [--confirm-within S]          aktivieren/neu laden – nur wenn die Vorpruefung besteht
 *   rollback                            letzten gesicherten Stand wiederherstellen
 *   confirm <token>                     Aenderung mit Bestaetigungsfrist bestaetigen
 *   propose [--json]                    Vorschlag fuer fehlende Regeln speichern (wendet nichts an)
 *   apply-proposal <hash> [--confirm-within S]   Vorschlag nach Pruefung uebernehmen
 *   port add|remove tcp|udp <port>      Port freigeben/entfernen (mit Vorpruefung)
 *   internal add|remove tcp|udp <port> <netz...>
 *                                      Port nur fuer interne Netze freigeben/entfernen
 *   acknowledge tcp|udp <port> [notiz]  Dienst bewusst NICHT erreichbar lassen
 *   ports tcp|udp                       erlaubte Ports (Komma-Liste)
 *   status [--json]
 *
 * Exit-Codes: 0 ok, 1 Fehler, 2 falscher Aufruf, 3 Vorpruefung verweigert die Aktivierung.
 */

require('./lib/loadEnv').loadEnv();
const fwApply = require('./lib/fw/apply');
const fwConfig = require('./lib/fw/config');

const EXIT = { ok: 0, error: 1, usage: 2, refused: 3 };

function log(ev) {
  try { require('./lib/blocklist').logEvent({ source: 'firewall-cli', ...ev }); } catch { /* best effort */ }
}

const STATUS_TEXT = {
  open: 'erreichbar (Regel vorhanden)', local: 'nur lokal (Loopback)', lan: 'LAN (vertrauenswuerdiges Netz)',
  internal: 'nur interne Netze', acknowledged: 'bewusst gesperrt', blocked: 'WAERE GESPERRT',
};

function printReport(r, { title = 'Firewall-Vorpruefung' } = {}) {
  const out = [];
  out.push(`== ${title} ==`);
  out.push(`Konfiguration: ${r.configSource === 'file' ? 'config.json' : r.configSource === 'legacy' ? 'alte Portliste (allowed-tcp-ports)' : 'Standardwerte'} · Servnix-Firewall derzeit ${r.active ? 'AKTIV' : 'nicht aktiv'}`);
  out.push(`Geplant oeffentlich: SSH ${r.plan.sshPorts.join(',')} · TCP ${r.plan.tcpPublic.join(',')} · UDP ${r.plan.udpPublic.join(',')}`);
  out.push(`Immer Zugriff: Loopback, bestehende Verbindungen, ${r.plan.trusted.length} Netze/Adressen (LAN${r.plan.allowlist.length ? ' + Allowlist' : ''}); DNS nur bei ausdruecklicher Freigabe`);
  out.push('');
  out.push('Erkannte Dienste:');
  if (!r.endpoints.length) out.push('  (keine lauschenden Dienste ausser Loopback)');
  for (const e of r.endpoints) {
    out.push(`  ${e.status === 'blocked' ? '✗' : '✓'} ${e.proto.toUpperCase().padEnd(3)} ${String(e.port).padEnd(5)} ${e.exposure.padEnd(8)} ${STATUS_TEXT[e.status].padEnd(30)} ${e.label}`);
  }
  if (r.blockers.length) {
    out.push('');
    out.push(`BLOCKIERT – die Firewall wird NICHT aktiviert, es wurde nichts angewendet (${r.blockers.length}):`);
    for (const b of r.blockers) {
      out.push(`  ✗ ${b.message}`);
      if (b.suggestion) out.push(`      fehlende Regel: ${JSON.stringify(b.suggestion)}`);
      if (b.command) out.push(`      einzeln freigeben:  ${b.command}`);
      if (b.proto && b.port) out.push(`      oder bewusst gesperrt lassen:  sudo ./scripts/servnix-firewall.sh acknowledge ${b.proto} ${b.port}`);
    }
  }
  if (r.warnings.length) {
    out.push('');
    out.push('Hinweise:');
    for (const w of r.warnings) out.push(`  ! ${w.message}`);
  }
  if (r.proposal) {
    out.push('');
    out.push(`Vorschlag (nicht angewendet, Hash ${r.proposal.hash}):`);
    out.push(JSON.stringify(r.proposal.config, null, 2).split('\n').map((l) => `    ${l}`).join('\n'));
    out.push('  Pruefen mit:     sudo ./scripts/servnix-firewall.sh dry-run-proposal');
    out.push(`  Uebernehmen mit: sudo ./scripts/servnix-firewall.sh apply-proposal ${r.proposal.hash} --confirm-within 120`);
  }
  if (!r.blockers.length) { out.push(''); out.push('OK: Kein erkannter Dienst verliert durch die Firewall seine Erreichbarkeit.'); }
  return out.join('\n');
}

function publicView(r) {
  const { detection, ...rest } = r; // Rohdaten (Prozesslisten) nicht ausgeben
  return { ...rest, detectionSummary: detection ? { collectedAt: detection.collectedAt, root: detection.root, sources: detection.sources, mailcow: detection.mailcow, wireguard: detection.wireguard, docker: { available: detection.docker.available, containers: detection.docker.containers.length }, systemdUnits: (detection.systemd.units || []).length } : null };
}

function arg(args, name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : null;
}

async function main(argv) {
  const [cmd, ...args] = argv;
  const json = args.includes('--json');
  const confirmWithin = Number(arg(args, '--confirm-within') || 0);
  if (confirmWithin && (!Number.isInteger(confirmWithin) || confirmWithin < 30 || confirmWithin > 3600)) { console.error('--confirm-within: 30 bis 3600 Sekunden'); return EXIT.usage; }
  const svc = fwApply.create({ log });
  const emit = (obj, text) => { console.log(json ? JSON.stringify(obj, null, 2) : text); };

  switch (cmd) {
    case 'preflight': {
      const r = await svc.preflight();
      emit(publicView(r), printReport(r));
      return r.ok ? EXIT.ok : EXIT.refused;
    }
    case 'dry-run': {
      const r = await svc.dryRun();
      emit({ ...publicView(r), ruleset: r.ruleset }, `${printReport(r, { title: 'Dry-Run (keine Aenderung)' })}\n\n== Regelwerk, das angewendet wuerde ==\n${r.ruleset}`);
      return r.ok ? EXIT.ok : EXIT.refused;
    }
    case 'dry-run-proposal': {
      const fs = require('fs');
      const doc = (() => { try { return JSON.parse(fs.readFileSync(svc.files.proposal, 'utf8')); } catch { return null; } })();
      if (!doc) { console.error('Kein gespeicherter Vorschlag. Zuerst: preflight oder propose.'); return EXIT.error; }
      const r = await svc.dryRun({ config: doc.config });
      emit({ ...publicView(r), ruleset: r.ruleset, hash: doc.hash }, `${printReport(r, { title: `Dry-Run des Vorschlags ${doc.hash} (keine Aenderung)` })}\n\n== Regelwerk des Vorschlags ==\n${r.ruleset}`);
      return r.ok ? EXIT.ok : EXIT.refused;
    }
    case 'apply': {
      const r = await svc.apply({ reason: arg(args, '--reason') || 'activate', confirmWithinSeconds: confirmWithin });
      if (r.refused) {
        const pre = await svc.preflight();
        await svc.propose();
        emit(r, printReport(pre, { title: 'Aktivierung verweigert' }));
        return EXIT.refused;
      }
      if (!r.ok) { emit(r, `✗ ${r.error}${r.rolledBack ? ' Vorheriger Stand wiederhergestellt.' : ''}`); return EXIT.error; }
      emit(r, r.pendingConfirm
        ? `✅ Servnix-Firewall angewendet. Bestaetigen bis ${r.pendingConfirm.deadline}, sonst automatischer Rollback:\n   sudo ./scripts/servnix-firewall.sh confirm ${r.pendingConfirm.token}`
        : `✅ Servnix-Firewall angewendet (TCP ${r.plan.tcpPublic.join(',')} · UDP ${r.plan.udpPublic.join(',')} · SSH ${r.plan.sshPorts.join(',')}).`);
      return EXIT.ok;
    }
    case 'rollback': {
      const r = await svc.rollback({ reason: 'manual' });
      emit(r, r.ok ? `✅ Zurueckgerollt: ${r.restored}.` : `✗ ${r.error}`);
      return r.ok ? EXIT.ok : EXIT.error;
    }
    case 'confirm': {
      const r = svc.confirm(args[0]);
      emit(r, r.ok ? '✅ Bestaetigt. Der neue Stand wird auch nach einem Neustart geladen.' : `✗ ${r.error}`);
      return r.ok ? EXIT.ok : EXIT.error;
    }
    case 'auto-rollback': {
      const secs = Number(args[1] || 0);
      if (secs > 0) await new Promise((res) => setTimeout(res, secs * 1000));
      const r = await svc.autoRollback(args[0]);
      if (!r.skipped) log({ type: 'firewall-auto-rollback', ok: r.ok });
      return r.ok ? EXIT.ok : EXIT.error;
    }
    case 'propose': {
      const r = await svc.propose();
      emit(r, r.proposal ? `Vorschlag gespeichert (Hash ${r.proposal.hash}). Nichts angewendet.\n${JSON.stringify(r.proposal.config, null, 2)}` : 'Kein Vorschlag noetig: keine Blocker.');
      return EXIT.ok;
    }
    case 'apply-proposal': {
      const r = await svc.applyProposal(args[0], { confirmWithinSeconds: confirmWithin });
      if (r.refused) { emit(r, '✗ Vorschlag besteht die Vorpruefung nicht (mehr) – nichts angewendet. Bitte erneut pruefen.'); return EXIT.refused; }
      emit(r, r.ok ? (r.pendingConfirm ? `✅ Vorschlag angewendet. Bestaetigen bis ${r.pendingConfirm.deadline}:\n   sudo ./scripts/servnix-firewall.sh confirm ${r.pendingConfirm.token}` : '✅ Vorschlag angewendet.') : `✗ ${r.error}`);
      return r.ok ? EXIT.ok : EXIT.error;
    }
    case 'port': {
      const [op, proto, p] = args;
      if (!['add', 'remove'].includes(op)) { console.error('port add|remove tcp|udp <port>'); return EXIT.usage; }
      const r = await svc.changePort(op, proto, Number(p));
      if (r.refused) { emit(r, printReport({ ...(await svc.preflight({ config: null })), blockers: r.blockers }, { title: `Port-Aenderung verweigert (${op} ${proto} ${p})` })); return EXIT.refused; }
      const text = !r.ok ? `✗ ${r.error}` : r.savedOnly
        ? `✅ Gespeichert (${op} ${proto} ${p}). Die Servnix-Firewall ist nicht aktiv – es wurde keine Regel angewendet.`
        : `✅ ${op === 'add' ? 'Freigegeben' : 'Entfernt'}: ${proto.toUpperCase()} ${p}. Oeffentlich: TCP ${r.plan.tcpPublic.join(',')} · UDP ${r.plan.udpPublic.join(',')}`;
      const rest = (r.remainingBlockers || []).length ? `\n! Weiterhin blockiert (Aktivierung bleibt verweigert): ${r.remainingBlockers.map((b) => `${(b.proto || '').toUpperCase()} ${b.port}`).join(', ')}` : '';
      emit(r, text + rest);
      return r.ok ? EXIT.ok : (r.protected ? EXIT.refused : EXIT.error);
    }
    case 'internal': {
      const [op, proto, p, ...from] = args;
      if (!['add', 'remove'].includes(op) || !['tcp', 'udp'].includes(proto) || !from.length) {
        console.error('internal add|remove tcp|udp <port> <netz> [weitere Netze]');
        return EXIT.usage;
      }
      const r = await svc.changeInternal(op, proto, Number(p), from);
      if (r.refused) {
        emit(r, printReport({ ...(await svc.preflight({ config: null })), blockers: r.blockers }, { title: `Interne Regel verweigert (${op} ${proto} ${p})` }));
        return EXIT.refused;
      }
      const text = !r.ok ? `✗ ${r.error}` : r.savedOnly
        ? `✅ Gespeichert (${op} intern ${proto.toUpperCase()} ${p} aus ${from.join(', ')}). Die Servnix-Firewall ist nicht aktiv – es wurde keine Regel angewendet.`
        : `✅ Interne Regel ${op === 'add' ? 'freigegeben' : 'entfernt'}: ${proto.toUpperCase()} ${p} aus ${from.join(', ')}`;
      emit(r, text);
      return r.ok ? EXIT.ok : EXIT.error;
    }
    case 'acknowledge': {
      const r = await svc.acknowledge(args[0], Number(args[1]), args.slice(2).filter((a) => !a.startsWith('--')).join(' '));
      emit(r, r.ok ? `✅ ${args[0].toUpperCase()} ${args[1]} ist als "bewusst nicht erreichbar" vermerkt. ${r.note}` : `✗ ${r.error}`);
      return r.ok ? EXIT.ok : EXIT.error;
    }
    case 'ports': {
      const det = await require('./lib/fw/detect').detect();
      const loaded = fwConfig.load();
      const plan = require('./lib/fw/plan').buildPlan(loaded.config, det, process.env, { configSource: loaded.source });
      const list = args[0] === 'udp' ? plan.udpPublic : [...new Set([...plan.sshPorts, ...plan.tcpPublic])].sort((a, b) => a - b);
      console.log(list.join(','));
      return EXIT.ok;
    }
    case 'render': {
      // Regelwerk fuer die gespeicherte Konfiguration ausgeben (ohne Anwenden, ohne Vorpruefung)
      const loaded = fwConfig.load();
      let det = null;
      try { det = await require('./lib/fw/detect').detect(); } catch { det = null; }
      const plan = require('./lib/fw/plan').buildPlan(loaded.config, det, process.env, { configSource: loaded.source });
      process.stdout.write(require('./lib/fw/render').render(plan));
      return EXIT.ok;
    }
    case 'status': {
      const fs = require('fs');
      const { config, source } = fwConfig.load();
      const active = !!(await svc.tableActive());
      const read = (p) => { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return null; } };
      const pending = read(svc.files.pending);
      const proposal = read(svc.files.proposal);
      const r = { active, configSource: source, config, pendingConfirm: pending ? { deadline: pending.deadline } : null, proposal: proposal ? { hash: proposal.hash, createdAt: proposal.createdAt } : null };
      emit(r, `Servnix-Firewall ${active ? 'AKTIV' : 'nicht aktiv'} · Konfiguration: ${source}${pending ? ` · wartet auf Bestaetigung bis ${pending.deadline}` : ''}${proposal ? ` · Vorschlag ${proposal.hash} offen` : ''}`);
      return EXIT.ok;
    }
    default:
      console.error('Aufruf: cli-firewall.js preflight|dry-run|dry-run-proposal|apply|rollback|confirm|propose|apply-proposal|port|internal|acknowledge|ports|status');
      return EXIT.usage;
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).then((code) => process.exit(code), (e) => {
    console.error(`✗ ${e && e.name === 'ConfigError' ? 'Konfiguration ungueltig: ' : ''}${e && e.message}`);
    process.exit(EXIT.error);
  });
}

module.exports = { main, printReport, EXIT };
