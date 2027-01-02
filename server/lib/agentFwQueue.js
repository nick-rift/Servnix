'use strict';

/**
 * agentFwQueue.js – ein Durchlauf der Firewall-Warteschlange im Agenten.
 *
 * Das gehaertete (nicht-root) Dashboard legt Firewall-Kommandos in die
 * Warteschlange (fwCommandQueue); der Agent (root) fuehrt NUR die fest
 * zugelassenen Kommandos aus. IP-Sperren laufen durch die Blocklisten-
 * Validierung und den passenden IPv4-/IPv6-nftables-Pfad, Port-/Status-
 * Kommandos bleiben beim Firewall-Script.
 *
 * Fehler eines Kommandos (Rueckgabe ok:false oder Ausnahme) markieren nur
 * dieses Kommando als failed – der Durchlauf geht weiter und wirft nie, damit
 * der Agent nach Aktionsfehlern aktiv bleibt.
 */

const path = require('path');

function createRunner(deps = {}) {
  const fwQueue = deps.fwQueue || require('./fwCommandQueue');
  const blocklist = deps.blocklist || require('./blocklist');
  const events = deps.events || require('./events');
  const run = deps.run || require('./exec').run;
  const fwScript = deps.fwScript || path.join(__dirname, '..', '..', 'scripts', 'servnix-firewall.sh');
  const preflight = deps.preflight || (() => require('./fw/preflightStatus').collect());
  const record = (ev) => { try { events.record(ev); } catch { /* Audit darf den Agenten nie stoppen */ } };

  return async function runOnce() {
    const done = [];
    try { fwQueue.expireStale(); } catch { /* weiter */ }
    let pending = [];
    try { pending = fwQueue.pending(); } catch { return done; }
    for (const p of pending) {
      let cmd = null;
      try { cmd = fwQueue.claim(p.id); } catch { cmd = null; } // atomar, verhindert Doppelausfuehrung
      if (!cmd) continue;
      try {
        let r;
        if (cmd.action === 'block-ip' || cmd.action === 'unblock-ip') r = await blocklist.applyQueuedFirewallAction(cmd.action, cmd.args[0]);
        else if (cmd.action === 'preflight') {
          // nur lesend: Vorpruefung neu erheben und Snapshot fuers Dashboard schreiben
          const snap = await preflight();
          r = { ok: true, stdout: snap.ok ? 'Vorpruefung: keine Blocker' : `Vorpruefung: ${snap.blockers.length} Blocker`, stderr: '' };
        } else {
          // Aenderungen aus dem Dashboard laufen immer mit Bestaetigungsfrist (Rollback ohne Bestaetigung)
          const extra = cmd.action === 'apply-proposal' ? ['--confirm-within', '120'] : [];
          r = await run(fwScript, [cmd.action, ...(cmd.args || []), ...extra], { timeout: 60000 });
          if (['enable', 'install', 'apply-proposal', 'confirm', 'rollback', 'allow-port', 'block-port', 'allow-udp-port', 'block-udp-port', 'allow-internal', 'block-internal'].includes(cmd.action)) {
            try { await preflight(); } catch { /* Snapshot ist nur Anzeige */ }
          }
        }
        if (cmd.action === 'unblock-ip') blocklist.finalizeQueuedUnblock(cmd.args[0], r);
        fwQueue.complete(cmd.id, r, r && r.ok ? 'success' : 'failed');
        record({ source: 'agent', type: `firewall:${cmd.action}`, severity: r && r.ok ? 'info' : 'medium',
          evidence: [`args=${(cmd.args || []).join(',')}`, `status=${r && r.ok ? 'success' : 'failed'}`], recommendedActions: [] });
        done.push({ id: cmd.id, status: r && r.ok ? 'success' : 'failed' });
      } catch (e) {
        try { fwQueue.complete(cmd.id, { ok: false, error: String((e && e.message) || e).slice(0, 200) }, 'failed'); } catch { /* weiter */ }
        record({ source: 'agent', type: `firewall:${cmd.action}`, severity: 'medium', evidence: ['status=failed', String((e && e.message) || e).slice(0, 200)] });
        done.push({ id: cmd.id, status: 'failed' });
      }
    }
    return done;
  };
}

module.exports = { createRunner };
