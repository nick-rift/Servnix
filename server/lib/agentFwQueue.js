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
        const r = cmd.action === 'block-ip' || cmd.action === 'unblock-ip'
          ? await blocklist.applyQueuedFirewallAction(cmd.action, cmd.args[0])
          : await run(fwScript, [cmd.action, ...(cmd.args || [])], { timeout: 30000 });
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
