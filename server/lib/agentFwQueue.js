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
  const honeypot = deps.honeypot || require('./honeypot');
  const settings = deps.settings || require('./settings');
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
        else if (cmd.action === 'honeypot-enable') {
          const port = Number(cmd.args[0]);
          const settingPatch = {};
          if (!settings.isLocked('HONEYPOT_ENABLE')) settingPatch.HONEYPOT_ENABLE = true;
          else if (String(process.env.HONEYPOT_ENABLE) !== 'true') throw new Error('HONEYPOT_ENABLE ist in .env/systemd gesperrt und nicht aktiviert');
          if (!settings.isLocked('HONEYPOT_PORT')) settingPatch.HONEYPOT_PORT = port;
          else if (Number(process.env.HONEYPOT_PORT) !== port) throw new Error('HONEYPOT_PORT ist in .env/systemd auf einen anderen Port festgelegt');
          const hp = await honeypot.enable(port);
          if (!hp.ok) throw new Error(hp.error || 'Honeypot konnte nicht gestartet werden');
          if (Number(hp.port) !== port) {
            await honeypot.disable();
            throw new Error(`Honeypot laeuft bereits auf Port ${hp.port}; zuerst diesen Zustand pruefen`);
          }
          const fw = await run(fwScript, ['allow-port', String(port)], { timeout: 60000 });
          if (!fw.ok) {
            await honeypot.disable();
            r = { ok: false, error: `Honeypot gestartet, aber die öffentliche Firewall-Freigabe fehlgeschlagen: ${fw.stderr || fw.error || 'unbekannt'}`, stdout: fw.stdout, stderr: fw.stderr };
          } else {
            const saved = Object.keys(settingPatch).length ? settings.update(settingPatch) : { ok: true };
            if (!saved.ok) {
              await honeypot.disable();
              try { await run(fwScript, ['block-port', String(port)], { timeout: 60000 }); } catch { /* best effort rollback */ }
              r = { ok: false, error: `Honeypot aktiv, aber die Einstellung konnte nicht gespeichert werden: ${(saved.errors || ['unbekannter Fehler']).join('; ')}`, stdout: fw.stdout, stderr: fw.stderr || '' };
            } else {
              r = { ok: true, stdout: `Honeypot aktiv auf ${hp.port} (0.0.0.0)\n${fw.stdout || ''}`, stderr: fw.stderr || '' };
            }
          }
        } else if (cmd.action === 'honeypot-disable') {
          const before = honeypot.getState();
          if (settings.isLocked('HONEYPOT_ENABLE') && String(process.env.HONEYPOT_ENABLE) === 'true') {
            throw new Error('HONEYPOT_ENABLE ist in .env/systemd gesperrt; dort deaktivieren und den Agenten neu starten');
          }
          const hp = await honeypot.disable();
          const saved = settings.update({ HONEYPOT_ENABLE: false });
          if (!saved.ok) {
            if (Number(before && before.port) > 0) await honeypot.enable(Number(before.port));
            throw new Error((saved.errors || ['Honeypot-Einstellung konnte nicht gespeichert werden']).join('; '));
          }
          const port = Number(before && before.port);
          let fw = { ok: true, stdout: 'Kein Honeypot-Port bekannt' };
          if (Number.isInteger(port) && port > 0) fw = await run(fwScript, ['block-port', String(port)], { timeout: 60000 });
          r = { ok: hp.ok && saved.ok, stdout: `Honeypot deaktiviert.\n${fw.stdout || ''}`, stderr: [saved.errors, fw.stderr].filter(Boolean).flat().join('; ') };
        }
        else if (cmd.action === 'preflight') {
          // nur lesend: Vorpruefung neu erheben und Snapshot fuers Dashboard schreiben
          const snap = await preflight();
          r = { ok: true, stdout: snap.ok ? 'Vorpruefung: keine Blocker' : `Vorpruefung: ${snap.blockers.length} Blocker`, stderr: '' };
        } else {
          // Aenderungen aus dem Dashboard laufen immer mit Bestaetigungsfrist (Rollback ohne Bestaetigung)
          const extra = cmd.action === 'apply-proposal' ? ['--confirm-within', '120'] : [];
          r = await run(fwScript, [cmd.action, ...(cmd.args || []), ...extra], { timeout: 60000 });
          if (['enable', 'install', 'apply-proposal', 'confirm', 'rollback', 'allow-port', 'block-port', 'allow-udp-port', 'block-udp-port', 'allow-internal', 'block-internal', 'honeypot-enable', 'honeypot-disable'].includes(cmd.action)) {
            try { await preflight(); } catch { /* Snapshot ist nur Anzeige */ }
          }
        }
        if (cmd.action === 'honeypot-enable' || cmd.action === 'honeypot-disable') {
          try { await preflight(); } catch { /* Snapshot ist nur Anzeige */ }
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
