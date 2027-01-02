'use strict';
/**
 * fw/apply.js – wendet die Servnix-Firewall sicher an (nur root, ueber scripts/servnix-firewall.sh).
 *
 * Ablauf bei jeder Aenderung:
 *   1. Vorpruefung (detect + check). Gibt es Blocker, wird NICHTS angewendet und kein Port
 *      geschlossen; die Antwort nennt Dienst, Port, fehlende Regel und einen Vorschlag.
 *   2. Regelwerk erzeugen (gesperrte IPs werden uebernommen), mit "nft -c" pruefen.
 *   3. Aktuellen Stand sichern (Tabelle, config.json, Boot-Datei).
 *   4. Anwenden als eine Transaktion, danach nachpruefen (Regelanzahl, Port-Mengen).
 *      Schlaegt etwas fehl: automatischer Rollback auf den gesicherten Stand.
 *   5. Optional Bestaetigungsfrist: Ohne "confirm <token>" innerhalb der Frist wird
 *      automatisch zurueckgerollt. Die Boot-Datei wird erst nach der Bestaetigung ersetzt,
 *      ein Neustart vor der Bestaetigung laedt also den alten Stand.
 *
 * Vorschlaege (proposal.json) werden nie automatisch uebernommen: apply-proposal verlangt
 * den Hash des Vorschlags, den der Nutzer vorher gesehen hat.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const fwConfig = require('./config');
const fwPlan = require('./plan');
const fwRender = require('./render');
const catalog = require('./catalog');

const TABLE = fwRender.TABLE;

function files(env) {
  const dir = fwConfig.fwDir(env);
  return {
    dir,
    boot: path.join(dir, 'servnix_fw.nft'),
    proposal: path.join(dir, 'proposal.json'),
    pending: path.join(dir, 'pending-confirm.json'),
    backupDir: path.join(dir, 'rollback'),
  };
}

function defaultDeps(env) {
  return {
    env,
    nft: (args, { input } = {}) => new Promise((resolve) => {
      const { execFile } = require('child_process');
      const child = execFile('nft', args, { timeout: 20000, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
        resolve({ ok: !err, code: err ? (err.code ?? 1) : 0, stdout: String(stdout || ''), stderr: String(stderr || '') });
      });
      if (input != null) { child.stdin.end(input); }
    }),
    detect: () => require('./detect').detect({ env }),
    allowlist: () => { try { return require('../allowlist').shieldNftList(); } catch { return []; } },
    fs,
    spawnDetached: (cmd, args) => {
      const { spawn } = require('child_process');
      const c = spawn(cmd, args, { detached: true, stdio: 'ignore', env: { ...process.env } });
      c.unref();
    },
    now: () => Date.now(),
    log: () => {},
  };
}

function writeFile600(fsImpl, file, text) {
  fsImpl.mkdirSync(path.dirname(file), { recursive: true, mode: 0o755 });
  const tmp = `${file}.tmp-${process.pid}`;
  fsImpl.writeFileSync(tmp, text, { mode: 0o600 });
  fsImpl.renameSync(tmp, file);
}

function readJson(fsImpl, file) { try { return JSON.parse(fsImpl.readFileSync(file, 'utf8')); } catch { return null; } }

function create(overrides = {}) {
  const env = overrides.env || process.env;
  const d = { ...defaultDeps(env), ...overrides };
  const f = files(env);

  async function tableActive() {
    const r = await d.nft(['list', 'table', 'inet', TABLE]);
    return r.ok ? r.stdout : null;
  }

  async function currentBlackhole() {
    const out = { v4: [], v6: [] };
    for (const [k, name] of [['v4', 'blackhole_v4'], ['v6', 'blackhole_v6']]) {
      const r = await d.nft(['-j', 'list', 'set', 'inet', TABLE, name]);
      if (!r.ok) continue;
      let j; try { j = JSON.parse(r.stdout); } catch { continue; }
      const set = (j.nftables || []).map((x) => x.set).find(Boolean);
      for (const el of (set && set.elem) || []) {
        if (typeof el === 'string') out[k].push(el);
        else if (el && el.prefix) out[k].push(`${el.prefix.addr}/${el.prefix.len}`);
        else if (el && el.range) out[k].push(`${el.range[0]}-${el.range[1]}`);
        else if (el && el.elem && typeof el.elem.val === 'string') out[k].push(el.elem.val);
      }
    }
    return out;
  }

  /** Nur lesend: Vorpruefung fuer eine Konfiguration (Standard: die gespeicherte). */
  async function preflight({ config = null } = {}) {
    const loaded = config ? { config: fwConfig.validate(config), source: 'given' } : fwConfig.load({ env, fsImpl: d.fs });
    const detection = await d.detect();
    const res = fwPlan.check(detection, loaded.config, env, { allowlist: d.allowlist(), configSource: loaded.source });
    return { ...res, configSource: loaded.source, config: loaded.config, detection, active: !!(await tableActive()) };
  }

  /** Dry-Run: Vorpruefung + erzeugtes Regelwerk, keine Aenderung. */
  async function dryRun(opts = {}) {
    const pre = await preflight(opts);
    const blackhole = pre.active ? await currentBlackhole() : { v4: [], v6: [] };
    return { ...pre, ruleset: fwRender.render(pre.plan, { blackhole }), changed: false };
  }

  function backup(prevTable) {
    d.fs.mkdirSync(f.backupDir, { recursive: true, mode: 0o700 });
    const b = { at: new Date(d.now()).toISOString(), hadTable: !!prevTable, hadConfig: false, hadBoot: false };
    if (prevTable) writeFile600(d.fs, path.join(f.backupDir, 'table.nft'), `table inet ${TABLE}\ndelete table inet ${TABLE}\n${prevTable}`);
    try { d.fs.copyFileSync(fwConfig.configFile(env), path.join(f.backupDir, 'config.json')); b.hadConfig = true; } catch { /* keine */ }
    try { d.fs.copyFileSync(f.boot, path.join(f.backupDir, 'boot.nft')); b.hadBoot = true; } catch { /* keine */ }
    writeFile600(d.fs, path.join(f.backupDir, 'meta.json'), JSON.stringify(b, null, 2));
    return b;
  }

  async function rollback({ reason = 'manual' } = {}) {
    const meta = readJson(d.fs, path.join(f.backupDir, 'meta.json'));
    if (!meta) return { ok: false, error: 'Keine Sicherung vorhanden – nichts zurueckzurollen.' };
    let r;
    if (meta.hadTable) r = await d.nft(['-f', path.join(f.backupDir, 'table.nft')]);
    else { r = await d.nft(['delete', 'table', 'inet', TABLE]); if (!r.ok && /No such file/i.test(r.stderr)) r = { ok: true }; }
    const cfgFile = fwConfig.configFile(env);
    if (meta.hadConfig) d.fs.copyFileSync(path.join(f.backupDir, 'config.json'), cfgFile); else { try { d.fs.unlinkSync(cfgFile); } catch { /* egal */ } }
    if (meta.hadBoot) d.fs.copyFileSync(path.join(f.backupDir, 'boot.nft'), f.boot); else { try { d.fs.unlinkSync(f.boot); } catch { /* egal */ } }
    try { d.fs.unlinkSync(f.pending); } catch { /* egal */ }
    d.log({ type: 'firewall-rollback', reason, ok: r.ok });
    return { ok: r.ok, restored: meta.hadTable ? 'vorheriges Regelwerk' : 'keine Servnix-Firewall (wie vorher)', reason, error: r.ok ? null : r.stderr.trim() };
  }

  async function verify(plan) {
    const r = await d.nft(['-j', 'list', 'table', 'inet', TABLE]);
    if (!r.ok) return { ok: false, error: 'Tabelle nach dem Anwenden nicht lesbar' };
    let j; try { j = JSON.parse(r.stdout); } catch { return { ok: false, error: 'nft-JSON nicht lesbar' }; }
    const items = j.nftables || [];
    const rules = items.filter((x) => x.rule && x.rule.chain === 'input').length;
    const setEls = (name) => { const s = items.map((x) => x.set).find((x) => x && x.name === name); return (s && s.elem ? s.elem : []).map(Number).sort((a, b) => a - b); };
    const exp = fwRender.expectedInputRules(plan);
    if (rules !== exp) return { ok: false, error: `Regelanzahl ${rules} statt ${exp}` };
    if (JSON.stringify(setEls('tcp_public')) !== JSON.stringify(plan.tcpPublic)) return { ok: false, error: 'TCP-Ports weichen ab' };
    if (JSON.stringify(setEls('udp_public')) !== JSON.stringify(plan.udpPublic)) return { ok: false, error: 'UDP-Ports weichen ab' };
    return { ok: true, rules };
  }

  /**
   * Wendet eine Konfiguration an. Ohne bestandene Vorpruefung passiert nichts.
   * { ok, refused?, blockers?, rolledBack?, pendingConfirm? }
   */
  async function apply({ config = null, reason = 'manual', confirmWithinSeconds = 0, saveConfigOnly = false, onlyAdds = false } = {}) {
    const pre = await preflight({ config });
    // onlyAdds: die neue Konfiguration erlaubt hoechstens MEHR als die bisherige (z. B. allow-port).
    // Sie kann keinen Dienst unerreichbar machen; verbleibende Blocker werden nur gemeldet.
    const detectionBroken = pre.blockers.some((b) => b.reason === 'detection-unavailable');
    if (!pre.ok && (!onlyAdds || detectionBroken)) return { ok: false, refused: true, changed: false, blockers: pre.blockers, warnings: pre.warnings, proposal: pre.proposal, endpoints: pre.endpoints };
    if (saveConfigOnly) {
      fwConfig.save(pre.config, { env, fsImpl: d.fs });
      return { ok: true, changed: false, savedOnly: true, warnings: pre.warnings, remainingBlockers: pre.blockers, plan: pre.plan };
    }
    const prevTable = await tableActive();
    const blackhole = prevTable ? await currentBlackhole() : { v4: [], v6: [] };
    const text = fwRender.render(pre.plan, { blackhole });
    const tmp = path.join(f.dir, `servnix_fw.next-${process.pid}.nft`);
    writeFile600(d.fs, tmp, text);
    const chk = await d.nft(['-c', '-f', tmp]);
    if (!chk.ok) { try { d.fs.unlinkSync(tmp); } catch { /* egal */ } return { ok: false, changed: false, error: `Regelwerk ungueltig, nichts angewendet: ${chk.stderr.trim().slice(0, 300)}` }; }
    backup(prevTable);
    const r = await d.nft(['-f', tmp]);
    if (!r.ok) {
      const rb = await rollback({ reason: 'apply-failed' });
      try { d.fs.unlinkSync(tmp); } catch { /* egal */ }
      return { ok: false, changed: false, rolledBack: rb.ok, error: `Anwenden fehlgeschlagen: ${r.stderr.trim().slice(0, 300)}` };
    }
    const v = await verify(pre.plan);
    if (!v.ok) {
      const rb = await rollback({ reason: 'verify-failed' });
      try { d.fs.unlinkSync(tmp); } catch { /* egal */ }
      return { ok: false, changed: false, rolledBack: rb.ok, error: `Nachpruefung fehlgeschlagen (${v.error}) – zurueckgerollt.` };
    }
    fwConfig.save(pre.config, { env, fsImpl: d.fs });
    d.log({ type: 'firewall-apply', reason, tcp: pre.plan.tcpPublic, udp: pre.plan.udpPublic });
    if (confirmWithinSeconds > 0) {
      const token = crypto.randomBytes(8).toString('hex');
      const deadline = d.now() + confirmWithinSeconds * 1000;
      writeFile600(d.fs, f.pending, JSON.stringify({ token, deadline: new Date(deadline).toISOString(), next: tmp }, null, 2));
      d.spawnDetached(process.execPath, [path.join(__dirname, '..', '..', 'cli-firewall.js'), 'auto-rollback', token, String(confirmWithinSeconds)]);
      return { ok: true, changed: true, pendingConfirm: { token, deadline: new Date(deadline).toISOString() }, warnings: pre.warnings, plan: pre.plan };
    }
    d.fs.renameSync(tmp, f.boot);
    return { ok: true, changed: true, warnings: pre.warnings, plan: pre.plan, remainingBlockers: pre.blockers };
  }

  function confirm(token) {
    const p = readJson(d.fs, f.pending);
    if (!p) return { ok: false, error: 'Keine Aenderung wartet auf Bestaetigung.' };
    if (!token || !crypto.timingSafeEqual(Buffer.from(String(token).padEnd(16).slice(0, 16)), Buffer.from(String(p.token).padEnd(16).slice(0, 16)))) return { ok: false, error: 'Falsches Bestaetigungs-Token.' };
    try { d.fs.renameSync(p.next, f.boot); } catch { /* Datei fehlt: Boot-Stand bleibt */ }
    d.fs.unlinkSync(f.pending);
    d.log({ type: 'firewall-confirm' });
    return { ok: true };
  }

  /** Vom abgekoppelten Timer aufgerufen: nur zurueckrollen, wenn noch dieselbe Aenderung offen ist. */
  async function autoRollback(token) {
    const p = readJson(d.fs, f.pending);
    if (!p || p.token !== token) return { ok: true, skipped: true };
    const rb = await rollback({ reason: 'not-confirmed' });
    try { d.fs.unlinkSync(p.next); } catch { /* egal */ }
    return rb;
  }

  /**
   * Nach einem Agent-Neustart: Ist eine Bestaetigungsfrist abgelaufen, ohne dass der Timer
   * zurueckrollen konnte (Prozess beendet), wird jetzt zurueckgerollt. Sonst: nichts.
   */
  async function recoverPending() {
    const p = readJson(d.fs, f.pending);
    if (!p) return { ok: true, action: 'none' };
    if (Date.parse(p.deadline) > d.now()) return { ok: true, action: 'waiting', deadline: p.deadline };
    const rb = await rollback({ reason: 'not-confirmed-after-restart' });
    try { d.fs.unlinkSync(p.next); } catch { /* egal */ }
    return { ...rb, action: 'rolled-back' };
  }

  /** Vorschlag speichern (nur Datei, keine Regel). */
  async function propose() {
    const pre = await preflight();
    if (!pre.proposal) { try { d.fs.unlinkSync(f.proposal); } catch { /* egal */ } return { ok: pre.ok, proposal: null, blockers: pre.blockers }; }
    const rs = fwRender.render(fwPlan.buildPlan(pre.proposal.config, pre.detection, env, { allowlist: d.allowlist() }));
    const doc = { createdAt: new Date(d.now()).toISOString(), hash: pre.proposal.hash, config: pre.proposal.config, changes: pre.proposal.changes };
    writeFile600(d.fs, f.proposal, JSON.stringify(doc, null, 2));
    return { ok: false, proposal: doc, ruleset: rs, blockers: pre.blockers };
  }

  /** Vorschlag uebernehmen – nur mit dem Hash, den der Nutzer gesehen hat. */
  async function applyProposal(hash, opts = {}) {
    if (!/^[0-9a-f]{16}$/.test(String(hash || ''))) return { ok: false, error: 'Hash des Vorschlags fehlt oder ist ungueltig.' };
    const doc = readJson(d.fs, f.proposal);
    if (!doc) return { ok: false, error: 'Kein gespeicherter Vorschlag.' };
    const real = fwPlan.configHash(doc.config);
    if (doc.hash !== real || hash !== real) return { ok: false, error: 'Der Vorschlag hat sich geaendert – bitte neu pruefen (Hash stimmt nicht).' };
    const r = await apply({ config: doc.config, reason: 'proposal', ...opts });
    if (r.ok) { try { d.fs.unlinkSync(f.proposal); } catch { /* egal */ } }
    return r;
  }

  function isProtectedPort(proto, port, plan) {
    return (plan.protected[proto] || []).includes(port);
  }

  /** Port hinzufuegen/entfernen. Ist die Firewall aus, wird nur die Konfiguration gespeichert. */
  async function changePort(op, proto, port, opts = {}) {
    if (!['tcp', 'udp'].includes(proto) || !fwConfig.isPort(port)) return { ok: false, error: 'Ungueltiges Protokoll oder ungueltiger Port.' };
    const loaded = fwConfig.load({ env, fsImpl: d.fs });
    const { config } = loaded;
    const key = proto === 'udp' ? 'udpPorts' : 'tcpPorts';
    const next = JSON.parse(JSON.stringify(config));
    // Beim ersten Schreiben wird eine alte Portliste in eine echte config.json
    // ueberführt. Ihre alten Eintraege bleiben nur erhalten, wenn der Dienst jetzt
    // tatsaechlich oeffentlich lauscht; der aktuelle add-Port ist davon ausgenommen.
    let detected = null;
    if (loaded.source === 'legacy') {
      detected = await d.detect();
      const active = new Set(fwPlan.endpoints(detected).list
        .filter((e) => e.exposure === 'public' && e.proto === proto)
        .map((e) => e.port));
      next[key] = next[key].filter((p) => active.has(p));
    }
    if (op === 'add') next[key] = [...new Set([...next[key], port])];
    else {
      const det = detected || await d.detect();
      const plan = fwPlan.buildPlan(config, det, env, { allowlist: d.allowlist(), configSource: loaded.source });
      if (isProtectedPort(proto, port, plan)) return { ok: false, protected: true, error: `${proto.toUpperCase()} ${port} ist immer geschuetzt (${catalog.label(proto, port) || 'SSH/Dashboard'}) und wird nie geschlossen.` };
      const inNamed = (next.services || []).some((s) => (catalog.NAMED_SERVICES[s][proto] || []).includes(port));
      if (inNamed) return { ok: false, error: `${proto.toUpperCase()} ${port} gehoert zu einem freigegebenen Dienst (${next.services.join(', ')}); zuerst den Dienst entfernen.` };
      next[key] = next[key].filter((p) => p !== port);
    }
    const active = !!(await tableActive());
    return apply({ config: next, reason: `${op}-${proto}-${port}`, saveConfigOnly: !active, onlyAdds: op === 'add', ...opts });
  }

  /**
   * Interne Regel hinzufuegen/entfernen. Interne Regeln erlauben einen Port
   * ausschliesslich aus den angegebenen Netzen; sie machen ihn nie oeffentlich.
   * Beim Entfernen laeuft dieselbe Vorpruefung wie bei jeder anderen Regel-
   * aenderung, damit kein aktiv genutzter Dienst unbemerkt ausgesperrt wird.
   */
  async function changeInternal(op, proto, port, from, note = '', opts = {}) {
    if (!['add', 'remove'].includes(op) || !['tcp', 'udp'].includes(proto) || !fwConfig.isPort(port)) {
      return { ok: false, error: 'Ungueltige interne Regel (add|remove, tcp|udp, Port 1-65535).' };
    }
    if (!Array.isArray(from) || from.length < 1 || from.length > 16) {
      return { ok: false, error: 'Mindestens ein erlaubtes Netz ist erforderlich (maximal 16).' };
    }
    let networks;
    try { networks = [...new Set(from.map((n) => fwConfig.parseInternalCidr(String(n), 'internal.from').cidr))]; }
    catch (e) { return { ok: false, error: e.message }; }

    const loaded = fwConfig.load({ env, fsImpl: d.fs });
    const next = JSON.parse(JSON.stringify(loaded.config));
    const matching = next.internal.filter((r) => r.proto === proto && r.port === port);
    if (op === 'add') {
      const current = matching[0];
      if (current) {
        current.from = [...new Set([...current.from, ...networks])];
        if (note) current.note = String(note).slice(0, 200);
        next.internal = next.internal.filter((r) => r !== current && !(r.proto === proto && r.port === port));
        next.internal.push(current);
      } else {
        next.internal.push({ proto, port, from: networks, note: note ? String(note).slice(0, 200) : undefined });
      }
    } else {
      next.internal = next.internal.flatMap((r) => {
        if (r.proto !== proto || r.port !== port) return [r];
        const remaining = r.from.filter((n) => !networks.includes(n));
        return remaining.length ? [{ ...r, from: remaining }] : [];
      });
    }
    const active = !!(await tableActive());
    return apply({ config: next, reason: `${op}-internal-${proto}-${port}`, saveConfigOnly: !active, onlyAdds: op === 'add', ...opts });
  }

  /** Ausdruecklich festhalten, dass ein Dienst NICHT erreichbar sein soll. */
  async function acknowledge(proto, port, note = '') {
    if (!['tcp', 'udp'].includes(proto) || !fwConfig.isPort(port)) return { ok: false, error: 'Ungueltiges Protokoll oder ungueltiger Port.' };
    const { config } = fwConfig.load({ env, fsImpl: d.fs });
    const det = await d.detect();
    const plan = fwPlan.buildPlan(config, det, env, { allowlist: d.allowlist() });
    if (isProtectedPort(proto, port, plan)) return { ok: false, protected: true, error: `${proto.toUpperCase()} ${port} ist immer geschuetzt.` };
    const next = { ...config, acknowledged: [...config.acknowledged.filter((a) => !(a.proto === proto && a.port === port)), { proto, port, note: note.slice(0, 200) || undefined }] };
    fwConfig.save(next, { env, fsImpl: d.fs });
    return { ok: true, changed: false, note: 'Gespeichert. Wirkt bei der naechsten Aktivierung oder Port-Aenderung.' };
  }

  return { preflight, dryRun, apply, rollback, confirm, autoRollback, recoverPending, propose, applyProposal, changePort, changeInternal, acknowledge, tableActive, files: f };
}

module.exports = { create, TABLE };
