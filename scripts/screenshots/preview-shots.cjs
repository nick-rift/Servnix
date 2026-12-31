'use strict';
// Aufruf (als root, NUR in einer Test-VM/-Umgebung, nie auf einem Produktionsserver):
//   npm install --no-save playwright-core && CHROME_PATH=/usr/bin/google-chrome node scripts/screenshots/preview-shots.cjs
// Startet Dashboard und Agent in einer temporaeren Testinstanz (eigener Datenordner, Agent per
// `unshare --net` in eigenem Netzwerk-Namespace), schreibt nach docs/screenshots/ und raeumt auf.
// Neue README-/Website-Vorschauen aus dem aktuellen Dashboard (temporaere Testinstanz).
// - echter lokaler Scan, ein gesetzter Beispiel-Incident und eine echte Freigabe (203.0.113.10,
//   Dokumentations-IP; ein Test-Agent erledigt die Queue, nftables wird nie beruehrt)
// - sichtbares Etikett "Preview data" auf jedem Bild
// - IP-Adressen ausserhalb der Dokumentationsbereiche werden geschwaerzt (nicht ersetzt)
const fs = require('fs'); const os = require('os'); const path = require('path'); const net = require('net'); const http = require('http');
const { spawn, execFileSync } = require('child_process');
const { chromium } = require('playwright-core');
const REPO = path.resolve(__dirname, '..', '..'); const LIB = REPO + '/server/lib'; const UID = Number(process.env.PREVIEW_UID || 4242);
const OUT = REPO + '/docs/screenshots'; fs.mkdirSync(OUT, { recursive: true });
const DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-preview-')); fs.chownSync(DATA, UID, UID); fs.chmodSync(DATA, 0o2775);
const P = 48191; const B = `http://127.0.0.1:${P}`; const PW = 'PreviewPass-2026!';
const procs = [];
process.on('exit', () => { for (const p of procs) { try { p.kill('SIGKILL'); } catch {} } fs.rmSync(DATA, { recursive: true, force: true }); });
const ENV = (x = {}) => { const e = { ...process.env }; for (const k of Object.keys(e)) if (/^(AI_|SERVNIX_|GUARD_|AVAILABILITY_|SCAN_TARGET|REACHABILITY_|DASHBOARD_)/.test(k)) delete e[k]; return { ...e, SERVNIX_DATA_DIR: DATA, SERVNIX_ENV_FILES: '/nonexistent.env', HOME: DATA, GEO_LOOKUP: 'false', SERVER_PUBLIC_IP: '203.0.113.5', PROTECTION_MODE: 'recommend', ...x }; };
const as4242 = (code) => execFileSync(process.execPath, ['-e', `const L=(m)=>require('${LIB}/'+m);(async()=>{${code}})()`], { uid: UID, gid: UID, env: ENV(), cwd: REPO });

const SECTIONS = [
  ['overview', '#statusHero'], ['availability', '#availabilityPanel'], ['ddos', '#ddosPanel'], ['patches', '#patchPanel'], ['backups', '#backupPanel'], ['incidents', '#incidentSection'],
  ['intelligence', '#intelSection'], ['detection', '#detectSection'], ['protection', '#protCenter'], ['firewall', '#fwCenter'],
  ['network', '#netSection'], ['actions', '#actionsSection'], ['copilot', '#copilotSection'], ['decisions', '#decSection'],
  ['ai-providers', '#aiSection'], ['audit-log', '#auditSection'], ['docs', '#docsSection'], ['settings', '#settingsSection'],
];
const PLAN = [
  // [lang, viewportName, viewport, scale, sections]
  ['en', 'desktop', { width: 1440, height: 900 }, 1, SECTIONS.map((s) => s[0])],
  ['de', 'desktop', { width: 1440, height: 900 }, 1, ['overview', 'decisions']],
  ['en', 'tablet', { width: 768, height: 1024 }, 1, ['overview', 'incidents', 'decisions']],
  ['en', 'mobile', { width: 390, height: 844 }, 2, ['overview', 'incidents', 'decisions', 'ai-providers']],
  ['de', 'mobile', { width: 390, height: 844 }, 2, ['overview']],
];

async function label(page, lang, topY = null) {
  await page.evaluate(({ txt, topY }) => {
    // IP-Adressen ausserhalb der Dokumentationsbereiche/Loopback schwaerzen
    const doc = /^(127\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|0\.0\.0\.0)/;
    const re = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      if (re.test(n.nodeValue)) n.nodeValue = n.nodeValue.replace(re, (ip) => (doc.test(ip) ? ip : '•••.•••.•••.•••'));
      re.lastIndex = 0;
    }
    const old = document.getElementById('previewRibbon'); if (old) old.remove();
    {
      const r = document.createElement('div'); r.id = 'previewRibbon'; r.textContent = txt;
      const pos = topY == null ? 'position:fixed;right:12px;bottom:12px;' : `position:absolute;right:16px;top:${Math.round(topY) + 4}px;`;
      r.style.cssText = pos + 'z-index:99999;padding:6px 12px;border-radius:999px;background:#0b1220;border:1px solid #22d3ee;color:#22d3ee;font:600 12px/1.2 Inter,system-ui,sans-serif;letter-spacing:.02em;box-shadow:0 2px 12px rgba(0,0,0,.5)';
      document.body.appendChild(r);
    }
  }, { txt: lang === 'de' ? 'Beispieldaten · Testinstanz' : 'Preview data · test instance', topY });
}

// Echter Agent aus einer Kopie ohne Git (kein git fetch im Repository), abgeschottet in eigenem
// Netzwerk-Namespace (nftables des Hosts unberuehrt), eigene temporaere Secrets/Quarantaene.
const AGENT_COPY = fs.mkdtempSync(path.join(os.tmpdir(), 'sv-agent-copy-'));
process.on('exit', () => { try { fs.rmSync(AGENT_COPY, { recursive: true, force: true }); } catch {} });
function startRealAgent() {
  execFileSync('bash', ['-c', `git -C ${REPO} archive HEAD | tar -x -C ${AGENT_COPY} && ln -s ${REPO}/node_modules ${AGENT_COPY}/node_modules`]);
  const env = ENV({ SERVNIX_AGENT_SECRETS_DIR: path.join(DATA, '.agent-secrets'), SERVNIX_QUARANTINE_DIR: path.join(DATA, '.quarantine'), PROTECTION_MODE: 'recommend', AUTO_UPDATE: 'false', SHIELD_AUTO: 'false', USB_LOCKDOWN: 'false', HONEYPOT_ENABLED: 'false', SENTINEL_INTERVAL_SECONDS: '15', SERVNIX_UPDATE_CHECK: 'false' });
  procs.push(spawn('unshare', ['--net', '--', process.execPath, 'server/agent.js'], { cwd: AGENT_COPY, env, stdio: 'ignore' }));
}

(async () => {
  const web = http.createServer((q, r) => r.end('ok')); const ssh = net.createServer((s) => { s.on('error', () => {}); s.end('SSH-2.0-x\r\n'); });
  const ports = {};
  for (const [s, k] of [[web, 'web'], [ssh, 'ssh']]) await new Promise((r) => s.listen(0, '127.0.0.1', () => { ports[k] = s.address().port; r(); }));
  as4242(`L('identity').createUser({username:'admin',password:${JSON.stringify(PW)},role:'admin'});
    const now=new Date().toISOString();
    L('db').get().sentinelUpsertIncident({incidentId:'preview-inc-1',dedupKey:'SN-SSH-001|203.0.113.10',scenarioId:'SN-SSH-001',entityType:'sourceIp',entityKey:'203.0.113.10',affectedService:'ssh',status:'open',severity:'high',confidence:0.8,firstSeen:now,lastSeen:now,lastDetectedAt:now,detections:2,lastCount:31,peakCount:31,threshold:8,windowSec:600,suppressed:0,evidence:['31 failed SSH logins from 203.0.113.10 within 10 min (preview data)'],confidenceBreakdown:{},recommendation:{type:'block_ip',target:'203.0.113.10',auto:false,requiresApproval:true,downgrades:[]},details:{},sources:[],createdAt:now,updatedAt:now,closedAt:null,reopenedFrom:null});`);
  // Test-Agent: erledigt nur die Queue dieser Testinstanz (kein nftables)
  procs.push(spawn(process.execPath, ['-e', `const q=require('${LIB}/fwCommandQueue'),bl=require('${LIB}/blocklist');setInterval(()=>{for(const p of q.pending()){const c=q.claim(p.id);if(!c)continue;if(c.action==='unblock-ip')bl.finalizeQueuedUnblock(c.args[0],{ok:true});q.complete(c.id,{ok:true},'success')}},100)`], { uid: UID, gid: UID, env: ENV(), stdio: 'ignore' }));
  procs.push(spawn(process.execPath, ['server/index.js'], { cwd: REPO, uid: UID, gid: UID, stdio: 'ignore', env: ENV({ PORT: String(P), HOST: '127.0.0.1', AUTH_MODE: 'session', RATE_LIMIT_MAX_REQUESTS: '100000', AVAILABILITY_URL: `http://127.0.0.1:${ports.web}/`, SSH_PORT: String(ports.ssh), REACHABILITY_MAIL_PORTS: '1', DECISIONS_AGENT_WAIT_MS: '3000' }) }));
  for (let i = 0; i < 150; i++) { try { await fetch(B + '/api/health'); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
  const b = await chromium.launch({ executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox'] });
  const written = []; const problems = [];
  let seeded = false;
  for (const [lang, vpName, vp, scale, secs] of PLAN) {
    const c = await b.newContext({ viewport: vp, deviceScaleFactor: scale, reducedMotion: 'reduce', bypassCSP: true }); // nur fuer Etikett/Stil im Screenshot-Werkzeug
    await c.addInitScript((l) => { try { localStorage.setItem('servnix-lang', l); } catch {} }, lang);
    const p = await c.newPage(); const errs = [];
    p.on('pageerror', (e) => errs.push(e.message)); p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text().slice(0, 120)); });
    await p.goto(B + '/login'); await p.fill('#username', 'admin'); await p.fill('#password', PW);
    await Promise.all([p.waitForURL(B + '/').catch(() => {}), p.click('button[type=submit]')]);
    if (!seeded) {
      seeded = true;
      await p.evaluate(async () => { const c = decodeURIComponent((document.cookie.match(/sv_csrf=([^;]+)/) || [])[1] || ''); await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': c }, body: '{}' }); });
      await p.goto(B + '/'); await p.waitForSelector('#decNew:not([hidden])', { timeout: 15000 });
      await p.fill('#decIp', '203.0.113.10'); await p.click('#decNew button[type=submit]'); await p.waitForSelector('#decDialog[open]');
      await p.check('#decConfirm'); await p.fill('#decPassword', PW); await p.click('#decSubmit');
      await p.waitForSelector('#decDialog', { state: 'hidden', timeout: 20000 });
      procs[0].kill('SIGKILL');
      startRealAgent();
      for (let i = 0; i < 60; i++) { await p.waitForTimeout(1000); const st = await p.evaluate(() => fetch('/api/v1/agent/status').then((r) => r.json()).catch(() => ({}))); if (st && /active|limited|ok|running/i.test(JSON.stringify(st.status || st.state || ''))) break; }
      await p.waitForTimeout(20000); // erster Sentinel-Lauf
    }
    await p.goto(B + '/'); await p.waitForTimeout(3000);
    for (const name of secs) {
      const sel = SECTIONS.find((s) => s[0] === name)[1];
      const file = `${lang}-${vpName}-${name}.png`;
      if (name === 'overview') {
        await p.evaluate(() => window.scrollTo(0, 0));
        const heroTop = await p.evaluate(() => document.querySelector('#statusHero').getBoundingClientRect().top + window.scrollY);
        await label(p, lang, heroTop - 34); await p.waitForTimeout(200);
        await p.screenshot({ path: path.join(OUT, file) });
      } else {
        await p.addStyleTag({ content: '.app-header,.topbar,header,#navbar,.navbar,.status-bar{position:static!important}' }).catch(() => {});
        const el = p.locator(sel).first();
        if (!(await el.count())) { problems.push(`${file}: ${sel} fehlt`); continue; }
        await el.scrollIntoViewIfNeeded();
        if (name === 'decisions') { const s = p.locator('.dec-item summary').first(); if (await s.count()) { await s.click(); await p.waitForTimeout(300); } }
        // Ausschnitt: vom Ziel bis zum naechsten Ziel in Seitenreihenfolge
        const sels = SECTIONS.map((x) => x[1]);
        const { y0, y1 } = await p.evaluate(({ sel, sels }) => {
          const top = (q) => { const e = document.querySelector(q); return e ? e.getBoundingClientRect().top + window.scrollY : null; };
          const y0 = top(sel); const tops = sels.map(top).filter((v) => v != null && v > y0 + 4).sort((a, b) => a - b);
          return { y0, y1: tops.length ? tops[0] : document.documentElement.scrollHeight };
        }, { sel, sels });
        await label(p, lang, y0); await p.waitForTimeout(200);
        const h = Math.min(y1 - y0 + 8, vpName === 'mobile' ? 1700 : 1300);
        await p.screenshot({ path: path.join(OUT, file), fullPage: true, clip: { x: 0, y: Math.max(0, y0 - 8), width: vp.width, height: h } });
      }
      written.push(file);
    }
    const leak = await p.evaluate(() => /\b(10|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d+\.\d+\b/.test(document.body.innerText));
    if (leak) problems.push(`${lang}-${vpName}: private IP im Text (vor Schwaerzung sichtbar?)`);
    if (errs.length) problems.push(`${lang}-${vpName}: ${errs.join(' | ')}`);
    await c.close();
  }
  await b.close();
  console.log(JSON.stringify({ written, problems }, null, 1));
  process.exit(0);
})().catch((e) => { console.error(String(e.stack || e).slice(0, 600)); process.exit(1); });
