<!-- Language: **English** · [Deutsch](README.md) -->

# ⚡ SERVNIX ⚡

**Self-hosted server security dashboard — with a real firewall, real scans, auto-lockdown and OPNsense/Sophos integration.**

No customer service. No support nonsense. Just code that actually runs.

<div align="center">
<img src="https://raw.githubusercontent.com/nick-rift/Servnix/main/assets/dashboard-preview.svg" width="900" alt="Servnix dashboard preview">
<br><sub>Dashboard preview · sample data (every value in the real dashboard comes from a live check)</sub>
</div>

---

## 🛡️ How Servnix protects your server

Layered defense (*defense in depth*): the vast majority of attacks are dropped before they ever reach a service — while you always get in via the allowlist.

<div align="center">
<img src="https://raw.githubusercontent.com/nick-rift/Servnix/main/assets/how-it-works.svg" width="960" alt="How Servnix protects your server">
</div>

---

## ⚡ Quick start (~3 minutes)

```bash
# 1 – Get & prepare
git clone https://github.com/nick-rift/Servnix.git
cd Servnix && chmod +x scripts/*.sh
./scripts/install-dependencies.sh        # installs nftables, fail2ban, etc.

# 2 – Configure
cp .env.example .env
node server/cli-hash-password.js "YourStrongPassword"
#    -> put the hash into .env as DASHBOARD_PASSWORD_HASH
#    Important: set your own IP in GUARD_ALLOWLIST / SHIELD_ALLOW in .env!

# 3 – Enable firewall + protection (optional, recommended)
sudo ./scripts/servnix-firewall.sh install
sudo ./scripts/servnix-guard.sh install

# 4 – Start
npm install && npm start
```

The dashboard then runs on **`http://127.0.0.1:3000`** — local only by design.

## 🕹️ Open & operate the dashboard

**Open it** (from your own machine, not on the server):

```bash
ssh -L 3000:localhost:3000 <your-user>@<server-ip>
# then in your browser:  http://localhost:3000     (login: admin + your password)
```

**Operate it — everything at a glance:**

| What | Where |
|------|-------|
| 🌐 **Language (EN/DE)** | top right — auto-detects your browser language |
| 🔄 **Run scan** | top right — checks firewall, TLS, ports, headers, dependencies live |
| 🛡️ **Shield** | green bar at the top — auto-lockdown on DDoS, or trigger it manually |
| 🚫 **Block / unblock an IP** | in the live feed or the blocklist, one click |
| ⚙️ **Control the firewall** | the "Servnix firewall" tile (install / enable / status) |

> Everything updates live. Every value comes from a real system check — no sample data.

---

## 🎯 What Servnix really is

Servnix is a self-hosted Node.js dashboard that runs on your server and actually does four things:

- **It scans your server live** — firewall status, open ports, TLS/SSL certificate, HTTP security headers, npm/pip vulnerabilities, kernel/OS, fail2ban — all via real system commands (`nft`, `ss`, `openssl`, `npm audit`, `sysctl`, …), not sample data.
- **It ships its own firewall** — `servnix-firewall.sh` builds an nftables ruleset with default-deny, stateful filtering, SYN-flood / port-scan protection and rate limiting, completely independent of OPNsense.
- **It defends itself automatically** — the Servnix Guard detects SSH brute-force, port scans and web attacks and blocks the source IP server-wide; **Servnix Shield** (new) reacts to DDoS/overload by locking the server down instantly.
- **It can talk to your perimeter firewall** — OPNsense (REST API) and Sophos Firewall (XML API) out of the box, through a pluggable provider layer that other firewalls can extend.

**What Servnix is not:** a finished SOC, a pentest tool or a compliance certification. Every number in the dashboard comes from a real check on your system. If a tool is missing (e.g. fail2ban), it honestly says *"not installed"* instead of a green checkmark.

---

## ⚡ What actually works

| Area | What is checked | How |
|------|-----------------|-----|
| Firewall | Servnix-nftables status, ufw status, open ports, default-deny, rate limiting | `nft`, `ufw`, `ss` |
| DDoS hardening | SYN cookies, rp_filter (anti-spoofing), ICMP redirects | `sysctl` |
| Brute-force protection | fail2ban status & active jails | `fail2ban-client` |
| TLS/SSL | Real certificate, protocol version, validity, cipher | Node `tls` module |
| HTTP security headers | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy | real HTTP request |
| Dependencies | npm & Python vulnerabilities | `npm audit`, `pip-audit` |
| System | Kernel version, OS, UID-0 accounts, last logins | `uname`, `/etc/passwd`, `last` |
| **Network traffic** | Live throughput per interface, connections by state, top talkers, disk/swap | `/proc/net/dev`, `ss`, `df` |
| **Servnix Shield** | DDoS/overload detection → automatic lockdown (all IPs blocked except your allowlist) | `ss`, `nft` |
| External firewall | Connection test, rules, block/unblock an IP | OPNsense REST API · Sophos XML API |
| Guard | SSH brute-force & port-scan detection, automatic IP blocking, USB device alerts | `journalctl`, nftables log, `lsusb` |
| Website security | Publicly reachable sensitive files (.env, .git, backups), dangerous HTTP methods, CORS misconfig, directory listing, version banners | real HTTP requests |
| Web attack detection | Exploit probing, SQLi/XSS/path-traversal patterns, scanner tools in the access log, automatic IP blocking | nginx/apache access log |

Every check feeds into a transparent security score (`server/lib/score.js`) — every rule is in the code, nothing is guessed.

---

## 🧩 What Servnix does better than fail2ban & CrowdSec

Each of these targets a documented weakness of common tools:

- **Protection self-monitoring (watchdog).** The biggest weakness of classic tools: *if protection dies, nobody notices.* Servnix' **Automatic Protection center** shows live which defenses are actually running and raises an alarm the moment the Guard service stops sending a heartbeat (`server/lib/guardHeartbeat.js`). Only what is truly active is shown — nothing is sugar-coated.
- **No self-lockout.** fail2ban is notorious for banning your own infrastructure. Servnix' allowlist understands **exact IPs, CIDR ranges *and* IP prefixes** (`203.0.113.`), so a rotating provider IP never locks you out (`server/lib/allowlist.js`).
- **Real USB blocking, not just alerts.** Foreign USB sticks are not merely reported but **deauthorized** via the kernel `authorized` flag — the device becomes unusable (no mount, no input). Standard Linux, no extra package (`USB_LOCKDOWN`).
- **Active honeypot trap.** A decoy login catches attackers *proactively* and blocks their IP permanently — instead of only reacting to logs.
- **Built-in auto-updates.** Servnix checks GitHub itself and can apply updates (`server/lib/updater.js`) — classic IPS tools can't.

### 🛡️ Automatic Protection center

A live panel at the top shows **every protection layer** with an honest status. The "Dashboard" layers (IP blocklist, rate limiting/DoS, login brute-force) run **always**; the "Guard" layers (SSH brute-force, invalid-username bot blocking, web-attack detection, auto-lockdown, USB monitoring/lockdown) run once the **Servnix Guard** root service is started — the panel turns red if it isn't.

### 🔌 USB lockdown

```bash
USB_LOCKDOWN=true          # block new foreign devices (mass storage only)
USB_LOCKDOWN_ALL=true       # optional: block ANY new non-allowed device
USB_ALLOW=046d:c52b,8087:0024   # permanently allowed devices (vendor:product)
```

Devices present at the first Guard run are trusted (baseline). Requires the Guard running as root.

### ⬆️ Auto-updates

```bash
AUTO_UPDATE=true            # auto-apply detected updates (git pull + npm install)
AUTO_UPDATE_RESTART=true     # restart afterwards (only with systemd Restart=always)
```

Checks GitHub on start and every 6 hours; an update bar appears in the dashboard with "Update now". Requires a git checkout.

---

## 🛡️ Servnix Shield — automatic lockdown on DDoS/overload

The feature most tools don't have: when the Guard detects an attack, the server **locks itself down** and only lets *you* through.

- The Guard checks TCP connection states via `ss` every few seconds.
- If **SYN_RECV** (half-open connections = SYN-flood signal) or the **total connection count** crosses the threshold, it engages a **lockdown** via a second, higher-priority nftables table (`priority -150`) that drops **all** incoming IPs — **except** loopback, already-established connections and your **management allowlist**.
- You stay reachable through your own IP + SSH tunnel and only the attackers are locked out → **no self-lockout**.
- When the attack subsides, an **automatically** triggered lockdown lifts itself after a few calm cycles. A **manual** lockdown stays until you lift it.
- **Without an allowlist, no automatic lockdown is triggered** (self-lockout protection) — it only warns.

Configure via `.env`: `SHIELD_ALLOW` (your IP!), `SHIELD_AUTO`, `SHIELD_POLL_SECONDS`, `SHIELD_SYN_RECV_THRESHOLD`, `SHIELD_CONN_THRESHOLD`, `SHIELD_CALM_CYCLES`. Trigger/lift manually from the dashboard any time.

> **Honest note:** an auto-lockdown is a strong emergency brake against flooding/overload, but not a substitute for upstream/provider DDoS protection against volumetric attacks that already saturate your uplink.

---

## 🔗 External firewall integration (pluggable)

Servnix can mirror its blocks to an external perimeter firewall. Instead of hard-wiring one vendor, a provider layer (`server/lib/firewallProvider.js`) selects the active adapter via `FIREWALL_PROVIDER` (`opnsense` | `sophos` | `none`; auto-detected when unset). New firewalls plug in by implementing the same small interface (`isConfigured` / `testConnection` / `blockIp` / `unblockIp`).

**OPNsense** — set `OPNSENSE_HOST`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`. Blocks land in the `servnix_blocklist` alias.

**Sophos Firewall (SFOS)** — set `SOPHOS_HOST`, `SOPHOS_PORT` (default 4444), `SOPHOS_API_USER`, `SOPHOS_API_PASSWORD`. Enable the XML API under *Backup & firmware → API* and allow your Servnix host's IP. Blocked IPs are added as IP-host objects to the host group `SERVNIX_BLOCKLIST` (configurable via `SOPHOS_BLOCKLIST_GROUP`). **One-time setup on the firewall:** create that host group and reference it in a *drop* rule — exactly like the OPNsense alias.

> The Sophos adapter is built faithfully to the documented XML API but should be verified against your own appliance before production use.

---

## 🧱 The Servnix firewall (standalone, without OPNsense)

`scripts/servnix-firewall.sh` creates its own nftables table `servnix_fw`: default-deny on INPUT, stateful filtering, port-scan detection, SYN-flood rate limiting, kernel hardening via `sysctl`, and boot persistence via a systemd service.

```bash
sudo ./scripts/servnix-firewall.sh install   # set up once (needs root)
sudo ./scripts/servnix-firewall.sh status    # show the active ruleset
sudo ./scripts/servnix-firewall.sh lockdown "YOUR.IP"  # emergency: block everyone except the allowlist
sudo ./scripts/servnix-firewall.sh unlock              # lift the lockdown
sudo ./scripts/servnix-firewall.sh disable    # only in an emergency — server is unprotected afterwards
```

Tunable via environment variables: `SERVNIX_ALLOW_TCP_PORTS="22,80,443"`, `SERVNIX_SSH_PORT="22"`.

---

## 📊 The dashboard

A real web interface served by Express (`public/`) that consumes only its own API:

- Security score with a transparent, itemized breakdown
- **Network traffic:** live throughput chart, connections by state (incl. SYN_RECV), top talkers with geo, origin map
- **Servnix Shield** panel with live lockdown state and a manual switch
- Firewall status (Servnix-nftables + ufw), port overview, DDoS hardening, fail2ban jails
- TLS/SSL status, HTTP security headers, website security, dependency audit
- External firewall tile (OPNsense/Sophos) with live connection status
- Servnix Guard blocklist (block/unblock per click) and security events
- Dashboard hardening status

The last saved scan refreshes automatically; a full scan is triggered by a button or `POST /api/scan`.

---

## 🚀 Installation & setup

```bash
git clone https://github.com/nick-rift/Servnix.git
cd Servnix
chmod +x scripts/*.sh
./scripts/validate-system.sh
./scripts/install-dependencies.sh      # installs nftables + fail2ban, among others
cp .env.example .env
nano .env

# Set a dashboard password, otherwise the dashboard is reachable unprotected:
node server/cli-hash-password.js "YourStrongPassword"   # put the hash into .env

sudo ./scripts/servnix-firewall.sh install   # optional, recommended
# Put your own IP into GUARD_ALLOWLIST / SHIELD_ALLOW so you never lock yourself out!
sudo ./scripts/servnix-guard.sh install       # optional, recommended

npm install
npm start
```

The dashboard runs on `http://127.0.0.1:3000` — **local only by design.** Access it from your own machine via an SSH tunnel:

```bash
ssh -L 3000:localhost:3000 <user>@<server-ip>
# then open http://localhost:3000 in your browser
```

The dashboard binds to `127.0.0.1` on purpose, so it is never directly reachable over the public server IP. A reverse proxy with its own TLS certificate is intentionally *not* the default — set `HOST=0.0.0.0` and put a hardened proxy in front only if you really need it (see the warning in `.env.example`).

---

## 🔐 Security reality check

| ✅ What is true | ❌ What Servnix does NOT replace |
|----------------|----------------------------------|
| Real, live-checked firewall/TLS/header/dependency data | A certified pentest or third-party security audit |
| A working, standalone nftables firewall | A full WAF (ModSecurity/Coraza) against every app-logic flaw |
| Real OPNsense/Sophos API integration | Enterprise network-level DDoS protection (needs a provider like Cloudflare) |
| A score whose calculation is open in the code | Any guarantee of being "100% secure" — that does not exist |
| Automatic IP blocking on real brute-force/port-scan patterns | "AI"/ML — the Guard is rule-based and transparent, not a black box |
| Auto-lockdown on detected flooding/overload | Protection against volumetric attacks that already saturate your uplink |

---

## 📋 API endpoints

All endpoints are protected by HTTP Basic Auth once `DASHBOARD_PASSWORD_HASH` is set.

| Endpoint | Purpose |
|----------|---------|
| `GET /api/scan/latest` · `POST /api/scan` | fetch the last scan / run a new full scan |
| `GET /api/firewall/status` · `POST /api/firewall/servnix/:action` | firewall data / install, enable, disable, status |
| `GET /api/network` | live network snapshot (throughput, connections, top talkers) |
| `GET /api/shield/status` · `POST /api/shield/engage` · `POST /api/shield/disengage` | Servnix Shield status / engage / lift lockdown |
| `GET /api/firewall/provider` | active external firewall + connection test |
| `GET /api/opnsense/*` · `POST /api/opnsense/block-ip` | OPNsense config/test/rules/health / block an IP |
| `GET /api/blocklist` · `POST /api/blocklist` · `DELETE /api/blocklist/:ip` | blocklist / block / unblock |
| `GET /api/security-events` | log of all block/unblock/USB events |
| `GET /api/hardening/status` | dashboard hardening status |
| `GET /api/live` | Server-Sent-Events stream (SSH feed, stats, blocklist, pulse, network+shield) |

---

## 🎓 Documentation

| File | Content |
|------|---------|
| `docs/INSTALLATION.md` | Detailed setup guide incl. sudo rights for the firewall script |
| `docs/SECURITY.md` | What Servnix checks, what it doesn't, how to report findings |
| `docs/API.md` | Full API reference |

## 🤝 Contributing

Fork → `git checkout -b feature/amazing-feature` → commit → push → open a Pull Request.

## 📜 License: LGPL 2.1

Built with 🛡️ for real server security — without the nonsense.
