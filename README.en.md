<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="public/brand/servnix-logo.svg">
  <img src="public/brand/servnix-logo-light.svg" width="300" alt="Servnix">
</picture>

[Deutsch](README.md) · **English**

# Servnix
### Self-hosted security monitoring and response for Linux servers

Open source · Self-hosted · Transparent · Built for real Linux servers

[![License](https://img.shields.io/badge/License-LGPL_2.1-blue?style=flat-square)](LICENSE)
![Status](https://img.shields.io/badge/Status-active%20development%20·%20beta-orange?style=flat-square)
![Node](https://img.shields.io/badge/Node-%3E%3D22-informational?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-node%3Atest-success?style=flat-square)

<img src="docs/screenshots/en-desktop-overview.png" width="880" alt="Servnix dashboard overview with protection state, security score and availability">

<img src="docs/screenshots/en-desktop-decisions.png" width="580" alt="A decision with passed health checks and reachability before and after"> <img src="docs/screenshots/en-mobile-overview.png" width="200" alt="Dashboard on a phone">

<sub>**Preview data · test instance (December 2026).** Real screenshots of the current dashboard: a real scan of the test environment, the real agent (isolated, live heartbeat), one example incident and a block of the documentation IP 203.0.113.10 applied through the approval workflow. IP addresses outside the documentation ranges are blacked out. All sections: [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md).</sub>

</div>

---

## Overview

Servnix combines a local security dashboard with an **independent background agent** for Linux servers. It monitors real firewall, network, SSH, web, TLS, dependency and system data and provides **explainable, reversible** security actions.

**Key features:**

- Standalone **nftables firewall** with default-deny and rate limiting
- **SSH brute-force and port-scan detection** with automatic IP blocking
- **Web attack detection** from the real access log
- Explainable **security score** (every rule is in the code)
- Real **port inventory** with process, user, service and risk
- **Incident and event overview** with a tamper-evident audit log
- **Attack map** using real geo data only
- Actions with **dry-run, backup, health check and rollback**
- Optional integration with **OPNsense / Sophos** via their API (experimental: not automatically tested against real devices)

### Project status

- **Open-source project** under LGPL 2.1.
- **Active development / beta** – interfaces and UI may change.
- **No 100% security guarantee.** Servnix reduces attack surface and detects common attack patterns, but it is not a substitute for a pentest.
- **Not a full WAF** and **not enterprise DDoS protection.** Layer-7 floods and volumetric DDoS belong on an upstream layer (e.g. reverse proxy / provider).
- If a tool is missing (e.g. `fail2ban`), it honestly says **"not installed"** – never a green checkmark.

---

## Architecture

Servnix runs as two separate processes. **Protection runs in the background – regardless of whether a browser is open.**

| Process | Role | runs as |
|---|---|---|
| **servnix-agent** | all security logic: guard loop, shield, correlation, actions, baseline drift, honeypot, heartbeat | root service, `Restart=always` |
| **servnix-dashboard** | UI + API only, reads agent state from SQLite/heartbeat | non-root, hardened |

- Both start automatically at boot via **systemd**.
- Closing the **browser, SSH session or dashboard** does not stop the agent.
- If agent data is missing, stale or unreachable, the dashboard shows this honestly and **never falsely reports "secure"**.
- The root agent publishes the privileged firewall state as a short-lived,
  atomic read-only snapshot. The dashboard therefore needs no `sudo` and keeps
  its `NoNewPrivileges` hardening.

---

## Features

- **nftables firewall** (`scripts/servnix-firewall.sh`): default-deny, stateful filtering, port-scan detection, rate limiting, systemd persistence, and separate IPv4/IPv6 blocklists.
- **SSH brute-force & port-scan detection** (`server/lib/intrusionDetection.js`): threshold-based from `journalctl`/firewall log; offending IPs are blocked automatically.
- **Web attack detection** (`server/lib/webAttackDetection.js`): detects exploit probing, SQLi/XSS/path-traversal patterns and known scanners in the access log.
- **Security score** (`server/lib/score.js`): computed from real checks; every rule lives in the code. Checks that cannot run are not treated as vulnerabilities, but are shown separately as **unverified** with a coverage percentage. A complete score is only possible with 100% coverage. Every finding is classified and carries an ID, category, severity, evidence, source, check timestamp, affected service and recommendation. The classes `active_attack · config_gap · missing_tool · not_configured · not_available` separate real problems from "not configured / not available"; findings are sorted by priority (1 actively dangerous → 4 not configured). Each scan compares against the previous one (delta + reason why the score rose or fell).
- **Firewall evidence handoff** (`server/lib/firewallStatus.js`): the root
  agent measures nftables/fail2ban/kernel protection and hands the snapshot to
  the dashboard atomically. Stale or invalid snapshots are rejected.
- **Port inventory** (`server/lib/portClassify.js`): all listening TCP/UDP ports (IPv4+IPv6), classified as public · LAN · local (loopback) · container · unexpected · blocked, linked to process, PID, user, systemd unit, container, listen address and purpose.
- **Incident & event overview**: correlated incidents (`server/lib/correlation.js`) and a tamper-evident audit log with a SHA-256 hash chain (`server/lib/events.js`, verified via `/api/v1/events/verify`).
- **Attack map**: local GeoJSON world map (no external map services), real geo data only; if a location can't be resolved it shows "location unknown"; only the approximate region is shown.
- **Actions with rollback** (`server/lib/actions.js`): preview (dry-run) → backup → apply → health check → automatic rollback on failure → expiry. A health check (`managementIntact`) guards against self-lockout.
- **Servnix Sentinel** (`server/lib/sentinel/`, part of *Servnix Intelligence*, in development): local, rule-based security core with 16 detection scenarios, incidents with deduplication and cooldown, and explainable confidence. It **only recommends** and never takes an action itself – fully without AI, API key or internet. Details: [section below](#servnix-intelligence--sentinel-rules-only).
- **Honeypot trap**: a decoy login that detects and blocks probing IPs.
- **OPNsense / Sophos (optional, experimental)**: test the connection, query status/rules and block IPs via the respective API. Without valid credentials the dashboard shows "not configured" or the real error.

> **Availability protection:** The broad Servnix Shield lockdown is **monitor-only
> by default** (`SHIELD_AUTO=false`). It can take public services offline after a
> false positive, so enable it only after checking the management allowlist and
> external reachability. Targeted detection and blocking of confirmed attackers
> remains separate.

> Every view has real states: loading · loaded · no data · error · stale · agent unreachable. No demo attackers, no random markers, no invented values.

---

## Quickstart

Tested on Ubuntu 24.04. Ubuntu 26.04 is only partly checked (no systemd boot), 22.04 and Debian 12
not at all (all steps including MFA, AI, backup, update, rollback and uninstall:
**[website/install.html](website/install.html)**, full German guide
[docs/INSTALLATION.md](docs/INSTALLATION.md)).

```bash
git clone https://github.com/nick-rift/Servnix.git
cd Servnix
sudo ./scripts/install.sh --with-deps --admin admin   # checks the system, Node.js 22, .env (0600), account, services, doctor
ssh -L 3000:localhost:3000 <user>@<server>             # then open http://localhost:3000
```

Afterwards: `./scripts/doctor.sh` (check), `./scripts/backup.sh` (backup),
`sudo ./scripts/update.sh` (update with backup and a way back), `sudo ./scripts/restore.sh <archive>`,
`sudo ./scripts/uninstall.sh`. **Before enabling blocks:** add your own management IP to
`GUARD_ALLOWLIST`. The dashboard is local-only by default; home network/VPN/reverse proxy:
[docs/DASHBOARD-ACCESS.md](docs/DASHBOARD-ACCESS.md) (German).

## Firewall (standalone, without OPNsense)

`scripts/servnix-firewall.sh` creates an nftables table `servnix_fw`:

- **Default-deny** on input; only what is explicitly allowed passes.
- **Stateful filtering** for established/own connections.
- **Port-scan detection** (NULL/SYN-FIN/SYN-RST patterns).
- **Rate limiting** of new connections, stricter for SSH.
- **Kernel hardening** via `sysctl` (SYN cookies, rp_filter, ICMP redirects off).
- **Docker/container-aware:** the `forward` chain allows container-bridge traffic (`docker0`, all `br-*` including Mailcow) so published container services (e.g. mail) stay reachable — while the host itself keeps a full default-deny.
- **Pre-check before every activation:** detects listening TCP/UDP services, Docker/Mailcow, WireGuard, DNS, website, SSH and dashboard. If an active service would become unreachable, **nothing** is applied. The message names service, port, the missing rule and a proposal that is only adopted after approval.
- **Protected, but not automatically public:** SSH, 80/443 (also UDP 443), mail ports, dashboard (unless bound locally only), LAN, loopback and the allowlist. DNS 53/853 is opened publicly only when an explicit public DNS service is configured. UDP ports, internal services and networks can be managed explicitly.
- **Command palette:** `Ctrl/Cmd+K` opens a fixed, safe catalog for pre-checks, status, public TCP/UDP ports, internal network rules and honeypot start/stop. There is no free shell; changes require admin, password/MFA and run through the root agent.
- **Rollback:** backup before every change, post-check, automatic rollback, optional confirmation window.

```bash
sudo ./scripts/servnix-firewall.sh preflight                      # check only
sudo ./scripts/servnix-firewall.sh dry-run                        # show ruleset, change nothing
sudo ./scripts/servnix-firewall.sh install --confirm-within 120   # set up; without confirm: rollback
sudo ./scripts/servnix-firewall.sh allow-udp-port 51820           # e.g. allow WireGuard
sudo ./scripts/servnix-firewall.sh status                         # show ruleset
sudo ./scripts/servnix-firewall.sh disable                        # emergency only – server is unprotected afterwards
```

Details on the pre-check, configuration (`/etc/nftables.servnix/config.json`) and lockdown (German): **[docs/FIREWALL.md](docs/FIREWALL.md)**.

Configurable via `SERVNIX_ALLOW_TCP_PORTS="22,80,443"`, `SERVNIX_SSH_PORT="22"`, `SERVNIX_FORWARD_BRIDGES="br-xyz,…"` (extra container bridges) and `SERVNIX_ALLOW_CONTAINER_FORWARD=0` (disable container forwarding, for hosts without Docker). The non-root dashboard delegates controls and manual IP blocks through a validated queue to the running root agent; it does not need `sudo`. If the agent is unavailable, the action is not executed and the dashboard shows the real error.

---

## Attack detection (Servnix Guard)

Rule-based, transparent threshold detection on real log data – **no black box, no ML**:

- **SSH brute-force**: counts failed logins per IP (`GUARD_SSH_MAX_FAILURES` within `GUARD_SSH_WINDOW_MINUTES`); the IP is blocked when exceeded.
- **Port scan**: counts distinct requested ports per IP from the firewall log (`GUARD_PORTSCAN_MAX_PORTS` within `GUARD_PORTSCAN_WINDOW_MINUTES`).
- **Web attacks**: repeated offenders (`WEBGUARD_MAX_HITS`) are blocked server-wide.

A blocked IP is added to the firewall's nftables set and is therefore blocked for **all server traffic**, not just the dashboard. Blocks/unblocks are visible in the dashboard and can be done manually. If OPNsense/Sophos is configured, the IP is added there too.

> The allowlist (`server/lib/allowlist.js`) understands exact IPv4/IPv6 addresses, IPv4/IPv6 CIDRs, IPv4 prefixes and DDNS hostnames, which reduces the risk of locking yourself out on a changing provider IP.

---

## USB monitoring

- **Default:** Servnix **detects and logs** newly inserted USB devices as a security event (detection, no blocking).
- **Optional deauthorization:** only when `USB_LOCKDOWN=true` is set **and** the agent runs with root privileges are new, disallowed devices deauthorized via the kernel `authorized` flag.

```bash
# in .env
USB_LOCKDOWN=false          # default: detection/logging only
# USB_LOCKDOWN=true         # deauthorize new, foreign mass-storage devices (needs root)
# USB_LOCKDOWN_ALL=true     # optional: ANY new, disallowed device
# USB_ALLOW=046d:c52b,8087:0024   # permanently allowed devices (vendor:product)
```

Devices present at the first agent run are treated as trusted (baseline). The default is deliberately "mass storage only" so a console keyboard isn't disabled by accident.

---

## Protection modes & actions

Every automatic response is bounded by the **protection mode** (`server/lib/protectionMode.js`). **The default is `recommend`: Servnix blocks nothing automatically.** Automation only after an explicit opt-in.

| Mode | Automatic block of single IPs | Intrusive automation | Recommendations | Manual block / approval |
|---|---|---|---|---|
| `monitor` | no (logged only) | no | yes | yes |
| **`recommend` (default)** | no (logged only) | no | yes | yes |
| `safe_auto` (opt-in) | yes – guard, rate limiter, honeypot, dashboard brute force; protected targets never | no | yes | yes |
| `full_auto` (opt-in, not recommended) | yes | yes | yes | yes |
| `emergency` (opt-in, short-term) | yes | yes | yes | yes |

If `PROTECTION_MODE` is missing or invalid, `recommend` applies. When an automatic mode is on,
the overview shows a clear warning. The blanket shield lockdown is only set
automatically when **both** are chosen: `SHIELD_AUTO=true` and mode `full_auto` or `emergency`. By
default, in `monitor` and in `safe_auto` it only reports overload (`shield-suppressed`).

Actions are explainable and reversible: **status** (proposed · applied · failed · rolled back · expired), **detail view** (action ID, reason, evidence, backup, health check, expiry), **manual rollback** only with confirmation and a risk notice via the safe API.

---

## Availability (monitor mode)

The goal is **availability**: servers and websites should stay online during attacks as much as possible. The first stage **only observes** – it performs **no** restarts, firewall changes or lockdowns.

- **Separate, honest states:** `OK · Warning · Critical · Unavailable · Stale · Not configured`. Green only when genuinely OK.
- **Local vs. external separated:** a local check **never alone** reports "website reachable". `reachable=true` only when an **external** probe (on a different machine) confirms it; without a probe it honestly says "external check not set up".
- **Checks:** HTTP/HTTPS (timeout, status code, response time), TLS validity, systemd services, resources (CPU/RAM/disk/connections/SYN_RECV), database (fixed timeout), log/disk monitoring.
- **Agent honesty:** a missing or stale heartbeat is **never** shown as "active". No write actions, no secrets in logs (URLs without query).
- **Differentiated service states:** `Not installed` (unit missing) · `Unavailable` (no systemd/permission) · `Critical` (installed but failed/inactive) · `Stale` (running but heartbeat old) · `OK`. "Critical" only when the service is actually installed and expected – **no false red in dev/test**.

```bash
# in .env
AVAILABILITY_URL=https://my-site.example/health       # local HTTP/HTTPS check
AVAILABILITY_PROBE_URL=https://probe.other-host/…     # external check (different machine)
AVAILABILITY_UNITS=servnix-agent,servnix-dashboard,nginx
```
Status read-only via `GET /api/v1/availability` and in the dashboard "Availability" panel.

**Read-only recommendations** (`GET /api/v1/availability/recommendations`): suggestions derived from real signals – with **no automatic action** (no firewall change, no blocking, no rate-limit change, no lockdown). Each recommendation states reason, evidence, confidence, affected service, expected impact, **whether the website could go offline**, expiry and backup/rollback availability. A public website is **never** recommended for "blocking", and an emergency lockdown is **never suggested automatically**. **Dry-run & preview** (`GET /api/v1/availability/dry-run`): for each actionable recommendation shows **what** would change (e.g. `block_ip` of a confirmed single IP, or rate limit `120 → 60`), including the planned backup, health check, rollback, expiry and the plan to re-check external reachability after a later execution and roll back on failure. **Nothing is executed** (`wouldExecute:false`), an allowlist/management IP is never proposed for blocking, and there is **no execute button**. The actual execution (with manual approval, later limited automatic rate limits – **never** an automatic emergency lockdown, with an external reachability check and rollback-on-failure after every action) comes in a later stage.

**DDoS posture** (`GET /api/v1/availability/ddos`, "DDoS posture" panel): SYN cookies, half-open connections (SYN_RECV), connection tracking, connections per IP, reverse proxy and nginx rate limits, OPNsense status, external probe and **upstream protection**, detected from response headers (e.g. Cloudflare). Without upstream protection it says plainly "no upstream protection detected". Recommendations are proposals only; **nothing runs automatically**, and no automatic action can take the website offline. Servnix is **not a replacement** for Cloudflare or a scrubbing service.

**Updates & patches** (`GET /api/v1/patches`, "Updates & patches" panel): every 6 hours the agent checks pending Ubuntu updates and security updates (by simulation), kernel and reboot need, nginx, OpenSSH, Docker, Mailcow, Servnix's npm dependencies, optionally Trivy, certificate expiry and failed or outdated services. **Servnix installs no updates and restarts nothing**; automatic updates are not implemented.

**Limit:** Servnix improves availability and reduces the impact of attacks, but it cannot guarantee **100% reachability** and cannot save a **fully saturated provider link** (volumetric DDoS). That requires an upstream layer (provider/CDN).

---

## Servnix Intelligence – Sentinel (rules-only)

> **Status: in development (stage 1 of 7).** Available today: the Sentinel core, the read-only API and a command-line tool. A dashboard view, manual approval of actions and the **optional** AI assistance (Servnix Copilot) follow in later stages – see [docs/SERVNIX-INTELLIGENCE-PLAN.md](docs/SERVNIX-INTELLIGENCE-PLAN.md) (German).

**Servnix Sentinel** is the local, rule-based and deterministic security core. It runs inside the agent (`servnix-agent`) and works **entirely without AI, without an API key and without internet access**:

```
System/web logs · live state → Collector → Parser & normalisation → Detection scenarios
  → Incident (deduplication, cooldown) → Confidence → Recommendation (never automatic)
```

**Safety boundaries – built in and covered by tests:**

- Sentinel **executes nothing**: no IP block, no firewall change, no lockdown, no service restart. Every recommendation carries `auto: false`.
- Never recommendations against SSH (including a custom SSH port), the dashboard, web (80/443) or mail ports; no block recommendation for allowlisted, admin, LAN or the server's own IPs (only "review").
- Log data is **untrusted input**: control characters stripped, lengths capped, passwords/tokens/API keys/private keys redacted – before anything is stored or shown.
- Separate tables (`sentinel_incidents`, `sentinel_runs`, migration `m005`) and separate audit types (`sentinel-*`): existing incidents, correlation and the overall status stay unchanged; the existing auto-correlation is **not** triggered.
- A missing source is shown honestly as **"not configured"** or **"unavailable"** – never as "all quiet".

**16 detection scenarios** (thresholds/windows configurable in `.env`, see `.env.example`):

| ID | Scenario | Source | Default |
|---|---|---|---|
| SN-SSH-001 | SSH brute force | journald `sshd`, fallback auth.log | 8 failures / 10 min per IP |
| SN-DASH-001 | Failed dashboard logins | login log (session and basic mode), fallback audit events | 5 / 10 min per source IP |
| SN-SCAN-001 | Port scan | Servnix firewall kernel log | 15 target ports / 5 min per IP |
| SN-SCAN-002 | Unusually many target ports (early warning) | kernel log | 6 target ports / 10 min per IP |
| SN-WEB-001 | Repeated 404 and exploit requests | web access log | 20 / 10 min per IP |
| SN-WEB-002 | Suspicious HTTP methods | web access log | 3 / 10 min per IP |
| SN-WEB-003 | Unusual user agents | web access log | 5 / 10 min per IP |
| SN-WEB-004 | Repeated access to sensitive paths | web access log | 5 / 10 min per IP |
| SN-AUTH-001 | Authentication failures (sudo/su/login) | journald, fallback auth.log | 5 / 10 min per user |
| SN-MAIL-001 | Unusual mail server logins | Postfix/Dovecot log (`SENTINEL_MAIL_LOGS`) | 10 / 10 min per IP |
| SN-NET-001 | SYN_RECV spikes | `ss` (live) | 80 in 2 consecutive samples |
| SN-NET-002 | Too many connections from one source | `ss` (live) | 100 concurrent per IP |
| SN-NET-003 | Unusual egress connections | baseline comparison | new destination |
| SN-WEB-005 | Failed TLS/web checks | `AVAILABILITY_URL` (not localhost) | 2 consecutive failures |
| SN-CFG-001 | Suspicious configuration changes | baseline drift | any deviation · *file-hash monitoring planned* |
| SN-SVC-001 | Failed services | systemd | any failed unit · *"outdated packages" planned* |

**Confidence** is deterministic and fully broken down (base × strength × source quality, capped at 0.95 – rules provide evidence, not certainty). **Deduplication:** at most one open incident per scenario and entity; further hits update it. **Cooldown:** after "resolved"/"false positive", the same detection is only counted for a while, not reopened.

**Read-only test run** – shows sources, scenarios and detections without storing anything:

```bash
node server/cli-sentinel.js            # text output, database strictly read-only
node server/cli-sentinel.js --json     # the same as JSON
node server/cli-sentinel.js --persist  # like the agent: store the results
```

Without `--persist` the CLI is **strictly read-only**: the database and its WAL are only read and copied into a private temporary directory (0700, outside the data directory); only that copy is opened, checked with `quick_check`, and deleted on exit. As a result **no file is created** in the data directory (not even SQLite's `-wal`/`-shm` helper files), and no file changes content, size or modification time – even while the agent is running (proven by tests and `verify:readonly`). No migration, no writes. Without root, kernel and auth logs are often unreadable – this is shown honestly as "unavailable".

**Login log with source IP:** Every failed dashboard login (wrong password, wrong MFA code, MFA lockout; session and basic mode) is stored with the normalized source IP (IPv4 or canonical IPv6). Only fixed fields are stored – never a password, MFA code, token or header; the username only if it exists (otherwise "unknown", in the audit chain too). `X-Forwarded-For` is honoured only from addresses listed in `TRUSTED_PROXIES` and ignored otherwise. Retention: `AUTH_FAILURE_RETENTION_DAYS` (default 30) and `AUTH_FAILURE_MAX_ROWS` (default 10,000). Details: `docs/SECURITY.md`.

**Disable:** `SENTINEL_ENABLED=false` and restart the agent – all other protection features keep running unchanged.

> Servnix is not a guarantee of complete security. It improves visibility, detection and controlled response, but secure updates, backups, correct network configuration and responsible administration remain necessary.

---

## AI providers (optional, off by default)

Servnix works fully rule-based without any AI. Optionally you can connect **your own**
provider – **OpenAI**, **Anthropic (Claude)**, **Google Gemini**, **Ollama** (local) or an
**OpenAI-compatible** endpoint (e.g. hosted providers, LM Studio, vLLM). The model ID is
free text; “Fetch models” retrieves the models the provider offers.

**Status:** gateway, dashboard page “AI Providers”, recovery CLI and the **Servnix
Copilot** (read-only, see below) are implemented. Eligible ChatGPT accounts also have
an official **ChatGPT plan connection** in the dashboard: OpenAI OAuth/PKCE sign-in,
without entering an API key. A normal Claude or Google subscription is not incorrectly
treated as API access; those providers keep their officially supported API/local paths.

Details and the SSH tunnel for a remote server are in docs/AI-CONNECTIONS.md.

| | |
|---|---|
| Default | `AI_ENABLED=false`, `AI_MODE=rules-only` – no request without opt-in |
| Management | Dashboard → **AI Providers**: admin only, `AUTH_MODE=session` only, re-auth with password and MFA if enabled, CSRF/Origin |
| API keys | **write-only**: handed straight to the agent and stored only there (`0700`/`0600`), never shown, never returned |
| Status | “untested” → “available” only after a successful **Test connection**; any change resets it |
| Limits | requests/hour, tokens per request and per day, monthly cost limit (estimate from configured prices), timeout, retries |
| Privacy | `strict` (default): secrets, tokens, passwords, private keys redacted; IPs/users/e-mails/hosts pseudonymized |
| SSRF protection | cloud only via HTTPS to public addresses, no redirects, TLS verification cannot be disabled; Ollama/local servers only on `127.0.0.1` and only enabled via the server environment |
| Kill switch | `AI_FORCE_DISABLED=true` in the environment, or `node server/cli-ai.js disable` |

Google Gemini is a real dashboard provider: **Configure API key**, **Fetch models** and
**Test connection** all run through the agent. Create the key in Google AI Studio; a
Google AI subscription is not converted into an API key.

### Servnix Copilot (read-only)

The Copilot explains a Sentinel incident from its stored evidence – **only when an admin
requests it** (dashboard → **Copilot** → “Analyze with Copilot” or
`sudo node server/cli-ai.js copilot <incidentId>`). It **executes nothing**: no shell, no
firewall, no blocking, no emergency lockdown.

Every answer contains summary, severity, confidence, **evidence** (only references to real
evidence of the incident – invented references discard the answer), affected service,
possible impact, recommended next step, whether the website could go offline, **manual
approval required**, rollback, expiration, data sources, **uncertainty** and basis
(`measured` / `suspected` / `not_verifiable`). Without evidence the result is
“Insufficient evidence — manual investigation required.”

Fixed guardrails: confidence at most the rule's confidence, recommendation never stronger
than the Sentinel recommendation, `block_ip` only for the target confirmed by the rule,
expiration at most 24 h. Log text is treated as untrusted; detected instruction attempts
(prompt injection) are shown. Without active AI the Copilot honestly returns “rules-only”.

**Scheduled analyses (off by default).** At the analysis interval the Copilot can explain
**new** relevant incidents automatically – read-only, never with an action. This only
happens when **all** of the following hold: `AI_ENABLED=true` in the agent's server
environment, AI enabled, the “Scheduled Copilot analyses” switch on (dashboard or
`sudo node server/cli-ai.js schedule on`) and a successfully tested model. Only open
incidents of severity `medium` or higher (`AI_COPILOT_MIN_SEVERITY`) that changed since their
last analysis are analyzed – at most `AI_COPILOT_MAX_PER_RUN` (default 3) per run, one
summarized, sanitized request per incident. Rate, token and cost limits apply; if one is
hit, the run stops. Without a new relevant incident nothing is sent. Errors never stop the
agent.

**Recovery CLI** (on the server, as the agent user – usually `sudo`):

```bash
sudo node server/cli-ai.js status
sudo node server/cli-ai.js set-provider anthropic --model <MODEL-ID> --price-in <USD> --price-out <USD>
sudo node server/cli-ai.js set-key anthropic     # key is read hidden, never as an argument
sudo node server/cli-ai.js test anthropic        # real connection test (sends a request)
sudo node server/cli-ai.js enable anthropic      # effective only after a successful test
sudo node server/cli-ai.js disable               # back to rules-only
sudo node server/cli-ai.js copilot <incidentId>  # read-only Copilot analysis (sends a request if AI is active)
sudo node server/cli-ai.js schedule on|off|run   # scheduled analyses on/off, or one run now
```

**Local with Ollama:** set `AI_OLLAMA_ALLOWED=true` (and `AI_OLLAMA_PORT` if needed) in the
agent environment, restart the agent, then choose “Ollama” in the dashboard. An
OpenAI-compatible server on the same host needs `AI_LOCAL_OPENAI_COMPATIBLE_ALLOWED=true`
and `AI_LOCAL_OPENAI_COMPATIBLE_PORT`. Servers on the LAN are connected via an SSH tunnel to
`127.0.0.1` – direct LAN targets are blocked on purpose.

Details, permission and threat model: `docs/SECURITY.md`; API: `docs/API.md`.


### Decisions – manual approval

Recommendations from Sentinel or Copilot are **never executed automatically**. In the
dashboard under **Decisions** (or from a Copilot card via “Create approval preview”) you
first get a **preview**: change, affected service, risk, offline impact, expiry, rollback
and backup. Nothing runs until an **explicit admin click** with password and – if enabled –
MFA code. Then: backup → pre-apply guard → block via the agent's firewall queue → health
checks including reachability of website, dashboard, SSH and mail → automatic rollback on
failure. Every approval expires (5 min–24 h) and is then removed by the agent; “Roll back”
works at any time.

- Only **`block_ip`** (single IP) can be approved. No emergency lockdown, no closing ports,
  never blocking SSH, the dashboard, 80/443 or mail ports.
- Allowlist, admin, LAN/loopback, proxy and the server's own IPs are never blocked.
- Session mode and admin role only; read-only users and `SERVNIX_DB_READONLY=1` → 403.
- Full audit (`source=decisions`) without passwords, MFA codes or tokens.

Details: [docs/SECURITY.md](docs/SECURITY.md#manueller-freigabe-workflow-entscheidungen),
API: [docs/API.md](docs/API.md#entscheidungen-apiv1decisions).

---

## Website

The public English project site is a static site in [`website/`](website/) (landing page and
install page, no external scripts). It never links to a private dashboard.

## Dashboard on the home network, via VPN or reverse proxy

The default is `127.0.0.1` (SSH tunnel). With `DASHBOARD_BIND_ADDRESS` (internal IP),
`DASHBOARD_PORT`, `DASHBOARD_ALLOWED_NETWORKS` and `DASHBOARD_PUBLIC_ACCESS=false` the
dashboard is reachable from your home network or VPN only; requests from the internet are
rejected. Without authentication it only starts on loopback, and on `0.0.0.0` it warns:
“Listening on all interfaces can expose the dashboard to the internet.”
Guide (German): [docs/DASHBOARD-ACCESS.md](docs/DASHBOARD-ACCESS.md).

## Identity & access

New installations (`install.sh`, `.env.example`) use the **session-based identity system** (`AUTH_MODE=session`). Without an entry, HTTP Basic Auth (a single user via `DASHBOARD_PASSWORD_HASH`) still applies for compatibility – so an update does not lock anyone out of a running server.

- **MFA (TOTP)** per RFC 6238 – compatible with common authenticator apps. **Replay protection:** every code is valid only once (per user, in every session, also after a restart); after a login, a re-confirmation needs the next code or a recovery code.
- **Roles:** `admin` (full access) and `readonly` (read-only); separate users.
- **Secure sessions** with an HttpOnly cookie, an **idle timeout** (default 30 min, `SESSION_IDLE_TIMEOUT_MINUTES`; background polling does not count), an absolute maximum of 12 h, and per-session / per-user **revocation**.
- **CSRF/origin protection** (double-submit token + origin check) for all write requests.
- **MFA recovery codes** (10 one-time codes), **rate limiting** (temporary lock after repeated failures) and **re-auth** (password required) for MFA re-enrollment/disabling.
- **Session hardening:** HttpOnly session cookie with SameSite=Lax for the protected OAuth callback, separate SameSite=Strict CSRF cookie, configurable Secure, and session-fixation protection (fresh session on login). Identity files are `0600` (dashboard user only; the root agent never reads them).
- **Fail-closed:** an invalid/expired/revoked session or missing permission → access denied. Login/logout are recorded as audit events.

```bash
# Create users (the password is prompted hidden, never passed as an argument)
node server/cli-user.js create admin --role admin
node server/cli-user.js create viewer --role readonly
# Enable MFA for the admin
node server/cli-user.js mfa-setup admin      # add the secret/otpauth URL to your app
node server/cli-user.js mfa-confirm admin    # confirm with a 6-digit code

# Enable session mode and restart the service
echo 'AUTH_MODE=session' >> .env
```

**Fallback / lockout protection:** if you lose MFA and the recovery codes, or lock yourself out, stop the dashboard service, remove `AUTH_MODE=session` from `.env` (or set it to `basic`) and restart – HTTP Basic Auth via `DASHBOARD_PASSWORD_HASH` applies again. Users/MFA can be reset via `node server/cli-user.js` (local shell access = root/server access). Include `data/identity.json`, `data/sessions.json` and `data/session-secret` in your backup.

**Limits:** TOTP does not stop real-time phishing; session security depends on a clean transport (bound locally or behind a TLS reverse proxy). For public access set `DASHBOARD_ALLOWED_HOSTS` and run the dashboard behind HTTPS.

---

## API endpoints (selection)

All endpoints are protected by HTTP Basic Auth once `DASHBOARD_PASSWORD_HASH` is set.

```
# Core
GET    /api/health                     health check
GET    /api/scan/status                is there a scan yet? (always 200)
GET    /api/scan/latest                fetch the latest scan
POST   /api/scan                       run a new full scan
GET    /api/firewall/status            raw firewall data
POST   /api/firewall/servnix/:action   install | enable | disable | status
GET    /api/blocklist                  IP blocklist
POST   /api/blocklist                  block an IP ({ ip, reason })
DELETE /api/blocklist/:ip              unblock an IP
GET    /api/security-events            block/unblock/USB events
GET    /api/hardening/status           dashboard hardeningGET    /api/hardening/status           dashboard hardening
# Identity (only with AUTH_MODE=session)
POST   /api/auth/login                login (password + optional MFA)
POST   /api/auth/logout               logout (session revocation)
GET    /api/auth/me                   current user/role
GET    /api/shield/status              shield (+ /engage, /disengage)
GET    /api/honeypot/status            honeypot (+ /enable, /disable)
GET    /api/opnsense/test              OPNsense: connection (+ /rules, /health, /block-ip)

# Protection engine (versioned)
GET    /api/v1/agent/status            protection status (agent state, heartbeat, mode)
GET    /api/v1/backups                 backup archives (metadata only, read-only)
GET    /api/v1/events                  audit events  (+ /verify)
GET    /api/v1/incidents               correlated incidents  (+ /:id, /:id/status, /correlate)
GET    /api/v1/actions                 actions  (+ /preview, /apply, /:id, /:id/rollback)
GET    /api/v1/protection/mode         active protection mode
GET    /api/v1/baseline                baseline & drift  (+ /capture)
GET    /api/v1/collectors              collector raw data
GET    /api/v1/availability            availability health checks (read-only)
GET    /api/v1/availability/recommendations  recommended actions (read-only)
GET    /api/v1/availability/dry-run    dry-run/preview (read-only, executes nothing)
GET    /api/v1/availability/ddos       DDoS posture: SYN, conntrack, proxy, upstream (read-only)
GET    /api/v1/patches                 patch status from the agent (read-only, installs nothing)
GET    /api/v1/firewall/ports          classified port inventory
POST   /api/v1/firewall/close/preview  safe close preview (executes nothing)

# Servnix Intelligence – Sentinel (read-only)
GET    /api/v1/intelligence/status            Sentinel status, last run, sources
GET    /api/v1/intelligence/scenarios         scenario catalogue (+ /:id)
GET    /api/v1/intelligence/incidents         Sentinel incidents (+ /:id; ?status, ?scenarioId, ?limit)
GET    /api/v1/intelligence/runs              recent analysis runs
```

Full reference: [docs/API.md](docs/API.md).

---

## What Servnix protects – and what it doesn't

| ✅ What Servnix does | ❌ What Servnix doesn't replace |
|---|---|
| Live-checked firewall/TLS/header/dependency data | A pentest or third-party security audit |
| A standalone nftables firewall with default-deny | A full WAF (e.g. ModSecurity/Coraza) |
| Automatic IP blocking on SSH brute-force/port-scan/web patterns | Enterprise/volumetric DDoS protection (needs provider layer) |
| Real, classified port inventory with process/service/risk | Protection against unknown zero-days in your own app |
| An explainable score + tamper-evident audit log | A guarantee of "100% secure" |
| USB detection/logging, optional deauthorization (root) | Physical access control |
| Actions with dry-run, backup, health check and rollback | Fully autonomous, unattended defense |

---

## Documentation

| File | Content |
|------|---------|
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Detailed setup guide incl. sudo rights for the firewall script |
| [docs/SECURITY.md](docs/SECURITY.md) | What Servnix checks, what it doesn't, how to report findings |
| [docs/API.md](docs/API.md) | Full API reference |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Settings, precedence, typical profiles (German) |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Operations: routines, services, accounts, blocks (German) |
| [docs/UPGRADES.md](docs/UPGRADES.md) | Updates and the way back (German) |
| [docs/RECOVERY.md](docs/RECOVERY.md) | Recovery and emergencies (German) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Structure: agent, dashboard, data folder, modules (German) |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | Threat model and limits (German) |
| [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md) | Screenshots of all sections (preview data) |
| [docs/PRODUCTION-READINESS.md](docs/PRODUCTION-READINESS.md) | What is production-ready, optional, monitor-only, experimental or planned; backup, restore, rollback, limits, test evidence (German) |
| [docs/DASHBOARD-ACCESS.md](docs/DASHBOARD-ACCESS.md) | Dashboard on your home network, via VPN or reverse proxy (German) |
| [docs/BRANDING.md](docs/BRANDING.md) | Logo, colours, typeface, variants (German) |
| [docs/SERVNIX-INTELLIGENCE-PLAN.md](docs/SERVNIX-INTELLIGENCE-PLAN.md) | Architecture and implementation plan for Servnix Intelligence (German) |
| [CHANGELOG.md](CHANGELOG.md) | All development stages |

---

## Contributing

```bash
1. Fork the repository
2. git checkout -b feature/my-change
3. npm test        # keep tests green
4. git commit -m "..."  &&  git push origin feature/my-change
5. Open a pull request
```

---

<div align="center">

📜 License: [LGPL 2.1](LICENSE)

<sub>Project & updates: [TikTok @nick.rift](https://www.tiktok.com/@nick.rift) · [Instagram @nick.rift](https://www.instagram.com/nick.rift)</sub>

</div>
