# Servnix – Architektur

```
                    Logs, /proc, nftables, systemd
                                │ liest
┌──────────────────────── servnix-agent (root) ─────────────────────────┐
│ Guard-Regeln · Sentinel (rules-only) · Patch-Stand · Heartbeat        │
│ Firewall-Warteschlange: führt NUR fest zugelassene Kommandos aus      │
│ Copilot-Zeitplan (nur nach Opt-in) · KI-Keys in /var/lib/servnix      │
└───────────┬──────────────────────────────────────────────▲────────────┘
            │ schreibt                                     │ prüft erneut
            ▼                                              │
  Datenordner (2775, setgid): servnix.db (0660), Heartbeat, fw-commands
            │ liest                                        │ legt Aufträge ab
            ▼                                              │
┌──────────────────── servnix-dashboard (Benutzer, keine Capabilities) ─┐
│ Netzfilter (DASHBOARD_*) → Auth (Session, MFA, Rollen) → CSRF/Origin   │
│ → Rate-Limit → API / Oberfläche · read-only-Modus · keine Shell/sudo  │
└───────────────────────────────────┬───────────────────────────────────┘
                                    ▼
                  Browser (Standard: 127.0.0.1 / SSH-Tunnel)
```

## Bausteine

| Baustein | Ort | Aufgabe |
|---|---|---|
| Agent | `server/agent.js`, `server/guard.js` | Hintergrundschutz, einziger Prozess mit root |
| Dashboard | `server/index.js` | API und Oberfläche (`public/`) |
| Datenhaltung | `server/lib/db.js` | node:sqlite, 9 Migrationen, Datei-Fallback, read-only-Wächter |
| Datenordner | `server/lib/dataDir.js` | eine Auflösung für alle Module und Skripte |
| Sentinel | `server/lib/sentinel/` | 16 Szenarien, Incidents mit Belegen, nie Aktionen |
| Entscheidungen | `server/lib/decisions*.js`, `actions.js` | Vorschau → Freigabe → Backup → Guard → Ausführung → Healthcheck → Rollback |
| Schutzziele | `server/lib/protectedTargets.js` | IPs/Ports, die nie gesperrt werden |
| KI | `server/lib/ai/` | Provider, SSRF-Schutz, Redaction, Limits, Copilot (nur lesend) |
| Verfügbarkeit/DDoS/Patches | `availability*.js`, `ddosPosture.js`, `patchStatus.js` | nur Beobachtung |
| Zugriff | `dashboardAccess.js`, `sessionAuth.js`, `rbac.js`, `csrf.js` | wer überhaupt herankommt |
| Betrieb | `scripts/*.sh`, `server/cli-*.js` | Installation, Update, Backup, Restore, doctor |

## Grundsätze

- **Trennung:** Nur der Agent ändert das System, und nur über eine Whitelist-Warteschlange; das
  Dashboard kann höchstens Aufträge ablegen, die der Agent erneut prüft.
- **Ehrlichkeit:** fehlende Quellen heißen „nicht konfiguriert“/„nicht verfügbar“, nie grün.
- **Manuelle Freigabe:** Sentinel und Copilot empfehlen; ausführen kann nur ein Admin per Freigabe.
  Automatische Einzel-IP-Sperren der Guard-Engine nur, wenn `PROTECTION_MODE=safe_auto` (oder
  höher) ausdrücklich gesetzt ist; Standard ist `recommend`.
- **Sichere Vorgaben:** Dashboard lokal, Session-Modus, KI aus, restriktive Dateirechte.
