# Servnix-Firewall: Vorprüfung, Konfiguration, Rollback

Die Servnix-Firewall ist ein eigenes nftables-Regelwerk (Tabelle `inet servnix_fw`). Sie ist
**nicht** automatisch aktiv: `install.sh` schaltet sie nicht ein. Aktiviert wird sie nur auf
ausdrücklichen Aufruf (`servnix-firewall.sh install|enable` oder die Dashboard-Schaltfläche).

## Grundsatz

Vor jeder Aktivierung und vor jedem Entfernen einer Freigabe prüft Servnix, welche Dienste
auf dem Server wirklich erreichbar sind. Wäre danach ein aktiver Dienst von außen (oder aus dem
LAN) nicht mehr erreichbar, gilt Folgendes:

- Die Firewall wird **nicht** aktiviert, es wird **keine** Regel angewendet, **kein** Port geschlossen.
- Die Meldung nennt Dienst, Protokoll und Port, die fehlende Regel und einen Befehl zum Freigeben.
- Ein **Vorschlag** (vollständige Konfiguration) wird zur manuellen Prüfung gespeichert. Er wird nie
  automatisch übernommen, sondern nur mit seinem Hash (CLI) oder nach Passwort und MFA (Dashboard).

Eine Freigabe **hinzufügen** (`allow-port`, `allow-udp-port`) ist immer erlaubt, denn sie kann die
Erreichbarkeit nicht verschlechtern. Noch offene Blocker werden dabei gemeldet.

## Was erkannt wird

| Quelle | Was daraus wird |
|---|---|
| `/proc/net/tcp`, `tcp6` | lauschende TCP-Dienste mit Bind-Adresse (nur lokal / LAN / öffentlich) |
| `/proc/net/udp`, `udp6` | ungebundene UDP-Sockets (Server), auch Kernel-Sockets wie WireGuard |
| `/proc/<pid>/fd` | Prozess zum Socket (vollständig nur als root; der Agent läuft als root) |
| `docker-proxy`-Prozesse, `docker ps` | veröffentlichte Docker-Ports, Container, Compose-Projekt |
| `systemctl list-units` | laufende Dienste (Webserver, Postfix/Dovecot, DNS, WireGuard, OpenVPN, Docker …) |
| `wg show all listen-port`, `/etc/wireguard/*.conf`, `/sys/class/net` | WireGuard-Port je Schnittstelle |
| `/opt/mailcow-dockerized`, Container `mailcowdockerized-*` | Mailcow (prüft alle nötigen Ports) |
| `.env` (`PORT`, `DASHBOARD_BIND_ADDRESS`), sshd-Sockets | Dashboard und SSH-Ports |

Jeder andere UDP-Dienst (zum Beispiel ein Spiele- oder Anwendungsserver wie „node64“) wird über
seinen lauschenden Socket erkannt und mit dem Prozessnamen gemeldet. Die Erkennung hängt nicht
am Namen. Nicht als Dienst gelten nur die zufälligen Quellports bekannter Resolver und Zeitdienste
(named, unbound, systemd-resolved, chronyd …) sowie der DHCP-Client (UDP 68/546).

## Standardfreigaben und ausdrückliche Dienste

**Geschützt** bedeutet hier nicht automatisch **öffentlich geöffnet**. Immer zugelassen wird
zuerst Loopback; dadurch funktioniert lokales DNS (zum Beispiel systemd-resolved auf
`127.0.0.53`) auch dann, wenn kein öffentlicher DNS-Dienst konfiguriert ist.

- **SSH:** 22, `SERVNIX_SSH_PORT`, `sshPorts` und jeder Port, auf dem `sshd` lauscht (eigene Regel, begrenzt auf 10 neue Verbindungen/min)
- **Dashboard-Port:** nur, wenn das Dashboard nicht nur lokal gebunden ist (Standard `127.0.0.1`: keine öffentliche Regel nötig)
- **Website:** TCP 80, 443 und UDP 443 (HTTP/3) als Standardfreigaben
- **Mail:** TCP 25, 110, 143, 465, 587, 993, 995, 4190 als Standardfreigaben
- **DNS:** TCP/UDP 53 und TCP 853 **nur** mit `services: ["dns"]` oder ausdrücklich eingetragenen Ports
- **Adressen:** Loopback, bestehende Verbindungen, LAN-Bereiche (10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, fc00::/7, fe80::/10) und die Management-Allowlist (`GUARD_ALLOWLIST`/`SHIELD_ALLOW`). Sie stehen vor der Blockliste und werden nie verworfen.

Die Standardfreigaben für Website und Mail sind nicht per `block-port` entfernbar. DNS ist
nicht geschützt, solange es nicht ausdrücklich konfiguriert ist; ein nicht benötigter DNS-Port
wird daher nicht automatisch öffentlich geöffnet.

## Konfiguration (`/etc/nftables.servnix/config.json`, nur root, 0600)

```json
{
  "version": 1,
  "tcpPorts": [8080],
  "udpPorts": [51820, 7777],
  "services": ["wireguard"],
  "sshPorts": [2222],
  "trustedNetworks": ["10.8.0.0/24", "192.168.1.0/24"],
  "internal": [{ "proto": "tcp", "port": 3306, "from": ["10.8.0.0/24"] }],
  "acknowledged": [{ "proto": "udp", "port": 5000, "note": "bewusst nicht öffentlich" }],
  "containerForward": true,
  "bridges": ["docker0", "br-*"]
}
```

| Feld | Bedeutung |
|---|---|
| `tcpPorts`, `udpPorts` | zusätzlich **öffentlich** erlaubte Ports; für DNS nur bei ausdrücklicher Absicht |
| `services` | benannte Dienste: `web`, `mail`, `mailcow`, `dns`, `wireguard` (51820), `openvpn`, `tailscale`, `ntp`, `ipsec`; `dns` öffnet 53 TCP/UDP und 853 ausdrücklich |
| `sshPorts` | weitere SSH-Ports |
| `trustedNetworks` | Netze mit vollem Zugriff. Fehlt das Feld, gelten die LAN-Bereiche. Netze breiter als /8 (IPv4) bzw. /16 (IPv6) werden abgelehnt |
| `internal` | **interne** Dienste: nur aus privaten/LAN-, VPN-, Loopback- oder Link-Local-Netzen erreichbar; oeffentliche Netze werden abgelehnt |
| `acknowledged` | Dienst soll ausdrücklich **nicht** erreichbar sein (der Nutzer hat entschieden) |
| `containerForward`, `bridges` | Weiterleitung für Docker/Mailcow (`docker0`, `br-*`, Mailcow nutzt `br-mailcow`) |

Unbekannte Felder, ungültige Ports, zu breite Netze, eine kaputte Datei, ein Symlink oder eine für
andere schreibbare Datei führen dazu, dass **nichts** angewendet wird (fail-closed). Weiterhin
gelten die bisherigen Variablen `SERVNIX_ALLOW_TCP_PORTS`, `SERVNIX_SSH_PORT`,
`SERVNIX_FORWARD_BRIDGES` und `SERVNIX_ALLOW_CONTAINER_FORWARD=0`. Eine alte Portliste (`allowed-tcp-ports`) wird nur als Übergang gelesen: DNS (53/853)
und TCP 8443 werden daraus nie automatisch öffentlich freigegeben. Außerdem werden sonstige
alte Port-Einträge nur weiterverwendet, wenn der Dienst beim Vorprüfen tatsächlich öffentlich
lauscht. Für dauerhafte Freigaben bitte `config.json` verwenden.

## Befehle

```bash
sudo ./scripts/servnix-firewall.sh preflight          # nur prüfen
sudo ./scripts/servnix-firewall.sh dry-run            # prüfen + Regelwerk anzeigen, nichts ändern
sudo ./scripts/servnix-firewall.sh enable --confirm-within 120
sudo ./scripts/servnix-firewall.sh confirm <token>    # innerhalb der Frist bestätigen
sudo ./scripts/servnix-firewall.sh rollback           # Stand vor der letzten Änderung
sudo ./scripts/servnix-firewall.sh dry-run-proposal   # gespeicherten Vorschlag prüfen
sudo ./scripts/servnix-firewall.sh apply-proposal <hash> --confirm-within 120
sudo ./scripts/servnix-firewall.sh allow-udp-port 51820
sudo ./scripts/servnix-firewall.sh allow-internal tcp 3306 10.8.0.0/24
sudo ./scripts/servnix-firewall.sh block-internal tcp 3306 10.8.0.0/24
sudo ./scripts/servnix-firewall.sh acknowledge udp 5000
sudo ./scripts/servnix-firewall.sh install --confirm-within 120   # zusätzlich Boot-Dienst + sysctl
```

Exit-Code 3 bedeutet: Die Vorprüfung hat die Änderung verweigert, es wurde nichts angewendet.

## Anwenden, Rollback, Bestätigungsfrist

1. Das Regelwerk wird als **eine** nft-Transaktion erzeugt. Sie ersetzt die Tabelle, statt Regeln
   anzuhängen, und übernimmt die gesperrten IPs der Blockliste.
2. Prüfung mit `nft -c`, dann Sicherung des aktuellen Stands (Tabelle, `config.json`, Boot-Datei).
3. Anwenden, danach Nachprüfung (Regelanzahl, TCP-/UDP-Mengen). Bei einem Fehler: automatischer Rollback.
4. Mit `--confirm-within S` (30–3600) wird ohne `confirm` automatisch zurückgerollt. Die Boot-Datei
   wird erst nach der Bestätigung ersetzt. Ein Neustart vor der Bestätigung lädt also den alten
   Stand. Startet der Agent neu, nachdem die Frist abgelaufen ist, rollt er ebenfalls zurück.

Das Dashboard wendet selbst nichts an. Es legt geprüfte Aufträge in die Warteschlange des
Agenten, und der Agent prüft vor jeder Änderung erneut. Vorschläge aus dem Dashboard laufen
immer mit 120 Sekunden Frist.

## Dashboard

Die Karte **Firewall-Vorprüfung** zeigt den letzten Snapshot des Agenten (beim Start und alle
5 Minuten, nur lesend):

- alle erkannten Dienste mit ihrer Erreichbarkeit nach der Aktivierung
- Blocker mit fehlender Regel und Befehl
- Hinweise, insbesondere öffentlich gebundene, aber nicht ausdrücklich benötigte Dienste
- den Vorschlag

Freigeben können nur Administratoren im Session-Modus, mit Passwort und gegebenenfalls MFA.

Zusätzlich gibt es oben im Dashboard die **Befehlsleiste** (auch mit `Ctrl/Cmd+K`). Sie enthält
nur fest definierte Servnix-Aktionen: Status und Vorprüfung lesen, öffentliche TCP-/UDP-Ports
freigeben oder entfernen, Ports auf bestimmte interne Netze begrenzen sowie Firewall
installieren, aktivieren oder deaktivieren. Es gibt dort **keine freie Shell**. Jede Änderung
läuft über die Agent-Warteschlange, wird erneut vorgeprüft und verlangt eine ausdrückliche
Bestätigung sowie Passwort und MFA, falls aktiviert.

Im Firewall-Bereich gibt es zusätzlich Schnellaktionen für **TCP öffentlich**, **UDP öffentlich**
und **nur intern**. Das Protokoll kann beim manuellen Portfeld ausgewählt werden. „Öffentlich“
heißt dabei wirklich aus dem Internet erreichbar; „intern“ akzeptiert nur private, LAN-, VPN-,
Loopback- oder Link-Local-Netze. Servnix ist damit für die eigenen unterstützten Firewall-
Funktionen ähnlich bequem bedienbar wie ein Firewall-Control-Panel, ersetzt aber keine vollständige
Sophos-Appliance mit zentraler Verwaltung vieler fremder Geräte.

Der **Honeypot** ist an denselben sicheren Ablauf angebunden: Beim Einschalten über das Dashboard
wird der Köder im root-Agenten auf `0.0.0.0:<HONEYPOT_PORT>` gestartet und seine TCP-Regel nach
erfolgreicher Vorprüfung automatisch öffentlich freigegeben. Die feste/öffentliche Server-IP und
der Port werden im Honeypot-Panel angezeigt. Beim Ausschalten stoppt der Agent den Prozess und
entfernt die zugehörige Regel. Das Einschalten braucht Admin, Passwort, MFA (falls aktiv) und eine
ausdrückliche Bestätigung; es läuft auch dann weiter, wenn das Dashboard oder der SSH-Tunnel
geschlossen wird. Eine von `.env` oder systemd fest vorgegebene `HONEYPOT_ENABLE`-/`HONEYPOT_PORT`-
Konfiguration bleibt absichtlich gesperrt und muss dort geändert werden.

Die Netzwerk-Karte zeigt **Download** (eingehend) und **Upload** (ausgehend) als aktuellen
Server-Durchsatz aus `/proc/net/dev`. Das ist eine Live-Verkehrsanzeige, kein externer
Internet-Leitungstest oder eine garantierte Provider-Geschwindigkeit.

Eine interne Regel wie `tcp 3306 aus 10.8.0.0/24` öffnet den Port nicht im Internet. Nur private/LAN-,
VPN-, Loopback- und Link-Local-Netze sind dafür zulässig. Sie wird
als `internal` in `config.json` gespeichert und nur für die genannten Netze gerendert.
Loopback und bestehende Verbindungen bleiben davon unabhängig erhalten.

## Lockdown (Servnix Shield)

Der Lockdown ist eine zweite, höher priorisierte Tabelle. Sie lässt **nur** die Allowlist,
Loopback und bestehende Verbindungen herein. **Website, Mail, ggf. DNS, WireGuard und Docker-Ports sind
dann für alle anderen nicht erreichbar.** Servnix verspricht nicht, dass sie erreichbar bleiben.

- Das Dashboard zeigt das dauerhaft an und verlangt vor dem Lockdown eine ausdrückliche
  Bestätigung mit Liste der betroffenen Dienste.
- Die API antwortet ohne `{ "confirm": true, "acknowledge": "public-services-unavailable" }` mit 428.
- Automatisch wird er nur ausgelöst, wenn beides ausdrücklich eingeschaltet ist: `SHIELD_AUTO=true`
  **und** `PROTECTION_MODE=full_auto` oder `emergency`. Standard: `SHIELD_AUTO=false`,
  `PROTECTION_MODE=recommend`, also nie automatisch.

## Grenzen

- Erkannt wird, was **jetzt** lauscht. Ein Dienst, der gerade gestoppt ist, fehlt in der Prüfung.
- Eine öffentlich gebundene Anwendung, die nicht ausdrücklich konfiguriert ist, erscheint als
  Blocker und als Warnung. Das gilt zum Beispiel für Mailcow auf TCP 8443 und für Node64-Ports.
  Servnix öffnet solche Ports nicht automatisch.
- Die alte `allowed-tcp-ports`-Datei öffnet keine ungenutzten Ports mehr; ihre alten DNS- und
  8443-Einträge werden ignoriert. Für einen absichtlichen öffentlichen DNS-Dienst oder 8443
  muss eine neue `config.json` bzw. eine explizite Portfreigabe angelegt werden.
  Die Vorprüfung deshalb bei laufenden Diensten ausführen.
- Ohne root (Dashboard) fehlt die Prozess-Zuordnung. Die Portprüfung selbst ist vollständig, der
  Agent prüft als root.
- Docker-Veröffentlichungen über eigene Bridge-Namen, die weder `docker0` noch `br-*` heißen, müssen
  in `bridges` stehen (es erscheint ein Hinweis).
- Die SSH-Begrenzung (10/min) und die TCP-Begrenzung (200 neue Verbindungen/s) gelten global, nicht
  je Quelle. Allowlist und LAN sind davon ausgenommen.
- Der Boot-Dienst lädt den zuletzt bestätigten Stand ohne neue Vorprüfung, weil beim Booten noch
  nicht alle Dienste lauschen.
