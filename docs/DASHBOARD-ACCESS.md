# Dashboard-Zugriff: lokal, Heimnetz, VPN, Reverse-Proxy

Das Dashboard ist eine Verwaltungsoberfläche mit Schreibrechten auf die Firewall-
Warteschlange. Es gehört **nie ungefiltert ins Internet** und läuft **nie ohne
Anmeldung** außerhalb von `127.0.0.1`.

## Einstellungen (`.env`)

| Variable | Standard | Bedeutung |
|---|---|---|
| `DASHBOARD_BIND_ADDRESS` | `HOST`, sonst `127.0.0.1` | Interface, an das das Dashboard bindet |
| `DASHBOARD_PORT` | `PORT`, sonst `3000` | Port |
| `DASHBOARD_ALLOWED_NETWORKS` | leer = private Netze | IPs/CIDRs, die zugreifen dürfen; Loopback ist immer erlaubt |
| `DASHBOARD_PUBLIC_ACCESS` | `false` | `false`: Anfragen von öffentlichen IPs → 403, auch über einen Proxy |

Private Netze sind `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`
(CGNAT, z. B. Tailscale), `fc00::/7` und `fe80::/10`. Die Prüfung läuft vor allem
anderen; abgewiesene Anfragen bekommen `403` ohne Hinweis auf die Konfiguration.
Anmeldung, MFA, Rollen, CSRF-/Origin-Prüfung und Sessions bleiben immer aktiv.

**Startverweigerung:** ungültige Werte (keine IP, Port außerhalb 1–65535, kaputte
CIDR-Einträge, `DASHBOARD_PUBLIC_ACCESS` nicht `true`/`false`) oder ein Bind außerhalb
von Loopback **ohne** konfigurierte Anmeldung (`AUTH_MODE=session` oder
`DASHBOARD_PASSWORD_HASH`) → das Dashboard startet nicht und nennt den Grund.

**Warnung bei allen Interfaces:** Bei `0.0.0.0` oder `::` schreibt das Dashboard beim
Start: *„Listening on all interfaces can expose the dashboard to the internet.“*

## 1. Nur lokal + SSH-Tunnel (Standard, am sichersten)

```bash
# .env
DASHBOARD_BIND_ADDRESS=127.0.0.1
# vom eigenen Rechner:
ssh -L 3000:localhost:3000 <benutzer>@<server>
# Browser: http://localhost:3000
```

## 2. Über die interne IP im Heimnetz

```bash
ip -4 addr show            # interne Adresse des Servers ermitteln, z. B. 192.168.1.50
# .env
AUTH_MODE=session
DASHBOARD_BIND_ADDRESS=192.168.1.50
DASHBOARD_ALLOWED_NETWORKS=192.168.1.0/24
DASHBOARD_PUBLIC_ACCESS=false
sudo systemctl restart servnix-dashboard
# Browser im Heimnetz: http://192.168.1.50:3000
```

Die Adresse oben ist ein Beispiel – Servnix enthält keine feste IP. Am Router darf für
diesen Port **keine** Portweiterleitung bestehen.

**Firewall-Freigabe nur für das Heimnetz** (ufw):

```bash
sudo ufw allow from 192.168.1.0/24 to any port 3000 proto tcp
sudo ufw status numbered
```

Ist die **Servnix-Firewall** (`servnix-firewall.sh`, nftables, Default-Deny) aktiv, wirkt
ufw nicht; dann den Port über `SERVNIX_ALLOW_TCP_PORTS="22,80,443,3000"` öffnen und neu
installieren – die Netzprüfung des Dashboards weist Anfragen von außerhalb der erlaubten
Netze weiterhin ab.

Ohne TLS gehen Passwort und Session-Cookie im Heimnetz unverschlüsselt über die
Leitung. Für mehr als ein vertrauenswürdiges Heimnetz: VPN oder Reverse-Proxy mit TLS.

## 3. Über ein VPN (WireGuard, Tailscale)

```bash
# Beispiel WireGuard-Netz 10.8.0.0/24, Server-Adresse im VPN 10.8.0.1
DASHBOARD_BIND_ADDRESS=10.8.0.1
DASHBOARD_ALLOWED_NETWORKS=10.8.0.0/24
# Tailscale (100.64.0.0/10): an die Tailscale-IP des Servers binden
```

Das Dashboard ist dann nur über den VPN-Tunnel erreichbar; das VPN übernimmt die
Verschlüsselung.

## 4. Hinter einem Reverse-Proxy (nginx) mit TLS

```bash
# .env – Dashboard bleibt lokal, nur der Proxy spricht mit ihm
DASHBOARD_BIND_ADDRESS=127.0.0.1
TRUSTED_PROXIES=127.0.0.1
DASHBOARD_ALLOWED_NETWORKS=192.168.1.0/24,10.8.0.0/24   # wer über den Proxy darf
DASHBOARD_PUBLIC_ACCESS=false
SESSION_COOKIE_SECURE=true
```

```nginx
server {
    listen 443 ssl;
    server_name dashboard.example.internal;
    # ssl_certificate / ssl_certificate_key …
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

Mit `TRUSTED_PROXIES` wertet das Dashboard die weitergereichte Client-Adresse aus und
prüft **diese** gegen die erlaubten Netze. Ohne `TRUSTED_PROXIES` sieht es nur den Proxy
(127.0.0.1) und lässt alles durch, was der Proxy durchlässt – dann muss der Proxy selbst
filtern (`allow 192.168.1.0/24; deny all;`).

`DASHBOARD_PUBLIC_ACCESS=true` nur, wenn das Dashboard bewusst aus dem Internet erreichbar
sein soll – dann ausschließlich mit TLS, `AUTH_MODE=session`, MFA für alle Admins und
möglichst mit einer eigenen `DASHBOARD_ALLOWED_NETWORKS`-Liste.

## Nicht tun

- Dashboard per Portweiterleitung am Router veröffentlichen.
- `0.0.0.0` ohne Firewall-Regel, die den Port auf das Heimnetz/VPN begrenzt.
- Basic-Modus ohne Passwort-Hash auf einem Netzwerk-Interface (startet nicht).
