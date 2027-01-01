'use strict';
/**
 * fw/catalog.js – feste Tabellen der Servnix-Firewall: oeffentliche Standardfreigaben,
 * geschuetzte Management-Ports, bekannte Dienste und Port-Bezeichnungen.
 *
 * DNS ist absichtlich KEINE oeffentliche Standardfreigabe. TCP/UDP 53 und TCP 853
 * kommen nur ueber eine ausdrueckliche Konfiguration (services: ["dns"] oder
 * explizite Ports) in das Regelwerk. Loopback wird unabhaengig davon in der
 * nftables-Input-Kette angenommen.
 */

const MAIL_TCP = Object.freeze([25, 110, 143, 465, 587, 993, 995, 4190]);
const WEB_TCP = Object.freeze([80, 443]);
const DNS_TCP = Object.freeze([53, 853]); // DNS und DNS-over-TLS
const DNS_UDP = Object.freeze([53]);
const WEB_UDP = Object.freeze([443]);     // HTTP/3 (QUIC)

/** Oeffentliche Standardfreigaben (SSH und Dashboard kommen zur Laufzeit dazu).
 * DNS steht hier absichtlich NICHT: oeffentlicher DNS muss ausdruecklich konfiguriert werden. */
const PUBLIC_DEFAULT = Object.freeze({
  tcp: Object.freeze([...new Set([...WEB_TCP, ...MAIL_TCP])].sort((a, b) => a - b)),
  udp: Object.freeze([...WEB_UDP].sort((a, b) => a - b)),
});

/** Rueckwaertskompatibler Name fuer die nicht abschaltbaren Standardfreigaben. */
const PROTECTED = PUBLIC_DEFAULT;

/** Netze, die standardmaessig als LAN gelten und immer Zugriff behalten. */
const DEFAULT_TRUSTED_NETWORKS = Object.freeze([
  '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16',
  'fc00::/7', 'fe80::/10',
]);

/** Bezeichnung bekannter Ports (nur Anzeige). */
const PORT_LABELS = Object.freeze({
  'tcp/22': 'SSH', 'tcp/25': 'SMTP (Mail)', 'tcp/53': 'DNS', 'udp/53': 'DNS', 'tcp/80': 'HTTP (Website)',
  'tcp/110': 'POP3 (Mail)', 'tcp/143': 'IMAP (Mail)', 'tcp/443': 'HTTPS (Website)', 'udp/443': 'HTTP/3 (Website)',
  'tcp/465': 'SMTPS (Mail)', 'tcp/587': 'Submission (Mail)', 'tcp/853': 'DNS over TLS', 'tcp/993': 'IMAPS (Mail)',
  'tcp/995': 'POP3S (Mail)', 'tcp/4190': 'Sieve (Mail)', 'udp/51820': 'WireGuard', 'udp/1194': 'OpenVPN',
  'tcp/1194': 'OpenVPN', 'udp/41641': 'Tailscale', 'udp/123': 'NTP', 'udp/3478': 'STUN/TURN', 'tcp/3478': 'STUN/TURN',
  'udp/500': 'IPsec (IKE)', 'udp/4500': 'IPsec (NAT-T)', 'udp/5353': 'mDNS', 'tcp/3306': 'MySQL/MariaDB',
  'tcp/5432': 'PostgreSQL', 'tcp/6379': 'Redis', 'tcp/27017': 'MongoDB', 'tcp/8080': 'HTTP (alternativ)',
  'tcp/8443': 'HTTPS (alternativ)', 'udp/19132': 'Minecraft Bedrock', 'tcp/25565': 'Minecraft', 'udp/27015': 'Game-Server (Source)',
});

/** Reine Client-Sockets, die nie einen eingehenden Dienst darstellen. */
const CLIENT_ONLY_UDP = Object.freeze(new Set([68, 546])); // DHCP-/DHCPv6-Client

/**
 * Bekannte systemd-Dienste -> Art und erwartete Ports (nur zur Einordnung und fuer Hinweise,
 * nie Grundlage einer Sperre; massgeblich sind die tatsaechlich lauschenden Sockets).
 */
const SYSTEMD_SERVICES = Object.freeze([
  { re: /^(ssh|sshd)\.service$/, kind: 'ssh', name: 'SSH', expect: [['tcp', 22]] },
  { re: /^(nginx|apache2|httpd|caddy|lighttpd|traefik|haproxy)\.service$/, kind: 'web', name: 'Webserver', expect: [['tcp', 80], ['tcp', 443]] },
  { re: /^(postfix|postfix@.*|exim4|opensmtpd)\.service$/, kind: 'mail', name: 'Mailserver (SMTP)', expect: [['tcp', 25], ['tcp', 465], ['tcp', 587]] },
  { re: /^dovecot\.service$/, kind: 'mail', name: 'Mailserver (IMAP/POP3)', expect: [['tcp', 143], ['tcp', 993], ['tcp', 110], ['tcp', 995], ['tcp', 4190]] },
  { re: /^(bind9|named|unbound|pdns|pdns-recursor|knot|knot-resolver|kresd@.*|dnsmasq|coredns|nsd)\.service$/, kind: 'dns', name: 'DNS-Server', expect: [['tcp', 53], ['udp', 53]] },
  { re: /^wg-quick@(.+)\.service$/, kind: 'wireguard', name: 'WireGuard', expect: [] },
  { re: /^(openvpn|openvpn@.*|openvpn-server@.*)\.service$/, kind: 'vpn', name: 'OpenVPN', expect: [['udp', 1194]] },
  { re: /^tailscaled\.service$/, kind: 'vpn', name: 'Tailscale', expect: [['udp', 41641]] },
  { re: /^(docker|containerd)\.service$/, kind: 'docker', name: 'Docker', expect: [] },
  { re: /^servnix-dashboard\.service$/, kind: 'dashboard', name: 'Servnix-Dashboard', expect: [] },
]);

/** Ports, die Mailcow nach aussen braucht. */
const MAILCOW_PORTS = Object.freeze([
  ['tcp', 25], ['tcp', 465], ['tcp', 587], ['tcp', 110], ['tcp', 995], ['tcp', 143], ['tcp', 993], ['tcp', 4190], ['tcp', 80], ['tcp', 443],
]);

/** Dienste, die per Name in der Konfiguration erlaubt werden koennen (services: [...]). */
const NAMED_SERVICES = Object.freeze({
  web: { tcp: [80, 443], udp: [443] },
  mail: { tcp: [...MAIL_TCP], udp: [] },
  mailcow: { tcp: [...MAIL_TCP, 80, 443], udp: [] },
  dns: { tcp: [53, 853], udp: [53] },
  wireguard: { tcp: [], udp: [51820] },
  openvpn: { tcp: [], udp: [1194] },
  tailscale: { tcp: [], udp: [41641] },
  ntp: { tcp: [], udp: [123] },
  ipsec: { tcp: [], udp: [500, 4500] },
});

function label(proto, port) {
  return PORT_LABELS[`${proto}/${port}`] || null;
}

module.exports = {
  MAIL_TCP, WEB_TCP, DNS_TCP, DNS_UDP, PUBLIC_DEFAULT, PROTECTED, DEFAULT_TRUSTED_NETWORKS, PORT_LABELS,
  CLIENT_ONLY_UDP, SYSTEMD_SERVICES, MAILCOW_PORTS, NAMED_SERVICES, label,
};
