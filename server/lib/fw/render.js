'use strict';
/**
 * fw/render.js – erzeugt das nftables-Regelwerk der Servnix-Firewall aus einem Plan.
 *
 * Ausgabe ist EINE nft-Transaktion ("nft -f" wendet sie ganz oder gar nicht an):
 *   table inet servnix_fw          (legt die Tabelle an, falls sie fehlt)
 *   delete table inet servnix_fw   (entfernt die alte Fassung – kein Anhaengen von Duplikaten)
 *   table inet servnix_fw { ... }  (neue Fassung, gesperrte IPs werden uebernommen)
 *
 * Reihenfolge in der input-Kette:
 *   Loopback -> bestehende Verbindungen -> vertrauenswuerdige Netze/Allowlist (vor der
 *   Blockliste: geschuetzte Adressen werden nie verworfen) -> Blockliste -> Scan-Muster ->
 *   ICMP/ICMPv6 (inkl. Nachbarerkennung, sonst faellt IPv6 aus) -> SSH -> oeffentliche
 *   TCP-/UDP-Ports -> interne Dienste -> protokollieren und verwerfen.
 */

const net = require('net');

const TABLE = 'servnix_fw';

function setOf(items) { return items.length ? `{ ${items.join(', ')} }` : null; }

function splitFamilies(cidrs) {
  const v4 = []; const v6 = [];
  for (const c of cidrs) (net.isIPv4(String(c).split('/')[0]) ? v4 : v6).push(c);
  return { v4, v6 };
}

function render(plan, { blackhole = { v4: [], v6: [] } } = {}) {
  const trusted = splitFamilies(plan.trusted);
  const L = [];
  const p = (s = '') => L.push(s);
  p('# Servnix-Firewall – erzeugt von server/lib/fw/render.js. Nicht von Hand aendern:');
  p('# Aenderungen ueber scripts/servnix-firewall.sh (mit Vorpruefung und Rollback).');
  p(`table inet ${TABLE}`);
  p(`delete table inet ${TABLE}`);
  p(`table inet ${TABLE} {`);
  const set = (name, type, elems, flags = 'interval') => {
    p(`    set ${name} {`);
    p(`        type ${type}`);
    if (flags) p(`        flags ${flags}`);
    if (elems.length) p(`        elements = { ${elems.join(', ')} }`);
    p('    }');
    p();
  };
  set('blackhole_v4', 'ipv4_addr', blackhole.v4 || []);
  set('blackhole_v6', 'ipv6_addr', blackhole.v6 || []);
  set('trusted_v4', 'ipv4_addr', trusted.v4);
  set('trusted_v6', 'ipv6_addr', trusted.v6);
  set('tcp_public', 'inet_service', plan.tcpPublic.map(String), null);
  set('udp_public', 'inet_service', plan.udpPublic.map(String), null);

  p('    chain input {');
  p('        type filter hook input priority 0; policy drop;');
  p('        iif "lo" accept');
  p('        ct state established,related accept');
  p('        ct state invalid drop');
  p('        # geschuetzte Adressen (LAN, Allowlist) vor der Blockliste');
  p('        ip saddr @trusted_v4 accept');
  p('        ip6 saddr @trusted_v6 accept');
  p('        ip saddr @blackhole_v4 drop');
  p('        ip6 saddr @blackhole_v6 drop');
  p('        tcp flags & (fin|syn|rst|psh|ack|urg) == 0 drop comment "null-scan"');
  p('        tcp flags & (fin|syn) == (fin|syn) drop comment "syn-fin-scan"');
  p('        tcp flags & (syn|rst) == (syn|rst) drop comment "syn-rst-scan"');
  p('        icmp type echo-request limit rate 5/second accept');
  p('        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit, mld-listener-query, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept');
  p('        icmpv6 type echo-request limit rate 5/second accept');
  p(`        tcp dport ${setOf(plan.sshPorts.map(String))} ct state new limit rate 10/minute burst 5 packets accept comment "ssh"`);
  p('        tcp dport @tcp_public ct state new limit rate 200/second burst 50 packets accept comment "tcp-public"');
  p('        udp dport @udp_public accept comment "udp-public"');
  for (const i of plan.internal || []) {
    const f = splitFamilies(i.from);
    if (f.v4.length) p(`        ip saddr ${setOf(f.v4)} ${i.proto} dport ${i.port} accept comment "internal"`);
    if (f.v6.length) p(`        ip6 saddr ${setOf(f.v6)} ${i.proto} dport ${i.port} accept comment "internal"`);
  }
  p('        ct state new log prefix "servnix-scan-attempt: " flags all drop comment "logged-scan-attempt"');
  p('        counter comment "dropped-by-default-deny"');
  p('    }');
  p();
  p('    chain forward {');
  p('        type filter hook forward priority 0; policy drop;');
  p('        ct state established,related accept');
  p('        ct state invalid drop');
  if (plan.containerForward) {
    for (const b of plan.bridges) {
      p(`        iifname "${b}" accept`);
      p(`        oifname "${b}" accept`);
    }
  }
  p('    }');
  p();
  p('    chain output {');
  p('        type filter hook output priority 0; policy accept;');
  p('    }');
  p('}');
  return L.join('\n') + '\n';
}

/** Anzahl der Regeln in der input-Kette laut Regelwerk (fuer die Pruefung nach dem Anwenden). */
function expectedInputRules(plan) {
  let n = 18; // feste Regeln der input-Kette (siehe render), inkl. Zaehler
  for (const i of plan.internal || []) { const f = splitFamilies(i.from); n += (f.v4.length ? 1 : 0) + (f.v6.length ? 1 : 0); }
  return n;
}

module.exports = { render, expectedInputRules, TABLE };
