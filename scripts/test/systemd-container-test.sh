#!/usr/bin/env bash
###############################################################################
# Servnix – Installation unter ECHTEM systemd testen (Wegwerf-Container).
#
#   sudo bash scripts/test/systemd-container-test.sh
#
# NUR auf einem Test-/Entwicklungsrechner ausfuehren. Benoetigt: debootstrap,
# systemd-container (systemd-nspawn), Internet fuer apt/npm. Baut ein frisches
# Ubuntu 24.04 unter /var/lib/machines/servnix-test, bootet es mit systemd als
# PID 1 und prueft darin: install.sh --with-deps mit Diensten, systemd-analyze
# verify, Benutzer/Capabilities der Dienste, Neustart nach Absturz, Agent-Zustand,
# Login, backup.sh/restore.sh, update.sh + Rollback, Neustart des Containers
# (Autostart), uninstall.sh ohne und mit --purge.
#
# Hinweis: Der Container teilt sich das Netz mit dem Host (fuer apt/npm). Das
# Skript richtet keine Firewall ein; es vergleicht die nftables des Hosts vorher
# und nachher. Node.js wird, falls NODE_FROM_HOST=1, aus dem Host kopiert (z. B.
# wenn deb.nodesource.com nicht erreichbar ist) – dann ist der NodeSource-Teil
# von --with-deps NICHT geprueft.
###############################################################################
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
M=/var/lib/machines/servnix-test
NFT0="$(nft list ruleset 2>/dev/null | sha256sum)"
[ "$(id -u)" -eq 0 ] || { echo "Bitte als root in einer Testumgebung." >&2; exit 1; }
command -v debootstrap >/dev/null && command -v systemd-nspawn >/dev/null || { echo "debootstrap und systemd-container installieren." >&2; exit 1; }

rm -rf "$M"
debootstrap --include=systemd,systemd-sysv,dbus,sudo,git,ca-certificates,curl,gnupg,python3 noble "$M" http://archive.ubuntu.com/ubuntu >/dev/null || exit 1
rm -f "$M/etc/resolv.conf"; cp -L /etc/resolv.conf "$M/etc/resolv.conf"  # nach debootstrap ein Symlink; echo servnix-test > "$M/etc/hostname"
if [ "${NODE_FROM_HOST:-0}" = "1" ]; then
  NB="$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")"
  cp -a "$NB" "$M/opt/node"; rm -f "$M/opt/node/etc/npmrc"
  for b in node npm npx; do ln -sf "/opt/node/bin/$b" "$M/usr/local/bin/$b"; done
fi
mkdir -p "$M/root/src"; git -C "$SRC" archive HEAD | tar -x -C "$M/root/src"
# Proxy/CA des Hosts weiterreichen, falls gesetzt
{ [ -n "${HTTPS_PROXY:-}" ] && echo "export HTTPS_PROXY=$HTTPS_PROXY https_proxy=$HTTPS_PROXY NO_PROXY=localhost,127.0.0.1,::1"
  [ -n "${SSL_CERT_FILE:-}" ] && cp "$SSL_CERT_FILE" "$M/usr/local/share/ca-certificates/host-ca.crt" && echo "export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt"; } > "$M/root/env.sh"
cp "$SRC/scripts/test/systemd-container-inner.sh" "$M/root/inner.sh"

boot() { (systemd-nspawn -q --register=no --keep-unit -D "$M" -b >/dev/null 2>&1 &); sleep 20
  L="$(pgrep -P "$(pgrep -f "systemd-nspawn -q --register=no --keep-unit -D $M" | head -1)" | head -1)"; }
IN() { nsenter -t "$L" -m -u -i -p -n "$@"; }
LOG="$(mktemp)"
boot
IN bash /root/inner.sh phase1 | tee -a "$LOG"
IN systemctl poweroff; sleep 10
if ! grep -q "^RESULT FAIL" "$LOG"; then
  boot
  IN bash /root/inner.sh phase2 | tee -a "$LOG"
  IN systemctl poweroff; sleep 8
else
  echo "Phase 1 fehlgeschlagen – Neustart-/Deinstallations-Test uebersprungen."
fi
if [ "$(nft list ruleset 2>/dev/null | sha256sum)" = "$NFT0" ]; then echo "RESULT ok   nftables des Hosts unveraendert" | tee -a "$LOG"
else echo "RESULT FAIL nftables des Hosts veraendert" | tee -a "$LOG"; fi
echo "Container: $M (loeschen mit rm -rf $M)"
FAILS=$(grep -c "^RESULT FAIL" "$LOG"); OKS=$(grep -c "^RESULT ok" "$LOG"); rm -f "$LOG"
echo "Ergebnis: $OKS ok, $FAILS fehlgeschlagen"; [ "$FAILS" -eq 0 ]
