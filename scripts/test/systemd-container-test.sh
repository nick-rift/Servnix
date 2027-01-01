#!/usr/bin/env bash
###############################################################################
# Servnix – Installation unter ECHTEM systemd testen (Wegwerf-Container).
#
#   sudo bash scripts/test/systemd-container-test.sh
#   sudo SUITE=resolute bash scripts/test/systemd-container-test.sh   (Ubuntu 26.04)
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
SUITE="${SUITE:-noble}"   # noble = Ubuntu 24.04, resolute = Ubuntu 26.04
M=/var/lib/machines/servnix-test-${SUITE}
NFT0="$(nft list ruleset 2>/dev/null | sha256sum)"
[ "$(id -u)" -eq 0 ] || { echo "Bitte als root in einer Testumgebung." >&2; exit 1; }
command -v debootstrap >/dev/null && command -v systemd-nspawn >/dev/null || { echo "debootstrap und systemd-container installieren." >&2; exit 1; }

rm -rf "$M"
# Aeltere debootstrap-Versionen kennen neue Ubuntu-Namen nicht: dann das generische Ubuntu-Skript nehmen.
DBS=""; [ -e "/usr/share/debootstrap/scripts/$SUITE" ] || DBS=/usr/share/debootstrap/scripts/gutsy
# shellcheck disable=SC2086
debootstrap --include=systemd,systemd-sysv,dbus,sudo,git,ca-certificates,curl,gnupg,python3 "$SUITE" "$M" http://archive.ubuntu.com/ubuntu $DBS >/dev/null || exit 1
echo "RESULT ok   Basissystem: $(. "$M/etc/os-release"; echo "$PRETTY_NAME")"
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

NSLOG="$(mktemp)"
boot() {
  (systemd-nspawn -q --register=no --keep-unit -D "$M" -b >"$NSLOG" 2>&1 &); sleep 20
  local np; np="$(pgrep -f "systemd-nspawn -q --register=no --keep-unit -D $M" | head -1)"
  L=""; [ -n "$np" ] && L="$(pgrep -P "$np" | head -1)"
  if [ -z "$L" ]; then
    # Ohne laufenden Container darf kein Test als bestanden gelten.
    echo "RESULT FAIL Container bootet nicht mit systemd. Letzte Meldungen:"
    sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' "$NSLOG" | grep -vE '^\s*$' | tail -5 | sed 's/^/      /'
    grep -q "cgroup v1" "$NSLOG" && echo "      Hinweis: Dieses systemd braucht cgroup v2; der Testrechner hat nur cgroup v1."
    rm -f "$NSLOG"; exit 1
  fi
}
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
rm -f "$NSLOG"
EXPECTED=19
echo "Ergebnis: $OKS ok, $FAILS fehlgeschlagen (erwartet: $EXPECTED ok)"
[ "$FAILS" -eq 0 ] && [ "$OKS" -ge "$EXPECTED" ]
