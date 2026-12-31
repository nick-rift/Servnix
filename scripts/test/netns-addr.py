# Setzt im aktuellen (abgeschotteten) Netzwerk-Namespace lo hoch und fuegt Testadressen als lo:N hinzu.
# Nur fuer scripts/test/fresh-install-test.sh (ohne iproute2).
import socket, fcntl, struct, sys
SIOCGIFFLAGS, SIOCSIFFLAGS, SIOCSIFADDR, SIOCSIFNETMASK = 0x8913, 0x8914, 0x8916, 0x891c
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
def flags_up(name):
    ifr = struct.pack('16sh', name.encode(), 0)
    f = struct.unpack('16sh', fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack('16sh', name.encode(), f | 0x1))
def addr(name, ip, mask='255.255.255.255'):
    for req, a in ((SIOCSIFADDR, ip), (SIOCSIFNETMASK, mask)):
        sa = struct.pack('HH4s8x', socket.AF_INET, 0, socket.inet_aton(a))
        fcntl.ioctl(s, req, struct.pack('16s', name.encode()) + sa)
flags_up('lo')
for i, ip in enumerate(sys.argv[1:], 1):
    addr(f'lo:{i}', ip); flags_up(f'lo:{i}')
print('ok')
