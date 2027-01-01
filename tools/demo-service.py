#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Demo service: answers the UI's socket protocol with made-up traffic.

Lets you work on the UI without root, eBPF or a real capture:

    python3 tools/demo-service.py /tmp/netobs-demo.sock &
    ./build/netobs-ui /tmp/netobs-demo.sock

All data below is invented. Counters grow a little on every snapshot so the
live arrows move. Protocol: docs/PROTOCOL.md
"""
import os
import random
import socket
import sys
import threading
import time

HOME = (52.5200, 13.4050)          # where "home laptop" is drawn (Berlin, as an example)

# ip, has_loc, lat, lon, country, city, names, targets
# target: proto, port, inbound, label, conns, pkts_in, pkts_out, bytes_in, bytes_out, programs
HOSTS = [
    ("160.79.104.10", 1, 37.7749, -122.4194, "US", "San Francisco",
     "claude.ai,api.anthropic.com",
     [(17, 443, 0, "QUIC?", 4, 2020, 1354, 1500000, 585000, "firefox(4120)"),
      (6, 443, 0, "HTTPS?", 9, 1400, 1700, 180000, 900000, "claude(5230)"),
      (6, 443, 0, "HTTPS?", 4, 438, 485, 44000, 300000, "firefox(4120)")]),
    ("142.250.185.78", 1, 37.4220, -122.0841, "US", "Mountain View",
     "www.google.com,fonts.gstatic.com",
     [(17, 443, 0, "QUIC?", 5, 1243, 544, 1500000, 51800, "firefox(4120)"),
      (1, 0, 0, "ICMP", 1, 3, 3, 252, 252, "ping(6001)")]),
    ("140.82.121.4", 1, 50.1109, 8.6821, "DE", "Frankfurt am Main",
     "github.com,api.github.com",
     [(6, 443, 0, "HTTPS?", 5, 900, 700, 2100000, 80000, "git(6100)"),
      (6, 22, 0, "SSH?", 1, 300, 280, 400000, 30000, "ssh(6101)")]),
    ("185.15.59.224", 1, 52.3676, 4.9041, "NL", "Amsterdam",
     "en.wikipedia.org,upload.wikimedia.org",
     [(6, 443, 0, "HTTPS?", 3, 620, 310, 880000, 24000, "firefox(4120)")]),
    ("1.1.1.1", 1, -33.8688, 151.2093, "AU", "Sydney",
     "one.one.one.one",
     [(6, 853, 0, "DoT?", 2, 60, 60, 9000, 5000, "systemd-resolve(610)")]),
    ("203.0.113.50", 0, 0, 0, "-", "-", "-",
     [(17, 3478, 0, "STUN?", 1, 20, 20, 2400, 2400, "-")]),
    ("192.168.1.1", 0, 0, 0, "-", "-", "-",
     [(17, 53, 0, "DNS", 40, 80, 80, 12000, 6000, "systemd-resolve(610)")]),
    ("192.168.1.23", 0, 0, 0, "-", "-", "-",
     [(6, 8009, 0, "-", 2, 40, 38, 5200, 4100, "firefox(4120)")]),
]
LAN = [("192.168.1.1", "aa:bb:cc:00:00:01", "wlan0", "gw"),
       ("192.168.1.23", "aa:bb:cc:00:00:17", "wlan0", "-"),
       ("192.168.1.40", "aa:bb:cc:00:00:28", "wlan0", "-")]

lock = threading.Lock()
tick = 0


def grow():
    """Make a few targets busier so the UI draws arrows."""
    global tick
    tick += 1
    for h in random.sample(HOSTS, 2):
        i = random.randrange(len(h[7]))
        t = list(h[7][i])
        t[5] += random.randint(1, 20); t[6] += random.randint(1, 20)
        t[7] += random.randint(500, 60000); t[8] += random.randint(200, 20000)
        h[7][i] = tuple(t)


def snapshot():
    now = int(time.time())
    out = [f"M\t1\t{HOME[0]}\t{HOME[1]}\t3600", f"S\t{tick}\t10\t10\t10\t{len(HOSTS)}"]
    for ip, ok, lat, lon, cc, city, names, ts in HOSTS:
        out.append(f"H\t{ip}\t{ok}\t{lat:.4f}\t{lon:.4f}\t{cc}\t{city}\t{names}\t{tick}\t{tick}")
        for p, port, inb, lbl, c, pi, po, bi, bo, pr in ts:
            out.append(f"T\t{p}\t{port}\t{inb}\t{lbl}\t{c}\t{pi}\t{po}\t{bi}\t{bo}\t{now - 600}\t{now}\t{pr}")
    return "\n".join(out) + "\nEND\n"


def serve(conn):
    buf = b""
    with conn:
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                with lock:
                    if line.startswith(b"SNAP"):
                        grow()
                        reply = snapshot()
                    elif line.startswith(b"LAN"):
                        reply = "".join(f"L\t{ip}\t{mac}\t{dev}\t{gw}\n" for ip, mac, dev, gw in LAN) + "END\n"
                    elif line.startswith(b"PING"):
                        reply = "PONG\nEND\n"
                    else:
                        reply = "ERR unknown command\nEND\n"
                conn.sendall(reply.encode())


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/netobs-demo.sock"
    if os.path.exists(path):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.chmod(path, 0o600)
    srv.listen(4)
    print(f"demo service on {path}; run: ./build/netobs-ui {path}", flush=True)
    try:
        while True:
            c, _ = srv.accept()
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        os.unlink(path)


if __name__ == "__main__":
    main()
