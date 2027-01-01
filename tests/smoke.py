# SPDX-License-Identifier: GPL-2.0-only
"""Smoke test against the running service (run as a user in group netobserve).
Checks capture, naming and process attribution on real traffic: curl -> example.com must appear with
its name and the process 'curl'.
Usage: python3 -I tests/smoke.py [--no-geo] [socket]
  --no-geo   skip the map-location check (no GeoIP database installed, e.g. in CI)"""
import socket, subprocess, sys, time
args = [a for a in sys.argv[1:] if a != '--no-geo']
no_geo = '--no-geo' in sys.argv[1:]
path = args[0] if args else '/run/net-observe/net-observe.sock'

def ask(cmd):
    s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(path)
    s.sendall(cmd.encode() + b'\n'); buf = b''
    while not buf.endswith(b'END\n'):
        chunk = s.recv(65536)
        if not chunk: break
        buf += chunk
    s.close(); return buf.decode(errors='replace').splitlines()

ok = True
def check(name, cond, detail=''):
    global ok; ok &= bool(cond)
    print(('PASS ' if cond else 'FAIL ') + name + (f'  ({detail})' if detail else ''))

check('service answers PING', ask('PING')[0] == 'PONG')
t0 = time.time()
subprocess.run(['curl', '-s', '-o', '/dev/null', 'https://example.com'], check=False)
time.sleep(1.0)                      # must show up within 1 s
lines = ask('SNAP 60')
hosts, cur = [], None
for l in lines:
    f = l.split('\t')
    if f[0] == 'H': cur = {'ip': f[1], 'loc': f[2], 'names': f[7], 't': []}; hosts.append(cur)
    elif f[0] == 'T' and cur: cur['t'].append(f)
ex = [h for h in hosts if 'example.com' in h['names']]
check('example.com resolved to a host (DNS or SNI)', ex, f"{len(hosts)} hosts in snapshot")
if ex:
    h = ex[0]
    # one target per program: find curl's TCP 443 row
    t443 = [t for t in h['t'] if t[2] == '443' and t[1] == '6']
    check('TCP 443 target exists', t443)
    mine = [t for t in t443 if 'curl(' in t[12]]
    check('owner is curl', mine, ' | '.join(t[12] for t in t443))
    if mine:
        t = mine[0]
        check('connection counted', int(t[5]) >= 1, f'conns={t[5]}')
        check('packets both ways', int(t[6]) > 0 and int(t[7]) > 0, f'in={t[6]} out={t[7]}')
    if not no_geo:
        check('has a map location', h['loc'] == '1')
print('\nALL PASS' if ok else '\nSOME CHECKS FAILED')
sys.exit(0 if ok else 1)
