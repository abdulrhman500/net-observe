# Architecture

Net-Observe has three parts:

1. **eBPF programs** (`bpf/netobs.bpf.c`), loaded into the kernel.
2. **`netobsd`** (`src/`), a root service that loads them, aggregates their counters and serves the results.
3. **`netobs-ui`** (`ui/`), a desktop app run by a normal user.

```
 kernel                          netobsd (root)                       netobs-ui (user)
 flows map  ──(batch read 4/s)──► store: hosts → targets → buckets ─┐
 owners map ──(lookup by cookie)─►   (who owns each flow)          ├─ SNAP ──► world map, LAN, stats
 events ring ─(DNS / TLS bytes)──► parse/ → names per IP           │  LAN
 /proc/net/arp, /proc/net/route ─► lan.c ───────────────────────────┘ (Unix socket, text)
                                   history.c ⇄ /var/lib/net-observe/history.bin
```

## 1. Kernel side

All programs only read. The two `cgroup_skb` programs **always return 1**; returning 0 would drop the packet.

| Program | Hook | Does |
|---|---|---|
| `no_egress`, `no_ingress` | `cgroup_skb` on the root cgroup (`/sys/fs/cgroup`) | Parse IPv4/IPv6 and TCP/UDP ports; add packets and bytes to `flows[5-tuple]`. On first sight of a flow, store its **socket cookie**. Counts `gso_segs` so one GSO/GRO super-packet counts as the real number of wire packets. Loopback is skipped. |
| same | same | UDP from port 53 (DNS answers) and the first TLS record to port 443 (ClientHello) are copied, at most 512 bytes, to the `events` ring buffer. |
| `no_tcp_connect`, `no_tcp_send`, `no_tcp_recv`, `no_udp_send`, `no_udp6_send`, `no_udp_recv`, `no_udp6_recv`, `no_ping_send`, `no_ping6_send`, `no_raw_send`, `no_raw6_send` | `fentry` on the kernel functions of the same name | These run in the calling process's context, so the current task is the real owner. Store `owners[cookie] = {pid, uid, comm}` the first time a socket is seen. |

Maps (`include/shared.h` has the structs):

| Map | Type | Key → value |
|---|---|---|
| `flows` | LRU hash, `capture.max_flows` entries | `flow_key` (family, proto, local/remote port, local/remote address) → `flow_val` (packets and bytes in/out, socket cookie) |
| `owners` | LRU hash, 65,536 | socket cookie → `owner` (pid, uid, process name of the thread-group leader) |
| `events` | ring buffer, 256 KB | `payload_ev` (DNS answer or TLS ClientHello bytes, remote address) |

`fentry` programs whose kernel function is missing on the running kernel are disabled at load time instead of failing the whole load.

## 2. The service: `netobsd`

Single-threaded, one `epoll` loop (`src/netobsd.c`): a 250 ms timer, the ring buffer, signals, the listening socket and up to 16 clients.

### Store (`src/store.c`)

```
host (remote IP) ── target ── bucket[retention / 10 s]   (ring, indexed by time / 10 s)
                 └─ target ── ...
```

- A **target** is *remote IP + remote port + transport + program*. Two programs talking to the same server are two targets, so every per-program number is exact.
- **Inbound** connections (a remote ephemeral port talking to a fixed local port) are grouped by the local service port and marked `inbound`.
- Every tick the whole `flows` map is read with `bpf_map_lookup_batch`. The difference from the previous tick is added to the current 10-second bucket. The first tick after start only records a baseline.
- **Owner lookup.** A flow's owner comes from `owners[cookie]`. A new flow's counts are held for up to 2 ticks (500 ms) while the owner is looked up, so they don't land under "unknown program". Host activity for the live arrows is not held.
- **Connections.** A new TCP flow counts as one. A UDP/ICMP flow counts as a new connection after 60 s of silence.
- **Sweep** (every 10 s): flows idle for 10 min (TCP) or 2 min (others) are removed from the kernel map; hosts older than the retention window are freed.

### Names (`src/parse/`)

DNS answers (A/AAAA records) and the TLS SNI field give hostnames per IP, at most 4 per IP. The parsers read bytes **only** through `src/parse/rd.h`, a bounds-checked reader. Names are cleaned to `[A-Za-z0-9._-]` (`name_sanitize`) before use. Both parsers are fuzzed (`make fuzz-run`).

### GeoIP (`src/geo.c`)

One lookup per new host in the local DB-IP Lite `.mmdb`. Private and other local addresses get no location. A result of exactly 0,0 is treated as "no location".

### LAN (`src/lan.c`)

Reads `/proc/net/arp` (neighbours) and `/proc/net/route` (default gateways). No packets are sent.

### History (`src/history.c`)

Every 60 s and on SIGTERM/SIGINT, all non-empty buckets inside the retention window are written to `history.file`, atomically: a new `mkstemp` file, `fsync`, `rename`, then `fsync` of the folder. On start the file is loaded and buckets older than the window are dropped. If the file would exceed `history.max_disk_mb`, the oldest minutes are dropped first. The file layout is documented at the top of `src/history.c`; every count and length is checked when loading.

## 3. The UI: `netobs-ui`

raylib, single file per concern:

| File | Does |
|---|---|
| `ui/main.c` | socket client (polls `SNAP` every 0.3 s), world map with clusters and live arrows, LAN tab, Stats tab, tooltips |
| `ui/stats.c` | pure aggregation: countries, cities, main domains, IPs (no raylib, unit-tested) |
| `ui/pinch.c` | touchpad pinch via X11 XInput 2.4 on its own X connection (raylib gets no touchpad gestures) |
| `ui/model.h` | `Host` / `Target` as parsed from a snapshot |
| `ui/coast.h` | coastlines, generated by `tools/mkcoast.py` from Natural Earth 110m |

Every number shown has a unit next to it (`4 IPs`, `1,204 pkts`, `5.4 KB`). Bytes use decimal units (1 KB = 1000 B).

## Security model

- Only `netobsd` is privileged. The UI never runs as root.
- The socket is `root:netobserve 0660`; being in group `netobserve` is what allows a user to see the traffic data.
- Files root trusts must be changeable by root only. `netobsd` refuses a config file or GeoIP database that is not a root-owned regular file in a root-owned folder without group/other write. The history file must be in such a folder, and an existing file there must start with the history header (so a config can't point root at `/etc/shadow`).
- Network input (DNS, TLS, process names) is hostile: bounds-checked reader, fuzzing, cleaning before display, hardening compiler flags (`_FORTIFY_SOURCE=3`, stack protector, full RELRO, PIE, CET).

## Limits

- IPv6 extension headers are not walked; such packets are counted without ports.
- Traffic without a local socket (e.g. inbound pings handled by the kernel) has no owner and shows as program unknown.
- The LAN map shows IPv4 neighbours only.
- Through a VPN, remote IPs are the VPN peers as the kernel sees them.
