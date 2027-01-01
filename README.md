# Net-Observe

**See who your Linux machine talks to: every remote IP, port and program, on a live world map, with exact traffic per program.**

Net-Observe is a network traffic observer for Linux desktops. An eBPF service counts every packet of every program on your machine: which remote IP and port, which protocol, which process, how many connections, packets and bytes in each direction. A desktop app shows the result as a world map with live arrows, a LAN map of your local network, and tables per country, city, domain and IP.

Everything stays on your machine. Nothing is sent anywhere.

![World map: home, remote hosts, live arrows, hover details](docs/images/world-map.png)

## Features

- **World map.** One dot per location; hover for IP, country, city, hostnames and per-port traffic; live arrows when traffic happens (teal = out, orange = in). Pinch, scroll, `+`/`-` to zoom.
- **Per-program counts.** Connections, packets and bytes, in and out, for every *remote IP + port + protocol + program*. Firefox and another app talking to the same server get separate, exact numbers.
- **Stats tables.** Countries, cities, main domains (e.g. `anthropic.com`), and IPs, with protocol split (HTTPS, QUIC, DNS, ...) and programs. Sort by any column, drill down country → city → IP → ports.
- **LAN map.** Devices from the kernel neighbour table, the default gateway marked. Passive: reading it sends no packets.
- **Hostnames without decryption.** Names come from DNS answers and the TLS SNI field in the first packet of a connection. Payload is never stored.
- **History survives restarts.** Kept in 10-second buckets for a configurable window (default 1 hour), saved to disk every minute. Older data is deleted.
- **Offline geolocation.** Uses the free [DB-IP Lite](https://db-ip.com/db/lite.php) database locally; no lookups over the network.

| Stats per country, city, domain, IP | LAN map with default gateway |
|---|---|
| ![Stats tab](docs/images/stats.png) | ![LAN map](docs/images/lan-map.png) |

## How it works

```
 kernel                                  root service (netobsd)              you (netobs-ui)
 ┌─────────────────────────────┐        ┌───────────────────────────┐      ┌──────────────────┐
 │ cgroup_skb ingress/egress   │ maps   │ reads counters every      │ unix │ world map, LAN,  │
 │  count packets per flow     ├───────►│ 250 ms, joins flows to    │ sock │ stats tables     │
 │ fentry on tcp/udp/ping/raw  │        │ programs, GeoIP, names,   ├─────►│ (raylib)         │
 │  record the owning program  │ ring   │ 10 s buckets, history file│      │ runs as a normal │
 │ first bytes of DNS / TLS    ├───────►│ parses DNS + SNI safely   │      │ user             │
 └─────────────────────────────┘ buffer └───────────────────────────┘      └──────────────────┘
```

The kernel programs only read and count; they never drop or change a packet. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Requirements

- Linux **5.15 or newer** with BTF (`/sys/kernel/btf/vmlinux` exists), cgroup v2. Most current distributions qualify.
- Build: `clang`, `llvm`, `bpftool`, `libbpf`, `libelf`, `zlib`, `libmaxminddb`, `libyaml`, `raylib` (5.5+), `libX11`, `libXi`, `make`, a C17 compiler.

Arch / Manjaro:
```bash
sudo pacman -S --needed base-devel clang llvm bpf libbpf libelf zlib libmaxminddb libyaml raylib libx11 libxi
```
Debian / Ubuntu (raylib is not packaged in a recent enough version; build it from source, see [CONTRIBUTING.md](CONTRIBUTING.md#dependencies)):
```bash
sudo apt install build-essential clang llvm libbpf-dev libelf-dev zlib1g-dev libmaxminddb-dev libyaml-dev \
                 libx11-dev libxi-dev linux-tools-common linux-tools-$(uname -r)
```

## Quick start

```bash
git clone https://github.com/abdulrhman500/net-observe.git
cd net-observe
tools/get-geoip.sh                      # free GeoIP database, ~125 MB, into data/
sudo groupadd -f netobserve && sudo usermod -aG netobserve "$USER"   # then log out and in once
./net-observe
```

`./net-observe` builds everything, asks for your sudo password once, installs the config and GeoIP database as root-owned files on first run, starts the service, and opens the UI. Close the window to stop everything. Service log: `build/netobsd.log`.

### Install as a system service

```bash
make
sudo make install
sudo groupadd -f netobserve && sudo usermod -aG netobserve "$USER"   # log out and in
sudo systemctl daemon-reload && sudo systemctl enable --now net-observe
netobs-ui
```

With the service always running, history covers the time the UI was closed too. `sudo make uninstall` removes the programs and the unit and keeps your config and history.

### Try the UI without root

```bash
make ui
python3 tools/demo-service.py /tmp/netobs-demo.sock &
./build/netobs-ui /tmp/netobs-demo.sock
```

The demo service serves invented traffic over the same protocol as the real one.

## Configuration

`/etc/net-observe/config.yaml`, edited with `sudoedit`. Example with every key: [config.example.yaml](config.example.yaml). Reference: [docs/CONFIG.md](docs/CONFIG.md).

The service runs as root, so it refuses a config file, GeoIP database or history file that a normal user could change.

## Privacy and security

- Runs entirely on your machine. The only network access is `tools/get-geoip.sh` downloading the database when you run it.
- The service is root (it loads eBPF); the UI is a normal user. They talk over a Unix socket that only group `netobserve` can open.
- Only the first 512 bytes of DNS answers and TLS ClientHellos are looked at, in memory, to read hostnames. No payload is stored.
- The history file (`/var/lib/net-observe/history.bin`) is readable by root only. It lists the hosts you talked to; delete it to forget them.
- All parsing of network input goes through one bounds-checked reader and is fuzzed (`make fuzz-run`).

Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## Project layout

| Path | What |
|---|---|
| `bpf/netobs.bpf.c` | eBPF programs: packet counting (cgroup_skb), process attribution (fentry), DNS/TLS capture |
| `src/` | `netobsd`, the root service: flow store, history file, GeoIP, config, socket server, DNS/SNI parsers |
| `ui/` | `netobs-ui`, the desktop app (raylib): maps, stats, pinch-zoom |
| `tests/` | unit tests (`make test`), smoke test against a running service |
| `fuzz/` | libFuzzer harnesses for the DNS and TLS parsers |
| `tools/` | GeoIP download, demo service, generators for coastline data and fuzz seeds |
| `docs/` | architecture, socket protocol, configuration |

## Contributing

Contributions are welcome: bug reports, fixes, features, docs, packaging for your distribution. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Coding agents: see [AGENTS.md](AGENTS.md).

## License

[GPL-2.0-only](LICENSE). The eBPF program (`bpf/`) is dual-licensed GPL-2.0 OR BSD-3-Clause, as the kernel requires for GPL-only helpers.

## Credits

- IP geolocation by [DB-IP](https://db-ip.com) (DB-IP Lite, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). Not included in this repository; downloaded by `tools/get-geoip.sh`.
- Coastlines from [Natural Earth](https://www.naturalearthdata.com/) (public domain), in `ui/coast.h`.
- Built with [libbpf](https://github.com/libbpf/libbpf), [raylib](https://www.raylib.com/), [libmaxminddb](https://github.com/maxmind/libmaxminddb) and [libyaml](https://pyyaml.org/wiki/LibYAML).
