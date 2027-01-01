# AGENTS.md

Guide for coding agents (and humans in a hurry) working on this repository.

## What this is

Net-Observe: a Linux network traffic observer. `netobsd` (C, libbpf, root) loads eBPF programs that count packets per flow and record the owning process, aggregates them, and serves text snapshots over a Unix socket. `netobs-ui` (C, raylib, normal user) draws a world map, a LAN map and stats tables. Overview: [README.md](README.md). Internals: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Commands

```bash
make                      # build everything into build/ (-Werror)
make test                 # all unit tests; no root, no network; must pass before any commit
make test-store           # one suite: test-parse | test-config | test-stats | test-store
make fuzz-run FUZZ_RUNS=100000   # fuzz DNS/TLS parsers (needs clang with libFuzzer)
make clean
```

Running the real service needs root and a kernel with BTF (`./net-observe`). If you cannot get root, use the fake service for UI work:
```bash
python3 tools/demo-service.py /tmp/netobs-demo.sock &
./build/netobs-ui /tmp/netobs-demo.sock
```

## Layout

| Path | Contents |
|---|---|
| `bpf/netobs.bpf.c` | all eBPF programs and maps |
| `include/shared.h` | structs shared by kernel and user space (`flow_key`, `flow_val`, `owner`, `payload_ev`) |
| `src/netobsd.c` | main loop: epoll, 250 ms timer, ring buffer, signals, clients |
| `src/store.c` | hosts → targets → 10 s buckets; per-program attribution; snapshot writer |
| `src/history.c` | save/load of the store to disk, file format at the top |
| `src/config.c` | YAML config, `file_root_only()` |
| `src/server.c` | socket server, commands `PING`, `SNAP n`, `LAN` |
| `src/parse/` | DNS and TLS parsers; `rd.h` is the only allowed byte reader |
| `src/geo.c`, `src/lan.c` | GeoIP lookup, neighbour table + default gateway |
| `ui/main.c` | the whole UI except aggregation |
| `ui/stats.c` | pure aggregation for the Stats tab (unit-tested) |
| `ui/pinch.c` | touchpad pinch through XInput 2 |
| `tests/` | `test_*.c` unit tests, `smoke.py` live test |
| `tools/` | `get-geoip.sh`, `demo-service.py`, `mkcoast.py`, `mkseeds.py` |

## Hard rules

1. `cgroup_skb` programs in `bpf/` always `return 1`. Returning 0 drops user traffic.
2. Parsers read packet bytes only via `src/parse/rd.h`. Add a fuzz harness for new parsers.
3. `netobsd` is root: any file path it opens must pass `file_root_only()` or `path_unsafe()`-style checks. Never trust a path or file a normal user can write.
4. Strings from the network or from processes (`comm`) are cleaned (`name_sanitize`, `field_clean` in `src/util.c`) before they go into the protocol.
5. Socket protocol changes: append fields only, update [docs/PROTOCOL.md](docs/PROTOCOL.md), `tools/demo-service.py` and the UI parser together.
6. Every number drawn in the UI carries a unit.
7. No runtime network access.
8. Keep `make test` green and warnings at zero. Add a test next to the behaviour you change (`tests/test_store.c` fakes the libbpf map calls, so store logic is testable without root).

## Conventions

- C17, tabs, `snake_case`. New files start with `// SPDX-License-Identifier: GPL-2.0-only` (the BPF object is `GPL-2.0 OR BSD-3-Clause`).
- Comments say why, in plain words.
- Config keys: documented in [docs/CONFIG.md](docs/CONFIG.md) and [config.example.yaml](config.example.yaml); validated with a clear message in `src/config.c`.
