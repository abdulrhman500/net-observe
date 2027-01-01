# Contributing to Net-Observe

Thanks for helping. Bug reports, fixes, features, docs and distribution packages are all welcome.

## Before you start

- **Bug?** Open an issue with the bug template: kernel (`uname -r`), distribution, what you did, what you expected, and `build/netobsd.log` or `journalctl -u net-observe`.
- **Feature?** Open an issue first and describe the problem it solves. A short discussion saves you rewriting a pull request.
- **Security problem?** Do not open an issue. See [SECURITY.md](SECURITY.md).

## Dependencies

Arch / Manjaro:
```bash
sudo pacman -S --needed base-devel clang llvm bpf libbpf libelf zlib libmaxminddb libyaml raylib libx11 libxi
```

Debian 13 / Ubuntu 24.04:
```bash
sudo apt install build-essential clang llvm libclang-rt-dev libbpf-dev libelf-dev zlib1g-dev \
                 libmaxminddb-dev libyaml-dev libx11-dev libxi-dev cmake \
                 libgl1-mesa-dev libxrandr-dev libxinerama-dev libxcursor-dev
# bpftool: linux-tools-$(uname -r), or the static binary from https://github.com/libbpf/bpftool/releases
# raylib 5.5 or newer, from source:
git clone --depth 1 --branch 5.5 https://github.com/raysan5/raylib.git /tmp/raylib
cmake -S /tmp/raylib -B /tmp/raylib/build -DBUILD_SHARED_LIBS=ON -DBUILD_EXAMPLES=OFF -DCMAKE_BUILD_TYPE=Release
sudo cmake --build /tmp/raylib/build --target install && sudo ldconfig
```

[.github/workflows/ci.yml](.github/workflows/ci.yml) is the exact, tested recipe for Ubuntu.

## Build and test

```bash
make                 # build/netobsd + build/netobs-ui (warnings are errors)
make test            # unit tests, no root needed
make fuzz-run        # 1,000,000 runs per parser; FUZZ_RUNS=... to change
```

| Test | Covers |
|---|---|
| `test-parse` | DNS answer and TLS SNI parsers on real packets, including a ClientHello cut at 512 bytes |
| `test-config` | config keys, bad values, the root-only file check, GeoIP lookups (skipped without `data/*.mmdb`) |
| `test-stats` | UI aggregation: main-domain rule, LAN detection, totals per country/city/domain/IP, speed |
| `test-store` | the flow store with the kernel maps faked: per-program bytes, held counts, history save/load, retention, disk cap, unsafe paths |

Live check (needs root and a real kernel):
```bash
./net-observe                                   # in one terminal
python3 -I tests/smoke.py                       # in another: curl example.com, expect it with owner curl
```

UI work without root: `python3 tools/demo-service.py /tmp/netobs-demo.sock` and `./build/netobs-ui /tmp/netobs-demo.sock`.

## Rules for the code

These keep a root service safe. A pull request that breaks one is not merged.

1. **The eBPF programs never change traffic.** `cgroup_skb` programs return 1, always.
2. **Network input is hostile.** Parsers read bytes only through `src/parse/rd.h`. New parsing code gets a fuzz harness in `fuzz/`.
3. **Root trusts no file a user can change.** Any new path root reads or writes goes through the same checks as `file_root_only()` (`src/config.c`) or `path_unsafe()` (`src/history.c`).
4. **The UI never runs as root.** Privileged work belongs in `netobsd`.
5. **Every number in the UI has a unit** (`3 IPs`, `1,204 pkts`, `5.4 KB`). Bytes are decimal: 1 KB = 1000 B.
6. **No network access at runtime.** GeoIP is a local file; the LAN map reads kernel tables; nothing phones home.
7. **Keep the protocol compatible.** New fields go at the end of a line in [docs/PROTOCOL.md](docs/PROTOCOL.md); update that doc in the same pull request.

## Style

- C17, kernel-like: tabs, 8 wide, `snake_case`, opening brace on the same line except for functions. See `.editorconfig`.
- Build clean with `-Wall -Wextra -Werror`.
- Comments explain *why*, in plain words.
- One file per concern. Pure logic (like `ui/stats.c`) stays free of raylib and libbpf so it can be unit-tested.
- New source files start with `// SPDX-License-Identifier: GPL-2.0-only`.

## Pull requests

- One topic per pull request, small enough to review in one sitting.
- `make all test` passes; CI must be green.
- Add or update a test for behaviour you change. For UI changes, attach a screenshot.
- Commit messages: a short summary line (under ~72 characters), a blank line, then what changed and why.
- By contributing you agree your work is released under the GPL-2.0-only license of this project (BSD-3-Clause as well for `bpf/`).

## Code of conduct

Be respectful; see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
