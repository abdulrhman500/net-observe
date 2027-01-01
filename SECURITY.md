# Security policy

Net-Observe runs a root service that loads eBPF programs and parses network traffic. Security reports are taken seriously.

## Reporting a vulnerability

Report privately via **GitHub → Security → Report a vulnerability** on this repository (GitHub private vulnerability reporting). Do not open a public issue.

Please include the version (commit), kernel, distribution, and steps to reproduce. You will get an answer within 7 days. A fix is published before the details are.

## What counts

In scope:
- Anything that lets a non-root user make `netobsd` read, write or delete a file it should not, run code, or crash (config, GeoIP database, history file, socket).
- Memory-safety bugs in the DNS/TLS parsers or the history loader.
- eBPF programs that drop, change or delay packets.
- Traffic data reaching a user who is not in the socket group.

Out of scope:
- Root or members of the `netobserve` group seeing traffic data. That is what the tool does.
- Attacks that need root already.

## Threat model in short

| Who | Can | Must not be able to |
|---|---|---|
| Remote hosts | send any packet, any DNS answer, any TLS ClientHello | crash or take over `netobsd` |
| Local user, not in `netobserve` | run any program | read traffic data, change what root reads or writes |
| Local user in `netobserve` | read all traffic data over the socket, send any command line | crash `netobsd`, make it touch files |

How this is enforced: [docs/ARCHITECTURE.md, Security model](docs/ARCHITECTURE.md#security-model).

## Running from a source folder

`./net-observe` runs `./build/netobsd` with sudo. If other users can write to your source folder, they could replace that binary before it runs. Keep the source folder owned by you and not writable by others, or use `sudo make install` and the systemd service, which run the root-owned copy in `/usr/local/sbin`.
