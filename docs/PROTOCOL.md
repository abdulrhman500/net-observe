# Socket protocol

`netobsd` listens on a Unix stream socket, by default `/run/net-observe/net-observe.sock`, mode `0660`, owner `root:netobserve`. Any program in group `netobserve` can use it; the UI is one such client, `tools/demo-service.py` is a fake server and `tests/smoke.py` a small client.

- One command per line, ending in `\n`. Lines longer than 255 bytes close the connection.
- Every answer is a set of lines ending with a line `END`.
- Fields are separated by a single tab. A field that has no value is `-`.
- Text fields are cleaned by the service: no tabs, newlines or control characters.

Try it:
```bash
printf 'SNAP 60\n' | socat - UNIX-CONNECT:/run/net-observe/net-observe.sock
```

## Commands

### `PING`
```
PONG
END
```

### `SNAP <seconds>`
Traffic of the last `<seconds>` (clamped to 1 .. `history.retention`; invalid → 60).

```
M  has_home  home_lat  home_lon  retention_s
S  tick  dns_events  tls_events  owners_found  hosts_total
H  ip  has_loc  lat  lon  country  city  names  out_tick  in_tick
T  proto  port  inbound  label  conns  pkts_in  pkts_out  bytes_in  bytes_out  first_s  last_s  programs
T  ...
H  ...
END
```

| Line | Field | Meaning |
|---|---|---|
| `M` | `has_home` | 1 if `home.lat`/`home.lon` are set |
| | `retention_s` | history window in seconds |
| `S` | `tick` | service ticks since start (250 ms each) |
| | `dns_events`, `tls_events` | payloads captured for names since start |
| | `owners_found` | flows joined to a program since start |
| | `hosts_total` | hosts in memory (all, not only this range) |
| `H` | `ip` | remote address, IPv4 or IPv6 text |
| | `has_loc` | 1 if `lat`/`lon` are a real location |
| | `country` | ISO 3166 code, or `-` |
| | `names` | hostnames seen for this IP (DNS/SNI), comma-separated, or `-` |
| | `out_tick`, `in_tick` | tick of the last outgoing / incoming traffic (compare between snapshots to detect new activity) |
| `T` | `proto` | IP protocol number: 6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6 |
| | `port` | remote port, or the local service port if `inbound` is 1 |
| | `label` | guessed service from the port, e.g. `HTTPS?`, `QUIC?`, `DNS`; `?` marks a guess; `-` unknown |
| | `conns`, `pkts_*`, `bytes_*` | sums over the requested range |
| | `first_s`, `last_s` | Unix time first / last seen |
| | `programs` | `name(pid),name(pid)` for the one program owning this target (several pids possible), or `-` if unknown |

An `H` line is followed by its `T` lines. Only targets with traffic in the range are listed; a host with none is left out.

### `LAN`
```
L  ip  mac  device  gw
END
```
One line per IPv4 neighbour from the kernel table. `gw` is `gw` for a default gateway, else `-`. A gateway not yet in the neighbour table is still listed, with MAC `?`.

### Anything else
```
ERR unknown command
END
```

## Compatibility

New fields are only added at the end of a line. Clients must ignore extra fields and unknown line types.
