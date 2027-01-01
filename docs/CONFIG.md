# Configuration

File: `/etc/net-observe/config.yaml` (or `netobsd -c <file>`). YAML, two levels deep. Every key is optional. An unknown key or a bad value stops the service with `file:line: section.key: reason (got "value")`.

The file must be owned by root and not writable by group or others, in a folder with the same rules; otherwise `netobsd` refuses it. Edit it with `sudoedit /etc/net-observe/config.yaml` and restart the service.

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `home.lat` | not set | -90 .. 90 | Latitude of "home laptop" on the world map. Set both `lat` and `lon`, or neither (then no home point and no arrows on the world map). |
| `home.lon` | not set | -180 .. 180 | Longitude of home. |
| `geoip.path` | `/var/lib/net-observe/dbip-city-lite.mmdb` | path | DB-IP Lite City database. Must be a root-owned file; otherwise it is not used and no locations are shown. |
| `history.retention` | `1h` | `60s` .. `24h` (`s`, `m`, `h`) | How far back you can look. Older data is deleted, in memory and on disk. |
| `history.max_disk_mb` | `200` | 1 .. 100000 | Upper limit for the history file. Over it, the oldest minutes are dropped first. |
| `history.file` | `/var/lib/net-observe/history.bin` | absolute path | Where history is saved (every 60 s and on stop). Its folder must be owned by root and writable by root only. |
| `capture.max_flows` | `65536` | 1024 .. 1048576 | Flows tracked at once in the kernel (~160 bytes each). The oldest idle flows are evicted when full. |
| `socket.path` | `/run/net-observe/net-observe.sock` | up to 107 bytes | Unix socket the UI connects to. |
| `socket.group` | `netobserve` | group name | Group allowed to open the socket. If it doesn't exist, the service prints the commands to create it. |

## Updating the GeoIP database

DB-IP publishes a new Lite database every month:
```bash
tools/get-geoip.sh                       # downloads into data/
sudo install -m 0644 data/dbip-city-lite.mmdb /var/lib/net-observe/dbip-city-lite.mmdb
sudo systemctl restart net-observe       # or restart ./net-observe
```

## Forgetting history

Stop the service, then `sudo rm /var/lib/net-observe/history.bin`.
