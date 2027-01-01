#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Download the free DB-IP Lite City database (CC BY 4.0, no account needed).
# Usage: tools/get-geoip.sh [output-dir]   (default: data/)
# Re-run monthly to update.
set -euo pipefail
out="${1:-$(dirname "$0")/../data}"
mkdir -p "$out"
for m in "$(date +%Y-%m)" "$(date -d '-1 month' +%Y-%m)"; do
  url="https://download.db-ip.com/free/dbip-city-lite-$m.mmdb.gz"
  echo "trying $url"
  if curl -fL --retry 2 -o "$out/dbip.tmp.gz" "$url"; then
    gunzip -f "$out/dbip.tmp.gz"
    # sanity check before replacing the old file (an empty or HTML file must not win)
    [ "$(stat -c %s "$out/dbip.tmp")" -gt 1000000 ] || { echo "download too small"; rm -f "$out/dbip.tmp"; exit 1; }
    mv -f "$out/dbip.tmp" "$out/dbip-city-lite.mmdb"
    echo "OK: $out/dbip-city-lite.mmdb ($m). IP geolocation by DB-IP.com, CC-BY 4.0"
    exit 0
  fi
done
echo "download failed; the old database (if any) is unchanged" >&2
exit 1
