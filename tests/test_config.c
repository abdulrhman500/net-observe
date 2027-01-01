// SPDX-License-Identifier: GPL-2.0-only
/* Config parsing (good and broken files), the root-only file check, and
 * GeoIP lookups (skipped when data/dbip-city-lite.mmdb is not downloaded).
 * Run from the repo root:  make test-config */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "config.h"
#include "geo.h"

static int fails;
static void check(const char *what, int ok)
{
	printf("%s  %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok) fails++;
}

static int load_text(const char *text, struct config *c)
{
	char path[] = "/tmp/netobs-cfg-XXXXXX";
	int fd = mkstemp(path);
	if (fd < 0) return -99;
	FILE *f = fdopen(fd, "w");
	fputs(text, f);
	fclose(f);
	printf("  --- %s", text);
	int rc = config_load(path, c, 0);
	unlink(path);
	return rc;
}

static void geo_one(struct geo *g, const char *ip, int want_ok, const char *want_cc)
{
	uint8_t a[16] = { 0 };
	int fam = strchr(ip, ':') ? 6 : 4;
	inet_pton(fam == 4 ? AF_INET : AF_INET6, ip, a);
	struct geo_loc l;
	geo_lookup(g, fam, a, &l);
	char what[200];
	snprintf(what, sizeof what, "geo %-18s -> ok=%d %s %s", ip, l.ok, l.cc, l.city);
	check(what, l.ok == want_ok && (!want_cc || !strcmp(l.cc, want_cc)));
}

int main(void)
{
	struct config c;
	check("config.example.yaml parses", config_load("config.example.yaml", &c, 0) == 0);
	check("missing file allowed when asked", config_load("/nonexistent.yaml", &c, 1) == 0 && c.retention_s == 3600);
	check("missing file refused otherwise", config_load("/nonexistent.yaml", &c, 0) != 0);
	check("retention 30m", load_text("history:\n  retention: 30m\n", &c) == 0 && c.retention_s == 1800);
	check("bad duration refused", load_text("history:\n  retention: banana\n", &c) != 0);
	check("retention above 24h refused", load_text("history:\n  retention: 25h\n", &c) != 0);
	check("unknown key refused", load_text("home:\n  latitude: 1\n", &c) != 0);
	check("lat out of range refused", load_text("home:\n  lat: 91\n  lon: 0\n", &c) != 0);
	check("max_disk_mb 0 refused", load_text("history:\n  max_disk_mb: 0\n", &c) != 0);
	check("home needs both lat and lon", load_text("home:\n  lat: 10\n", &c) != 0 || !c.has_home);

	check("root-only check: /etc/passwd is safe", file_root_only("/etc/passwd", 0) == NULL);
	check("root-only check: a file I own is refused", file_root_only("config.example.yaml", 0) != NULL || geteuid() == 0);
	check("root-only check: missing file ok when allowed", file_root_only("/etc/netobs-none.yaml", 1) == NULL);

	if (access("data/dbip-city-lite.mmdb", R_OK) == 0) {
		struct geo *g = geo_open("data/dbip-city-lite.mmdb");
		check("GeoIP database opens", g != NULL);
		if (g) {
			geo_one(g, "8.8.8.8", 1, "US");
			geo_one(g, "1.1.1.1", 1, NULL);
			geo_one(g, "2a00:1450:4001::1", 1, NULL);
			geo_one(g, "192.168.1.10", 0, NULL);
			geo_one(g, "10.0.0.5", 0, NULL);
			geo_one(g, "100.64.1.1", 0, NULL);
			geo_close(g);
		}
	} else {
		puts("skip  GeoIP lookups (no data/dbip-city-lite.mmdb; get it with tools/get-geoip.sh)");
	}
	printf("\n%s: %d failure(s)\n", fails ? "FAILED" : "PASSED", fails);
	return fails != 0;
}
