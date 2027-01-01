// SPDX-License-Identifier: GPL-2.0-only
/* Acceptance test for the Stats feature (04-stats-feature.md).
 * Part 1: stats_main_domain (main-domain rule).
 * Part 2: stats_build on a fake snapshot with hand-computed totals.
 * Part 3: speed (2,000 targets over 500 IPs, average <= 5 ms).
 *
 * Build and run:  make test-stats
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "stats.h"

static int fails;

static void expect_domain(const char *host, const char *want)
{
	char got[256] = "UNCHANGED";
	stats_main_domain(host, got, sizeof got);
	int ok = strcmp(got, want) == 0;
	printf("%s  %-32s -> %-20s", ok ? "ok  " : "FAIL", host, got);
	if (!ok) { printf(" (want %s)", want); fails++; }
	printf("\n");
}

static void expect_u(const char *what, unsigned long long got, unsigned long long want)
{
	int ok = got == want;
	printf("%s  %-44s = %llu", ok ? "ok  " : "FAIL", what, got);
	if (!ok) { printf(" (want %llu)", want); fails++; }
	printf("\n");
}

static const StatRow *top(const StatsOut *o, int v, const char *key)
{
	for (int i = o->v[v].first_top; i >= 0; i = o->v[v].rows[i].next_sib)
		if (!strcmp(o->v[v].rows[i].key, key)) return &o->v[v].rows[i];
	return NULL;
}

static const StatRow *child(const StatsOut *o, int v, const StatRow *r, const char *key)
{
	if (!r) return NULL;
	for (int i = r->first_child; i >= 0; i = o->v[v].rows[i].next_sib)
		if (!strcmp(o->v[v].rows[i].key, key)) return &o->v[v].rows[i];
	return NULL;
}

static unsigned long long part(const StatPart *p, int n, const char *name)
{
	for (int i = 0; i < n; i++) if (!strcmp(p[i].name, name)) return p[i].bytes;
	return 0;
}

static Target T(int proto, int port, const char *label, unsigned conns,
		unsigned long long pin, unsigned long long pout,
		unsigned long long bin, unsigned long long bout, const char *procs)
{
	Target t = { .proto = proto, .port = port, .conns = conns,
		     .pin = pin, .pout = pout, .bin = bin, .bout = bout };
	snprintf(t.label, sizeof t.label, "%s", label);
	snprintf(t.procs, sizeof t.procs, "%s", procs);
	return t;
}

static void fake_snapshot(void)
{
	/* 3 hosts, 5 targets:
	 *  A 160.79.104.10 US San Francisco  claude.ai,api.anthropic.com
	 *      UDP 443 QUIC?  conns 3  pkts 100/50  bytes 1000/500  firefox(1)
	 *      TCP 443 HTTPS? conns 2  pkts 20/30   bytes 200/300   claude(2)
	 *  B 142.250.1.1   US Mountain View  docs.google.com,fonts.gstatic.com
	 *      TCP 443 HTTPS? conns 1  pkts 10/10   bytes 100/100   firefox(1),firefox(9)
	 *      ICMP 0 ICMP    conns 1  pkts 3/3     bytes 84/84     -
	 *  C 192.168.1.5   no location, no name
	 *      TCP 8443 -     conns 1  pkts 5/5     bytes 50/50     curl(3)
	 */
	static Host h[3];
	static Target t[5];
	memset(h, 0, sizeof h);
	t[0] = T(17, 443, "QUIC?", 3, 100, 50, 1000, 500, "firefox(1)");
	t[1] = T(6, 443, "HTTPS?", 2, 20, 30, 200, 300, "claude(2)");
	t[2] = T(6, 443, "HTTPS?", 1, 10, 10, 100, 100, "firefox(1),firefox(9)");   /* 2 pids, 1 program */
	t[3] = T(1, 0, "ICMP", 1, 3, 3, 84, 84, "-");
	t[4] = T(6, 8443, "-", 1, 5, 5, 50, 50, "curl(3)");
	snprintf(h[0].ip, 64, "160.79.104.10"); snprintf(h[0].cc, 4, "US"); snprintf(h[0].city, 64, "San Francisco");
	snprintf(h[0].names, 1100, "claude.ai,api.anthropic.com"); h[0].has_loc = 1; h[0].t0 = 0; h[0].nt = 2;
	snprintf(h[1].ip, 64, "142.250.1.1"); snprintf(h[1].cc, 4, "US"); snprintf(h[1].city, 64, "Mountain View");
	snprintf(h[1].names, 1100, "docs.google.com,fonts.gstatic.com"); h[1].has_loc = 1; h[1].t0 = 2; h[1].nt = 2;
	snprintf(h[2].ip, 64, "192.168.1.5"); snprintf(h[2].cc, 4, "-"); snprintf(h[2].city, 64, "-");
	snprintf(h[2].names, 1100, "-"); h[2].t0 = 4; h[2].nt = 1;

	StatsOut o;
	stats_init(&o);
	for (int round = 0; round < 2; round++) {        /* second round: memory reuse gives the same answer */
		stats_build(h, 3, t, &o);
		printf("-- fake snapshot, build %d --\n", round + 1);
		expect_u("total IPs", (unsigned long long)o.total.n_ips, 3);
		expect_u("total main domains", (unsigned long long)o.total.n_doms, 4);
		expect_u("total conns", o.total.conns, 8);
		expect_u("total bytes in", o.total.bin, 1434);
		expect_u("total bytes out", o.total.bout, 1034);

		const StatRow *us = top(&o, SV_COUNTRY, "US");
		expect_u("US exists", us != NULL, 1);
		if (us) {
			expect_u("US IPs", (unsigned long long)us->n_ips, 2);
			expect_u("US domains", (unsigned long long)us->n_doms, 4);
			expect_u("US pkts in", us->pin, 133);
			expect_u("US pkts out", us->pout, 93);
			expect_u("US TCP bytes", us->tbytes[ST_TCP], 700);
			expect_u("US UDP bytes", us->tbytes[ST_UDP], 1500);
			expect_u("US ICMP bytes", us->tbytes[ST_ICMP], 168);
			expect_u("US label HTTPS bytes", part(us->lbl, us->nlbl, "HTTPS"), 700);
			expect_u("US program firefox bytes (exact per program)", part(us->prg, us->nprg, "firefox"), 1700);
			expect_u("US program claude bytes", part(us->prg, us->nprg, "claude"), 500);
			expect_u("US program (unknown) bytes", part(us->prg, us->nprg, "(unknown)"), 168);
			const StatRow *mv = child(&o, SV_COUNTRY, us, "Mountain View");
			expect_u("US > Mountain View > 142.250.1.1 exists",
				 child(&o, SV_COUNTRY, mv, "142.250.1.1") != NULL, 1);
		}
		const StatRow *lanr = top(&o, SV_COUNTRY, ST_LAN);
		expect_u("LAN row bytes", lanr ? lanr->bin + lanr->bout : 0, 100);
		expect_u("LAN > 192.168.1.5 directly (no city level)",
			 child(&o, SV_COUNTRY, lanr, "192.168.1.5") != NULL, 1);
		expect_u("no Unknown row (every public IP has a country)", top(&o, SV_COUNTRY, ST_NO_COUNTRY) == NULL, 1);
		expect_u("Cities view has a LAN row", top(&o, SV_CITY, ST_LAN) != NULL, 1);
		const StatRow *c5 = top(&o, SV_IP, "192.168.1.5");
		expect_u("192.168.1.5 label 'TCP 8443' bytes", c5 ? part(c5->lbl, c5->nlbl, "TCP 8443") : 0, 100);

		/* A has two main domains: counted in both rows */
		const StatRow *an = top(&o, SV_DOMAIN, "anthropic.com");
		const StatRow *cl = top(&o, SV_DOMAIN, "claude.ai");
		expect_u("anthropic.com bytes", an ? an->bin + an->bout : 0, 2000);
		expect_u("claude.ai bytes", cl ? cl->bin + cl->bout : 0, 2000);
		expect_u("anthropic.com > api.anthropic.com > IP",
			 child(&o, SV_DOMAIN, child(&o, SV_DOMAIN, an, "api.anthropic.com"), "160.79.104.10") != NULL, 1);
		const StatRow *nn = top(&o, SV_DOMAIN, ST_NO_NAME);
		expect_u("(no name) bytes", nn ? nn->bin + nn->bout : 0, 100);
		expect_u("Cities: 'San Francisco, US' exists", top(&o, SV_CITY, "San Francisco, US") != NULL, 1);
		expect_u("row ids are stable", an ? (stats_find(&o, SV_DOMAIN, an->id) >= 0) : 0, 1);
	}
	stats_free(&o);
}

static void speed(void)
{
	enum { NH = 500, NT = 2000 };
	Host *h = calloc(NH, sizeof *h);
	Target *t = calloc(NT, sizeof *t);
	static const char *cc[] = { "US", "DE", "EG", "NL", "GB", "FR", "JP", "-" };
	static const char *procs[] = { "firefox(1)", "claude(2),firefox(1)", "curl(3)", "-" };
	for (int i = 0; i < NH; i++) {
		snprintf(h[i].ip, 64, "10.%d.%d.%d", i / 65536, (i / 256) % 256, i % 256);
		snprintf(h[i].cc, 4, "%s", cc[i % 8]);
		snprintf(h[i].city, 64, "City%d", i % 40);
		snprintf(h[i].names, 1100, "a%d.site%d.com,b%d.site%d.com,cdn%d.other%d.net", i, i % 90, i, i % 90, i, i % 30);
		h[i].t0 = i * (NT / NH);
		h[i].nt = NT / NH;
	}
	for (int j = 0; j < NT; j++)
		t[j] = T(j % 3 ? 6 : 17, 443 + j % 7, j % 3 ? "HTTPS?" : "QUIC?", 2, 50, 40, 5000, 4000, procs[j % 4]);
	StatsOut o;
	stats_init(&o);
	double sum = 0, worst = 0;
	for (int k = 0; k < 100; k++) {
		stats_build(h, NH, t, &o);
		sum += o.build_ms;
		if (o.build_ms > worst) worst = o.build_ms;
	}
	printf("-- speed: %d IPs, %d targets --\n", NH, NT);
	printf("%s  average %.3f ms, worst %.3f ms (limit 5 ms)\n", sum / 100 <= 5 ? "ok  " : "FAIL", sum / 100, worst);
	if (sum / 100 > 5) fails++;
	stats_free(&o);
	free(h);
	free(t);
}

int main(void)
{
	/* plain 2-label main domains */
	expect_domain("api.anthropic.com", "anthropic.com");
	expect_domain("assets-proxy.anthropic.com", "anthropic.com");
	expect_domain("claude.ai", "claude.ai");
	expect_domain("fonts.gstatic.com", "gstatic.com");
	expect_domain("waa-pa.clients6.google.com", "google.com");
	expect_domain("web.whatsapp.com", "whatsapp.com");

	/* 2-level suffixes from the built-in list: keep 3 labels */
	expect_domain("www.bank.com.eg", "bank.com.eg");
	expect_domain("portal.guc.edu.eg", "guc.edu.eg");
	expect_domain("news.bbc.co.uk", "bbc.co.uk");

	/* too few labels: stays whole */
	expect_domain("com.eg", "com.eg");
	expect_domain("localhost", "localhost");

	/* trailing dot and upper case are normalised */
	expect_domain("API.Anthropic.COM.", "anthropic.com");

	/* which addresses are LAN */
	static const struct { const char *ip; int lan; } lanc[] = {
		{ "192.168.1.1", 1 }, { "10.0.0.7", 1 }, { "172.16.5.4", 1 }, { "172.32.0.1", 0 },
		{ "169.254.10.10", 1 }, { "127.0.0.1", 1 }, { "224.0.0.251", 1 }, { "100.64.1.1", 0 },
		{ "8.8.8.8", 0 }, { "fe80::1", 1 }, { "fd12:3456::1", 1 }, { "ff02::fb", 1 },
		{ "::1", 1 }, { "2a00:1450:4001::1", 0 }, { "not-an-ip", 0 },
	};
	for (size_t i = 0; i < sizeof lanc / sizeof lanc[0]; i++) {
		int got = stats_ip_is_lan(lanc[i].ip), ok = got == lanc[i].lan;
		printf("%s  %-32s -> %s\n", ok ? "ok  " : "FAIL", lanc[i].ip, got ? "LAN" : "not LAN");
		if (!ok) fails++;
	}

	/* empty input gives empty output, never crashes */
	expect_domain("", "");

	/* output buffer too small: must not overflow, must end with '\0' */
	char small[6];
	memset(small, 'X', sizeof small);
	stats_main_domain("api.anthropic.com", small, sizeof small);
	int term = memchr(small, '\0', sizeof small) != NULL;
	printf("%s  small buffer is NUL-terminated\n", term ? "ok  " : "FAIL");
	if (!term) fails++;

	fake_snapshot();
	speed();

	printf("\n%s: %d failure(s)\n", fails ? "FAILED" : "PASSED", fails);
	return fails != 0;
}
