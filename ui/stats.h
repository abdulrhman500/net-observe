// SPDX-License-Identifier: GPL-2.0-only
/* Stats feature (04-stats-feature.md): group one snapshot by country, city,
 * main domain and IP, and sum the traffic. Pure C, no raylib, so
 * tests/test_stats.c can test it without a window.
 *
 * Each view is a tree of rows:
 *   Countries: country -> city -> IP
 *   Cities:    "City, CC" -> IP
 *   Domains:   main domain -> full hostname -> IP   ("(no name)" -> IP)
 *   IPs:       IP
 * An IP row keeps its host index, so the UI can list its targets under it.
 */
#ifndef NETOBS_UI_STATS_H
#define NETOBS_UI_STATS_H

#include <stddef.h>
#include <stdint.h>
#include "model.h"

enum { SV_COUNTRY, SV_CITY, SV_DOMAIN, SV_IP, SV_N };
enum { ST_TCP, ST_UDP, ST_ICMP, ST_OTHER, ST_NT };   /* transport buckets */

#define ST_MAX_LBL 10      /* service labels kept per row; the rest go to "other" */
#define ST_MAX_PRG 8       /* programs kept per row; the rest go to "others" */
#define ST_KEY_LEN 256

#define ST_LAN        "LAN"               /* private / local addresses */
#define ST_NO_COUNTRY "Unknown"           /* public address the GeoIP DB doesn't know */
#define ST_NO_CITY    "(unknown city)"
#define ST_NO_NAME    "(no name)"         /* IPs with no DNS/TLS name */

typedef struct {
	char name[24];
	unsigned long long bytes;            /* in + out */
} StatPart;

typedef struct {
	char key[ST_KEY_LEN];                /* what is shown in the Name column */
	uint64_t id;                         /* stable across snapshots: hash of view + path */
	int parent, first_child, next_sib;   /* row indexes in the same view, -1 = none */
	int level;                           /* 0 = top */
	int host;                            /* IP rows: index into hosts[], else -1 */
	int n_ips;                           /* distinct IPs under this row */
	int n_doms;                          /* distinct main domains (Domains view: full names) */
	unsigned long long conns, pin, pout, bin, bout;
	unsigned long long tbytes[ST_NT];
	StatPart lbl[ST_MAX_LBL]; int nlbl;
	StatPart prg[ST_MAX_PRG]; int nprg;
} StatRow;

typedef struct {
	StatRow *rows; int n, cap;
	int first_top;                       /* first top-level row, linked by next_sib */
	int *slot; int nslot;                /* id -> row index (open addressing) */
} StatView;

typedef struct {
	StatView v[SV_N];
	StatRow total;                       /* every IP counted once */
	uint64_t *seen; int nseen, nused;    /* set used to count distinct domains */
	double build_ms;                     /* how long the last stats_build took */
} StatsOut;

/* Main domain: "api.anthropic.com" -> "anthropic.com", "www.bank.com.eg" -> "bank.com.eg".
 * Lower-cases, drops a trailing dot. Writes at most n bytes, always NUL-terminated. */
void stats_main_domain(const char *host, char *out, size_t n);

/* 1 if ip is a LAN / local address: 10/8, 172.16/12, 192.168/16, 169.254/16,
 * 127/8, 0/8, multicast; IPv6 fc00::/7, fe80::/10, ff00::/8, ::, ::1.
 * CGNAT 100.64/10 is the ISP's network, not yours: not LAN. */
int stats_ip_is_lan(const char *ip);

void stats_init(StatsOut *o);
void stats_free(StatsOut *o);

/* Rebuild all four views from one parsed snapshot. Reuses o's memory. */
void stats_build(const Host *hosts, int nhosts, const Target *targets, StatsOut *o);

/* Row with this id in view v, or -1. */
int stats_find(const StatsOut *o, int v, uint64_t id);

/* Transport name for ST_TCP.. */
const char *stats_tname(int t);

#endif
