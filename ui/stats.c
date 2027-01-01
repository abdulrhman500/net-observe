// SPDX-License-Identifier: GPL-2.0-only
/* Stats feature aggregation. See stats.h and 04-stats-feature.md. */
#include "stats.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------------------------------------------------------------- main domain */
static const char *two_level_sfx[] = {
	"com.eg", "gov.eg", "edu.eg", "org.eg", "net.eg",
	"co.uk", "org.uk", "ac.uk", "com.au", "net.au",
	"co.jp", "co.in", "com.br", "com.cn", "com.sa", "com.tr",
};

/* Start of the last k labels of b (length l), or b itself if it has fewer. */
static const char *last_labels(const char *b, size_t l, int k)
{
	int dots = 0;
	for (size_t i = l; i > 0; i--)
		if (b[i - 1] == '.' && ++dots == k) return b + i;
	return b;
}

void stats_main_domain(const char *host, char *out, size_t n)
{
	if (!n) return;
	char b[ST_KEY_LEN];
	size_t l = 0;
	for (; host[l] && l < sizeof b - 1; l++) b[l] = (char)tolower((unsigned char)host[l]);
	b[l] = '\0';
	while (l && b[l - 1] == '.') b[--l] = '\0';

	const char *r = last_labels(b, l, 2);
	if (r != b)
		for (size_t i = 0; i < sizeof two_level_sfx / sizeof two_level_sfx[0]; i++)
			if (!strcmp(r, two_level_sfx[i])) { r = last_labels(b, l, 3); break; }
	snprintf(out, n, "%s", r);
}

/* ---------------------------------------------------------------- LAN */
int stats_ip_is_lan(const char *ip)
{
	unsigned char a[16];
	if (inet_pton(AF_INET, ip, a) == 1)
		return a[0] == 10 || a[0] == 127 || a[0] == 0 ||
		       (a[0] == 172 && (a[1] & 0xf0) == 16) ||
		       (a[0] == 192 && a[1] == 168) ||
		       (a[0] == 169 && a[1] == 254) ||
		       a[0] >= 224;                                  /* multicast, broadcast */
	if (inet_pton(AF_INET6, ip, a) == 1) {
		if ((a[0] & 0xfe) == 0xfc) return 1;                 /* fc00::/7 ULA */
		if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) return 1; /* fe80::/10 link-local */
		if (a[0] == 0xff) return 1;                          /* multicast */
		static const unsigned char zero[15];
		if (!memcmp(a, zero, 15) && a[15] <= 1) return 1;    /* ::, ::1 */
	}
	return 0;
}

/* ---------------------------------------------------------------- helpers */
const char *stats_tname(int t)
{
	static const char *n[ST_NT] = { "TCP", "UDP", "ICMP", "other" };
	return (t >= 0 && t < ST_NT) ? n[t] : "?";
}

static int tbucket(int proto)
{
	switch (proto) {
	case 6:  return ST_TCP;
	case 17: return ST_UDP;
	case 1: case 58: return ST_ICMP;
	default: return ST_OTHER;
	}
}

static uint64_t fnv64(uint64_t h, const void *p, size_t n)
{
	const unsigned char *s = p;
	for (size_t i = 0; i < n; i++) { h ^= s[i]; h *= 1099511628211ULL; }
	return h;
}

static uint64_t row_id(int view, uint64_t parent, const char *key)
{
	uint64_t h = 14695981039346656037ULL;
	unsigned char v = (unsigned char)view;
	h = fnv64(h, &v, 1);
	h = fnv64(h, &parent, sizeof parent);
	h = fnv64(h, key, strlen(key));
	return h ? h : 1;
}

/* Add bytes to the part called name. When the list is full, the last slot
 * becomes the overflow bucket. */
static void part_add(StatPart *p, int *n, int max, const char *name,
		     unsigned long long bytes, const char *overflow)
{
	for (int i = 0; i < *n; i++)
		if (!strcmp(p[i].name, name)) { p[i].bytes += bytes; return; }
	if (*n < max - 1) {
		snprintf(p[*n].name, sizeof p[*n].name, "%s", name);
		p[(*n)++].bytes = bytes;
		return;
	}
	if (*n == max - 1) {
		snprintf(p[*n].name, sizeof p[*n].name, "%s", overflow);
		p[(*n)++].bytes = 0;
	}
	p[max - 1].bytes += bytes;
}

static void merge(StatRow *r, const StatRow *a)
{
	r->conns += a->conns;
	r->pin += a->pin;  r->pout += a->pout;
	r->bin += a->bin;  r->bout += a->bout;
	for (int t = 0; t < ST_NT; t++) r->tbytes[t] += a->tbytes[t];
	for (int i = 0; i < a->nlbl; i++)
		part_add(r->lbl, &r->nlbl, ST_MAX_LBL, a->lbl[i].name, a->lbl[i].bytes, "other");
	for (int i = 0; i < a->nprg; i++)
		part_add(r->prg, &r->nprg, ST_MAX_PRG, a->prg[i].name, a->prg[i].bytes, "others");
	r->n_ips++;
}

/* One host's targets summed into a temporary row. */
static void host_agg(const Host *h, const Target *targets, StatRow *a)
{
	memset(a, 0, sizeof *a);
	for (int i = 0; i < h->nt; i++) {
		const Target *t = &targets[h->t0 + i];
		unsigned long long b = t->bin + t->bout;
		a->conns += t->conns;
		a->pin += t->pin;  a->pout += t->pout;
		a->bin += t->bin;  a->bout += t->bout;
		int tb = tbucket(t->proto);
		a->tbytes[tb] += b;

		/* service label without the "?" guess mark; unknown ports get "TCP 8443" */
		char lbl[24];
		snprintf(lbl, sizeof lbl, "%s", t->label);
		char *q = strchr(lbl, '?');
		if (q) *q = '\0';
		if (!lbl[0] || !strcmp(lbl, "-") || !strcmp(lbl, "other"))
			snprintf(lbl, sizeof lbl, "%s %d", stats_tname(tb), t->port);
		part_add(a->lbl, &a->nlbl, ST_MAX_LBL, lbl, b, "other");

		/* programs: a target belongs to one program, listed with its
		 * pids: "firefox(42229),firefox(42300)". Count each name once. An older
		 * service may list several programs; each then gets the target's bytes. */
		if (!t->procs[0] || !strcmp(t->procs, "-")) {
			part_add(a->prg, &a->nprg, ST_MAX_PRG, "(unknown)", b, "others");
			continue;
		}
		const char *p = t->procs;
		while (*p) {
			const char *end = strchr(p, ',');
			size_t len = end ? (size_t)(end - p) : strlen(p);
			const char *par = memchr(p, '(', len);
			size_t nl = par ? (size_t)(par - p) : len;
			char name[24];
			snprintf(name, sizeof name, "%.*s", (int)nl, p);
			int dup = 0;
			for (const char *q = t->procs; q < p; ) {          /* same name earlier in this list? */
				const char *qe = strchr(q, ',');
				const char *qp = memchr(q, '(', (size_t)(qe - q));
				size_t ql = qp ? (size_t)(qp - q) : (size_t)(qe - q);
				if (ql == strlen(name) && !strncmp(q, name, ql)) { dup = 1; break; }
				q = qe + 1;
			}
			if (name[0] && !dup) part_add(a->prg, &a->nprg, ST_MAX_PRG, name, b, "others");
			if (!end) break;
			p = end + 1;
		}
	}
}

/* ---------------------------------------------------------------- tables */
static void view_reset(StatView *v)
{
	v->n = 0;
	v->first_top = -1;
	if (v->slot) for (int i = 0; i < v->nslot; i++) v->slot[i] = -1;
}

static void slot_put(StatView *v, uint64_t id, int idx)
{
	unsigned m = (unsigned)v->nslot - 1, i = (unsigned)id & m;
	while (v->slot[i] >= 0) i = (i + 1) & m;
	v->slot[i] = idx;
}

static void view_grow_slots(StatView *v)
{
	int ns = v->nslot ? v->nslot * 2 : 1024;
	int *s = malloc(sizeof(int) * (size_t)ns);
	if (!s) abort();
	free(v->slot);
	v->slot = s;
	v->nslot = ns;
	for (int i = 0; i < ns; i++) s[i] = -1;
	for (int i = 0; i < v->n; i++) slot_put(v, v->rows[i].id, i);
}

int stats_find(const StatsOut *o, int view, uint64_t id)
{
	const StatView *v = &o->v[view];
	if (!v->nslot) return -1;
	unsigned m = (unsigned)v->nslot - 1, i = (unsigned)id & m;
	while (v->slot[i] >= 0) {
		if (v->rows[v->slot[i]].id == id) return v->slot[i];
		i = (i + 1) & m;
	}
	return -1;
}

/* Find or add the row `key` under `parent` (-1 = top level). Returns its index. */
static int get_row(StatsOut *o, int view, int parent, const char *key, int host)
{
	StatView *v = &o->v[view];
	uint64_t pid = parent >= 0 ? v->rows[parent].id : 0;
	uint64_t id = row_id(view, pid, key);
	int idx = stats_find(o, view, id);
	if (idx >= 0) return idx;

	if (v->n == v->cap) {
		v->cap = v->cap ? v->cap * 2 : 256;
		StatRow *nr = realloc(v->rows, sizeof(StatRow) * (size_t)v->cap);
		if (!nr) abort();
		v->rows = nr;
	}
	if ((v->n + 1) * 2 > v->nslot) view_grow_slots(v);

	idx = v->n++;
	StatRow *r = &v->rows[idx];
	memset(r, 0, sizeof *r);
	snprintf(r->key, sizeof r->key, "%s", key);
	r->id = id;
	r->parent = parent;
	r->first_child = -1;
	r->host = host;
	if (parent >= 0) {
		r->level = v->rows[parent].level + 1;
		r->next_sib = v->rows[parent].first_child;
		v->rows[parent].first_child = idx;
	} else {
		r->next_sib = v->first_top;
		v->first_top = idx;
	}
	slot_put(v, id, idx);
	return idx;
}

/* Distinct-value set of 64-bit hashes of (row id, value), 0 = empty slot. */
static void seen_put(uint64_t *tab, int n, uint64_t k)
{
	unsigned m = (unsigned)n - 1, j = (unsigned)k & m;
	while (tab[j]) j = (j + 1) & m;
	tab[j] = k;
}

/* Returns 1 the first time (rowid, val) is added, 0 after that. */
static int seen_add(StatsOut *o, uint64_t rowid, const char *val)
{
	uint64_t k = fnv64(rowid * 31 + 7, val, strlen(val));
	if (!k) k = 1;
	if ((o->nused + 1) * 2 > o->nseen) {                   /* grow, keep <= 50% full */
		int ns = o->nseen ? o->nseen * 2 : 4096;
		uint64_t *t = calloc((size_t)ns, sizeof(uint64_t));
		if (!t) abort();
		for (int i = 0; i < o->nseen; i++) if (o->seen[i]) seen_put(t, ns, o->seen[i]);
		free(o->seen);
		o->seen = t;
		o->nseen = ns;
	}
	unsigned m = (unsigned)o->nseen - 1, j = (unsigned)k & m;
	while (o->seen[j]) {
		if (o->seen[j] == k) return 0;
		j = (j + 1) & m;
	}
	o->seen[j] = k;
	o->nused++;
	return 1;
}

static void seen_clear(StatsOut *o)
{
	if (o->seen) memset(o->seen, 0, sizeof(uint64_t) * (size_t)o->nseen);
	o->nused = 0;
}

/* ---------------------------------------------------------------- build */
void stats_init(StatsOut *o)
{
	memset(o, 0, sizeof *o);
	for (int v = 0; v < SV_N; v++) o->v[v].first_top = -1;
}

void stats_free(StatsOut *o)
{
	for (int v = 0; v < SV_N; v++) { free(o->v[v].rows); free(o->v[v].slot); }
	free(o->seen);
	stats_init(o);
}

#define MAX_HOST_NAMES 16

/* Count the host's names into row r's distinct-domain counter. */
static void count_doms(StatsOut *o, StatRow *r, char (*vals)[ST_KEY_LEN], int nv)
{
	for (int i = 0; i < nv; i++)
		if (seen_add(o, r->id, vals[i])) r->n_doms++;
}

void stats_build(const Host *hosts, int nhosts, const Target *targets, StatsOut *o)
{
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);

	for (int v = 0; v < SV_N; v++) view_reset(&o->v[v]);
	seen_clear(o);
	memset(&o->total, 0, sizeof o->total);
	snprintf(o->total.key, sizeof o->total.key, "Total");
	o->total.id = 1;
	o->total.parent = o->total.first_child = o->total.next_sib = o->total.host = -1;

	static StatRow agg;
	for (int hi = 0; hi < nhosts; hi++) {
		const Host *h = &hosts[hi];
		if (h->nt <= 0) continue;
		host_agg(h, targets, &agg);

		/* full names and their distinct main domains */
		static char full[MAX_HOST_NAMES][ST_KEY_LEN], mains[MAX_HOST_NAMES][ST_KEY_LEN];
		int nfull = 0, nmain = 0;
		if (h->names[0] && strcmp(h->names, "-")) {
			const char *p = h->names;
			while (*p && nfull < MAX_HOST_NAMES) {
				const char *end = strchr(p, ',');
				size_t len = end ? (size_t)(end - p) : strlen(p);
				if (len) {
					char raw[ST_KEY_LEN];
					snprintf(raw, sizeof raw, "%.*s", (int)len, p);
					char md[ST_KEY_LEN];
					stats_main_domain(raw, md, sizeof md);
					/* keep the full name, lower-cased, without trailing dot */
					size_t k = 0;
					for (; raw[k] && k < ST_KEY_LEN - 1; k++) full[nfull][k] = (char)tolower((unsigned char)raw[k]);
					full[nfull][k] = '\0';
					while (k && full[nfull][k - 1] == '.') full[nfull][--k] = '\0';
					int dup = 0;
					for (int q = 0; q < nfull; q++) if (!strcmp(full[q], full[nfull])) dup = 1;
					if (!dup) nfull++;
					dup = 0;
					for (int q = 0; q < nmain; q++) if (!strcmp(mains[q], md)) dup = 1;
					if (!dup) snprintf(mains[nmain++], ST_KEY_LEN, "%s", md);
				}
				if (!end) break;
				p = end + 1;
			}
		}

		/* LAN addresses get their own row; public addresses the DB
		 * doesn't know go to "Unknown". Neither has a city level. */
		int lan = stats_ip_is_lan(h->ip);
		const char *cc = (!lan && h->cc[0] && strcmp(h->cc, "-")) ? h->cc : NULL;
		const char *city = (h->city[0] && strcmp(h->city, "-")) ? h->city : ST_NO_CITY;
		const char *nocc = lan ? ST_LAN : ST_NO_COUNTRY;
		int r;

		/* Countries: country -> city -> IP   (LAN / Unknown -> IP) */
		int rc = get_row(o, SV_COUNTRY, -1, cc ? cc : nocc, -1);
		merge(&o->v[SV_COUNTRY].rows[rc], &agg);
		count_doms(o, &o->v[SV_COUNTRY].rows[rc], mains, nmain);
		int under = rc;
		if (cc) {
			under = get_row(o, SV_COUNTRY, rc, city, -1);
			merge(&o->v[SV_COUNTRY].rows[under], &agg);
			count_doms(o, &o->v[SV_COUNTRY].rows[under], mains, nmain);
		}
		r = get_row(o, SV_COUNTRY, under, h->ip, hi);
		merge(&o->v[SV_COUNTRY].rows[r], &agg);
		count_doms(o, &o->v[SV_COUNTRY].rows[r], mains, nmain);

		/* Cities: "City, CC" -> IP   (LAN / Unknown -> IP) */
		char ck[ST_KEY_LEN];
		if (cc) snprintf(ck, sizeof ck, "%s, %s", city, cc);
		else snprintf(ck, sizeof ck, "%s", nocc);
		int rk = get_row(o, SV_CITY, -1, ck, -1);
		merge(&o->v[SV_CITY].rows[rk], &agg);
		count_doms(o, &o->v[SV_CITY].rows[rk], mains, nmain);
		r = get_row(o, SV_CITY, rk, h->ip, hi);
		merge(&o->v[SV_CITY].rows[r], &agg);
		count_doms(o, &o->v[SV_CITY].rows[r], mains, nmain);

		/* Domains: main domain -> full name -> IP (an IP can sit under several) */
		if (!nmain) {
			int rn = get_row(o, SV_DOMAIN, -1, ST_NO_NAME, -1);
			merge(&o->v[SV_DOMAIN].rows[rn], &agg);
			r = get_row(o, SV_DOMAIN, rn, h->ip, hi);
			merge(&o->v[SV_DOMAIN].rows[r], &agg);
		}
		for (int m = 0; m < nmain; m++) {
			int rm = get_row(o, SV_DOMAIN, -1, mains[m], -1);
			merge(&o->v[SV_DOMAIN].rows[rm], &agg);
			for (int f = 0; f < nfull; f++) {
				char md[ST_KEY_LEN];
				stats_main_domain(full[f], md, sizeof md);
				if (strcmp(md, mains[m])) continue;
				if (seen_add(o, o->v[SV_DOMAIN].rows[rm].id, full[f])) o->v[SV_DOMAIN].rows[rm].n_doms++;
				int rf = get_row(o, SV_DOMAIN, rm, full[f], -1);
				merge(&o->v[SV_DOMAIN].rows[rf], &agg);
				o->v[SV_DOMAIN].rows[rf].n_doms = 1;
				r = get_row(o, SV_DOMAIN, rf, h->ip, hi);
				merge(&o->v[SV_DOMAIN].rows[r], &agg);
				o->v[SV_DOMAIN].rows[r].n_doms = 1;
			}
		}

		/* IPs */
		r = get_row(o, SV_IP, -1, h->ip, hi);
		merge(&o->v[SV_IP].rows[r], &agg);
		count_doms(o, &o->v[SV_IP].rows[r], mains, nmain);

		/* Total: each IP once */
		merge(&o->total, &agg);
		count_doms(o, &o->total, mains, nmain);
	}

	clock_gettime(CLOCK_MONOTONIC, &t1);
	o->build_ms = (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
}
