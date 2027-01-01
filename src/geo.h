// SPDX-License-Identifier: GPL-2.0-only
#ifndef NETOBS_GEO_H
#define NETOBS_GEO_H
#include <stddef.h>
#include <stdint.h>

struct geo;
struct geo_loc {
	int    ok;          /* 0 = no location (never draw such a host at 0,0) */
	double lat, lon;
	char   cc[3];
	char   city[64];
};

struct geo *geo_open(const char *path);   /* NULL on failure (logged) */
void geo_lookup(struct geo *g, int family, const uint8_t *addr, struct geo_loc *out);
void geo_close(struct geo *g);
#endif
