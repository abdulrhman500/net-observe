// SPDX-License-Identifier: GPL-2.0-only
/* Offline IP -> location with libmaxminddb over the DB-IP Lite City file. */
#include "geo.h"
#include "util.h"
#include <arpa/inet.h>
#include <maxminddb.h>
#include <stdlib.h>
#include <string.h>

struct geo { MMDB_s db; };

struct geo *geo_open(const char *path)
{
	struct geo *g = calloc(1, sizeof(*g));
	if (!g) return NULL;
	int rc = MMDB_open(path, MMDB_MODE_MMAP, &g->db);
	if (rc != MMDB_SUCCESS) {
		logmsg("GeoIP: cannot open %s: %s (map will show no locations; run tools/get-geoip.sh)",
		       path, MMDB_strerror(rc));
		free(g);
		return NULL;
	}
	logmsg("GeoIP: %s (%s)", path, g->db.metadata.database_type);
	return g;
}

static void get_str(MMDB_entry_s *e, char *dst, size_t n, const char *const *path)
{
	MMDB_entry_data_s d;
	dst[0] = '\0';
	if (MMDB_aget_value(e, &d, path) == MMDB_SUCCESS && d.has_data &&
	    d.type == MMDB_DATA_TYPE_UTF8_STRING) {
		size_t l = d.data_size < n - 1 ? d.data_size : n - 1;
		memcpy(dst, d.utf8_string, l);
		dst[l] = '\0';
		field_clean(dst);      /* DB text goes into our tab-separated protocol */
	}
}

static int get_dbl(MMDB_entry_s *e, double *v, const char *const *path)
{
	MMDB_entry_data_s d;
	if (MMDB_aget_value(e, &d, path) == MMDB_SUCCESS && d.has_data &&
	    d.type == MMDB_DATA_TYPE_DOUBLE) {
		*v = d.double_value;
		return 0;
	}
	return -1;
}

void geo_lookup(struct geo *g, int family, const uint8_t *addr, struct geo_loc *out)
{
	memset(out, 0, sizeof(*out));
	if (!g || ip_is_local(family, addr))
		return;

	struct sockaddr_storage ss;
	memset(&ss, 0, sizeof(ss));
	if (family == 4) {
		struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
		s4->sin_family = AF_INET;
		memcpy(&s4->sin_addr, addr, 4);
	} else {
		struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
		s6->sin6_family = AF_INET6;
		memcpy(&s6->sin6_addr, addr, 16);
	}
	int err = 0;
	MMDB_lookup_result_s r = MMDB_lookup_sockaddr(&g->db, (struct sockaddr *)&ss, &err);
	if (err != MMDB_SUCCESS || !r.found_entry)
		return;

	static const char *const p_lat[] = { "location", "latitude", NULL };
	static const char *const p_lon[] = { "location", "longitude", NULL };
	static const char *const p_cc[] = { "country", "iso_code", NULL };
	static const char *const p_city[] = { "city", "names", "en", NULL };
	if (get_dbl(&r.entry, &out->lat, p_lat) || get_dbl(&r.entry, &out->lon, p_lon))
		return;
	if (out->lat == 0.0 && out->lon == 0.0)
		return;                                /* 0,0 means "unknown", not the Gulf of Guinea */
	get_str(&r.entry, out->cc, sizeof(out->cc), p_cc);
	get_str(&r.entry, out->city, sizeof(out->city), p_city);
	out->ok = 1;
}

void geo_close(struct geo *g)
{
	if (!g) return;
	MMDB_close(&g->db);
	free(g);
}
