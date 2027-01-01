// SPDX-License-Identifier: GPL-2.0-only
/* config.yaml: two levels only, e.g.
 *   home:
 *     lat: 48.85
 * Every key is known; anything else is an error with file and line. */
#include "config.h"
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <sys/stat.h>
#include <yaml.h>

const char *file_root_only(const char *path, int allow_missing)
{
	struct stat s;
	if (lstat(path, &s)) return (errno == ENOENT && allow_missing) ? NULL : "cannot read it";
	if (!S_ISREG(s.st_mode)) return "it is not a regular file (links are refused)";
	if (s.st_uid != 0) return "it is not owned by root";
	if (s.st_mode & (S_IWGRP | S_IWOTH)) return "group or others can write to it";
	char dir[1024];
	snprintf(dir, sizeof(dir), "%s", path);
	if (stat(dirname(dir), &s)) return "cannot check its folder";
	if (s.st_uid != 0) return "its folder is not owned by root";
	if (s.st_mode & (S_IWGRP | S_IWOTH)) return "group or others can write to its folder";
	return NULL;
}

void config_defaults(struct config *c)
{
	memset(c, 0, sizeof(*c));
	snprintf(c->geoip_path, sizeof(c->geoip_path), "/var/lib/net-observe/dbip-city-lite.mmdb");
	c->retention_s = 3600;                     /* 1 h */
	c->max_disk_mb = 200;
	snprintf(c->history_file, sizeof(c->history_file), "/var/lib/net-observe/history.bin");
	c->max_flows = 65536;                      /* ~10 MB of kernel memory */
	snprintf(c->sock_path, sizeof(c->sock_path), "/run/net-observe/net-observe.sock");
	snprintf(c->sock_group, sizeof(c->sock_group), "netobserve");
}

static int parse_double(const char *s, double *v)
{
	char *end;
	errno = 0;
	*v = strtod(s, &end);
	return (errno || end == s || *end || !isfinite(*v)) ? -1 : 0;
}

static int parse_long(const char *s, long *v)
{
	char *end;
	errno = 0;
	*v = strtol(s, &end, 10);
	return (errno || end == s || *end) ? -1 : 0;
}

/* "90", "90s", "30m", "1h" -> seconds */
static int parse_duration(const char *s, long *v)
{
	char *end;
	errno = 0;
	long n = strtol(s, &end, 10);
	if (errno || end == s || n <= 0) return -1;
	long mul = 1;
	if (*end == 's') { end++; }
	else if (*end == 'm') { mul = 60; end++; }
	else if (*end == 'h') { mul = 3600; end++; }
	if (*end) return -1;
	*v = n * mul;
	return 0;
}

static int copy_str(char *dst, size_t n, const char *v)
{
	if (strlen(v) >= n || !*v) return -1;
	memcpy(dst, v, strlen(v) + 1);
	return 0;
}

static int lat_set, lon_set;

/* Returns NULL if ok, else a reason. */
static const char *assign(struct config *c, const char *sec, const char *key, const char *v)
{
	double d;
	long l;
#define IS(s, k) (!strcmp(sec, s) && !strcmp(key, k))
	if (IS("home", "lat")) {
		if (parse_double(v, &d) || d < -90 || d > 90) return "must be a number between -90 and 90";
		c->home_lat = d; lat_set = 1;
	} else if (IS("home", "lon")) {
		if (parse_double(v, &d) || d < -180 || d > 180) return "must be a number between -180 and 180";
		c->home_lon = d; lon_set = 1;
	} else if (IS("geoip", "path")) {
		if (copy_str(c->geoip_path, sizeof(c->geoip_path), v)) return "empty or too long";
	} else if (IS("history", "retention")) {
		if (parse_duration(v, &l) || l < 60 || l > 86400) return "invalid duration (use e.g. 90s, 30m, 1h; 60s..24h)";
		c->retention_s = (int)l;
	} else if (IS("history", "max_disk_mb")) {
		if (parse_long(v, &l) || l < 1 || l > 100000) return "must be an integer 1..100000";
		c->max_disk_mb = (int)l;
	} else if (IS("history", "file")) {
		if (copy_str(c->history_file, sizeof(c->history_file), v)) return "empty or too long";
	} else if (IS("capture", "max_flows")) {
		if (parse_long(v, &l) || l < 1024 || l > 1048576) return "must be an integer 1024..1048576";
		c->max_flows = (int)l;
	} else if (IS("socket", "path")) {
		if (copy_str(c->sock_path, sizeof(c->sock_path), v)) return "empty or longer than 107 bytes";
	} else if (IS("socket", "group")) {
		if (copy_str(c->sock_group, sizeof(c->sock_group), v)) return "empty or too long";
	} else {
		return "unknown key";
	}
#undef IS
	return NULL;
}

int config_load(const char *path, struct config *c, int allow_missing)
{
	config_defaults(c);
	lat_set = lon_set = 0;
	FILE *f = fopen(path, "r");
	if (!f) {
		if (errno == ENOENT && allow_missing) {
			fprintf(stderr, "config: %s not found, using defaults\n", path);
			return 0;
		}
		fprintf(stderr, "%s: %s\n", path, strerror(errno));
		return -1;
	}

	yaml_parser_t p;
	yaml_event_t ev;
	yaml_parser_initialize(&p);
	yaml_parser_set_input_file(&p, f);
	int depth = 0, want_key1 = 1, want_key2 = 1, rc = 0, done = 0;
	char sec[64] = "", key[64] = "";

	while (!done) {
		if (!yaml_parser_parse(&p, &ev)) {
			fprintf(stderr, "%s:%zu: YAML error: %s\n", path,
				p.problem_mark.line + 1, p.problem ? p.problem : "?");
			rc = -1;
			break;
		}
		size_t line = ev.start_mark.line + 1;
		switch (ev.type) {
		case YAML_MAPPING_START_EVENT:
			depth++;
			if (depth == 2) {
				if (want_key1) { fprintf(stderr, "%s:%zu: expected a section name\n", path, line); rc = -1; done = 1; }
				want_key2 = 1;
			} else if (depth > 2) {
				fprintf(stderr, "%s:%zu: %s.%s: nesting too deep\n", path, line, sec, key);
				rc = -1; done = 1;
			}
			break;
		case YAML_MAPPING_END_EVENT:
			depth--;
			if (depth == 1) want_key1 = 1;
			break;
		case YAML_SEQUENCE_START_EVENT:
			fprintf(stderr, "%s:%zu: lists are not supported here\n", path, line);
			rc = -1; done = 1;
			break;
		case YAML_SCALAR_EVENT: {
			const char *v = (const char *)ev.data.scalar.value;
			if (depth == 1) {
				if (!want_key1) {
					fprintf(stderr, "%s:%zu: %s: must contain keys (e.g. \"%s:\\n  key: value\")\n", path, line, sec, sec);
					rc = -1; done = 1; break;
				}
				snprintf(sec, sizeof(sec), "%s", v);
				want_key1 = 0;
			} else if (depth == 2) {
				if (want_key2) {
					snprintf(key, sizeof(key), "%s", v);
					want_key2 = 0;
				} else {
					const char *why = assign(c, sec, key, v);
					if (why) {
						fprintf(stderr, "%s:%zu: %s.%s: %s (got \"%s\")\n", path, line, sec, key, why, v);
						rc = -1; done = 1;
					}
					want_key2 = 1;
				}
			}
			break;
		}
		case YAML_STREAM_END_EVENT:
			done = 1;
			break;
		default:
			break;
		}
		yaml_event_delete(&ev);
	}
	yaml_parser_delete(&p);
	fclose(f);
	if (rc == 0 && lat_set != lon_set) {
		fprintf(stderr, "%s: home: set both lat and lon, or neither\n", path);
		return -1;
	}
	c->has_home = lat_set && lon_set;
	return rc;
}
