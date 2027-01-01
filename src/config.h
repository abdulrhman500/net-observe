// SPDX-License-Identifier: GPL-2.0-only
#ifndef NETOBS_CONFIG_H
#define NETOBS_CONFIG_H

struct config {
	int    has_home;           /* both home.lat and home.lon set */
	double home_lat, home_lon;
	char   geoip_path[512];
	int    retention_s;        /* history.retention */
	int    max_disk_mb;        /* history.max_disk_mb */
	char   history_file[512];  /* history.file */
	int    max_flows;          /* capture.max_flows */
	char   sock_path[108];
	char   sock_group[64];
};

void config_defaults(struct config *c);
/* 0 = ok. -1 = error already printed as "file:line: key: reason".
 * A missing file is ok only when allow_missing is set (defaults are used). */
int config_load(const char *path, struct config *c, int allow_missing);

/* The service runs as root and trusts these files, so a normal user must not
 * be able to change them: path must be a regular file (not a link) owned by
 * root and not writable by group or others, in a folder with the same rules.
 * Returns NULL if safe (or missing and allow_missing), else the reason. */
const char *file_root_only(const char *path, int allow_missing);
#endif
