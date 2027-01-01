// SPDX-License-Identifier: GPL-2.0-only
/* Unix-socket API for the UI. Text, one command per line, answers end with "END".
 *
 *   PING            -> PONG
 *   SNAP <seconds>  -> M line, S line, then H (host) lines each followed by its T (target) lines
 *   LAN             -> L lines
 *
 * M  <has_home> <lat> <lon> <retention_s>
 * S  <tick> <dns_events> <tls_events> <owners_found> <hosts_in_memory>
 * H  <ip> <has_loc> <lat> <lon> <cc> <city> <names,comma> <aout_tick> <ain_tick>
 * T  <proto> <port> <inbound> <label> <conns> <pkts_in> <pkts_out> <bytes_in> <bytes_out> <first_s> <last_s> <procs>
 * L  <ip> <mac> <dev>
 * Fields are tab-separated; text fields never contain tabs/newlines; empty = "-".
 */
#include "server.h"
#include "lan.h"
#include "util.h"
#include <errno.h>
#include <grp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

int server_open(const struct config *cfg)
{
	struct group *g = getgrnam(cfg->sock_group);
	if (!g) {
		fprintf(stderr,
			"group '%s' does not exist. Create it and add yourself:\n"
			"  sudo groupadd %s && sudo usermod -aG %s $USER\n"
			"then log out and in again (or run the UI with: sg %s ./build/netobs-ui)\n",
			cfg->sock_group, cfg->sock_group, cfg->sock_group, cfg->sock_group);
		return -1;
	}

	/* make the parent directory (e.g. /run/net-observe) */
	char dir[sizeof(cfg->sock_path)];
	snprintf(dir, sizeof(dir), "%s", cfg->sock_path);
	char *slash = strrchr(dir, '/');
	if (slash && slash != dir) {
		*slash = '\0';
		if (mkdir(dir, 0755) && errno != EEXIST) {
			fprintf(stderr, "mkdir %s: %s\n", dir, strerror(errno));
			return -1;
		}
	}

	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) { perror("socket"); return -1; }
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	snprintf(a.sun_path, sizeof(a.sun_path), "%s", cfg->sock_path);
	unlink(cfg->sock_path);
	mode_t old = umask(0177);          /* no window where others could connect */
	int rc = bind(fd, (struct sockaddr *)&a, sizeof(a));
	umask(old);
	if (rc) { fprintf(stderr, "bind %s: %s\n", cfg->sock_path, strerror(errno)); close(fd); return -1; }
	if (chown(cfg->sock_path, 0, g->gr_gid) || chmod(cfg->sock_path, 0660)) {
		fprintf(stderr, "chown/chmod %s: %s\n", cfg->sock_path, strerror(errno));
		close(fd);
		return -1;
	}
	if (listen(fd, 8)) { perror("listen"); close(fd); return -1; }
	logmsg("listening on %s (root:%s 0660)", cfg->sock_path, cfg->sock_group);
	return fd;
}

static int send_all(int fd, const char *p, size_t n)
{
	while (n) {
		ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
		if (w < 0) {
			if (errno == EINTR) continue;
			return -1;               /* includes timeout (SO_SNDTIMEO) */
		}
		p += w;
		n -= (size_t)w;
	}
	return 0;
}

static int answer(struct client *c, const char *cmd, struct store *st, const struct config *cfg)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *out = open_memstream(&buf, &len);
	if (!out) return -1;

	if (!strcmp(cmd, "PING")) {
		fputs("PONG\n", out);
	} else if (!strncmp(cmd, "SNAP ", 5)) {
		long r = strtol(cmd + 5, NULL, 10);
		if (r < 1) r = 60;
		if (r > cfg->retention_s) r = cfg->retention_s;
		fprintf(out, "M\t%d\t%.4f\t%.4f\t%d\n", cfg->has_home, cfg->home_lat, cfg->home_lon,
			cfg->retention_s);
		store_snapshot(st, (int)r, out);
	} else if (!strcmp(cmd, "LAN")) {
		lan_write(out);
	} else {
		fputs("ERR unknown command\n", out);
	}
	fputs("END\n", out);
	fclose(out);
	int rc = send_all(c->fd, buf, len);
	free(buf);
	return rc;
}

int server_on_readable(struct client *c, struct store *st, const struct config *cfg)
{
	ssize_t r = read(c->fd, c->buf + c->n, sizeof(c->buf) - 1 - c->n);
	if (r <= 0) {
		if (r < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
		return -1;
	}
	c->n += (size_t)r;
	c->buf[c->n] = '\0';
	char *nl;
	while ((nl = strchr(c->buf, '\n'))) {
		*nl = '\0';
		if (nl > c->buf && nl[-1] == '\r') nl[-1] = '\0';
		if (answer(c, c->buf, st, cfg)) return -1;
		size_t used = (size_t)(nl + 1 - c->buf);
		memmove(c->buf, nl + 1, c->n - used + 1);
		c->n -= used;
	}
	if (c->n >= sizeof(c->buf) - 1) return -1;   /* line too long: drop client */
	return 0;
}
