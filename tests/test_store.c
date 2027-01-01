// SPDX-License-Identifier: GPL-2.0-only
/* Unit test for store.c without root: the two kernel maps (flows, owners) are
 * faked by defining the libbpf calls store.c uses. Checks that the
 * program is part of the target, so bytes per program are exact.
 *
 * Build and run:  make test-store
 */
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "store.h"
#include "history.h"

/* ---------------------------------------------------------------- fake maps */
#define MAXF 16
static struct flow_key fk[MAXF];
static struct flow_val fv[MAXF];
static int nf;
static struct { __u64 cookie; struct owner o; int present; } own[MAXF];
static int nown;

int bpf_map_lookup_batch(int fd, void *in_batch, void *out_batch, void *keys, void *values,
			 __u32 *count, const struct bpf_map_batch_opts *opts)
{
	(void)fd; (void)out_batch; (void)opts;
	if (in_batch) { *count = 0; errno = ENOENT; return -1; }
	__u32 n = (__u32)nf < *count ? (__u32)nf : *count;
	memcpy(keys, fk, n * sizeof(fk[0]));
	memcpy(values, fv, n * sizeof(fv[0]));
	*count = n;
	errno = ENOENT;                 /* everything returned in one batch */
	return -1;
}

int bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	(void)fd;
	__u64 ck;
	memcpy(&ck, key, sizeof ck);
	for (int i = 0; i < nown; i++)
		if (own[i].present && own[i].cookie == ck) { memcpy(value, &own[i].o, sizeof own[i].o); return 0; }
	errno = ENOENT;
	return -1;
}

int bpf_map_get_next_key(int fd, const void *key, void *next_key)
{ (void)fd; (void)key; (void)next_key; errno = ENOENT; return -1; }

int bpf_map_delete_elem(int fd, const void *key)
{ (void)fd; (void)key; return 0; }

/* ---------------------------------------------------------------- helpers */
static int add_flow(int lport, __u64 cookie)
{
	struct flow_key *k = &fk[nf];
	memset(k, 0, sizeof *k);
	k->family = 4;
	k->proto = NO_PROTO_TCP;
	k->lport = (__u16)lport;
	k->rport = 443;
	k->laddr[0] = 192; k->laddr[1] = 168; k->laddr[2] = 1; k->laddr[3] = 10;
	k->raddr[0] = 160; k->raddr[1] = 79; k->raddr[2] = 104; k->raddr[3] = 10;
	memset(&fv[nf], 0, sizeof fv[nf]);
	fv[nf].cookie = cookie;
	return nf++;
}

static void traffic(int f, __u64 pin, __u64 pout, __u64 bin, __u64 bout)
{
	fv[f].pkts_in += pin; fv[f].pkts_out += pout;
	fv[f].bytes_in += bin; fv[f].bytes_out += bout;
}

static void set_owner(__u64 cookie, __u32 pid, const char *comm)
{
	own[nown].cookie = cookie;
	own[nown].o.pid = pid;
	own[nown].o.uid = 1000;
	snprintf(own[nown].o.comm, sizeof own[nown].o.comm, "%s", comm);
	own[nown].present = 1;
	nown++;
}

static int fails;
static void check(const char *what, int ok)
{
	printf("%s  %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok) fails++;
}

/* Find the T line for program `prog` ("-" = unknown) in a snapshot. */
static int find_t(const char *snap, const char *prog, unsigned long long *bin,
		  unsigned long long *bout, unsigned *conns, char *procs, size_t np)
{
	char *copy = strdup(snap);
	int found = 0;
	for (char *line = strtok(copy, "\n"); line; line = strtok(NULL, "\n")) {
		if (line[0] != 'T') continue;
		char *f[16]; int n = 0;
		for (char *p = line; n < 16; ) {
			f[n++] = p;
			char *t = strchr(p, '\t');
			if (!t) break;
			*t = '\0'; p = t + 1;
		}
		if (n < 13) continue;
		char name[64];
		snprintf(name, sizeof name, "%s", f[12]);
		char *par = strchr(name, '(');
		if (par) *par = '\0';
		if (strcmp(name, prog)) continue;
		*conns = (unsigned)strtoul(f[5], 0, 10);
		*bin = strtoull(f[8], 0, 10);
		*bout = strtoull(f[9], 0, 10);
		snprintf(procs, np, "%s", f[12]);
		found = 1;
	}
	free(copy);
	return found;
}

static char *snap_of(struct store *st)
{
	char *buf = NULL; size_t len = 0;
	FILE *out = open_memstream(&buf, &len);
	store_snapshot(st, 3600, out);
	fclose(out);
	return buf;
}

/* Snapshot without the S line and without the H line's last 2 fields (activity
 * tick numbers of this run: not saved on purpose). */
static const char *after_first_line(const char *s)
{
	static char out[2][8192];
	static int k;
	char *o = out[k++ & 1];
	const char *p = strchr(s, '\n');
	p = p ? p + 1 : s;
	size_t n = 0;
	while (*p && n < sizeof out[0] - 1) {
		const char *e = strchr(p, '\n');
		size_t l = e ? (size_t)(e - p) : strlen(p);
		if (*p == 'H') {                       /* cut the last two tab fields */
			size_t cut = l;
			for (int tabs = 0; cut > 0 && tabs < 2; ) if (p[--cut] == '\t') tabs++;
			l = cut;
		}
		if (n + l + 1 >= sizeof out[0]) break;
		memcpy(o + n, p, l); n += l; o[n++] = '\n';
		p = e ? e + 1 : p + l;
	}
	o[n] = '\0';
	return o;
}

static int load_into(int retention, const char *path, char **snap)
{
	struct store s2;
	if (store_init(&s2, retention, 1024, NULL)) return -99;
	int r = history_load(&s2, path);
	*snap = snap_of(&s2);
	return r;
}

static void history_tests(struct store *st)
{
	/* a private folder (0700, ours), like /var/lib/net-observe is root's */
	char dir[] = "/tmp/netobs-hist-XXXXXX";
	if (!mkdtemp(dir)) { perror("mkdtemp"); fails++; return; }
	char path[128], other[128], link[128];
	snprintf(path, sizeof path, "%s/history.bin", dir);
	snprintf(other, sizeof other, "%s/not-ours.txt", dir);
	snprintf(link, sizeof link, "%s/link.bin", dir);
	char *orig = snap_of(st);
	printf("-- history on disk --\n");

	check("save works", history_save(st, path, 0) == 0);
	char *back = NULL;
	check("load finds 1 host", load_into(3600, path, &back) == 1);
	int same = !strcmp(after_first_line(orig), after_first_line(back));
	if (!same) printf("--- original ---\n%s--- reloaded ---\n%s", orig, back);
	check("reloaded snapshot == original", same);
	free(back);

	/* an old host: one bucket 1000 s ago */
	uint8_t a8[16] = { 8, 8, 8, 8 };
	struct host *h = store_host_get(st, 4, a8);
	struct target *t = store_target_get(st, h, NO_PROTO_UDP, 0, 53, "oldprog");
	uint32_t old_e = (uint32_t)(wall_s() / BUCKET_S) - 100;
	struct bucket *b = &t->b[old_e % (uint32_t)st->nb];
	memset(b, 0, sizeof *b);
	b->epoch = old_e; b->pin = 1; b->pout = 1; b->bin = 60; b->bout = 40; b->conns = 1;
	h->last_s = wall_s() - 1000;
	check("save with old data", history_save(st, path, 0) == 0);
	check("retention 1h keeps the 1000 s old host", load_into(3600, path, &back) == 2 && strstr(back, "8.8.8.8"));
	free(back);
	check("retention 10m drops it (older than retention)", load_into(600, path, &back) == 1 && !strstr(back, "8.8.8.8"));
	free(back);

	/* disk cap too small for both -> the oldest goes first */
	check("save under a 2000 B cap", history_save(st, path, 2000) == 0);
	check("cap dropped the oldest host, kept the recent one",
	      load_into(3600, path, &back) == 1 && !strstr(back, "8.8.8.8") && strstr(back, "160.79.104.10"));
	free(back);

	/* damaged files: reported, never a crash */
	history_save(st, path, 0);
	FILE *f = fopen(path, "rb");
	char raw[65536];
	size_t n = fread(raw, 1, sizeof raw, f);
	fclose(f);
	f = fopen(path, "wb"); fwrite(raw, 1, n / 2, f); fclose(f);
	check("cut-short file: load says damaged (-1)", load_into(3600, path, &back) == -1);
	free(back);
	for (size_t i = 0; i < sizeof raw; i++) raw[i] = (char)(i * 131 + 7);
	memcpy(raw, "NOHIST\0\0\1\0\0\0\12\0\0\0", 16);
	f = fopen(path, "wb"); fwrite(raw, 1, sizeof raw, f); fclose(f);
	check("garbage after a valid header: load says damaged (-1)", load_into(3600, path, &back) == -1);
	free(back);
	char missing[160];
	snprintf(missing, sizeof missing, "%s/no-such-history.bin", dir);
	check("missing file: nothing to load (0)", load_into(3600, missing, &back) == 0);
	free(back);

	/* safety: the path comes from a config file, the service is root */
	f = fopen(other, "w"); fputs("important data\n", f); fclose(f);
	check("refuses to overwrite a file that is not a history file", history_save(st, other, 0) == -1);
	f = fopen(other, "r"); char line[64] = ""; if (f) { if (!fgets(line, sizeof line, f)) line[0] = 0; fclose(f); }
	check("... and that file is unchanged", !strcmp(line, "important data\n"));
	check("refuses to load it", load_into(3600, other, &back) == -1);
	free(back);
	if (symlink(other, link)) perror("symlink");
	check("refuses a symlink as the history file", history_save(st, link, 0) == -1);
	check("refuses a relative path", history_save(st, "build/h.bin", 0) == -1);
	chmod(dir, 0777);
	check("refuses a folder others can write to", history_save(st, path, 0) == -1);
	chmod(dir, 0700);
	unlink(link); unlink(other); unlink(path);
	char cmd[200];
	snprintf(cmd, sizeof cmd, "ls -A %s | grep -q . && echo LEFTOVER", dir);
	int left = system(cmd);
	check("folder is empty at the end (no stray temp files)", left != 0);
	rmdir(dir);
	free(orig);
}

int main(void)
{
	struct store st;
	if (store_init(&st, 3600, 1024, NULL)) { puts("store_init failed"); return 2; }

	store_tick(&st, 1, 2);                       /* baseline: nothing yet */

	/* firefox (owner known at once) and claude talk to the same IP:443 */
	set_owner(11, 100, "firefox");
	set_owner(22, 200, "claude");
	int a = add_flow(50000, 11), b = add_flow(50001, 22);
	int c = add_flow(50002, 33);                 /* owner appears one tick later */
	int d = add_flow(50003, 44);                 /* owner never known */
	traffic(a, 10, 10, 1000, 2000);
	traffic(b, 5, 5, 500, 600);
	traffic(c, 2, 2, 70, 80);
	traffic(d, 1, 1, 7, 8);
	store_tick(&st, 1, 2);

	set_owner(33, 101, "firefox");              /* second firefox process */
	traffic(c, 1, 1, 30, 20);
	store_tick(&st, 1, 2);
	store_tick(&st, 1, 2);
	store_tick(&st, 1, 2);                       /* d is flushed as unknown by now */

	char *buf = NULL; size_t len = 0;
	FILE *out = open_memstream(&buf, &len);
	store_snapshot(&st, 3600, out);
	fclose(out);
	printf("%s\n", buf);

	unsigned long long bi, bo; unsigned cn; char procs[200];
	check("firefox has its own target", find_t(buf, "firefox", &bi, &bo, &cn, procs, sizeof procs));
	check("firefox bytes in  = 1000 + 70 + 30 = 1100", bi == 1100);
	check("firefox bytes out = 2000 + 80 + 20 = 2100", bo == 2100);
	check("firefox conns = 2", cn == 2);
	check("firefox pids listed: 100 and 101", strstr(procs, "firefox(100)") && strstr(procs, "firefox(101)"));
	check("claude has its own target", find_t(buf, "claude", &bi, &bo, &cn, procs, sizeof procs));
	check("claude bytes = 500 in / 600 out, 1 conn", bi == 500 && bo == 600 && cn == 1);
	check("unknown-program target holds flow d", find_t(buf, "-", &bi, &bo, &cn, procs, sizeof procs));
	check("unknown bytes = 7 in / 8 out", bi == 7 && bo == 8);
	free(buf);

	history_tests(&st);

	printf("\n%s: %d failure(s)\n", fails ? "FAILED" : "PASSED", fails);
	return fails != 0;
}
