// SPDX-License-Identifier: GPL-2.0-only
/* History on disk.
 *
 * File layout, native byte order (the file never leaves this machine):
 *   header  : "NOHIST\0\0" u32 version=1  u32 bucket_s=10  u64 saved_at
 *   host    : u8 'H'  u8 family  u8 addr[16]  u64 last_s
 *             u8 nnames { u8 len, bytes }        names from DNS/SNI
 *             u16 ntargets { target }
 *   target  : u8 proto u8 inbound u16 port  char comm[17]  u64 first_s u64 last_s
 *             u8 nprocs { u32 pid u32 uid char comm[17] }
 *             u16 nbuckets { u32 epoch u32 conns u64 pin u64 pout u64 bin u64 bout }
 *   end     : u8 'E'
 * Only buckets inside the retention window are written, and only non-empty ones.
 * Loading checks every count and length: a damaged file is reported and
 * ignored, it never crashes the service.
 */
#include "history.h"

#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAGIC   "NOHIST\0\0"
#define VERSION 1u
#define COMM_SZ (NO_COMM_LEN + 1)

/* ---------------------------------------------------------------- helpers */
static int bucket_empty(const struct bucket *b)
{
	return !b->pin && !b->pout && !b->conns;
}

/* Oldest epoch (seconds / 10) still kept. */
static uint32_t first_epoch(const struct store *st, uint64_t now)
{
	uint32_t e = (uint32_t)(now / BUCKET_S);
	return e >= (uint32_t)st->nb ? e - (uint32_t)st->nb + 1 : 0;
}

static int bucket_live(const struct bucket *b, uint32_t from, uint32_t to)
{
	return !bucket_empty(b) && b->epoch >= from && b->epoch <= to;
}

static int target_nb(const struct store *st, const struct target *t, uint32_t from, uint32_t to)
{
	int n = 0;
	for (int i = 0; i < st->nb; i++) n += bucket_live(&t->b[i], from, to);
	return n;
}

/* Bytes the file would take when keeping epochs from..to. */
static size_t file_size(const struct store *st, uint32_t from, uint32_t to)
{
	size_t sz = 8 + 4 + 4 + 8 + 1;
	const struct ht *h = &st->hosts;
	for (size_t i = 0; i < h->cap; i++) {
		if (h->st[i] != 1) continue;
		const struct host *ho = h->vals[i];
		size_t hs = 0;
		for (const struct target *t = ho->targets; t; t = t->next) {
			int nb = target_nb(st, t, from, to);
			if (nb) hs += 1 + 1 + 2 + COMM_SZ + 16 + 1 + (size_t)t->nprocs * (8 + COMM_SZ) + 2 + (size_t)nb * 40;
		}
		if (hs) sz += 1 + 1 + 16 + 8 + 1 + MAX_NAMES * (1 + NAME_MAX_LEN) + 2 + hs;   /* names: upper bound */
	}
	return sz;
}

/* The path comes from the config, and the service is root: never let it be
 * used to overwrite or read someone else's file.
 *   - the folder must be owned by root and writable by root only;
 *   - an existing file there must be a regular file that is ours (starts
 *     with MAGIC), not a link, not /etc/shadow.
 * Returns NULL if safe, else the reason. */
static const char *path_unsafe(const char *path)
{
	if (path[0] != '/') return "history.file must be an absolute path";
	char dir[512];
	snprintf(dir, sizeof(dir), "%s", path);
	const char *d = dirname(dir);
	struct stat ds;
	if (lstat(d, &ds)) {
		if (errno != ENOENT) return "cannot check its folder";
		if (mkdir(d, 0700)) return "cannot create its folder";   /* first run: /var/lib/net-observe */
		if (lstat(d, &ds)) return "cannot check its folder";
	}
	if (!S_ISDIR(ds.st_mode)) return "its folder is not a folder";
#ifdef HISTORY_TEST
	const uid_t owner = geteuid();        /* tests run as a normal user */
#else
	const uid_t owner = 0;
#endif
	if (ds.st_uid != owner || (ds.st_mode & (S_IWGRP | S_IWOTH)))
		return "its folder must be owned by root and writable by root only";
	struct stat fs;
	if (lstat(path, &fs)) return errno == ENOENT ? NULL : "cannot check the file";
	if (!S_ISREG(fs.st_mode)) return "the file exists and is not a regular file";
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) return "cannot open the file";
	char m[8];
	ssize_t n = read(fd, m, sizeof m);
	close(fd);
	if (n == 0) return NULL;                                      /* empty: fine to replace */
	if (n != 8 || memcmp(m, MAGIC, 8)) return "the file exists and is not a Net-Observe history file";
	return NULL;
}

#define W(p, n) do { if (fwrite((p), 1, (n), f) != (size_t)(n)) goto fail; } while (0)

/* ---------------------------------------------------------------- save */
int history_save(const struct store *st, const char *path, uint64_t max_bytes)
{
	uint64_t now = wall_s();
	uint32_t to = (uint32_t)(now / BUCKET_S), from = first_epoch(st, now);
	/* over history.max_disk_mb -> drop the oldest minute until it fits */
	while (from < to && max_bytes && file_size(st, from, to) > max_bytes) from += 6;

	const char *why = path_unsafe(path);
	if (why) {
		static int told;                          /* say it once, not every minute */
		if (!told++) logmsg("history: not saving to %s: %s", path, why);
		return -1;
	}
	/* a new, unique temp file in the same folder: never reuses an existing file */
	char tmp[560];
	snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
	int fd = mkstemp(tmp);                        /* mode 0600 */
	if (fd < 0) { logmsg("history: cannot write next to %s: %s", path, strerror(errno)); return -1; }
	FILE *f = fdopen(fd, "wb");
	if (!f) { close(fd); unlink(tmp); return -1; }

	uint32_t ver = VERSION, bs = BUCKET_S;
	W(MAGIC, 8); W(&ver, 4); W(&bs, 4); W(&now, 8);

	const struct ht *h = &st->hosts;
	for (size_t i = 0; i < h->cap; i++) {
		if (h->st[i] != 1) continue;
		const struct host *ho = h->vals[i];
		uint16_t nt = 0;
		for (const struct target *t = ho->targets; t; t = t->next)
			nt += target_nb(st, t, from, to) > 0;
		if (!nt) continue;                          /* nothing left in the window */

		uint8_t tag = 'H';
		W(&tag, 1); W(&ho->family, 1); W(ho->addr, 16); W(&ho->last_s, 8);
		const struct names *nm = ht_get((struct ht *)&st->names, ht_key_at(h, i));
		uint8_t nn = nm ? (uint8_t)nm->n : 0;
		W(&nn, 1);
		for (int q = 0; q < nn; q++) {
			uint8_t l = (uint8_t)strnlen(nm->name[q], NAME_MAX_LEN);
			W(&l, 1); W(nm->name[q], l);
		}
		W(&nt, 2);
		for (const struct target *t = ho->targets; t; t = t->next) {
			uint16_t nb = (uint16_t)target_nb(st, t, from, to);
			if (!nb) continue;
			char comm[COMM_SZ] = { 0 };
			memcpy(comm, t->comm, sizeof(comm) - 1);
			uint8_t np = (uint8_t)t->nprocs;
			W(&t->proto, 1); W(&t->inbound, 1); W(&t->port, 2); W(comm, COMM_SZ);
			W(&t->first_s, 8); W(&t->last_s, 8); W(&np, 1);
			for (int q = 0; q < np; q++) {
				char pc[COMM_SZ] = { 0 };
				memcpy(pc, t->procs[q].comm, sizeof(pc) - 1);
				W(&t->procs[q].pid, 4); W(&t->procs[q].uid, 4); W(pc, COMM_SZ);
			}
			W(&nb, 2);
			for (int q = 0; q < st->nb; q++) {
				const struct bucket *b = &t->b[q];
				if (!bucket_live(b, from, to)) continue;
				W(&b->epoch, 4); W(&b->conns, 4);
				W(&b->pin, 8); W(&b->pout, 8); W(&b->bin, 8); W(&b->bout, 8);
			}
		}
	}
	uint8_t end = 'E';
	W(&end, 1);
	if (fflush(f) || fsync(fileno(f))) goto fail;
	if (fclose(f)) { unlink(tmp); return -1; }
	if (rename(tmp, path)) { logmsg("history: rename to %s failed: %s", path, strerror(errno)); unlink(tmp); return -1; }
	char dir[512];
	snprintf(dir, sizeof(dir), "%s", path);
	int dfd = open(dirname(dir), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd >= 0) { fsync(dfd); close(dfd); }    /* the rename itself survives a power cut */
	return 0;
fail:
	logmsg("history: write to %s failed: %s", tmp, strerror(errno));
	fclose(f);
	unlink(tmp);
	return -1;
}
#undef W

/* ---------------------------------------------------------------- load */
#define R(p, n) do { if (fread((p), 1, (n), f) != (size_t)(n)) { why = "file is cut short"; goto bad; } } while (0)

/* Names come from the network originally: keep only hostname characters. */
static int name_ok(const char *s)
{
	if (!*s) return 0;
	for (; *s; s++)
		if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') ||
		      *s == '.' || *s == '-' || *s == '_'))
			return 0;
	return 1;
}

int history_load(struct store *st, const char *path)
{
	const char *why = path_unsafe(path);
	if (why) { logmsg("history: not loading %s: %s", path, why); return -1; }
	int rfd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (rfd < 0) {
		if (errno != ENOENT) logmsg("history: cannot read %s: %s", path, strerror(errno));
		return 0;                                      /* first run: nothing to load */
	}
	FILE *f = fdopen(rfd, "rb");
	if (!f) { close(rfd); return -1; }
	uint64_t now = wall_s();
	uint32_t to = (uint32_t)(now / BUCKET_S), from = first_epoch(st, now);
	int nhosts = 0, ntargets = 0;
	long nbuckets = 0;

	char magic[8];
	uint32_t ver, bs;
	uint64_t saved;
	R(magic, 8); R(&ver, 4); R(&bs, 4); R(&saved, 8);
	if (memcmp(magic, MAGIC, 8)) { why = "not a Net-Observe history file"; goto bad; }
	if (ver != VERSION || bs != BUCKET_S) { why = "unknown version"; goto bad; }

	for (;;) {
		uint8_t tag;
		R(&tag, 1);
		if (tag == 'E') break;
		if (tag != 'H') { why = "bad record"; goto bad; }
		uint8_t fam, addr[16], nn;
		uint64_t last_s;
		R(&fam, 1); R(addr, 16); R(&last_s, 8); R(&nn, 1);
		if ((fam != 4 && fam != 6) || nn > MAX_NAMES) { why = "bad host record"; goto bad; }
		char names[MAX_NAMES][NAME_MAX_LEN + 1];
		for (int q = 0; q < nn; q++) {
			uint8_t l;
			R(&l, 1);
			if (l > NAME_MAX_LEN) { why = "name too long"; goto bad; }
			R(names[q], l);
			names[q][l] = '\0';
		}
		uint16_t nt;
		R(&nt, 2);
		struct host *h = NULL;
		int kept_host = 0;
		for (int ti = 0; ti < nt; ti++) {
			uint8_t proto, inbound, np;
			uint16_t port, nb;
			char comm[COMM_SZ];
			uint64_t first_s, tlast;
			R(&proto, 1); R(&inbound, 1); R(&port, 2); R(comm, COMM_SZ);
			R(&first_s, 8); R(&tlast, 8); R(&np, 1);
			comm[COMM_SZ - 1] = '\0';
			field_clean(comm);
			if (np > MAX_PROCS || inbound > 1) { why = "bad target record"; goto bad; }
			struct proc procs[MAX_PROCS];
			for (int q = 0; q < np; q++) {
				R(&procs[q].pid, 4); R(&procs[q].uid, 4); R(procs[q].comm, COMM_SZ);
				procs[q].comm[COMM_SZ - 1] = '\0';
				field_clean(procs[q].comm);
			}
			R(&nb, 2);
			struct target *t = NULL;
			for (int q = 0; q < nb; q++) {
				struct bucket b;
				R(&b.epoch, 4); R(&b.conns, 4);
				R(&b.pin, 8); R(&b.pout, 8); R(&b.bin, 8); R(&b.bout, 8);
				if (!bucket_live(&b, from, to)) continue;    /* older than retention: dropped */
				if (!t) {
					if (!h) h = store_host_get(st, fam, addr);
					if (!h) { why = "out of memory"; goto bad; }
					t = store_target_get(st, h, proto, inbound, port, comm);
					if (!t) { why = "out of memory"; goto bad; }
					t->first_s = first_s;
					if (tlast > t->last_s) t->last_s = tlast;
					for (int p = 0; p < np && t->nprocs < MAX_PROCS; p++) t->procs[t->nprocs++] = procs[p];
					ntargets++;
				}
				struct bucket *slot = &t->b[b.epoch % (uint32_t)st->nb];
				*slot = b;
				nbuckets++;
			}
		}
		if (h) {
			/* targets were pushed to the front: restore the saved order */
			struct target *rev = NULL;
			while (h->targets) { struct target *nx = h->targets->next; h->targets->next = rev; rev = h->targets; h->targets = nx; }
			h->targets = rev;
			/* aout/ain stay 0: they are this run's tick numbers, and old
			 * history must not make arrows flash at start-up */
			if (last_s > h->last_s) h->last_s = last_s;
			for (int q = 0; q < nn; q++)
				if (name_ok(names[q])) store_add_name(st, fam, addr, names[q]);
			kept_host = 1;
		}
		nhosts += kept_host;
	}
	fclose(f);
	logmsg("history: loaded %d hosts, %d targets, %ld buckets from %s (saved %llu s ago)",
	       nhosts, ntargets, nbuckets, path, (unsigned long long)(now > saved ? now - saved : 0));
	return nhosts;
bad:
	fclose(f);
	logmsg("history: ignoring %s: %s (kept %d hosts read before the problem)", path, why, nhosts);
	return -1;
}
#undef R
