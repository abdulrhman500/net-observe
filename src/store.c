// SPDX-License-Identifier: GPL-2.0-only
#include "store.h"
#include <bpf/bpf.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define TCP_IDLE_S   600   /* drop an idle TCP flow from the kernel map after this */
#define OTHER_IDLE_S 120
#define UDP_NEWCONN_S 60   /* a UDP "connection" ends after 60 s of silence */
#define NAMES_CAP    50000
#define OWNER_HOLD_TICKS 2 /* hold a new flow's counts up to 2 ticks (500 ms) while its owner is looked up */

struct fstate {
	struct flow_val last;     /* kernel counters at the previous tick */
	uint64_t last_active_s;
	uint64_t seen_tick;
	int has_owner;            /* owner found in the owners map */
	struct owner own;
	int pend_ticks;           /* ticks the counts below have been held */
	struct bucket pend;       /* counts not yet given to a target (epoch unused) */
};

static void addr_key(uint8_t key[17], int family, const uint8_t *addr)
{
	key[0] = (uint8_t)family;
	memcpy(key + 1, addr, 16);
}

static void read_eph_range(struct store *st)
{
	st->eph_lo = 32768;
	st->eph_hi = 60999;
	FILE *f = fopen("/proc/sys/net/ipv4/ip_local_port_range", "r");
	if (!f) return;
	int lo, hi;
	if (fscanf(f, "%d %d", &lo, &hi) == 2 && lo > 0 && hi >= lo) {
		st->eph_lo = lo;
		st->eph_hi = hi;
	}
	fclose(f);
}

int store_init(struct store *st, int retention_s, int max_flows, struct geo *geo)
{
	memset(st, 0, sizeof(*st));
	st->retention_s = retention_s;
	st->nb = retention_s / BUCKET_S + 1;
	st->geo = geo;
	st->max_flows = max_flows;
	st->kbuf = calloc((size_t)max_flows, sizeof(struct flow_key));
	st->vbuf = calloc((size_t)max_flows, sizeof(struct flow_val));
	if (!st->kbuf || !st->vbuf) return -1;
	if (ht_init(&st->hosts, 17, 1024) || ht_init(&st->names, 17, 4096) ||
	    ht_init(&st->flows, sizeof(struct flow_key), 4096))
		return -1;
	read_eph_range(st);
	return 0;
}

struct host *store_host_get(struct store *st, int family, const uint8_t *addr)
{
	uint8_t key[17];
	addr_key(key, family, addr);
	struct host *h = ht_get(&st->hosts, key);
	if (h) return h;
	h = calloc(1, sizeof(*h));
	if (!h) return NULL;
	h->family = (uint8_t)family;
	memcpy(h->addr, addr, 16);
	geo_lookup(st->geo, family, addr, &h->loc);   /* once per host */
	if (ht_put(&st->hosts, key, h)) { free(h); return NULL; }
	return h;
}

static int is_eph(const struct store *st, int port)
{
	return port >= st->eph_lo && port <= st->eph_hi;
}

/* Target = remote IP (the host) + port + transport + program. */
struct target *store_target_get(struct store *st, struct host *h, uint8_t proto,
				uint8_t inbound, uint16_t port, const char *comm)
{
	for (struct target *t = h->targets; t; t = t->next)
		if (t->proto == proto && t->port == port && t->inbound == inbound &&
		    !strcmp(t->comm, comm))
			return t;
	struct target *t = calloc(1, sizeof(*t) + (size_t)st->nb * sizeof(struct bucket));
	if (!t) return NULL;
	t->proto = proto;
	t->port = port;
	t->inbound = inbound;
	snprintf(t->comm, sizeof(t->comm), "%s", comm);
	t->first_s = wall_s();
	t->next = h->targets;
	h->targets = t;
	return t;
}

static struct target *target_get(struct store *st, struct host *h, const struct flow_key *k,
				 const char *comm)
{
	uint8_t inbound = 0;
	uint16_t port = k->rport;
	/* A remote ephemeral port talking to a fixed local port = someone connected
	 * to a service on this machine. Group those by the local service port. */
	if ((k->proto == NO_PROTO_TCP || k->proto == NO_PROTO_UDP) &&
	    is_eph(st, k->rport) && !is_eph(st, k->lport)) {
		inbound = 1;
		port = k->lport;
	}
	return store_target_get(st, h, k->proto, inbound, port, comm);
}

static struct bucket *cur_bucket(struct store *st, struct target *t, uint64_t now)
{
	uint32_t e = (uint32_t)(now / BUCKET_S);
	struct bucket *b = &t->b[e % (uint32_t)st->nb];
	if (b->epoch != e) {
		memset(b, 0, sizeof(*b));
		b->epoch = e;
	}
	return b;
}

/* The owner's program name, cleaned: it is user-controlled. */
static void owner_comm(const struct owner *o, char out[NO_COMM_LEN + 1])
{
	memcpy(out, o->comm, NO_COMM_LEN);
	out[NO_COMM_LEN] = '\0';
	field_clean(out);
}

static void add_proc(struct target *t, const struct owner *o)
{
	for (int i = 0; i < t->nprocs; i++)
		if (t->procs[i].pid == o->pid) return;
	if (t->nprocs >= MAX_PROCS) return;
	struct proc *p = &t->procs[t->nprocs++];
	p->pid = o->pid;
	p->uid = o->uid;
	memcpy(p->comm, o->comm, NO_COMM_LEN);
	p->comm[NO_COMM_LEN] = '\0';
	field_clean(p->comm);      /* process names are user-controlled too */
}

/* Give a flow's held counts to its target: the owner's program, or "" if unknown. */
static void flow_flush(struct store *st, struct host *h, const struct flow_key *k,
		       struct fstate *fs, uint64_t now)
{
	char comm[NO_COMM_LEN + 1] = "";
	if (fs->has_owner) owner_comm(&fs->own, comm);
	struct target *t = h ? target_get(st, h, k, comm) : NULL;
	if (t && (fs->pend.pin || fs->pend.pout)) {
		struct bucket *bk = cur_bucket(st, t, now);
		bk->pin += fs->pend.pin; bk->pout += fs->pend.pout;
		bk->bin += fs->pend.bin; bk->bout += fs->pend.bout;
		bk->conns += fs->pend.conns;
		t->last_s = now;
	}
	if (t && fs->has_owner) add_proc(t, &fs->own);
	memset(&fs->pend, 0, sizeof(fs->pend));
	fs->pend_ticks = 0;
}

/* Fill kbuf/vbuf with the whole flow map. Returns count. */
static int read_flows(struct store *st, int fd)
{
	uint64_t in_tok = 0, out_tok = 0;
	int total = 0, first = 1;
	DECLARE_LIBBPF_OPTS(bpf_map_batch_opts, opts);
	for (;;) {
		__u32 cnt = (__u32)(st->max_flows - total);
		if (cnt == 0) break;
		int err = bpf_map_lookup_batch(fd, first ? NULL : &in_tok, &out_tok,
					       st->kbuf + total, st->vbuf + total, &cnt, &opts);
		int e = errno;
		total += (int)cnt;
		if (err) {
			if (e == ENOENT) break;               /* reached the end */
			if (first && (e == EINVAL || e == ENOTSUP || e == EOPNOTSUPP))
				goto slow;
			break;
		}
		in_tok = out_tok;
		first = 0;
	}
	return total;

slow:   /* old kernels: key by key */
	total = 0;
	struct flow_key cur, next;
	int has = 0;
	while (total < st->max_flows &&
	       !bpf_map_get_next_key(fd, has ? &cur : NULL, &next)) {
		if (!bpf_map_lookup_elem(fd, &next, &st->vbuf[total])) {
			st->kbuf[total] = next;
			total++;
		}
		cur = next;
		has = 1;
	}
	return total;
}

void store_tick(struct store *st, int flows_fd, int owners_fd)
{
	st->tick++;
	uint64_t now = wall_s();
	int n = read_flows(st, flows_fd);

	for (int i = 0; i < n; i++) {
		const struct flow_key *k = &st->kbuf[i];
		const struct flow_val *v = &st->vbuf[i];
		struct fstate *fs = ht_get(&st->flows, k);
		int is_new = 0;
		if (!fs) {
			fs = calloc(1, sizeof(*fs));
			if (!fs) continue;
			if (!st->baseline_done)
				fs->last = *v;   /* traffic from before we started: don't count it */
			else
				is_new = 1;
			fs->last_active_s = now;
			ht_put(&st->flows, k, fs);
		}
		fs->seen_tick = st->tick;

		uint64_t dpi = v->pkts_in - fs->last.pkts_in, dpo = v->pkts_out - fs->last.pkts_out;
		uint64_t dbi = v->bytes_in - fs->last.bytes_in, dbo = v->bytes_out - fs->last.bytes_out;
		if (v->pkts_in < fs->last.pkts_in || v->pkts_out < fs->last.pkts_out) {
			/* entry was recreated by the kernel: counters restarted from 0 */
			dpi = v->pkts_in; dpo = v->pkts_out; dbi = v->bytes_in; dbo = v->bytes_out;
		}
		if (dpi || dpo || fs->pend_ticks) {
			struct host *h = store_host_get(st, k->family, k->raddr);
			if (h && (dpi || dpo)) {
				/* host activity right away: arrows must not wait for the owner */
				h->last_s = now;
				if (dpo) h->aout = st->tick;
				if (dpi) h->ain = st->tick;
			}
			/* add this tick's counts to the held ones */
			fs->pend.pin += dpi; fs->pend.pout += dpo;
			fs->pend.bin += dbi; fs->pend.bout += dbo;
			if ((dpi || dpo) && (is_new || (k->proto != NO_PROTO_TCP &&
							now - fs->last_active_s >= UDP_NEWCONN_S)))
				fs->pend.conns++;

			if (!fs->has_owner && v->cookie) {
				__u64 ck = v->cookie;
				if (!bpf_map_lookup_elem(owners_fd, &ck, &fs->own)) {
					fs->has_owner = 1;
					st->owners_found++;
				}
			}
			/* Counts go to the program's target. Without an owner, wait up
			 * to OWNER_HOLD_TICKS, then give them to the "program unknown" target. */
			if (fs->has_owner || !v->cookie || ++fs->pend_ticks > OWNER_HOLD_TICKS) {
				flow_flush(st, h, k, fs, now);
			}
			if (dpi || dpo) fs->last_active_s = now;
		}
		fs->last = *v;
	}
	st->baseline_done = 1;
}

static void free_host(struct host *h)
{
	struct target *t = h->targets;
	while (t) {
		struct target *nx = t->next;
		free(t);
		t = nx;
	}
	free(h);
}

void store_sweep(struct store *st, int flows_fd)
{
	uint64_t now = wall_s();
	struct ht *f = &st->flows;
	for (size_t i = 0; i < f->cap; i++) {
		if (f->st[i] != 1) continue;
		struct fstate *fs = f->vals[i];
		const struct flow_key *k = ht_key_at(f, i);
		uint64_t idle = now - fs->last_active_s;
		uint64_t lim = k->proto == NO_PROTO_TCP ? TCP_IDLE_S : OTHER_IDLE_S;
		int gone = fs->seen_tick != st->tick;          /* evicted by the kernel LRU */
		if (gone || idle > lim) {
			if (fs->pend.pin || fs->pend.pout)      /* don't lose held counts */
				flow_flush(st, store_host_get(st, k->family, k->raddr), k, fs, now);
			if (!gone)
				bpf_map_delete_elem(flows_fd, k);
			free(ht_del(f, k));
		}
	}
	struct ht *h = &st->hosts;
	for (size_t i = 0; i < h->cap; i++) {
		if (h->st[i] != 1) continue;
		struct host *ho = h->vals[i];
		if (now - ho->last_s > (uint64_t)st->retention_s)
			free_host(ht_del(h, ht_key_at(h, i)));
	}
	if (st->names.n > NAMES_CAP) {               /* simple bound: start over */
		struct ht *nm = &st->names;
		for (size_t i = 0; i < nm->cap; i++)
			if (nm->st[i] == 1)
				free(ht_del(nm, ht_key_at(nm, i)));
	}
}

void store_add_name(struct store *st, int family, const uint8_t *addr, const char *name)
{
	if (!name[0]) return;
	uint8_t key[17];
	addr_key(key, family, addr);
	struct names *nm = ht_get(&st->names, key);
	if (!nm) {
		nm = calloc(1, sizeof(*nm));
		if (!nm || ht_put(&st->names, key, nm)) { free(nm); return; }
	}
	for (int i = 0; i < nm->n; i++)
		if (!strcmp(nm->name[i], name)) return;
	if (nm->n < MAX_NAMES) {
		snprintf(nm->name[nm->n], sizeof(nm->name[0]), "%s", name);
		nm->n++;
	} else {                                     /* keep the most recent ones */
		memmove(nm->name[0], nm->name[1], sizeof(nm->name[0]) * (MAX_NAMES - 1));
		snprintf(nm->name[MAX_NAMES - 1], sizeof(nm->name[0]), "%s", name);
	}
}

static const char *label(int proto, int port)
{
	if (proto == NO_PROTO_ICMP || proto == NO_PROTO_ICMP6) return "ICMP";
	if (proto != NO_PROTO_TCP && proto != NO_PROTO_UDP) return "other";
	switch (port) {
	case 22:   return "SSH?";
	case 53:   return "DNS";
	case 80:   return "HTTP?";
	case 123:  return "NTP?";
	case 443:  return proto == NO_PROTO_UDP ? "QUIC?" : "HTTPS?";
	case 465: case 587: return "SMTP?";
	case 853:  return "DoT?";
	case 993:  return "IMAPS?";
	case 995:  return "POP3S?";
	case 1900: return "SSDP?";
	case 3478: return "STUN?";
	case 5228: return "GooglePush?";
	case 5353: return "mDNS?";
	case 8080: return "HTTP-alt?";
	default:   return "-";
	}
}

void store_snapshot(struct store *st, int range_s, FILE *out)
{
	uint64_t now = wall_s();
	uint32_t e = (uint32_t)(now / BUCKET_S);
	int kb = (range_s + BUCKET_S - 1) / BUCKET_S;
	if (kb < 1) kb = 1;
	if (kb > st->nb) kb = st->nb;
	char ip[64];

	fprintf(out, "S\t%llu\t%llu\t%llu\t%llu\t%zu\n", (unsigned long long)st->tick,
		(unsigned long long)st->ev_dns, (unsigned long long)st->ev_tls,
		(unsigned long long)st->owners_found, st->hosts.n);

	struct ht *h = &st->hosts;
	for (size_t i = 0; i < h->cap; i++) {
		if (h->st[i] != 1) continue;
		struct host *ho = h->vals[i];
		int printed = 0;
		for (struct target *t = ho->targets; t; t = t->next) {
			struct bucket sum = { 0 };
			for (int j = 0; j < kb; j++) {
				uint32_t ep = e - (uint32_t)j;
				const struct bucket *b = &t->b[ep % (uint32_t)st->nb];
				if (b->epoch != ep) continue;
				sum.conns += b->conns;
				sum.pin += b->pin; sum.pout += b->pout;
				sum.bin += b->bin; sum.bout += b->bout;
			}
			if (!sum.pin && !sum.pout) continue;
			if (!printed) {
				char names[MAX_NAMES * (NAME_MAX_LEN + 1) + 8] = "-";
				struct names *nm = ht_get(&st->names, ht_key_at(h, i));
				if (nm && nm->n) {
					size_t pos = 0;
					for (int q = 0; q < nm->n; q++)
						pos += (size_t)snprintf(names + pos, sizeof(names) - pos, "%s%s",
								q ? "," : "", nm->name[q]);
				}
				fprintf(out, "H\t%s\t%d\t%.4f\t%.4f\t%s\t%s\t%s\t%llu\t%llu\n",
					ip_str(ho->family, ho->addr, ip, sizeof(ip)),
					ho->loc.ok, ho->loc.lat, ho->loc.lon,
					ho->loc.cc[0] ? ho->loc.cc : "-",
					ho->loc.city[0] ? ho->loc.city : "-", names,
					(unsigned long long)ho->aout, (unsigned long long)ho->ain);
				printed = 1;
			}
			char procs[MAX_PROCS * 40] = "-";
			size_t pos = 0;
			for (int q = 0; q < t->nprocs; q++)
				pos += (size_t)snprintf(procs + pos, sizeof(procs) - pos, "%s%s(%u)",
						q ? "," : "", t->procs[q].comm, t->procs[q].pid);
			fprintf(out, "T\t%u\t%u\t%u\t%s\t%u\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%s\n",
				t->proto, t->port, t->inbound, label(t->proto, t->port), sum.conns,
				(unsigned long long)sum.pin, (unsigned long long)sum.pout,
				(unsigned long long)sum.bin, (unsigned long long)sum.bout,
				(unsigned long long)t->first_s, (unsigned long long)t->last_s, procs);
		}
	}
}
