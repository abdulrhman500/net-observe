// SPDX-License-Identifier: GPL-2.0-only
/* In-memory history: hosts -> targets -> ring of 10 s buckets. */
#ifndef NETOBS_STORE_H
#define NETOBS_STORE_H
#include <stdint.h>
#include <stdio.h>
#include "geo.h"
#include "ht.h"
#include "util.h"
#include "shared_user.h"

#define BUCKET_S   10
#define MAX_PROCS  4
#define MAX_NAMES  4

struct bucket {
	uint32_t epoch;          /* wall-clock seconds / 10 this bucket belongs to */
	uint32_t conns;
	uint64_t pin, pout, bin, bout;
};

struct proc {
	uint32_t pid, uid;
	char comm[NO_COMM_LEN + 1];
};

struct target {
	struct target *next;
	uint8_t  proto;
	uint8_t  inbound;        /* 1 = remote side connected to a service on this machine */
	uint16_t port;           /* remote port, or local service port when inbound */
	char comm[NO_COMM_LEN + 1]; /* program: part of the key; "" = not known */
	uint64_t first_s, last_s;
	int nprocs;
	struct proc procs[MAX_PROCS];   /* pids of that program seen on this target */
	struct bucket b[];       /* nb buckets */
};

struct host {
	uint8_t family;
	uint8_t addr[16];
	struct geo_loc loc;
	struct target *targets;
	uint64_t aout, ain;      /* tick of the last outgoing / incoming activity */
	uint64_t last_s;
};

struct names {
	int n;
	char name[MAX_NAMES][NAME_MAX_LEN + 1];
};

struct store {
	int nb;                  /* buckets kept = retention / 10 */
	int retention_s;
	struct geo *geo;
	struct ht hosts;         /* key: 17 bytes family+addr */
	struct ht names;         /* key: 17 bytes family+addr */
	struct ht flows;         /* key: struct flow_key */
	uint64_t tick;
	int baseline_done;
	int eph_lo, eph_hi;      /* ephemeral port range */
	/* scratch for batch reads */
	int max_flows;
	struct flow_key *kbuf;
	struct flow_val *vbuf;
	/* stats */
	uint64_t ev_dns, ev_tls, owners_found;
};

int  store_init(struct store *st, int retention_s, int max_flows, struct geo *geo);
/* Read the kernel flow map, add deltas into buckets. Call every 250 ms. */
void store_tick(struct store *st, int flows_fd, int owners_fd);
/* Drop idle flows and expired hosts. Call every ~10 s. */
void store_sweep(struct store *st, int flows_fd);
void store_add_name(struct store *st, int family, const uint8_t *addr, const char *name);
/* Write the snapshot text protocol (see server.c) for the last range_s seconds. */
void store_snapshot(struct store *st, int range_s, FILE *out);

/* For history.c: find or create a host / a target (key includes the program). NULL = out of memory. */
struct host   *store_host_get(struct store *st, int family, const uint8_t *addr);
struct target *store_target_get(struct store *st, struct host *h, uint8_t proto,
				uint8_t inbound, uint16_t port, const char *comm);
#endif
