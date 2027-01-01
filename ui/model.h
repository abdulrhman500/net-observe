// SPDX-License-Identifier: GPL-2.0-only
/* Data the UI parses out of one SNAP answer. Shared by main.c (drawing) and
 * stats.c (aggregation). One Host = one remote IP; its targets are
 * targets[t0 .. t0+nt). */
#ifndef NETOBS_UI_MODEL_H
#define NETOBS_UI_MODEL_H

typedef struct {
	int proto, port, inbound;
	char label[16];
	unsigned conns;
	unsigned long long pin, pout, bin, bout, first, last;
	char procs[200];          /* "firefox(42229),claude(44046)" or "-" */
} Target;

typedef struct {
	char ip[64];
	int has_loc;
	double lat, lon;
	char cc[4], city[64];     /* "-" when unknown */
	char names[1100];         /* "a.example.com,b.example.com" or "-" */
	unsigned long long aout, ain, bytes;
	int t0, nt;
	int cluster;
} Host;

#endif
