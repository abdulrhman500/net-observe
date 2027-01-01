// SPDX-License-Identifier: GPL-2.0-only
#ifndef NETOBS_SERVER_H
#define NETOBS_SERVER_H
#include "config.h"
#include "store.h"

#define MAX_CLIENTS 16

struct client {
	int fd;
	size_t n;
	char buf[256];
};

/* Create the Unix socket: owner root, group cfg->sock_group, mode 0660.
 * Returns the listening fd or -1 (reason printed). */
int server_open(const struct config *cfg);
/* Read from a client and answer complete command lines. Returns -1 to close it. */
int server_on_readable(struct client *c, struct store *st, const struct config *cfg);
#endif
