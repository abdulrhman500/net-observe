// SPDX-License-Identifier: GPL-2.0-only
/* Hostile-input parsers. One entry point each, no malloc, no globals,
 * writes nothing outside *out. */
#ifndef NETOBS_PARSE_H
#define NETOBS_PARSE_H
#include <stddef.h>
#include <stdint.h>
#include "util.h"

#define DNS_MAX_ANSWERS 16

struct dns_answer {
	uint8_t family;        /* 4 or 6 */
	uint8_t addr[16];
};

struct dns_out {
	char name[NAME_MAX_LEN + 1];   /* the question name, sanitized */
	int n;                         /* answers filled */
	struct dns_answer ans[DNS_MAX_ANSWERS];
};

/* buf = DNS message (UDP payload). Returns number of A/AAAA answers (>= 0),
 * or -1 if it is not a usable response. A truncated message yields the
 * answers parsed before the cut. */
int parse_dns(const uint8_t *buf, size_t len, struct dns_out *out);

/* buf = start of a TLS record. Writes the sanitized SNI host name into
 * out (size >= NAME_MAX_LEN + 1). Returns 0 on success, -1 otherwise. */
int parse_tls_sni(const uint8_t *buf, size_t len, char *out);
#endif
