// SPDX-License-Identifier: GPL-2.0-only
/* The ONLY way parsers read bytes.
 * Every read checks `left` first and fails instead of running past the end.
 * Parsers never index the input buffer directly. */
#ifndef NETOBS_RD_H
#define NETOBS_RD_H
#include <stddef.h>
#include <stdint.h>

struct rd {
	const uint8_t *p;
	size_t left;
};

static inline struct rd rd_init(const uint8_t *buf, size_t len)
{
	struct rd r = { buf, len };
	return r;
}

static inline int rd_u8(struct rd *r, uint8_t *v)
{
	if (r->left < 1) return -1;
	*v = r->p[0];
	r->p += 1; r->left -= 1;
	return 0;
}

static inline int rd_u16(struct rd *r, uint16_t *v)   /* big endian */
{
	if (r->left < 2) return -1;
	*v = (uint16_t)((r->p[0] << 8) | r->p[1]);
	r->p += 2; r->left -= 2;
	return 0;
}

static inline int rd_u24(struct rd *r, uint32_t *v)
{
	if (r->left < 3) return -1;
	*v = ((uint32_t)r->p[0] << 16) | ((uint32_t)r->p[1] << 8) | r->p[2];
	r->p += 3; r->left -= 3;
	return 0;
}

static inline int rd_skip(struct rd *r, size_t n)
{
	if (r->left < n) return -1;
	r->p += n; r->left -= n;
	return 0;
}

/* Point *out at the next n bytes (no copy) and step over them. */
static inline int rd_bytes(struct rd *r, size_t n, const uint8_t **out)
{
	if (r->left < n) return -1;
	*out = r->p;
	r->p += n; r->left -= n;
	return 0;
}

/* A sub-reader over the next n bytes; the parent steps past them. */
static inline int rd_sub(struct rd *r, size_t n, struct rd *sub)
{
	const uint8_t *b;
	if (rd_bytes(r, n, &b)) return -1;
	*sub = rd_init(b, n);
	return 0;
}
#endif
