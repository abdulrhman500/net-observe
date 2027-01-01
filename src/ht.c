// SPDX-License-Identifier: GPL-2.0-only
#include "ht.h"
#include <stdlib.h>
#include <string.h>

static uint64_t hash(const void *k, size_t n)
{
	const uint8_t *p = k;
	uint64_t h = 1469598103934665603ULL;          /* FNV-1a */
	for (size_t i = 0; i < n; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h ^ (h >> 29);
}

int ht_init(struct ht *h, size_t ksz, size_t cap)
{
	size_t c = 16;
	while (c < cap) c <<= 1;
	memset(h, 0, sizeof(*h));
	h->ksz = ksz;
	h->cap = c;
	h->st = calloc(c, 1);
	h->keys = calloc(c, ksz);
	h->vals = calloc(c, sizeof(void *));
	if (!h->st || !h->keys || !h->vals) {
		ht_free(h);
		return -1;
	}
	return 0;
}

void ht_free(struct ht *h)
{
	free(h->st); free(h->keys); free(h->vals);
	h->st = NULL; h->keys = NULL; h->vals = NULL;
	h->cap = h->n = h->tomb = 0;
}

/* Index of key, or -1. */
static long find(const struct ht *h, const void *key)
{
	size_t m = h->cap - 1, i = hash(key, h->ksz) & m;
	for (size_t probes = 0; probes < h->cap; probes++, i = (i + 1) & m) {
		if (h->st[i] == 0) return -1;
		if (h->st[i] == 1 && !memcmp(h->keys + i * h->ksz, key, h->ksz))
			return (long)i;
	}
	return -1;
}

void *ht_get(const struct ht *h, const void *key)
{
	long i = find(h, key);
	return i < 0 ? NULL : h->vals[i];
}

static int grow(struct ht *h)
{
	struct ht nh;
	size_t nc = (h->n * 2 > h->cap / 2) ? h->cap * 2 : h->cap;   /* else just clean tombstones */
	if (ht_init(&nh, h->ksz, nc)) return -1;
	for (size_t i = 0; i < h->cap; i++)
		if (h->st[i] == 1)
			ht_put(&nh, h->keys + i * h->ksz, h->vals[i]);
	ht_free(h);
	*h = nh;
	return 0;
}

int ht_put(struct ht *h, const void *key, void *val)
{
	long f = find(h, key);
	if (f >= 0) { h->vals[f] = val; return 0; }
	if ((h->n + h->tomb + 1) * 10 > h->cap * 7)
		if (grow(h)) return -1;
	size_t m = h->cap - 1, i = hash(key, h->ksz) & m;
	while (h->st[i] == 1) i = (i + 1) & m;
	if (h->st[i] == 2) h->tomb--;
	h->st[i] = 1;
	memcpy(h->keys + i * h->ksz, key, h->ksz);
	h->vals[i] = val;
	h->n++;
	return 0;
}

void *ht_del(struct ht *h, const void *key)
{
	long i = find(h, key);
	if (i < 0) return NULL;
	void *v = h->vals[i];
	h->st[i] = 2;
	h->vals[i] = NULL;
	h->n--; h->tomb++;
	return v;
}
