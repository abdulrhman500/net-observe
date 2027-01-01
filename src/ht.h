// SPDX-License-Identifier: GPL-2.0-only
/* Small open-addressing hash table with fixed-size keys (copied in) and
 * pointer values. Linear probing, tombstones for delete. Not thread-safe. */
#ifndef NETOBS_HT_H
#define NETOBS_HT_H
#include <stddef.h>
#include <stdint.h>

struct ht {
	size_t cap, n, tomb, ksz;
	uint8_t *st;      /* 0 empty, 1 used, 2 tombstone */
	uint8_t *keys;
	void **vals;
};

int   ht_init(struct ht *h, size_t ksz, size_t cap);
void *ht_get(const struct ht *h, const void *key);
int   ht_put(struct ht *h, const void *key, void *val);   /* insert or replace */
void *ht_del(struct ht *h, const void *key);             /* returns old value */
void  ht_free(struct ht *h);

/* Iterate: for (size_t i = 0; i < h->cap; i++) if (h->st[i] == 1) ... h->vals[i]
 * Deleting the current entry while iterating is fine; inserting is not. */
static inline const void *ht_key_at(const struct ht *h, size_t i) { return h->keys + i * h->ksz; }
#endif
