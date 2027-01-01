// SPDX-License-Identifier: GPL-2.0-only
/* History on disk: survive restarts, respect retention and the
 * disk cap. See history.c for the file layout. */
#ifndef NETOBS_HISTORY_H
#define NETOBS_HISTORY_H
#include <stdint.h>
#include "store.h"

/* Write every bucket inside the retention window to path (atomic: tmp + rename,
 * mode 0600). Oldest minutes are dropped until the file fits max_bytes
 * (0 = no cap). 0 = ok, -1 = failed (logged). */
int history_save(const struct store *st, const char *path, uint64_t max_bytes);

/* Load path into a fresh store, keeping only buckets inside the retention
 * window. Returns hosts loaded, 0 if there is no file, -1 if the file is
 * damaged (logged, the rest of the file is ignored). */
int history_load(struct store *st, const char *path);
#endif
