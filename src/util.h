// SPDX-License-Identifier: GPL-2.0-only
#ifndef NETOBS_UTIL_H
#define NETOBS_UTIL_H
#include <stddef.h>
#include <stdint.h>

#define NAME_MAX_LEN 253   /* longest DNS name; longer input is cut */

/* Copy a name that came from the network into dst (size >= NAME_MAX_LEN + 1).
 * Keeps only [A-Za-z0-9.-_]; every other byte becomes '?'. Cuts at 253.
 * Captured strings are hostile: treat them as such. */
void name_sanitize(char *dst, const uint8_t *src, size_t len);

/* Text-protocol safety: replace tab, newline and non-printable bytes in place. */
void field_clean(char *s);

/* family 4/6 + 16-byte address -> text. buf >= 46 bytes. */
const char *ip_str(int family, const uint8_t *addr, char *buf, size_t n);

/* Private, loopback, link-local, CGNAT, multicast, ULA: no map location. */
int ip_is_local(int family, const uint8_t *addr);

uint64_t mono_ms(void);
uint64_t wall_s(void);

void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#endif
