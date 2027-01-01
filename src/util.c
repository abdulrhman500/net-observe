// SPDX-License-Identifier: GPL-2.0-only
#include "util.h"
#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

void name_sanitize(char *dst, const uint8_t *src, size_t len)
{
	if (len > NAME_MAX_LEN)
		len = NAME_MAX_LEN;
	for (size_t i = 0; i < len; i++) {
		uint8_t c = src[i];
		int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			 (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
		dst[i] = ok ? (char)c : '?';
	}
	dst[len] = '\0';
}

void field_clean(char *s)
{
	for (; *s; s++)
		if ((unsigned char)*s < 0x20 || (unsigned char)*s > 0x7e)
			*s = '?';
}

const char *ip_str(int family, const uint8_t *addr, char *buf, size_t n)
{
	if (!inet_ntop(family == 4 ? AF_INET : AF_INET6, addr, buf, (socklen_t)n))
		snprintf(buf, n, "?");
	return buf;
}

int ip_is_local(int family, const uint8_t *a)
{
	if (family == 4) {
		return a[0] == 10 || a[0] == 127 || a[0] == 0 ||
		       (a[0] == 172 && (a[1] & 0xf0) == 16) ||
		       (a[0] == 192 && a[1] == 168) ||
		       (a[0] == 169 && a[1] == 254) ||
		       (a[0] == 100 && (a[1] & 0xc0) == 64) ||   /* CGNAT 100.64/10 */
		       a[0] >= 224;                              /* multicast, reserved */
	}
	if ((a[0] & 0xfe) == 0xfc) return 1;                     /* fc00::/7 ULA */
	if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) return 1;     /* fe80::/10 */
	if (a[0] == 0xff) return 1;                              /* multicast */
	static const uint8_t zero[15];
	if (!memcmp(a, zero, 15)) return 1;                      /* ::, ::1 */
	return 0;
}

uint64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

uint64_t wall_s(void)
{
	return (uint64_t)time(NULL);
}

void logmsg(const char *fmt, ...)
{
	char tbuf[32];
	time_t t = time(NULL);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(tbuf, sizeof(tbuf), "%H:%M:%S", &tm);
	fprintf(stderr, "[netobsd %s] ", tbuf);
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}
