// SPDX-License-Identifier: GPL-2.0-only
/* Unit test: parse the seed files, whole and cut at 512 bytes. */
#include <stdio.h>
#include <stdlib.h>
#include "parse/parse.h"
static size_t slurp(const char *p, uint8_t *b, size_t n)
{ FILE *f = fopen(p, "rb"); if (!f) { perror(p); exit(2); } size_t r = fread(b, 1, n, f); fclose(f); return r; }
int main(void)
{
	uint8_t b[4096]; int fail = 0;
	size_t n = slurp("fuzz/seeds/dns/example.bin", b, sizeof b);
	struct dns_out d;
	int a = parse_dns(b, n, &d);
	printf("dns: %d answers, name=%s\n", a, d.name); fail |= (a != 2);
	n = slurp("fuzz/seeds/tls/clienthello.bin", b, sizeof b);
	char sni[NAME_MAX_LEN + 1];
	int r = parse_tls_sni(b, n, sni);
	printf("tls full (%zu B): %s\n", n, r ? "FAIL" : sni); fail |= r;
	r = parse_tls_sni(b, n < 512 ? n : 512, sni);
	printf("tls cut to 512 B: %s\n", r ? "SNI not in first 512 bytes" : sni);
	const uint8_t evil[] = "ex\tam\npl\x1b[31me%n.com";
	char s[NAME_MAX_LEN + 1]; name_sanitize(s, evil, sizeof evil - 1);
	printf("sanitize: %s\n", s);
	return fail;
}
