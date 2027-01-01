// SPDX-License-Identifier: GPL-2.0-only
/* libFuzzer harness for parse_tls_sni. */
#include "parse/parse.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char out[NAME_MAX_LEN + 1];
	parse_tls_sni(data, size, out);
	return 0;
}
