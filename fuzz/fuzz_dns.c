// SPDX-License-Identifier: GPL-2.0-only
/* libFuzzer harness for parse_dns. */
#include "parse/parse.h"
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct dns_out out;
	parse_dns(data, size, &out);
	return 0;
}
