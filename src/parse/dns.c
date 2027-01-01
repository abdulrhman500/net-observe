// SPDX-License-Identifier: GPL-2.0-only
/* DNS response parser (RFC 1035). Input is hostile: every read goes through rd. */
#include <string.h>
#include "parse.h"
#include "rd.h"

#define MAX_LABELS 128

/* Read an uncompressed name (the question name) as "a.b.c". */
static int read_qname(struct rd *r, char *out)
{
	uint8_t raw[NAME_MAX_LEN + 1];
	size_t pos = 0;
	for (int i = 0; i < MAX_LABELS; i++) {
		uint8_t l;
		if (rd_u8(r, &l)) return -1;
		if (l == 0) {
			name_sanitize(out, raw, pos);
			return pos ? 0 : -1;
		}
		if (l & 0xC0) return -1;            /* compression is not expected here */
		const uint8_t *lab;
		if (rd_bytes(r, l, &lab)) return -1;
		if (pos + (pos ? 1 : 0) + l > NAME_MAX_LEN) return -1;
		if (pos) raw[pos++] = '.';
		memcpy(raw + pos, lab, l);
		pos += l;
	}
	return -1;
}

/* Step over a possibly compressed name without decoding it. */
static int skip_name(struct rd *r)
{
	for (int i = 0; i < MAX_LABELS; i++) {
		uint8_t l;
		if (rd_u8(r, &l)) return -1;
		if (l == 0) return 0;
		if ((l & 0xC0) == 0xC0) return rd_skip(r, 1);   /* pointer ends the name */
		if (l & 0xC0) return -1;
		if (rd_skip(r, l)) return -1;
	}
	return -1;
}

int parse_dns(const uint8_t *buf, size_t len, struct dns_out *out)
{
	memset(out, 0, sizeof(*out));
	struct rd r = rd_init(buf, len);
	uint16_t id, flags, qd, an, ns, ar;
	if (rd_u16(&r, &id) || rd_u16(&r, &flags) || rd_u16(&r, &qd) ||
	    rd_u16(&r, &an) || rd_u16(&r, &ns) || rd_u16(&r, &ar))
		return -1;
	(void)id; (void)ns; (void)ar;
	if (!(flags & 0x8000)) return -1;     /* not a response */
	if ((flags & 0x000F) != 0) return -1; /* rcode != NOERROR */
	if (qd < 1 || qd > 4) return -1;

	if (read_qname(&r, out->name)) return -1;
	if (rd_skip(&r, 4)) return -1;        /* qtype, qclass */
	for (int i = 1; i < qd; i++)
		if (skip_name(&r) || rd_skip(&r, 4)) return -1;

	for (int i = 0; i < an && i < 64; i++) {
		uint16_t type, cls, rdlen;
		if (skip_name(&r) || rd_u16(&r, &type) || rd_u16(&r, &cls) ||
		    rd_skip(&r, 4) || rd_u16(&r, &rdlen))
			break;                        /* truncated: keep what we have */
		const uint8_t *rdata;
		if (rd_bytes(&r, rdlen, &rdata))
			break;
		if (cls != 1 || out->n >= DNS_MAX_ANSWERS)
			continue;
		if (type == 1 && rdlen == 4) {
			out->ans[out->n].family = 4;
			memcpy(out->ans[out->n].addr, rdata, 4);
			out->n++;
		} else if (type == 28 && rdlen == 16) {
			out->ans[out->n].family = 6;
			memcpy(out->ans[out->n].addr, rdata, 16);
			out->n++;
		}
	}
	return out->n;
}
