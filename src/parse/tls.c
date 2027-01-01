// SPDX-License-Identifier: GPL-2.0-only
/* TLS ClientHello -> SNI (RFC 8446 §4.1.2, RFC 6066 §3). Hostile input. */
#include "parse.h"
#include "rd.h"

int parse_tls_sni(const uint8_t *buf, size_t len, char *out)
{
	out[0] = '\0';
	struct rd r = rd_init(buf, len);
	uint8_t ctype, htype;
	uint16_t ver, reclen, hver;
	uint32_t hlen;

	if (rd_u8(&r, &ctype) || ctype != 0x16) return -1;     /* handshake record */
	if (rd_u16(&r, &ver) || rd_u16(&r, &reclen)) return -1;
	(void)ver; (void)reclen;   /* record may be cut by the 512-byte capture: use what we have */
	if (rd_u8(&r, &htype) || htype != 0x01) return -1;     /* ClientHello */
	if (rd_u24(&r, &hlen)) return -1;
	(void)hlen;
	if (rd_u16(&r, &hver)) return -1;
	(void)hver;
	if (rd_skip(&r, 32)) return -1;                        /* random */

	uint8_t sidlen, complen;
	uint16_t cslen, extlen;
	if (rd_u8(&r, &sidlen) || rd_skip(&r, sidlen)) return -1;
	if (rd_u16(&r, &cslen) || rd_skip(&r, cslen)) return -1;
	if (rd_u8(&r, &complen) || rd_skip(&r, complen)) return -1;
	if (rd_u16(&r, &extlen)) return -1;

	struct rd ext;
	if (extlen > r.left) extlen = (uint16_t)r.left;        /* truncated capture */
	if (rd_sub(&r, extlen, &ext)) return -1;

	while (ext.left >= 4) {
		uint16_t etype, elen;
		if (rd_u16(&ext, &etype) || rd_u16(&ext, &elen)) return -1;
		struct rd e;
		if (rd_sub(&ext, elen, &e)) return -1;             /* cut mid-extension */
		if (etype != 0x0000) continue;                     /* server_name */

		uint16_t listlen;
		if (rd_u16(&e, &listlen)) return -1;
		struct rd list;
		if (rd_sub(&e, listlen, &list)) return -1;
		while (list.left >= 3) {
			uint8_t ntype;
			uint16_t nlen;
			const uint8_t *name;
			if (rd_u8(&list, &ntype) || rd_u16(&list, &nlen) ||
			    rd_bytes(&list, nlen, &name))
				return -1;
			if (ntype == 0 && nlen > 0) {                  /* host_name */
				name_sanitize(out, name, nlen);
				return 0;
			}
		}
		return -1;
	}
	return -1;
}
