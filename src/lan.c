// SPDX-License-Identifier: GPL-2.0-only
/* LAN devices = what the kernel already knows: the IPv4 neighbour table,
 * plus which of them is the default gateway (from the routing table).
 * Reading these files sends no packets. */
#include "lan.h"
#include "util.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define MAX_GW 8

/* Default IPv4 gateways from /proc/net/route: Destination 00000000 with the
 * RTF_GATEWAY flag. The Gateway column is the address in host byte order hex. */
static int read_gateways(char gw[][INET_ADDRSTRLEN], char dev[][64])
{
	FILE *f = fopen("/proc/net/route", "r");
	if (!f) return 0;
	char line[256];
	int n = 0;
	if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }   /* header */
	while (n < MAX_GW && fgets(line, sizeof(line), f)) {
		char ifc[64];
		unsigned dst, g, flags;
		if (sscanf(line, "%63s %x %x %x", ifc, &dst, &g, &flags) != 4) continue;
		if (dst != 0 || !(flags & 0x2) || g == 0) continue;     /* 0x2 = RTF_GATEWAY */
		struct in_addr a = { .s_addr = g };                      /* already network order in memory */
		if (!inet_ntop(AF_INET, &a, gw[n], INET_ADDRSTRLEN)) continue;
		field_clean(ifc);
		snprintf(dev[n], 64, "%s", ifc);
		n++;
	}
	fclose(f);
	return n;
}

void lan_write(FILE *out)
{
	char gw[MAX_GW][INET_ADDRSTRLEN], gdev[MAX_GW][64];
	int ngw = read_gateways(gw, gdev);
	int seen[MAX_GW] = { 0 };

	FILE *f = fopen("/proc/net/arp", "r");
	if (f) {
		char line[256];
		if (fgets(line, sizeof(line), f)) {                         /* header */
			while (fgets(line, sizeof(line), f)) {
				char ip[64], hwtype[16], flags[16], mac[64], mask[16], dev[64];
				if (sscanf(line, "%63s %15s %15s %63s %15s %63s", ip, hwtype, flags, mac, mask, dev) != 6)
					continue;
				if (!strcmp(mac, "00:00:00:00:00:00"))
					continue;                                   /* incomplete entry */
				field_clean(ip); field_clean(mac); field_clean(dev);
				int is_gw = 0;
				for (int i = 0; i < ngw; i++)
					if (!strcmp(ip, gw[i]) && !strcmp(dev, gdev[i])) { is_gw = 1; seen[i] = 1; }
				fprintf(out, "L\t%s\t%s\t%s\t%s\n", ip, mac, dev, is_gw ? "gw" : "-");
			}
		}
		fclose(f);
	}
	/* A gateway the neighbour table doesn't hold yet is still worth showing. */
	for (int i = 0; i < ngw; i++)
		if (!seen[i]) fprintf(out, "L\t%s\t?\t%s\tgw\n", gw[i], gdev[i]);
}
