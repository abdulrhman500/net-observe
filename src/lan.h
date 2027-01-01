// SPDX-License-Identifier: GPL-2.0-only
#ifndef NETOBS_LAN_H
#define NETOBS_LAN_H
#include <stdio.h>
/* Write one "L\t<ip>\t<mac>\t<dev>\t<gw|->" line per known LAN neighbour;
 * the last field is "gw" for a default gateway. */
void lan_write(FILE *out);
#endif
