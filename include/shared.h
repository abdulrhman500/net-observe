// SPDX-License-Identifier: GPL-2.0-only
/* Structs shared by the eBPF programs (kernel) and netobsd (user space).
 * Both sides must agree on these layouts byte for byte. */
#ifndef NETOBS_SHARED_H
#define NETOBS_SHARED_H

#define NO_COMM_LEN     16
#define NO_PAYLOAD_MAX  512   /* bytes of a DNS answer / TLS ClientHello sent to user space */

#define NO_PROTO_ICMP   1
#define NO_PROTO_TCP    6
#define NO_PROTO_UDP    17
#define NO_PROTO_ICMP6  58

enum { NO_EV_DNS = 1, NO_EV_TLS = 2 };

/* One flow = one 5-tuple seen from this machine.
 * laddr/raddr: IPv4 uses the first 4 bytes, rest is zero. Ports are host byte order. */
struct flow_key {
	__u8  family;      /* 4 or 6 */
	__u8  proto;       /* NO_PROTO_* or any other IP protocol number */
	__u16 lport;
	__u16 rport;
	__u16 pad;         /* must be zero: the key is hashed as raw bytes */
	__u8  laddr[16];
	__u8  raddr[16];
};

struct flow_val {
	__u64 pkts_in;
	__u64 pkts_out;
	__u64 bytes_in;
	__u64 bytes_out;
	__u64 cookie;      /* socket cookie: joins this flow to struct owner */
};

/* Who owns a socket. Key in the owners map = socket cookie. */
struct owner {
	__u32 pid;
	__u32 uid;
	char  comm[NO_COMM_LEN];   /* process (thread-group leader) name */
};

/* First bytes of a DNS answer or a TLS ClientHello, sent through the ring buffer. */
struct payload_ev {
	__u32 type;        /* NO_EV_* */
	__u32 len;         /* valid bytes in data */
	__u8  family;
	__u8  pad[3];
	__u8  raddr[16];   /* the remote side: DNS server or TLS server */
	__u8  data[NO_PAYLOAD_MAX];
};

#endif
