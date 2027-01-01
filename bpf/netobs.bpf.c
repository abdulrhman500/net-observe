// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Net-Observe kernel side.
 *
 * Counting:    cgroup_skb ingress/egress on the root cgroup: count every packet of every
 *              local socket into the `flows` map, keyed by 5-tuple.
 * Names:       copy DNS answers and TLS ClientHellos to the ring buffer.
 * Attribution: fentry on connect/send/recv kernel functions: these run in the
 *              process's own context, so "current task" is the real owner.
 *              Store socket cookie -> owner.
 *
 * Rule: we only read and count. Every cgroup_skb program returns 1
 * (= let the packet through). Returning 0 would DROP the packet.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "shared.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define ETH_P_IP_   0x0800
#define ETH_P_IPV6_ 0x86DD
#define DIR_OUT 0
#define DIR_IN  1

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);              /* default; capture.max_flows overrides */
	__type(key, struct flow_key);
	__type(value, struct flow_val);
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct owner);
} owners SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* ---------------------------------------------------------------- names: DNS / TLS capture */

static __always_inline void capture(struct __sk_buff *skb, __u32 off, __u32 type,
				    const struct flow_key *k)
{
	__u32 len = skb->len;
	if (off >= len)
		return;
	__u32 n = len - off;
	if (n > NO_PAYLOAD_MAX)
		n = NO_PAYLOAD_MAX;

	struct payload_ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;          /* ring full: user space is behind, skip this one */
	e->type = type;
	e->len = n;
	e->family = k->family;
	__builtin_memcpy(e->raddr, k->raddr, 16);

	/* The verifier needs to *prove* 1 <= size <= sizeof(data).
	 * ((n - 1) & 511) + 1 is always in [1, 512], and equals n when 1 <= n <= 512. */
	__u32 sz = ((n - 1) & (NO_PAYLOAD_MAX - 1)) + 1;
	if (bpf_skb_load_bytes(skb, off, e->data, sz)) {
		bpf_ringbuf_discard(e, 0);
		return;
	}
	bpf_ringbuf_submit(e, 0);
}

static __always_inline int is_loopback(const struct flow_key *k)
{
	if (k->family == 4)
		return k->laddr[0] == 127 || k->raddr[0] == 127;
	/* ::1 */
	int z = 1;
#pragma unroll
	for (int i = 0; i < 15; i++)
		if (k->raddr[i])
			z = 0;
	return z && k->raddr[15] == 1;
}

/* ---------------------------------------------------------------- counting */

static __always_inline int handle(struct __sk_buff *skb, int dir)
{
	struct flow_key k;
	__builtin_memset(&k, 0, sizeof(k));
	__u32 l4off = 0;
	__u8 proto = 0;
	int has_ports = 1;
	__u16 eth = bpf_ntohs((__u16)skb->protocol);

	/* cgroup_skb data starts at the IP header (there is no Ethernet header). */
	if (eth == ETH_P_IP_) {
		struct iphdr ip;
		if (bpf_skb_load_bytes(skb, 0, &ip, sizeof(ip)))
			return 1;
		k.family = 4;
		proto = ip.protocol;
		l4off = ip.ihl * 4;
		if (bpf_ntohs(ip.frag_off) & 0x1FFF)
			has_ports = 0;   /* non-first fragment: no L4 header */
		if (dir == DIR_OUT) {
			__builtin_memcpy(k.laddr, &ip.saddr, 4);
			__builtin_memcpy(k.raddr, &ip.daddr, 4);
		} else {
			__builtin_memcpy(k.laddr, &ip.daddr, 4);
			__builtin_memcpy(k.raddr, &ip.saddr, 4);
		}
	} else if (eth == ETH_P_IPV6_) {
		struct ipv6hdr ip6;
		if (bpf_skb_load_bytes(skb, 0, &ip6, sizeof(ip6)))
			return 1;
		k.family = 6;
		proto = ip6.nexthdr;      /* extension headers are not walked yet */
		l4off = sizeof(ip6);
		if (dir == DIR_OUT) {
			__builtin_memcpy(k.laddr, &ip6.saddr, 16);
			__builtin_memcpy(k.raddr, &ip6.daddr, 16);
		} else {
			__builtin_memcpy(k.laddr, &ip6.daddr, 16);
			__builtin_memcpy(k.raddr, &ip6.saddr, 16);
		}
	} else {
		return 1;
	}
	k.proto = proto;

	if (has_ports && (proto == NO_PROTO_TCP || proto == NO_PROTO_UDP)) {
		__be16 ports[2];
		if (bpf_skb_load_bytes(skb, l4off, ports, sizeof(ports)))
			return 1;
		__u16 sport = bpf_ntohs(ports[0]), dport = bpf_ntohs(ports[1]);
		k.lport = dir == DIR_OUT ? sport : dport;
		k.rport = dir == DIR_OUT ? dport : sport;
	}

	/* payloads worth parsing (done before the loopback check, because
	 * systemd-resolved answers apps over 127.0.0.53). */
	if (proto == NO_PROTO_UDP && dir == DIR_IN && k.rport == 53) {
		capture(skb, l4off + 8, NO_EV_DNS, &k);
	} else if (proto == NO_PROTO_TCP && dir == DIR_OUT && k.rport == 443) {
		__u8 b12;
		if (!bpf_skb_load_bytes(skb, l4off + 12, &b12, 1)) {
			__u32 poff = l4off + (b12 >> 4) * 4;
			__u8 first;
			/* 0x16 = TLS handshake record (ClientHello is the first one) */
			if (poff < skb->len && !bpf_skb_load_bytes(skb, poff, &first, 1) && first == 0x16)
				capture(skb, poff, NO_EV_TLS, &k);
		}
	}

	if (is_loopback(&k))
		return 1;

	/* GSO/GRO: one skb can stand for many wire packets. */
	__u64 segs = skb->gso_segs ? skb->gso_segs : 1;
	__u64 bytes = skb->len;

	struct flow_val *v = bpf_map_lookup_elem(&flows, &k);
	if (!v) {
		struct flow_val nv = {};
		nv.cookie = bpf_get_socket_cookie(skb);
		bpf_map_update_elem(&flows, &k, &nv, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&flows, &k);
		if (!v)
			return 1;
	}
	if (dir == DIR_OUT) {
		__sync_fetch_and_add(&v->pkts_out, segs);
		__sync_fetch_and_add(&v->bytes_out, bytes);
	} else {
		__sync_fetch_and_add(&v->pkts_in, segs);
		__sync_fetch_and_add(&v->bytes_in, bytes);
	}
	return 1;
}

SEC("cgroup_skb/egress")
int no_egress(struct __sk_buff *skb)
{
	handle(skb, DIR_OUT);
	return 1;   /* ALWAYS 1: let the packet pass */
}

SEC("cgroup_skb/ingress")
int no_ingress(struct __sk_buff *skb)
{
	handle(skb, DIR_IN);
	return 1;   /* ALWAYS 1: let the packet pass */
}

/* ---------------------------------------------------------------- attribution */

static __always_inline void own(struct sock *sk)
{
	__u64 ck = bpf_get_socket_cookie(sk);
	if (!ck || bpf_map_lookup_elem(&owners, &ck))
		return;            /* already known: cheap exit on the hot path */

	struct owner o = {};
	o.pid = bpf_get_current_pid_tgid() >> 32;
	o.uid = (__u32)bpf_get_current_uid_gid();
	/* Thread names are things like "Socket Thread"; take the process's name,
	 * which is the comm of the thread-group leader. */
	struct task_struct *t = (struct task_struct *)bpf_get_current_task();
	struct task_struct *gl = BPF_CORE_READ(t, group_leader);
	bpf_probe_read_kernel_str(o.comm, sizeof(o.comm), &gl->comm);
	bpf_map_update_elem(&owners, &ck, &o, BPF_ANY);
}

SEC("fentry/tcp_connect")
int BPF_PROG(no_tcp_connect, struct sock *sk) { own(sk); return 0; }

SEC("fentry/tcp_sendmsg")
int BPF_PROG(no_tcp_send, struct sock *sk) { own(sk); return 0; }

SEC("fentry/tcp_recvmsg")
int BPF_PROG(no_tcp_recv, struct sock *sk) { own(sk); return 0; }

SEC("fentry/udp_sendmsg")
int BPF_PROG(no_udp_send, struct sock *sk) { own(sk); return 0; }

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(no_udp6_send, struct sock *sk) { own(sk); return 0; }

SEC("fentry/udp_recvmsg")
int BPF_PROG(no_udp_recv, struct sock *sk) { own(sk); return 0; }

SEC("fentry/udpv6_recvmsg")
int BPF_PROG(no_udp6_recv, struct sock *sk) { own(sk); return 0; }

SEC("fentry/ping_v4_sendmsg")
int BPF_PROG(no_ping_send, struct sock *sk) { own(sk); return 0; }

SEC("fentry/ping_v6_sendmsg")
int BPF_PROG(no_ping6_send, struct sock *sk) { own(sk); return 0; }

SEC("fentry/raw_sendmsg")
int BPF_PROG(no_raw_send, struct sock *sk) { own(sk); return 0; }

SEC("fentry/rawv6_sendmsg")
int BPF_PROG(no_raw6_send, struct sock *sk) { own(sk); return 0; }
