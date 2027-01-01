// SPDX-License-Identifier: GPL-2.0-only
/* netobsd: the Net-Observe service (runs as root).
 *
 *   load eBPF -> every 250 ms read the flow map into the store
 *   -> answer the UI over a Unix socket.
 */
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "config.h"
#include "geo.h"
#include "parse/parse.h"
#include "server.h"
#include "store.h"
#include "history.h"
#include "util.h"
#include "netobs.skel.h"

#define TICK_MS     250
#define SWEEP_TICKS 40          /* 10 s */
#define SAVE_TICKS   240   /* 60 s: at most one minute of history lost on a crash */
#define DEFAULT_CFG "/etc/net-observe/config.yaml"

static int libbpf_log(enum libbpf_print_level lvl, const char *fmt, va_list ap)
{
	if (lvl == LIBBPF_DEBUG) return 0;
	return vfprintf(stderr, fmt, ap);
}

/* Needs kernel >= 5.15 with BTF; otherwise refuse and say why. */
static int check_platform(void)
{
	struct utsname u;
	int maj = 0, min = 0;
	if (uname(&u) || sscanf(u.release, "%d.%d", &maj, &min) != 2) {
		fprintf(stderr, "cannot read kernel version\n");
		return -1;
	}
	if (maj < 5 || (maj == 5 && min < 15)) {
		fprintf(stderr, "kernel %d.%d < 5.15: not supported\n", maj, min);
		return -1;
	}
	if (access("/sys/kernel/btf/vmlinux", R_OK)) {
		fprintf(stderr, "BTF missing (/sys/kernel/btf/vmlinux): kernel built without CONFIG_DEBUG_INFO_BTF\n");
		return -1;
	}
	return 0;
}

/* fentry programs whose kernel function doesn't exist on this kernel are skipped
 * instead of failing the whole load. */
static void disable_missing_hooks(struct netobs_bpf *skel)
{
	struct btf *vm = btf__load_vmlinux_btf();
	if (!vm) return;
	struct bpf_program *p;
	bpf_object__for_each_program(p, skel->obj) {
		const char *sec = bpf_program__section_name(p);
		if (strncmp(sec, "fentry/", 7)) continue;
		if (btf__find_by_name_kind(vm, sec + 7, BTF_KIND_FUNC) < 0) {
			logmsg("kernel has no %s(): process attribution through it is off", sec + 7);
			bpf_program__set_autoload(p, false);
		}
	}
	btf__free(vm);
}

static int on_event(void *ctx, void *data, size_t len)
{
	struct store *st = ctx;
	const struct payload_ev *e = data;
	if (len < sizeof(*e) || e->len > NO_PAYLOAD_MAX) return 0;
	if (e->type == NO_EV_DNS) {
		struct dns_out d;
		if (parse_dns(e->data, e->len, &d) > 0)
			for (int i = 0; i < d.n; i++)
				store_add_name(st, d.ans[i].family, d.ans[i].addr, d.name);
		st->ev_dns++;
	} else if (e->type == NO_EV_TLS) {
		char sni[NAME_MAX_LEN + 1];
		if (!parse_tls_sni(e->data, e->len, sni))
			store_add_name(st, e->family, e->raddr, sni);
		st->ev_tls++;
	}
	return 0;
}

static void usage(const char *me)
{
	fprintf(stderr, "usage: %s [-c config.yaml]\n  default config: %s\n", me, DEFAULT_CFG);
}

int main(int argc, char **argv)
{
	const char *cfg_path = DEFAULT_CFG;
	int opt;
	while ((opt = getopt(argc, argv, "c:h")) != -1) {
		if (opt == 'c') cfg_path = optarg;
		else { usage(argv[0]); return opt == 'h' ? 0 : 2; }
	}
	if (geteuid() != 0) {
		fprintf(stderr, "netobsd must run as root (it loads eBPF programs). Try: sudo %s\n", argv[0]);
		return 1;
	}
	if (check_platform()) return 1;

	/* A normal user must not be able to steer root through the config:
	 * socket.path is deleted and re-created, history.file is written. */
	int is_default = !strcmp(cfg_path, DEFAULT_CFG);
	const char *unsafe = file_root_only(cfg_path, is_default);
	if (unsafe) {
		fprintf(stderr, "refusing config %s: %s.\n"
			"Install it root-owned:  sudo install -D -m 0644 -o root -g root %s %s\n",
			cfg_path, unsafe, cfg_path, DEFAULT_CFG);
		return 1;
	}
	struct config cfg;
	if (config_load(cfg_path, &cfg, is_default)) return 1;
	unsafe = file_root_only(cfg.geoip_path, 1);
	if (unsafe) {                                  /* root parses this file */
		logmsg("GeoIP: not using %s: %s. Install it: sudo install -D -m 0644 %s "
		       "/var/lib/net-observe/dbip-city-lite.mmdb", cfg.geoip_path, unsafe, cfg.geoip_path);
		snprintf(cfg.geoip_path, sizeof(cfg.geoip_path), "/nonexistent");
	}
	if (!cfg.has_home)
		logmsg("home.lat/home.lon not set in config: the map will not draw home");

	struct geo *geo = geo_open(cfg.geoip_path);
	struct store st;
	if (store_init(&st, cfg.retention_s, cfg.max_flows, geo)) {
		fprintf(stderr, "out of memory\n");
		return 1;
	}
	history_load(&st, cfg.history_file);           /* continue from the last run */
	const uint64_t hist_cap = (uint64_t)cfg.max_disk_mb * 1000000ULL;

	libbpf_set_print(libbpf_log);
	struct netobs_bpf *skel = netobs_bpf__open();
	if (!skel) { fprintf(stderr, "cannot open BPF object\n"); return 1; }
	bpf_map__set_max_entries(skel->maps.flows, (__u32)cfg.max_flows);
	disable_missing_hooks(skel);
	if (netobs_bpf__load(skel)) {
		fprintf(stderr, "BPF load failed (the verifier log is above)\n");
		netobs_bpf__destroy(skel);
		return 1;
	}
	if (netobs_bpf__attach(skel)) {            /* all fentry hooks */
		fprintf(stderr, "attaching fentry hooks failed\n");
		netobs_bpf__destroy(skel);
		return 1;
	}
	int cg = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	struct bpf_link *l_eg = NULL, *l_in = NULL;
	if (cg >= 0) {
		l_eg = bpf_program__attach_cgroup(skel->progs.no_egress, cg);
		l_in = bpf_program__attach_cgroup(skel->progs.no_ingress, cg);
	}
	if (!l_eg || !l_in) {
		fprintf(stderr, "attaching to /sys/fs/cgroup failed (cgroup v2 required): %s\n", strerror(errno));
		bpf_link__destroy(l_eg);
		bpf_link__destroy(l_in);
		netobs_bpf__destroy(skel);
		return 1;
	}
	logmsg("eBPF attached: counting all socket traffic (max %d flows, history %d s)",
	       cfg.max_flows, cfg.retention_s);

	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, &st, NULL);
	int lfd = server_open(&cfg);
	if (!rb || lfd < 0) {
		bpf_link__destroy(l_eg); bpf_link__destroy(l_in);
		netobs_bpf__destroy(skel);
		return 1;
	}

	int flows_fd = bpf_map__fd(skel->maps.flows);
	int owners_fd = bpf_map__fd(skel->maps.owners);

	sigset_t mask;
	sigemptyset(&mask);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGTERM);
	sigprocmask(SIG_BLOCK, &mask, NULL);
	int sfd = signalfd(-1, &mask, SFD_CLOEXEC);
	int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	struct itimerspec its = { .it_interval = { 0, TICK_MS * 1000000L }, .it_value = { 0, TICK_MS * 1000000L } };
	timerfd_settime(tfd, 0, &its, NULL);

	int ep = epoll_create1(EPOLL_CLOEXEC);
	struct client clients[MAX_CLIENTS];
	for (int i = 0; i < MAX_CLIENTS; i++) clients[i].fd = -1;
	/* epoll data.u32: 0..MAX_CLIENTS-1 = client slot, then these: */
	enum { ID_TIMER = 1000, ID_RING, ID_LISTEN, ID_SIG };
	struct { int fd; uint32_t id; } base[] = {
		{ tfd, ID_TIMER }, { ring_buffer__epoll_fd(rb), ID_RING }, { lfd, ID_LISTEN }, { sfd, ID_SIG },
	};
	for (size_t i = 0; i < sizeof(base) / sizeof(base[0]); i++) {
		struct epoll_event ev = { .events = EPOLLIN, .data.u32 = base[i].id };
		epoll_ctl(ep, EPOLL_CTL_ADD, base[i].fd, &ev);
	}

	int running = 1;
	while (running) {
		struct epoll_event evs[32];
		int n = epoll_wait(ep, evs, 32, -1);
		if (n < 0) {
			if (errno == EINTR) continue;
			perror("epoll_wait");
			break;
		}
		for (int i = 0; i < n; i++) {
			uint32_t id = evs[i].data.u32;
			if (id == ID_TIMER) {
				uint64_t exp;
				if (read(tfd, &exp, sizeof(exp)) < 0) { /* spurious */ }
				store_tick(&st, flows_fd, owners_fd);
				if (st.tick % SWEEP_TICKS == 0)
					store_sweep(&st, flows_fd);
				if (st.tick % SAVE_TICKS == 0)
					history_save(&st, cfg.history_file, hist_cap);
			} else if (id == ID_RING) {
				ring_buffer__consume(rb);
			} else if (id == ID_SIG) {
				running = 0;
			} else if (id == ID_LISTEN) {
				int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
				if (cfd < 0) continue;
				int slot = -1;
				for (int s = 0; s < MAX_CLIENTS; s++)
					if (clients[s].fd < 0) { slot = s; break; }
				if (slot < 0) { close(cfd); continue; }
				struct timeval tv = { 2, 0 };     /* a stuck UI can't freeze the service */
				setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
				clients[slot].fd = cfd;
				clients[slot].n = 0;
				struct epoll_event ev = { .events = EPOLLIN, .data.u32 = (uint32_t)slot };
				epoll_ctl(ep, EPOLL_CTL_ADD, cfd, &ev);
			} else if (id < MAX_CLIENTS) {
				struct client *c = &clients[id];
				if (c->fd >= 0 && server_on_readable(c, &st, &cfg)) {
					epoll_ctl(ep, EPOLL_CTL_DEL, c->fd, NULL);
					close(c->fd);
					c->fd = -1;
				}
			}
		}
	}

	logmsg("stopping: saving history, detaching eBPF");
	if (history_save(&st, cfg.history_file, hist_cap) == 0)
		logmsg("history saved to %s", cfg.history_file);
	for (int i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].fd >= 0) close(clients[i].fd);
	close(lfd);
	unlink(cfg.sock_path);
	ring_buffer__free(rb);
	bpf_link__destroy(l_eg);
	bpf_link__destroy(l_in);
	netobs_bpf__destroy(skel);
	geo_close(geo);
	return 0;
}
