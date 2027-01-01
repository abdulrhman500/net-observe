# SPDX-License-Identifier: GPL-2.0-only
# Net-Observe build.  `make` builds everything into build/.
CC      ?= cc
CLANG   ?= clang
BPFTOOL ?= bpftool
B       := build
# kernel arch name for the BPF tracing macros: x86, arm64, ...
BPF_ARCH ?= $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/' -e 's/riscv64/riscv/' -e 's/ppc64le/powerpc/' -e 's/s390x/s390/')

# Hardening flags: the service runs as root and parses network input
CFLAGS  := -std=c17 -O2 -g -Wall -Wextra -Wformat=2 -Werror \
           -D_FORTIFY_SOURCE=3 -D_GNU_SOURCE \
           -fstack-protector-strong -fstack-clash-protection -fcf-protection -fPIE
LDFLAGS := -pie -Wl,-z,relro,-z,now

DAEMON_SRC := src/netobsd.c src/store.c src/geo.c src/config.c src/server.c \
              src/lan.c src/ht.c src/util.c src/parse/dns.c src/parse/tls.c src/history.c
DAEMON_HDR := $(wildcard src/*.h src/parse/*.h) include/shared.h

.PHONY: all daemon ui fuzz fuzz-run test-stats test-store test-config test-parse test install uninstall clean
all: daemon ui
daemon: $(B)/netobsd
ui: $(B)/netobs-ui

$(B)/vmlinux.h:
	@mkdir -p $(B)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(B)/netobs.bpf.o: bpf/netobs.bpf.c include/shared.h $(B)/vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(BPF_ARCH) -I$(B) -Iinclude -c $< -o $@

$(B)/netobs.skel.h: $(B)/netobs.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(B)/netobsd: $(DAEMON_SRC) $(DAEMON_HDR) $(B)/netobs.skel.h
	$(CC) $(CFLAGS) -I$(B) -Iinclude -Isrc $(DAEMON_SRC) -o $@ $(LDFLAGS) \
	      -lbpf -lelf -lz -lmaxminddb -lyaml

UI_SRC := ui/main.c ui/stats.c ui/pinch.c
$(B)/netobs-ui: $(UI_SRC) $(wildcard ui/*.h)
	@mkdir -p $(B)
	$(CC) $(CFLAGS) -Iui $(UI_SRC) -o $@ $(LDFLAGS) -lraylib -lm -lX11 -lXi

# store.c + history.c with the kernel maps faked (no root needed)
test-store: $(B)/test_store
	$(B)/test_store
$(B)/test_store: tests/test_store.c src/store.c src/history.c src/ht.c src/util.c src/geo.c $(DAEMON_HDR) $(B)/vmlinux.h
	@mkdir -p $(B)
	$(CC) $(CFLAGS) -Ibuild -Iinclude -Isrc -DHISTORY_TEST tests/test_store.c src/store.c src/history.c src/ht.c src/util.c src/geo.c -o $@ $(LDFLAGS) -lmaxminddb

test-config: $(B)/test_config
	$(B)/test_config
$(B)/test_config: tests/test_config.c src/config.c src/geo.c src/util.c $(DAEMON_HDR)
	@mkdir -p $(B)
	$(CC) $(CFLAGS) -Isrc tests/test_config.c src/config.c src/geo.c src/util.c -o $@ $(LDFLAGS) -lyaml -lmaxminddb

# DNS + TLS parsers on the seed packets
test-parse: $(B)/test_parse
	$(B)/test_parse
$(B)/test_parse: tests/test_parse.c src/parse/dns.c src/parse/tls.c src/util.c $(DAEMON_HDR)
	@mkdir -p $(B)
	$(CC) $(CFLAGS) -Isrc tests/test_parse.c src/parse/dns.c src/parse/tls.c src/util.c -o $@ $(LDFLAGS)

test: test-parse test-config test-stats test-store

# Stats feature acceptance test (04-stats-feature.md)
test-stats: $(B)/test_stats
	$(B)/test_stats
$(B)/test_stats: tests/test_stats.c ui/stats.c ui/stats.h ui/model.h
	@mkdir -p $(B)
	$(CC) $(CFLAGS) -Iui tests/test_stats.c ui/stats.c -o $@ $(LDFLAGS)

# libFuzzer + ASan + UBSan harnesses for the parsers of network input
FUZZ_FLAGS := -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Isrc
fuzz: $(B)/fuzz_dns $(B)/fuzz_tls
$(B)/fuzz_dns: fuzz/fuzz_dns.c src/parse/dns.c src/util.c $(DAEMON_HDR)
	$(CLANG) $(FUZZ_FLAGS) fuzz/fuzz_dns.c src/parse/dns.c src/util.c -o $@
$(B)/fuzz_tls: fuzz/fuzz_tls.c src/parse/tls.c src/util.c $(DAEMON_HDR)
	$(CLANG) $(FUZZ_FLAGS) fuzz/fuzz_tls.c src/parse/tls.c src/util.c -o $@
# 1,000,000 runs each by default (make fuzz-run FUZZ_RUNS=...), 0 crashes expected
FUZZ_RUNS ?= 1000000
fuzz-run: fuzz
	@mkdir -p $(B)/corpus_dns $(B)/corpus_tls
	$(B)/fuzz_dns -runs=$(FUZZ_RUNS) $(B)/corpus_dns fuzz/seeds/dns
	$(B)/fuzz_tls -runs=$(FUZZ_RUNS) $(B)/corpus_tls fuzz/seeds/tls

# ---------------------------------------------------------------- install
# make && sudo make install   (DESTDIR= for packaging)
PREFIX     ?= /usr/local
SBINDIR    ?= $(PREFIX)/sbin
BINDIR     ?= $(PREFIX)/bin
SYSTEMDDIR ?= /etc/systemd/system

install: all
	install -D -m 0755 $(B)/netobsd $(DESTDIR)$(SBINDIR)/netobsd
	install -D -m 0755 $(B)/netobs-ui $(DESTDIR)$(BINDIR)/netobs-ui
	install -d -m 0755 $(DESTDIR)/etc/net-observe $(DESTDIR)/var/lib/net-observe
	test -e $(DESTDIR)/etc/net-observe/config.yaml || \
		install -m 0644 config.example.yaml $(DESTDIR)/etc/net-observe/config.yaml
	if [ -f data/dbip-city-lite.mmdb ]; then \
		install -m 0644 data/dbip-city-lite.mmdb $(DESTDIR)/var/lib/net-observe/dbip-city-lite.mmdb; fi
	sed 's|@SBINDIR@|$(SBINDIR)|' packaging/net-observe.service.in > $(B)/net-observe.service
	install -D -m 0644 $(B)/net-observe.service $(DESTDIR)$(SYSTEMDDIR)/net-observe.service
	@echo 'Installed. Next: sudo groupadd -f netobserve && sudo usermod -aG netobserve $$USER  (then log out and in)'
	@echo 'then: sudo systemctl daemon-reload && sudo systemctl enable --now net-observe && netobs-ui'

# keeps /etc/net-observe (your config) and /var/lib/net-observe (history, GeoIP DB)
uninstall:
	rm -f $(DESTDIR)$(SBINDIR)/netobsd $(DESTDIR)$(BINDIR)/netobs-ui $(DESTDIR)$(SYSTEMDDIR)/net-observe.service

clean:
	rm -rf $(B)
