CC ?= cc
CPPFLAGS += -D_GNU_SOURCE -Iinclude
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2 -pthread
LDFLAGS ?=
LDLIBS += -pthread -lssl -lcrypto -lcurl

BUILD ?= build
SRC := $(wildcard src/*.c) $(wildcard src/actions/*.c)
OBJ := $(patsubst src/%.c,$(BUILD)/%.o,$(SRC))
DEP := $(OBJ:.o=.d)
TARGET := $(BUILD)/rawveil

# Capture backend: nftables + NFQUEUE (libnetfilter_queue).
NFQ_PC := $(shell pkg-config --exists libnetfilter_queue 2>/dev/null && echo 1)
NFQ_ENABLED :=
ifeq ($(NFQ_PC),1)
NFQ_ENABLED := 1
CPPFLAGS += -DRV_HAVE_NFQUEUE $(shell pkg-config --cflags libnetfilter_queue 2>/dev/null)
LDLIBS += $(shell pkg-config --libs libnetfilter_queue 2>/dev/null || echo -lnetfilter_queue)
LDLIBS += $(shell pkg-config --libs libnfnetlink 2>/dev/null || echo -lnfnetlink)
else ifneq ($(wildcard /usr/include/libnetfilter_queue/libnetfilter_queue.h),)
NFQ_ENABLED := 1
CPPFLAGS += -DRV_HAVE_NFQUEUE
LDLIBS += -lnetfilter_queue
LDLIBS += $(shell pkg-config --libs libnfnetlink 2>/dev/null || echo -lnfnetlink)
else
$(info libnetfilter_queue headers not found: building the no-op capture stub)
endif

PREFIX ?= /usr/local
DESTDIR ?=

# Build-mode marker: switching between the NFQUEUE backend and the capture stub
# must recompile capture.c even if its prerequisites look up-to-date.
.DEFAULT_GOAL := all
ifeq ($(NFQ_ENABLED),1)
MODE_MARKER := $(BUILD)/.mode-nfqueue
else
MODE_MARKER := $(BUILD)/.mode-stub
endif

$(MODE_MARKER): | $(BUILD)
	@rm -f $(BUILD)/.mode-nfqueue $(BUILD)/.mode-stub
	@touch $@

$(BUILD)/capture.o: $(MODE_MARKER)

# Ruleset-renderer regression test: only exists with the NFQUEUE backend,
# because build_ruleset() lives inside the RV_HAVE_NFQUEUE block.
ifeq ($(NFQ_ENABLED),1)
CAPTURE_RULESET_TEST_BIN := $(BUILD)/capture_ruleset_test
CAPTURE_RULESET_TEST_RUN := ./$(BUILD)/capture_ruleset_test
endif

.PHONY: tui all clean debug test debug-test install probe check

all: $(TARGET)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/actions:
	mkdir -p $@

$(BUILD)/actions/%.o: src/actions/%.c | $(BUILD)/actions
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

$(TARGET): $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

$(BUILD)/tls_test: tests/tls_test.c src/tls_parser.c src/l7.c src/quic.c \
                    include/tls_parser.h include/l7.h include/quic.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/tls_test.c \
	      src/tls_parser.c src/l7.c src/quic.c $(LDLIBS)

$(BUILD)/fuzz_test: tests/fuzz_test.c src/l7.c src/quic.c src/tls_parser.c \
                  include/quic.h include/l7.h include/tls_parser.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/fuzz_test.c \
	      src/l7.c src/quic.c src/tls_parser.c $(LDLIBS)

$(BUILD)/quic_rfc_test: tests/quic_rfc_test.c src/quic.c include/quic.h \
                        | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/quic_rfc_test.c \
	      src/quic.c $(LDLIBS)

$(BUILD)/quic_vn_test: tests/quic_vn_test.c src/quic.c include/quic.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/quic_vn_test.c \
	      src/quic.c $(LDLIBS)

$(BUILD)/quic_test: tests/quic_test.c src/quic.c include/quic.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/quic_test.c src/quic.c \
	      $(LDLIBS)

$(BUILD)/dns_test: tests/dns_test.c src/dns.c src/config.c src/log.c \
                  include/dns.h include/config.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/dns_test.c \
	      src/dns.c src/config.c src/log.c $(LDLIBS)

$(BUILD)/dns_cache_test: tests/dns_cache_test.c src/dns.c src/config.c \
                          src/log.c include/dns.h include/config.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/dns_cache_test.c \
	      src/dns.c src/config.c src/log.c $(LDLIBS)

$(BUILD)/route_test: tests/route_test.c src/config.c src/log.c \
                    include/config.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/route_test.c \
	      src/config.c src/log.c $(LDLIBS)

$(BUILD)/doh_proxy_test: tests/doh_proxy_test.c src/dns.c src/config.c \
                         src/log.c include/dns.h include/config.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/doh_proxy_test.c \
	      src/dns.c src/config.c src/log.c $(LDLIBS)

$(BUILD)/netbuild_test: tests/netbuild_test.c src/netbuild.c src/packet.c \
                        include/netbuild.h include/packet.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/netbuild_test.c \
	      src/netbuild.c src/packet.c

$(BUILD)/sender_test: tests/sender_test.c src/sender.c src/log.c \
                      include/sender.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/sender_test.c \
	      src/sender.c src/log.c

$(BUILD)/tracker_test: tests/tracker_test.c src/tracker.c src/dataphase.c include/tracker.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/tracker_test.c \
	      src/tracker.c src/dataphase.c

$(BUILD)/netlink_test: tests/netlink_test.c src/netlink.c src/log.c \
                       include/netlink.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/netlink_test.c \
	      src/netlink.c src/log.c

$(BUILD)/engine_test: tests/engine_test.c src/engine.c src/hostlist.c $(wildcard src/actions/*.c) src/tls_parser.c \
                      src/l7.c src/quic.c src/netbuild.c src/sender.c src/tracker.c src/dataphase.c \
                      src/config.c src/log.c src/packet.c \
                      include/*.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/engine_test.c \
	      src/engine.c src/hostlist.c $(wildcard src/actions/*.c) src/tls_parser.c src/l7.c src/quic.c src/netbuild.c \
	      src/sender.c src/tracker.c src/dataphase.c src/config.c src/log.c src/packet.c \
	      $(LDLIBS)

$(BUILD)/auto_rx_test: tests/auto_rx_test.c src/engine.c src/hostlist.c $(wildcard src/actions/*.c) \
                        src/tls_parser.c src/l7.c src/quic.c src/netbuild.c \
                        src/sender.c src/tracker.c src/dataphase.c src/config.c src/log.c \
                        src/packet.c include/*.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/auto_rx_test.c \
	      src/engine.c src/hostlist.c $(wildcard src/actions/*.c) src/tls_parser.c src/l7.c src/quic.c src/netbuild.c \
	      src/sender.c src/tracker.c src/dataphase.c src/config.c src/log.c src/packet.c \
	      $(LDLIBS)

$(BUILD)/config_test: tests/config_test.c src/config.c src/log.c \
                      include/config.h include/log.h include/common.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/config_test.c \
	      src/config.c src/log.c $(LDLIBS)

$(BUILD)/strategies_test: tests/strategies_test.c src/engine.c src/hostlist.c $(wildcard src/actions/*.c) \
                          src/tls_parser.c src/l7.c src/quic.c \
                          src/netbuild.c src/sender.c src/tracker.c src/dataphase.c \
                          src/config.c src/log.c src/packet.c \
                          include/*.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/strategies_test.c \
	      src/engine.c src/hostlist.c $(wildcard src/actions/*.c) src/tls_parser.c src/l7.c src/quic.c \
	      src/netbuild.c src/sender.c src/tracker.c src/dataphase.c src/config.c \
	      src/log.c src/packet.c $(LDLIBS)

$(BUILD)/hostlist_e2e_test: tests/hostlist_e2e_test.c src/hostlist.c \
                              | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/hostlist_e2e_test.c \
	      src/engine.c src/hostlist.c $(wildcard src/actions/*.c) \
	      src/tls_parser.c src/l7.c src/quic.c src/netbuild.c src/sender.c \
	      src/tracker.c src/dataphase.c src/config.c src/log.c src/packet.c $(LDLIBS)

$(BUILD)/dataphase_engine_test: tests/dataphase_engine_test.c \
        src/engine.c src/hostlist.c src/dataphase.c src/tracker.c \
        src/config.c include/*.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/dataphase_engine_test.c \
	      src/engine.c src/hostlist.c src/dataphase.c \
	      $(wildcard src/actions/*.c) src/tls_parser.c src/l7.c src/quic.c \
	      src/netbuild.c src/sender.c src/tracker.c src/config.c src/log.c \
	      src/packet.c $(LDLIBS)

$(BUILD)/split_plan_test: tests/split_plan_test.c src/actions/split.c \
                        src/engine.c src/hostlist.c src/dataphase.c \
                        $(wildcard src/actions/*.c) src/tls_parser.c \
                        src/l7.c src/quic.c src/netbuild.c src/sender.c \
                        src/tracker.c src/config.c src/log.c src/packet.c \
                        include/*.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/split_plan_test.c \
	      src/engine.c src/hostlist.c src/dataphase.c \
	      $(wildcard src/actions/*.c) src/tls_parser.c src/l7.c src/quic.c \
	      src/netbuild.c src/sender.c src/tracker.c src/config.c src/log.c \
	      src/packet.c $(LDLIBS)

$(BUILD)/fake_blob_test: tests/fake_blob_test.c src/actions/fake.c \
                        src/log.c src/tls_parser.c src/netbuild.c \
                        include/*.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/fake_blob_test.c \
	      src/engine.c src/hostlist.c src/dataphase.c \
	      $(wildcard src/actions/*.c) src/tls_parser.c src/l7.c src/quic.c \
	      src/netbuild.c src/sender.c src/tracker.c src/config.c src/log.c \
	      src/packet.c $(LDLIBS)

$(BUILD)/dataphase_test: tests/dataphase_test.c src/dataphase.c \
                          include/dataphase.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/dataphase_test.c \
	      src/dataphase.c $(LDLIBS)

$(BUILD)/hostlist_cache_test: tests/hostlist_cache_test.c src/hostlist.c \
                              src/log.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/hostlist_cache_test.c \
	      src/hostlist.c src/log.c $(LDLIBS)

$(BUILD)/hostlist_test: tests/hostlist_test.c src/hostlist.c \
                         src/log.c include/hostlist.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/hostlist_test.c \
	      src/hostlist.c src/log.c $(LDLIBS)

ifeq ($(NFQ_ENABLED),1)
$(BUILD)/capture_ruleset_test.o: src/capture.c include/capture.h \
                                  include/config.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DRV_CAPTURE_RULESET_TEST \
	      -c src/capture.c -o $@

$(BUILD)/capture_ruleset_test: tests/capture_ruleset_test.c \
                               $(BUILD)/capture_ruleset_test.o \
                               $(filter-out $(BUILD)/capture.o $(BUILD)/main.o,$(OBJ)) \
                               | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ \
	      tests/capture_ruleset_test.c $(BUILD)/capture_ruleset_test.o \
	      $(filter-out $(BUILD)/capture.o $(BUILD)/main.o,$(OBJ)) $(LDLIBS)
endif

TEST_BINS := $(BUILD)/tls_test $(BUILD)/quic_test \
             $(BUILD)/dns_test $(BUILD)/dns_cache_test \
             $(BUILD)/doh_proxy_test $(BUILD)/route_test \
             $(BUILD)/netbuild_test $(BUILD)/sender_test \
             $(BUILD)/tracker_test $(BUILD)/netlink_test \
             $(BUILD)/engine_test $(BUILD)/auto_rx_test \
             $(BUILD)/config_test $(BUILD)/strategies_test \
             $(BUILD)/hostlist_test $(BUILD)/hostlist_e2e_test \
             $(BUILD)/hostlist_cache_test $(BUILD)/dataphase_test \
             $(BUILD)/dataphase_engine_test \
             $(BUILD)/quic_vn_test $(BUILD)/quic_rfc_test \
             $(BUILD)/fuzz_test \
             $(BUILD)/fake_blob_test $(BUILD)/split_plan_test \
             $(CAPTURE_RULESET_TEST_BIN)

test: $(TEST_BINS) $(TARGET)
	./$(BUILD)/tls_test
	./$(BUILD)/quic_test
	./$(BUILD)/quic_vn_test
	./$(BUILD)/quic_rfc_test
	./$(BUILD)/fuzz_test
	./$(BUILD)/dns_test
	./$(BUILD)/dns_cache_test
	./$(BUILD)/doh_proxy_test
	./$(BUILD)/route_test
	./$(BUILD)/netbuild_test
	./$(BUILD)/sender_test
	./$(BUILD)/tracker_test
	./$(BUILD)/netlink_test
	./$(BUILD)/engine_test
	./$(BUILD)/auto_rx_test
	./$(BUILD)/config_test
	./$(BUILD)/strategies_test
	./$(BUILD)/hostlist_test
	./$(BUILD)/hostlist_e2e_test
	./$(BUILD)/hostlist_cache_test
	./$(BUILD)/dataphase_test
	./$(BUILD)/dataphase_engine_test
	./$(BUILD)/fake_blob_test
	./$(BUILD)/split_plan_test
	$(CAPTURE_RULESET_TEST_RUN)
	./$(TARGET) grab-hello www.wikipedia.org -o $(BUILD)/grab-hello.bin
	@test -s $(BUILD)/grab-hello.bin
	./tests/smoke_test.sh

debug:
	$(MAKE) BUILD=build-debug CFLAGS="$(DEBUG_CFLAGS)" \
	        LDFLAGS="$(DEBUG_LDFLAGS)" all

debug-test:
	$(MAKE) BUILD=build-debug CFLAGS="$(DEBUG_CFLAGS)" \
                LDFLAGS="$(DEBUG_LDFLAGS)" \
	        build-debug/tls_test build-debug/quic_test build-debug/dns_test \
	        build-debug/dns_cache_test \
	        build-debug/netbuild_test build-debug/sender_test \
	        build-debug/tracker_test build-debug/netlink_test \
	        build-debug/engine_test \
                build-debug/auto_rx_test \
                build-debug/config_test build-debug/strategies_test
	./build-debug/tls_test
	./build-debug/quic_test
	./build-debug/dns_test
	./build-debug/dns_cache_test
	./build-debug/netbuild_test
	./build-debug/sender_test
	./build-debug/tracker_test
	./build-debug/netlink_test
	./build-debug/engine_test
	./build-debug/auto_rx_test
	./build-debug/config_test
	./build-debug/strategies_test

probe:
	python3 tools/strategy_probe.py \
		soundcloud.com discord.com www.youtube.com


install: $(TARGET)
	install -Dm755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/rawveil
	install -Dm644 etc/rawveil.conf $(DESTDIR)/etc/rawveil/rawveil.conf

clean:
	rm -rf build build-debug

-include $(DEP)

# Single gate: everything must be green (used before every commit).
check:
	$(MAKE) clean
	$(MAKE) all
	$(MAKE) debug
	$(MAKE) test
	$(MAKE) debug-test

# Long deterministic run; the short one runs inside make test.
fuzz: $(BUILD)/fuzz_test
	./$(BUILD)/fuzz_test 200000

# ----------------------------------------------------------------
# rv-tui: separate ncurses dashboard.  Skipped when ncursesw is absent,
# so a plain "make" never breaks on a system without it.
# ----------------------------------------------------------------
# rv-tui draws with plain ANSI escapes (src/tui/screen.c) - no ncurses at all,
# so it runs on systems that ship only ncursesw (Arch) or only ncurses.
tui: $(BUILD)/rv-tui
	@echo "rv-tui ready: sudo ./$(BUILD)/rv-tui"

$(BUILD)/rv-tui: src/tui/main.c src/tui/screen.c src/tui/screen.h | $(BUILD)
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra -Wno-format-truncation -O2 \
	      -o $@ src/tui/main.c src/tui/screen.c

# The dashboard is part of the normal build so it can never be stale.
all: $(BUILD)/rv-tui

# ---------------------------------------------------------------------------
# Memory-safety harnesses (no runtime code changes).
#
#   make test-asan   - rebuild every test with ASan+UBSan and run the suite
#   make fuzz-net    - fuzz builders and byte parsers under ASan+UBSan
# ---------------------------------------------------------------------------
SAN_FLAGS := -O1 -g -pthread -fsanitize=address,undefined -fno-omit-frame-pointer

test-asan:
	$(MAKE) -j1 BUILD=build-asan \
	    CFLAGS="-std=c11 -Wall -Wextra $(SAN_FLAGS)" \
	    LDFLAGS="-fsanitize=address,undefined -Wl,--no-keep-memory" \
	    test

fuzz-net:
	mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) -std=c11 -Wall -Wextra $(SAN_FLAGS) \
	    -o $(BUILD)/fuzz_net_test tests/fuzz_net_test.c \
	    src/netbuild.c src/tls_parser.c src/quic.c src/packet.c src/log.c \
	    $(LDLIBS) -fsanitize=address,undefined
	$(abspath $(BUILD))/fuzz_net_test 50000
