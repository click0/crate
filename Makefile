
# --- Source files ---

LIB_SRCS = lib/spec.cpp lib/spec_pure.cpp lib/json_pure.cpp lib/netaddr_pure.cpp lib/create.cpp lib/run.cpp \
           lib/list.cpp lib/info.cpp lib/clean.cpp lib/console.cpp \
           lib/export.cpp lib/import.cpp lib/import_pure.cpp \
           lib/gui.cpp lib/run_net.cpp lib/run_jail.cpp lib/run_gui.cpp \
           lib/run_services.cpp lib/locs.cpp lib/cmd.cpp lib/mount.cpp lib/mount_at.cpp \
           lib/net.cpp lib/ctx.cpp lib/gui_registry.cpp lib/scripts.cpp \
           lib/misc.cpp lib/util.cpp lib/util_pure.cpp lib/err.cpp \
           lib/validate.cpp lib/validate_pure.cpp \
           lib/snapshot.cpp lib/config.cpp \
           lib/scripts_pure.cpp lib/run_pure.cpp lib/autoname_pure.cpp \
           lib/auth_pure.cpp lib/list_pure.cpp lib/run_gui_pure.cpp \
           lib/compositor_pure.cpp \
           lib/wayland_wire_pure.cpp lib/wayland_security_context.cpp \
           lib/snapshot_pure.cpp lib/crypto_pure.cpp lib/log_pure.cpp \
           lib/sign_pure.cpp lib/audit.cpp lib/audit_pure.cpp \
           lib/pool_pure.cpp lib/warm_pure.cpp lib/warm.cpp \
           lib/retune_pure.cpp lib/retune.cpp \
           lib/privops_pure.cpp lib/privops_wire_pure.cpp \
           lib/privops_nv_pure.cpp lib/privops_authz_pure.cpp \
           lib/jid_owner_registry_pure.cpp lib/jid_owner_registry.cpp \
           lib/iface_owner_registry_pure.cpp lib/iface_owner_registry.cpp lib/epair_run_pure.cpp lib/clean_pure.cpp \
           lib/mac_pure.cpp lib/passwd_pure.cpp \
           lib/fw_lease_pure.cpp lib/fw_lease_registry.cpp \
           lib/devfs_claims_pure.cpp \
           lib/thin_jail_pure.cpp \
           lib/profile_pure.cpp lib/profile.cpp \
           lib/trace_pure.cpp lib/trace.cpp \
           lib/jail_audit_pure.cpp lib/jail_audit.cpp \
           lib/devices_pure.cpp lib/mounts_pure.cpp \
           lib/status_pure.cpp lib/status_fd.cpp lib/fs_beneath.cpp \
           lib/wrap_pure.cpp lib/wrap.cpp lib/privacy_pure.cpp \
           lib/privops_client_pure.cpp lib/privops_client.cpp \
           lib/runtime_paths_pure.cpp lib/per_user_net_pure.cpp \
           lib/per_user_rctl_pure.cpp lib/per_user_env_pure.cpp \
           lib/audit_per_user_pure.cpp \
           lib/throttle_pure.cpp lib/throttle.cpp \
           lib/dns_filter_pure.cpp lib/run_dataset_pure.cpp lib/cow_pure.cpp lib/cow.cpp \
           lib/console_log_pure.cpp lib/console_log.cpp lib/base_archive_pure.cpp \
           lib/net_env_pure.cpp lib/net_env.cpp \
           lib/doctor_pure.cpp lib/doctor.cpp \
           lib/vmwrap_pure.cpp lib/vmwrap.cpp \
           lib/ip_alloc_pure.cpp lib/network_lease.cpp \
           lib/ip6_alloc_pure.cpp lib/network_lease6.cpp \
           lib/spec_registry_pure.cpp lib/spec_registry.cpp \
           lib/zfs_dataset_pure.cpp lib/zfs_dataset.cpp \
           lib/update.cpp \
           lib/auto_fw_pure.cpp lib/ipfw_jail_pure.cpp \
           lib/net_detect_pure.cpp lib/net_detect.cpp \
           lib/share_pure.cpp \
           lib/top_pure.cpp lib/top.cpp \
           lib/bridge_pure.cpp \
           lib/inter_dns_pure.cpp lib/inter_dns.cpp \
           lib/wireguard_pure.cpp lib/ipsec_pure.cpp lib/vpn.cpp \
           lib/wireguard_runtime_pure.cpp lib/ipsec_runtime_pure.cpp \
           lib/migrate_pure.cpp lib/migrate.cpp \
           lib/backup_pure.cpp lib/backup.cpp \
           lib/backup_prune_pure.cpp lib/backup_prune.cpp \
           lib/replicate_pure.cpp lib/replicate.cpp \
           lib/inspect_pure.cpp lib/inspect.cpp \
           lib/stack.cpp lib/stack_pure.cpp lib/stack_spec.cpp \
           lib/dir_lock.cpp lib/restart_pure.cpp lib/restart.cpp \
           lib/jail_query.cpp lib/zfs_ops.cpp lib/ifconfig_ops.cpp \
           lib/pfctl_ops.cpp lib/mac_ops.cpp lib/ipfw_ops.cpp \
           lib/capsicum_ops.cpp lib/netgraph_ops.cpp lib/nv_protocol.cpp \
           lib/lifecycle.cpp lib/lifecycle_pure.cpp lib/host_read.cpp

CLI_SRCS = cli/main.cpp cli/args.cpp cli/args_pure.cpp

DAEMON_SRCS = daemon/main.cpp daemon/config.cpp daemon/server.cpp \
              daemon/routes.cpp daemon/routes_pure.cpp daemon/auth.cpp \
              daemon/metrics.cpp daemon/metrics_pure.cpp \
              daemon/ws_pure.cpp daemon/ws_console.cpp \
              daemon/transfer_pure.cpp \
              daemon/control_socket_pure.cpp daemon/control_socket.cpp \
              daemon/sandbox_pure.cpp daemon/sandbox.cpp \
              daemon/rate_limit_pure.cpp daemon/rate_limit.cpp \
              daemon/socket_perms_pure.cpp \
              daemon/privops_handlers.cpp \
              daemon/epair_isolation.cpp \
              daemon/audit_per_user.cpp \
              daemon/privops_listener.cpp

SNMPD_SRCS = snmpd/main.cpp snmpd/collector.cpp \
             snmpd/mib.cpp snmpd/mib_pure.cpp snmpd/mib_view_pure.cpp

# 1.1.52: crate-hub finally has a build target. Only lib/json_pure.o is
# shared with the rest of the tree, so the hub links that object directly
# instead of dragging in libcrate.a (and its FreeBSD-only libraries).
HUB_SRCS = hub/main.cpp hub/api.cpp hub/poller.cpp hub/store.cpp \
           hub/aggregator_pure.cpp hub/datacenter_pure.cpp \
           hub/ha_pure.cpp hub/scheduling_pure.cpp hub/history_pure.cpp

LIB_OBJS = $(LIB_SRCS:.cpp=.o)
CLI_OBJS = $(CLI_SRCS:.cpp=.o)
DAEMON_OBJS = $(DAEMON_SRCS:.cpp=.o)
SNMPD_OBJS = $(SNMPD_SRCS:.cpp=.o)
HUB_OBJS = $(HUB_SRCS:.cpp=.o)

# --- Flags ---

PREFIX   ?= /usr/local
# 1.1.117: man pages under share/man, where the ports tree installs them
# now (a port's stage-qa warns about ${PREFIX}/man)
MANDIR   ?= $(PREFIX)/share/man
CXXFLAGS += `pkg-config --cflags yaml-cpp`
LDFLAGS  += `pkg-config --libs yaml-cpp`
LIBS     += -ljail -lnetgraph -lmd -lpthread -lnv -lutil   # 1.1.111: -lutil for openpty (the console log)

# Optional native API support (fallback to shell commands if not defined)
# 1.1.117: a flag is on when set to anything but 0 — `ifdef` took
# WITH_LIBVNCSERVER=0 (README's own example) as "on" and linked
# -lvncserver. flag_on: set, and not 0.
flag_on = $(filter-out 0,$(strip $(1)))
ifneq ($(call flag_on,$(HAVE_LIBZFS)),)
CXXFLAGS += -DHAVE_LIBZFS
LIBS     += -lzfs -lzfs_core -lnvpair
endif
ifneq ($(call flag_on,$(HAVE_LIBIFCONFIG)),)
CXXFLAGS += -DHAVE_LIBIFCONFIG
LIBS     += -lifconfig
endif
ifneq ($(call flag_on,$(HAVE_LIBPFCTL)),)
CXXFLAGS += -DHAVE_LIBPFCTL
LIBS     += -lpfctl
endif
ifneq ($(call flag_on,$(HAVE_CAPSICUM)),)
CXXFLAGS += -DHAVE_CAPSICUM
LIBS     += -lcasper -lcap_dns -lcap_syslog
endif
ifneq ($(call flag_on,$(WITH_LIBVIRT)),)
CXXFLAGS += -DHAVE_LIBVIRT
LIB_SRCS += lib/vm_spec.cpp lib/vm_run.cpp lib/vm_stack.cpp
LIBS     += -lvirt
endif
ifneq ($(call flag_on,$(WITH_LIBVNCSERVER)),)
CXXFLAGS += -DHAVE_LIBVNCSERVER
LIBS     += -lvncserver
endif
# 0.8.22: vnc_server.cpp is always compiled. Internal #ifdef
# HAVE_LIBVNCSERVER stubs out the libvncserver-specific code so
# VncServer::available() returns false on builds without libvncserver
# and lib/run_gui.cpp's `gui.vnc_native: true` path falls back to
# fork+exec'ing x11vnc with an operator-visible warning.
LIB_SRCS += lib/vnc_server.cpp
ifneq ($(call flag_on,$(WITH_X11)),)
CXXFLAGS += -DHAVE_X11
LIBS     += -lX11 -lXrandr -lXext
endif
# 0.8.36: x11_ops.cpp is always compiled. Internal #ifdef HAVE_X11
# guards stub out the libX11-specific code so X11Ops::available()
# returns false on non-WITH_X11 builds and lib/gui.cpp's screenshot
# path falls back to the xwd + xwdtopnm + pnmtopng pipeline.
LIB_SRCS += lib/x11_ops.cpp
ifneq ($(call flag_on,$(WITH_LIBSEAT)),)
CXXFLAGS += -DHAVE_LIBSEAT
LIBS     += -lseat
endif
# 0.8.23: drm_session.cpp is always compiled. Internal #ifdef
# HAVE_LIBSEAT guards stub out the libseat-specific code so
# DrmSession::available() returns false on builds without libseat
# and probeDevice falls back to a plain open(O_RDWR) probe.
LIB_SRCS += lib/drm_session.cpp

CXXFLAGS += -Wall -std=c++17
CXXFLAGS += -Ilib             # lib/ headers visible to all
CXXFLAGS += -Idaemon          # daemon/ headers for daemon build
CXXFLAGS += -Isnmpd           # snmpd/ headers for snmpd build
CXXFLAGS += -Ihub             # hub/ headers for hub build

# 1.1.57: -lutil for login_getpwclass/setusercontext (exec_in_jail applies
# the jail's login.conf limits).
LIBS_DAEMON = $(LIBS) -lssl -lcrypto -lpthread -lutil
# 1.1.52: the hub needs cpp-httplib (header-only) + ssl/crypto for the TLS
# poller, sqlite3 for the metrics store and yaml-cpp for its config; none
# of the jail/netgraph/nv libraries.
# yaml-cpp is repeated here on purpose: LDFLAGS puts it BEFORE the objects,
# which an --as-needed linker (Linux) drops; after the objects it sticks.
LIBS_HUB = `pkg-config --libs yaml-cpp` -lsqlite3 -lssl -lcrypto -lpthread

# --- Targets ---

all: crate

all-daemon: crate crated

all-snmpd: crate crate-snmpd

all-hub: crate crate-hub

libcrate.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

crate: libcrate.a $(CLI_OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(CLI_OBJS) libcrate.a $(LIBS)

crated: libcrate.a $(DAEMON_OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(DAEMON_OBJS) libcrate.a $(LIBS_DAEMON)

crate-snmpd: libcrate.a $(SNMPD_OBJS)
	$(CXX) $(LDFLAGS) -o $@ $(SNMPD_OBJS) libcrate.a $(LIBS) -lpthread

crate-hub: $(HUB_OBJS) lib/json_pure.o
	$(CXX) $(LDFLAGS) -o $@ $(HUB_OBJS) lib/json_pure.o $(LIBS_HUB)

install: crate
	@mkdir -p $(DESTDIR)$(PREFIX)/bin
	@mkdir -p $(DESTDIR)$(MANDIR)/man5
	# 1.0.0: setuid bit removed. crate(1) runs as the operator and
	# delegates privileged operations to crated(8) via the libnv
	# privops socket (or HTTPS API for remote clients). Operators
	# rolling back to the legacy setuid model can pin to 0.9.30 or
	# patch this line back to `-m 04755` — but see docs/rootless-
	# migration.md "What the daemon takes over" for the security
	# rationale.
	install -s -m 0755 crate $(DESTDIR)$(PREFIX)/bin
	gzip -9 < crate.5 > $(DESTDIR)$(MANDIR)/man5/crate.5.gz
	# 1.1.111: console log rotation — newsyslog(8) by default (the port's
	# @sample makes the live .conf), logrotate as a file to copy
	@mkdir -p $(DESTDIR)$(PREFIX)/etc/newsyslog.conf.d $(DESTDIR)$(PREFIX)/share/crate
	install -m 0644 etc/newsyslog.conf.d/crate.conf.sample $(DESTDIR)$(PREFIX)/etc/newsyslog.conf.d/crate.conf.sample
	@if [ -z "$(DESTDIR)" ] && [ ! -f $(PREFIX)/etc/newsyslog.conf.d/crate.conf ]; then \
		install -m 0644 etc/newsyslog.conf.d/crate.conf.sample $(PREFIX)/etc/newsyslog.conf.d/crate.conf; \
	fi
	install -m 0644 etc/logrotate.d/crate $(DESTDIR)$(PREFIX)/share/crate/logrotate.crate

install-daemon: crated
	@mkdir -p $(DESTDIR)$(PREFIX)/sbin
	@mkdir -p $(DESTDIR)$(PREFIX)/etc/rc.d
	@mkdir -p $(DESTDIR)$(MANDIR)/man8
	install -s -m 0755 crated $(DESTDIR)$(PREFIX)/sbin/crated
	install -m 0555 daemon/crated.rc $(DESTDIR)$(PREFIX)/etc/rc.d/crated
	install -m 0640 daemon/crated.conf.sample $(DESTDIR)$(PREFIX)/etc/crated.conf.sample
	# 1.1.52: only seed the live config on a direct install. Under a
	# staged (DESTDIR) port build the port's @sample directive does this
	# at pkg-install time, and a stray etc/crated.conf in the stage dir
	# fails the plist check.
	@if [ -z "$(DESTDIR)" ] && [ ! -f $(PREFIX)/etc/crated.conf ]; then \
		install -m 0640 daemon/crated.conf.sample $(PREFIX)/etc/crated.conf; \
	fi
	gzip -9 < crated.8 > $(DESTDIR)$(MANDIR)/man8/crated.8.gz

install-local: crate.x

install-examples:
	@mkdir -p $(DESTDIR)$(PREFIX)/share/examples/crate/broken
	@mkdir -p $(DESTDIR)$(PREFIX)/share/examples/crate/matrix
	@find examples -type f | while read f; do \
		install -m 644 "$$f" $(DESTDIR)$(PREFIX)/share/examples/crate/$${f#examples/}; \
	done

install-completions:
	@mkdir -p $(DESTDIR)$(PREFIX)/share/crate/completions
	install -m 644 completions/crate.sh $(DESTDIR)$(PREFIX)/share/crate/completions/crate.sh

crate.x: crate
	sudo install -s -m 04755 -o 0 -g 0 crate crate.x

install-snmpd: crate-snmpd
	@mkdir -p $(DESTDIR)$(PREFIX)/sbin
	@mkdir -p $(DESTDIR)$(PREFIX)/share/snmp/mibs
	@mkdir -p $(DESTDIR)$(MANDIR)/man8
	install -s -m 0755 crate-snmpd $(DESTDIR)$(PREFIX)/sbin/crate-snmpd
	install -m 0644 snmpd/CRATE-MIB.txt $(DESTDIR)$(PREFIX)/share/snmp/mibs/CRATE-MIB.txt
	gzip -9 < crate-snmpd.8 > $(DESTDIR)$(MANDIR)/man8/crate-snmpd.8.gz

# 1.1.52: install the hub binary, its web dashboard and the man page.
# install-hub-man is kept as a separate target for the docs-only case.
install-hub: crate-hub install-hub-man
	@mkdir -p $(DESTDIR)$(PREFIX)/sbin
	@mkdir -p $(DESTDIR)$(PREFIX)/share/crate-hub/web
	install -s -m 0755 crate-hub $(DESTDIR)$(PREFIX)/sbin/crate-hub
	install -m 0644 hub/web/index.html hub/web/app.js hub/web/style.css \
		$(DESTDIR)$(PREFIX)/share/crate-hub/web/

install-hub-man:
	@mkdir -p $(DESTDIR)$(MANDIR)/man8
	gzip -9 < crate-hub.8 > $(DESTDIR)$(MANDIR)/man8/crate-hub.8.gz

# 1.1.52: one version source. VERSION holds the release number; lib/version.h
# is generated from it (below) for crate, crate-snmpd and crate-hub, and this
# target checks the two places that cannot include a header: the port and the
# CHANGELOG. release.yml runs it before publishing a tag.
check-version:
	@v=$$(tr -d '[:space:]' < VERSION); \
	 case "$$v" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo "VERSION '$$v' is not X.Y.Z"; exit 1;; esac; \
	 pv=$$(sed -n 's/^PORTVERSION=[[:space:]]*//p' port/Makefile | tr -d '[:space:]'); \
	 if [ "$$pv" != "$$v" ]; then echo "port/Makefile PORTVERSION=$$pv != VERSION $$v"; exit 1; fi; \
	 if ! grep -q "^## \[$$v\]" CHANGELOG.md; then echo "CHANGELOG.md has no '## [$$v]' section"; exit 1; fi; \
	 if grep -q '"crate [0-9]' cli/args.cpp; then echo "cli/args.cpp hard-codes a version; use CRATE_VERSION"; exit 1; fi; \
	 echo "version $$v: VERSION, port/Makefile and CHANGELOG.md agree"

UNIT_TESTS = util_test spec_test spec_netopt_test lifecycle_test \
             network_test network_ipv6_test err_test \
             snmpd_mib_test daemon_metrics_test stack_test \
             util_security_test import_test cli_args_test \
             args_validate_test util_subst_test spec_subst_test \
             scripts_test adversarial_test spec_validate_test \
             validate_pure_test run_pure_test autoname_test \
             auth_pure_test list_pure_test run_gui_pure_test \
             compositor_pure_test wayland_security_context_test \
             snapshot_pure_test crypto_pure_test log_pure_test \
             sign_pure_test audit_pure_test share_pure_test \
             routes_pure_test top_pure_test bridge_pure_test \
             ws_pure_test transfer_pure_test snmpd_agentx_test \
             hub_aggregator_pure_test inter_dns_pure_test \
             wireguard_pure_test ipsec_pure_test inspect_pure_test \
             wireguard_runtime_pure_test migrate_pure_test \
             datacenter_pure_test backup_pure_test replicate_pure_test \
             ha_pure_test pool_pure_test warm_pure_test \
             retune_pure_test throttle_pure_test dns_filter_pure_test run_dataset_pure_test cow_pure_test console_log_pure_test snmpd_mib_view_test hub_history_pure_test base_archive_pure_test \
             net_env_pure_test spec_parse_test ipfw_jail_pure_test \
             privops_pure_test privops_wire_pure_test \
             privops_nv_pure_test privops_client_pure_test \
             privops_authz_pure_test \
             jid_owner_registry_pure_test \
             iface_owner_registry_pure_test epair_run_pure_test clean_pure_test restart_pure_test \
             mac_pure_test passwd_pure_test fw_lease_pure_test \
             devfs_claims_pure_test \
             thin_jail_pure_test profile_pure_test trace_pure_test \
             jail_audit_pure_test devices_pure_test mounts_pure_test \
             fs_beneath_test \
             status_pure_test wrap_pure_test privacy_pure_test \
             runtime_paths_pure_test per_user_net_pure_test \
             per_user_rctl_pure_test per_user_env_pure_test \
             audit_per_user_pure_test \
             backup_prune_pure_test control_socket_pure_test \
             doctor_pure_test sandbox_pure_test rate_limit_pure_test \
             ip_alloc_pure_test auto_fw_pure_test \
             ipsec_runtime_pure_test net_detect_pure_test \
             vmwrap_pure_test socket_perms_pure_test \
             ip6_alloc_pure_test spec_registry_pure_test \
             zfs_dataset_pure_test hub_scheduling_pure_test \
             json_pure_test netaddr_pure_test
UNIT_TEST_BINS = $(addprefix tests/unit/,$(UNIT_TESTS))

# 1.1.28: extra kyua flags, e.g. `make test-unit KYUA_FLAGS="-v parallelism=8"`
# to run the 1400+ unit cases in parallel (CI does). Empty by default.
KYUA_FLAGS ?=

# 1.1.56: every UNIT_TESTS binary must be registered in tests/unit/Kyuafile,
# otherwise kyua silently never runs it — iface_owner_registry_pure_test
# (1.1.43) and mac_pure_test (1.1.44) were built on every CI run and
# executed by nobody until this check existed.
check-kyuafile:
	@missing=""; for t in $(UNIT_TESTS); do \
	   grep -q "atf_test_program{name=\"$$t\"}" tests/unit/Kyuafile || missing="$$missing $$t"; \
	 done; \
	 if [ -n "$$missing" ]; then \
	   echo "tests/unit/Kyuafile is missing:$$missing"; exit 1; \
	 fi

test: check-kyuafile $(UNIT_TEST_BINS)
	cd tests && kyua $(KYUA_FLAGS) test

# test-unit: run only the unit test suite (no functional tests).
# Handy for local development on Linux where functional/crate_info_test
# requires a FreeBSD jail and will otherwise be reported as broken.
test-unit: check-kyuafile $(UNIT_TEST_BINS)
	cd tests && kyua $(KYUA_FLAGS) test unit

# build-unit-tests: build every unit test binary without running anything.
# Useful in CI where the build runs as a regular user but kyua must run
# with elevated privileges (FreeBSD jail tests).
build-unit-tests: $(UNIT_TEST_BINS)

# Pure platform-independent sources tests can safely link against.
# Compiled into per-source object files under TEST_OBJ_DIR ONCE per
# clean build, then linked into every UNIT_TEST_BINS target. Before
# 0.7.12 these were inline-compiled per test (~30 srcs * ~40 tests
# = ~1200 compiles); now it's ~30 + 40 = 70. The .o files live in
# their own dir so they don't collide with the main lib/*.o build
# (which uses different CXXFLAGS for the production crate binary).
TEST_OBJ_DIR = tests/unit/.test-objs
# 1.1.28: warning flags for the test build. The two test rules below had
# NO warning flags at all (the production build has -Wall). Default is
# warn-only; Linux CI overrides with `TEST_CXXWARN="-Wall -Wextra -Werror"`.
# Not -Werror by default: gcc and FreeBSD clang disagree on enough
# diagnostics that a global -Werror would be brittle.
TEST_CXXWARN ?= -Wall -Wextra -Wno-missing-field-initializers
TEST_LINK_SRCS = lib/util_pure.cpp lib/err.cpp lib/json_pure.cpp lib/netaddr_pure.cpp \
                 lib/spec_pure.cpp lib/stack_pure.cpp \
                 lib/lifecycle_pure.cpp lib/import_pure.cpp \
                 lib/scripts_pure.cpp lib/validate_pure.cpp \
                 lib/run_pure.cpp lib/autoname_pure.cpp \
                 lib/auth_pure.cpp lib/list_pure.cpp lib/run_gui_pure.cpp \
                 lib/compositor_pure.cpp \
                 lib/wayland_wire_pure.cpp lib/wayland_security_context.cpp \
                 lib/snapshot_pure.cpp lib/crypto_pure.cpp lib/log_pure.cpp \
                 lib/sign_pure.cpp lib/audit_pure.cpp lib/pool_pure.cpp \
                 lib/warm_pure.cpp lib/retune_pure.cpp \
                 lib/privops_pure.cpp lib/privops_wire_pure.cpp \
                 lib/privops_nv_pure.cpp lib/privops_authz_pure.cpp \
                 lib/jid_owner_registry_pure.cpp lib/jid_owner_registry.cpp \
                 lib/iface_owner_registry_pure.cpp lib/iface_owner_registry.cpp lib/epair_run_pure.cpp lib/clean_pure.cpp lib/restart_pure.cpp \
                 lib/mac_pure.cpp lib/passwd_pure.cpp \
                 lib/fw_lease_pure.cpp lib/fw_lease_registry.cpp \
                 lib/devfs_claims_pure.cpp \
                 lib/thin_jail_pure.cpp lib/profile_pure.cpp lib/trace_pure.cpp \
                 lib/jail_audit_pure.cpp lib/devices_pure.cpp lib/mounts_pure.cpp \
                 lib/status_pure.cpp lib/wrap_pure.cpp lib/privacy_pure.cpp \
                 lib/fs_beneath.cpp \
                 lib/privops_client_pure.cpp \
                 lib/runtime_paths_pure.cpp lib/per_user_net_pure.cpp \
                 lib/per_user_rctl_pure.cpp lib/per_user_env_pure.cpp \
                 lib/audit_per_user_pure.cpp \
                 lib/throttle_pure.cpp lib/doctor_pure.cpp lib/dns_filter_pure.cpp lib/run_dataset_pure.cpp lib/cow_pure.cpp \
                 lib/console_log_pure.cpp lib/vmwrap_pure.cpp lib/base_archive_pure.cpp \
                 lib/net_env_pure.cpp \
                 lib/ip_alloc_pure.cpp lib/ip6_alloc_pure.cpp \
                 lib/spec_registry_pure.cpp \
                 lib/zfs_dataset_pure.cpp \
                 lib/auto_fw_pure.cpp lib/ipfw_jail_pure.cpp \
                 lib/net_detect_pure.cpp \
                 lib/share_pure.cpp lib/top_pure.cpp lib/bridge_pure.cpp \
                 lib/inter_dns_pure.cpp lib/wireguard_pure.cpp \
                 lib/ipsec_pure.cpp lib/inspect_pure.cpp \
                 lib/wireguard_runtime_pure.cpp lib/ipsec_runtime_pure.cpp \
                 lib/migrate_pure.cpp \
                 lib/backup_pure.cpp lib/backup_prune_pure.cpp \
                 lib/replicate_pure.cpp \
                 cli/args_pure.cpp daemon/metrics_pure.cpp \
                 daemon/routes_pure.cpp daemon/ws_pure.cpp \
                 daemon/transfer_pure.cpp daemon/control_socket_pure.cpp \
                 daemon/sandbox_pure.cpp daemon/rate_limit_pure.cpp \
                 daemon/socket_perms_pure.cpp \
                 hub/aggregator_pure.cpp \
                 hub/datacenter_pure.cpp hub/ha_pure.cpp \
                 hub/scheduling_pure.cpp hub/history_pure.cpp \
                 snmpd/mib_pure.cpp snmpd/mib_view_pure.cpp

# Map every src to a .o under TEST_OBJ_DIR keeping the source's
# directory layout (lib/foo.cpp -> tests/unit/.test-objs/lib/foo.o).
TEST_LINK_OBJS = $(patsubst %.cpp,$(TEST_OBJ_DIR)/%.o,$(TEST_LINK_SRCS))
TEST_STUB_OBJ  = $(TEST_OBJ_DIR)/tests/unit/_test_config_stub.o

# -Icli/-Idaemon/-Isnmpd let tests #include the *_pure.h files directly.
TEST_INCLUDES = -Ilib -Icli -Idaemon -Isnmpd -Ihub

# Per-source compile rule for everything reachable via TEST_LINK_SRCS
# and the test-config stub. The mkdir -p $(@D) handles all the
# nested subdirs (lib/, daemon/, cli/, hub/, snmpd/, tests/unit/)
# without us needing N rules.
#
# .SECONDARY tells make these objects are NOT intermediate, so they
# survive the build instead of being deleted after the test binary
# links — critical for incremental rebuilds (`make build-unit-tests`
# twice in a row should be a no-op, not 30 recompiles).
#
# -MMD -MP emits per-object dependency files (.d) tracking every
# header the .cpp pulls in. We include them at the bottom so a
# header change (e.g. lib/args.h) triggers a recompile of every
# object that #include's it. Without this, 0.7.16 would silently
# build against a stale args.h and tests would fail with
# "validate() did not throw" because the object knows about an
# older Args layout.
.SECONDARY: $(TEST_LINK_OBJS) $(TEST_STUB_OBJ)

$(TEST_OBJ_DIR)/%.o: %.cpp
	@mkdir -p $(@D)
	$(CXX) -std=c++17 $(TEST_CXXWARN) $(TEST_INCLUDES) $(COVERAGE_CXXFLAGS) -MMD -MP -c $< -o $@

# 1.1.29: the generated header is a prerequisite of the ONE test object
# that includes it. It used to sit on the generic rule above (and on the
# link rule below), so touching any run*.cpp regenerated it and forced
# ALL 70 test objects to recompile and all 79 binaries to relink. The
# explicit edge is still needed on a clean build, before spec_pure.o's
# .d file exists to record it.
$(TEST_OBJ_DIR)/lib/spec_pure.o: lib/lst-all-script-sections.h

# Test binary: compile its own .cpp inline (one source -> one
# binary), link against the cached TEST_LINK_OBJS + stub. The .cpp
# is compiled at link time here (single -o $@ $< ...). Header
# dependencies for that compile are NOT tracked by .d (no separate
# .o), but tests/unit/*.cpp is small per file and fast to recompile.
tests/unit/%: tests/unit/%.cpp $(TEST_LINK_OBJS) $(TEST_STUB_OBJ)
	$(CXX) -std=c++17 $(TEST_CXXWARN) $(TEST_INCLUDES) $(COVERAGE_CXXFLAGS) -o $@ $< $(TEST_LINK_OBJS) $(TEST_STUB_OBJ) $(COVERAGE_LDFLAGS) -L/usr/local/lib -latf-c++ -latf-c -lpthread

# 1.1.118: spec_parse_test links the parser itself — lib/spec.cpp and
# yaml-cpp (TODO §13; Linux: libyaml-cpp-dev) — and a stand-in for
# Util::execCommandGetOutput, the one symbol lib/spec.cpp takes from
# lib/util.cpp. An explicit rule: the pattern rule above links neither.
SPEC_PARSE_TEST_OBJS = $(TEST_OBJ_DIR)/lib/spec.o $(TEST_OBJ_DIR)/tests/unit/_test_exec_stub.o
.SECONDARY: $(SPEC_PARSE_TEST_OBJS)
$(TEST_OBJ_DIR)/lib/spec.o: lib/lst-all-script-sections.h
$(TEST_OBJ_DIR)/lib/spec.o: TEST_INCLUDES += `pkg-config --cflags yaml-cpp`
tests/unit/spec_parse_test: tests/unit/spec_parse_test.cpp $(TEST_LINK_OBJS) $(TEST_STUB_OBJ) $(SPEC_PARSE_TEST_OBJS)
	$(CXX) -std=c++17 $(TEST_CXXWARN) $(TEST_INCLUDES) -Itests/unit $(COVERAGE_CXXFLAGS) -o $@ $< $(TEST_LINK_OBJS) $(TEST_STUB_OBJ) $(SPEC_PARSE_TEST_OBJS) $(COVERAGE_LDFLAGS) `pkg-config --libs yaml-cpp` -L/usr/local/lib -latf-c++ -latf-c -lpthread

# Auto-generated header dependency files. The leading `-` makes make
# tolerate them not yet existing (first build); after the first
# compile of each .cpp, its .d is created and subsequent runs see
# the proper header chain.
-include $(TEST_LINK_OBJS:.o=.d)
-include $(TEST_STUB_OBJ:.o=.d)
-include $(SPEC_PARSE_TEST_OBJS:.o=.d)

# coverage: build unit tests with gcov instrumentation, run them, and
# render an HTML report under coverage-html/. Requires lcov + genhtml.
#
# Usage:
#   gmake coverage           # build, run, report
#   gmake coverage-clean     # remove .gcda/.gcno + report
#
# Note: tests currently embed local copies of the functions under test
# (see tests/unit/*.cpp). gcov measures coverage of those *test-local*
# copies — useful for spotting un-exercised branches in test logic, less
# useful as production-code coverage. A future change to link tests
# against libcrate.a would make this report fully accurate.
COVERAGE_CXXFLAGS ?=
COVERAGE_LDFLAGS  ?=

coverage: clean-tests
	@$(MAKE) COVERAGE_CXXFLAGS="-O0 -g --coverage -fprofile-arcs -ftest-coverage" \
	         COVERAGE_LDFLAGS="--coverage" \
	         build-unit-tests
	cd tests && kyua test unit || true
	@command -v lcov >/dev/null 2>&1 || { echo "lcov not installed: apt install lcov / pkg install lcov"; exit 1; }
	@command -v genhtml >/dev/null 2>&1 || { echo "genhtml not installed (ships with lcov)"; exit 1; }
	lcov --capture --directory tests/unit --output-file coverage.info \
	     --rc geninfo_unexecuted_blocks=1 \
	     --ignore-errors source,inconsistent,mismatch,negative
	lcov --remove coverage.info '/usr/*' '*/atf-c++.hpp' \
	     --output-file coverage.info \
	     --ignore-errors unused
	genhtml coverage.info --output-directory coverage-html \
	        --ignore-errors source,inconsistent,corrupt
	@echo
	@echo "  Coverage report: coverage-html/index.html"

coverage-clean:
	rm -f coverage.info
	rm -rf coverage-html
	find tests/unit -name '*.gcda' -delete
	find tests/unit -name '*.gcno' -delete

clean-tests:
	rm -f $(UNIT_TEST_BINS)
	rm -rf $(TEST_OBJ_DIR)

clean: clean-tests coverage-clean
	rm -f $(LIB_OBJS) $(CLI_OBJS) $(DAEMON_OBJS) $(SNMPD_OBJS) $(HUB_OBJS) libcrate.a crate crated crate-snmpd crate-hub lib/lst-all-script-sections.h lib/lst-all-script-sections.h.tmp lib/version.h lib/version.h.tmp

# --- Generated sources ---

# 1.1.29: content-stable generation. The header is rebuilt into a .tmp
# and only replaces the real file when its CONTENT changed, so an edit
# to run.cpp that doesn't add/remove a runScript() section no longer
# bumps the header's mtime and triggers downstream rebuilds. (The
# recipe itself — one grep — re-runs cheaply whenever a source is newer.)
lib/lst-all-script-sections.h: lib/create.cpp lib/run.cpp lib/run_net.cpp lib/run_jail.cpp lib/run_gui.cpp lib/run_services.cpp
	@(echo "static std::set<std::string> allScriptSections = {\"\"" && \
	  grep -h "runScript(" lib/create.cpp lib/run.cpp lib/run_net.cpp lib/run_jail.cpp lib/run_gui.cpp lib/run_services.cpp | sed -e 's|.*runScript(|, |; s|);||' && \
	  echo "};" \
	 ) > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; \
	 else mv -f $@.tmp $@; echo "generate $@"; fi

# 1.1.29: the two production objects that #include the header depend on
# it directly. This replaces a hack that ran `touch lib/spec.cpp` (mutating
# a TRACKED source's mtime) plus a `lib/spec.cpp: <header>` edge — which
# forced only spec.o to rebuild. lib/spec_pure.cpp includes the header
# too, and the main build has no .d tracking, so after adding a new
# runScript() section the production spec_pure.o silently kept a STALE
# allScriptSections set.
lib/spec.o lib/spec_pure.o: lib/lst-all-script-sections.h

# 1.1.52: lib/version.h from VERSION, content-stable like the header above.
lib/version.h: VERSION
	@v=$$(tr -d '[:space:]' < VERSION); \
	 printf '// Generated from VERSION by the Makefile — do not edit.\n#pragma once\n#define CRATE_VERSION "%s"\n' "$$v" > $@.tmp
	@if cmp -s $@.tmp $@; then rm -f $@.tmp; \
	 else mv -f $@.tmp $@; echo "generate $@"; fi

cli/args.o snmpd/mib.o hub/main.o daemon/main.o lib/trace.o lib/wrap.o lib/profile.o: lib/version.h

# --- Shortcuts ---
a: all
c: clean
d: all-daemon
l: install-local
e: install-examples
s: all-snmpd
h: all-hub
