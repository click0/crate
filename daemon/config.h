// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// crated configuration — parsed from /usr/local/etc/crated.conf (YAML).

#pragma once

#include "control_socket_pure.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace Crated {

struct AuthToken {
  std::string name;
  std::string tokenHash;   // "sha256:<hex>"
  std::string role;         // "admin" or "viewer"
  // Expiry: UNIX epoch seconds. 0 means "never expires" — preserves
  // backward compatibility with existing crated.conf files that have
  // no expires_at field.
  long expiresAt = 0;
  // Scope: list of glob patterns matched against the request path.
  // Empty list means "no restriction" (any path the role allows).
  // Patterns: literal path or trailing `/*`. See AuthPure::pathInScope.
  //   ["/api/v1/containers", "/api/v1/containers/*"]
  std::vector<std::string> scope;
  // Pool ACL (added in 0.7.4): list of pool names the token may
  // touch. The pool of a container is inferred from the jail name
  // via PoolPure::inferPool. Empty = unrestricted (pre-0.7.4
  // behaviour). "*" = explicit all-pools grant.
  std::vector<std::string> pools;
};

struct Config {
  // Listen endpoints
  std::string unixSocket = "/var/run/crate/crated.sock";
  unsigned tcpPort = 9800;
  std::string tcpBind = "0.0.0.0";

  // 0.8.19: filesystem-perm gate on the unix socket. Empty owner/
  // group leaves the post-bind state at whatever the OS umask
  // produced (typically root:wheel). Operators tighten access by
  // setting `listen.unix_owner` / `listen.unix_group` /
  // `listen.unix_mode` in crated.conf. See SocketPermsPure for
  // validation; resolution of name -> uid/gid happens at startup.
  std::string unixSocketOwner;
  std::string unixSocketGroup;
  unsigned    unixSocketMode = 0660;

  // 1.1.37: HTTP body cap and worker-pool size for the cpp-httplib
  // listeners. cpp-httplib reads the whole body before routing (and
  // before our auth gate runs), so without a cap any TCP client could
  // push gigabytes into daemon memory; 1 GiB covers a large .crate
  // import. `listen.http_workers` sizes the thread pool shared by all
  // routes — stop/restart/export run synchronously for seconds to
  // minutes each, and with cpp-httplib's small default a handful of
  // them starved /healthz.
  unsigned long long maxBodyBytes = 1024ULL * 1024 * 1024;
  unsigned           httpWorkers  = 32;

  // TLS (for TCP listener)
  std::string tlsCert;
  std::string tlsKey;
  std::string tlsCa;        // CA for mTLS client verification
  bool requireClientCert = false;

  // Authentication
  std::vector<AuthToken> tokens;
  // Separator used by PoolPure::inferPool to extract pool from a
  // jail name. Default '-'. A single byte; YAML key
  // `auth.pool_separator: "-"`. Operators who already have hyphens
  // inside container names can use `_` or `.`.
  char poolSeparator = '-';

  // Logging
  std::string logFile = "/var/log/crate/console.log";   // 1.1.111: was /var/log/crated.log
  std::string logLevel = "info";

  // 1.1.91: GET /metrics. It used to run 2 x jls + one rctl per jail on
  // every request with no token. `metrics.cache_seconds` serves the
  // last collection for that long (0 = collect every time);
  // `metrics.require_token: true` demands a viewer token that is not
  // pool-scoped (the exposition is host-wide), or a unix-socket peer.
  unsigned metricsCacheSeconds = 5;
  bool     metricsRequireToken = false;

  // WebSocket console (opt-in: 0 disables). Handshakes are
  // authenticated via `Authorization: Bearer <admin-token>`.
  unsigned consoleWsPort = 0;
  std::string consoleWsBind = "127.0.0.1";
  // 1.1.99: TLS on the console listener with tls.cert / tls.key (and a
  // client certificate when tls.ca is set). Off by default: existing
  // ws:// clients keep working.
  bool consoleWsTls = false;

  // Control sockets (opt-in, 0.7.10): per-group Unix sockets for
  // bearer-token-less GUI/tray access. Each socket has its own
  // file mode + group + pool ACL + role. See ControlSocketPure.
  std::vector<ControlSocketPure::ControlSocketSpec> controlSockets;

  // 0.9.12: rootless per-user namespacing master toggle.
  //
  // When true, runtime helpers (paths, ZFS dataset prefix, network
  // sub-CIDR, RCTL umbrella loginclass) compose their results from
  // the connecting operator's uid. When false, every helper falls
  // back to legacy single-tenant shape so existing 0.8.x deployments
  // are byte-identical.
  //
  // 0.9.30: DEFAULT FLIPPED to true. New installs (and old installs
  // whose crated.conf doesn't set this field explicitly) now run
  // in rootless mode. Operators wanting the legacy single-tenant
  // path must add `rootless_per_user: false` to crated.conf
  // explicitly. See docs/rootless-migration.md "Rolling back" for
  // the procedure.
  bool rootlessPerUser = true;

  // Master ZFS prefix; per-user datasets land under
  // `<zfsMasterPrefix>/<uid>/<jail>`. Empty string means "no
  // per-user split — use the legacy `<pool>/jails/<jail>` shape".
  // See ZfsDatasetPure::composePerUserDataset.
  std::string zfsMasterPrefix;

  // 1.1.15: master jail-path prefix. Per-user jail paths must sit
  // under `<pathMasterPrefix>/<uid>/...`. Empty -> no per-user path
  // split; the privops gate falls through to bootstrap-Allow for
  // create_jail. Set this to enforce path ownership on create_jail
  // (PrivOpsAuthzPure::Decision::DenyForeignCreatePath on a foreign
  // target).
  std::string pathMasterPrefix;

  // 1.1.86: host path prefixes a per-user caller may mount_nullfs a
  // SOURCE from, beyond its own jail slice and its home — the GUI/audio
  // runtime sockets. `rootless.share_source_prefixes` in crated.conf;
  // defaults to the standard X11 socket dirs. Anything outside slice,
  // home and this list is refused for a per-user mount_nullfs source.
  std::vector<std::string> shareSourcePrefixes{"/tmp/.X11-unix", "/tmp/.ICE-unix"};

  // 1.1.121 (TODO §1 HIGH): the host ports a per-user caller may forward
  // to its NAT-mode jail (inbound-tcp / inbound-udp), as port ranges.
  // `rootless.inbound_ports` in crated.conf, e.g. ["8000-8999", 443].
  // Empty (the default): a per-user caller forwards none — a forwarded
  // host port takes what arrives for the host on it (its sshd on 22,
  // crated's API). Root and a deployment without rootless.per_user are
  // not limited.
  std::vector<std::pair<unsigned, unsigned>> rootlessInboundPorts;

  // 1.1.123 (TODO §1 HIGH): the host bridges a per-user caller may put
  // its jail's epair on (bridge mode, `extra:` bridges, a default_bridge
  // crate did not make). `rootless.bridges` in crated.conf, e.g.
  // ["bridge0"]. Empty (the default): only the bridges crate made — the
  // network_pool one, and the caller's own auto_create_bridge ones. Root
  // and a deployment without rootless.per_user are not limited.
  std::vector<std::string> rootlessBridges;

  // 1.1.124 (TODO §1 HIGH): what one per-user caller may hold at once —
  // live epair pairs it created, bridges it created (its own mark), and
  // firewall slots its jails' leases hold. `rootless.quotas` in
  // crated.conf ({epairs, bridges, fw_slots}); 0 lifts a limit. Root and
  // a deployment without rootless.per_user are not limited.
  unsigned quotaEpairs = 64;
  unsigned quotaBridges = 8;
  unsigned quotaFwSlots = 64;
  // 1.1.136 (TODO §1): its tmpfs mounts — how many (tmpfs_mounts) and how
  // large each (tmpfs_size, in crated.conf a size like 1g; a tmpfs asked
  // for with no size gets this one). 0 lifts a limit.
  unsigned quotaTmpfsMounts = 16;
  uint64_t quotaTmpfsBytes = 1ULL << 30;
  // 1.1.138 (TODO §1): its live jails, its nullfs mounts and its devfs
  // mounts (each is kernel memory; a crate thin jail takes 13 nullfs
  // mounts, every jail one devfs). 0 lifts a limit.
  unsigned quotaJails = 64;
  unsigned quotaNullfsMounts = 1024;
  unsigned quotaDevfsMounts = 64;

  // 1.1.126 (the privops audit): the devfs rulesets a per-user caller may
  // apply (terminal/devfs_ruleset with `devices: all`) or include —
  // `rootless.devfs_rulesets`; 4 (devfsrules_jail) by default.
  std::vector<unsigned> rootlessDevfsRulesets{4};

  // 1.1.140 (TODO §1): the CPUs a per-user caller's jails run on —
  // `rootless.cpuset` in crated.conf, a cpuset(1) list ("2-7"), kept here
  // in canonical form. crated sets each such jail's root set to it before
  // the caller owns the jail, and refuses a set_jail_cpuset outside it (a
  // jail's root cannot widen its own jail's root set, kern_cpuset.c
  // cpuset_modify). Empty (the default): no CPU set, as before.
  std::string rootlessCpuset;

  // Master IPv4 CIDR + sub-prefix length for per-user network
  // allocation. See PerUserNetPure::composeIpv4. Empty master
  // disables v4 per-user (operator can still use v6).
  std::string networkMasterCidr4;
  unsigned    networkSubPrefixLen4 = 24;

  // IPv6 equivalent. Empty disables.
  std::string networkMasterCidr6;
  unsigned    networkSubPrefixLen6 = 64;

  // 0.9.14: Unix-socket listener for libnv-based privops IPC.
  // Empty path disables the listener (existing /api/v1/privops/:verb
  // HTTP path remains for remote clients). When set, crated opens
  // an AF_UNIX socket at this path (mode 0660 root:<group>) and
  // accepts nvlist-encoded privops requests. Per-connection
  // getpeereid extracts the operator uid which feeds the per-user
  // audit hook from 0.9.13. See daemon/privops_listener.cpp.
  std::string privopsSocketPath;
  std::string privopsSocketGroup;
  unsigned    privopsSocketMode = 0660;

  // 0.9.29: per-loginclass RCTL umbrella defaults.
  // 1.1.139: the cap on EACH jail of a per-user caller, keyed on the
  // jail (jail:<name>:<key>:<action>=<value>) — crated puts it on the
  // jail before the caller owns it, refuses the caller a set_rctl above
  // it, puts it back for a clear_rctl, and refuses children.max > 0 to
  // a capped jail (a process in a child jail is held by none of its
  // parent's rules). Up to 1.1.138 the rules went to loginclass
  // crate-<uid>, and no process of the tenant's was in that class (and
  // a jail's root may leave any class, setloginclass(2)). A tenant's
  // total is rootless.quotas.jails times the cap.
  //
  // Example crated.conf:
  //   rctl_umbrella:
  //     memoryuse: 4G
  //     pcpu: 200
  //     maxproc: 256
  //
  // Keys / values are validated via the existing RetunePure
  // whitelist at config-load time; bad entries throw at startup.
  std::vector<std::pair<std::string, std::string>> rctlUmbrella;

  // Load from YAML file
  static Config load(const std::string &path);
};

}
