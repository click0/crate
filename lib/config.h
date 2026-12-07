// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

#include <string>
#include <vector>
#include <map>

namespace Config {

// Named network definition for use in jail specs via "network: <name>"
struct NetworkDef {
  std::string mode;           // "bridge", "passthrough", "netgraph"
  std::string bridge;         // for bridge mode (e.g. "bridge0")
  std::string interface;      // for passthrough/netgraph (e.g. "vtnet1", "em0")
  std::string gateway;        // gateway IP (e.g. "192.168.1.1")
  int vlan = -1;              // VLAN ID (1-4094), -1 = no VLAN
  bool staticMac = false;     // deterministic MAC address
  std::string ip6;            // "slaac", "none", or static IPv6 address
};

struct Settings {
  // Paths
  std::string prefix;             // default: /var/run/crate
  std::string cache;              // default: /var/cache/crate
  std::string logs;               // default: /var/log/crate

  // 0.8.24: dual-write audit events to syslog in addition to the
  // file at $logs/audit.log. When HAVE_CAPSICUM is built in, the
  // syslog path goes through the casper cap_syslog channel, which
  // keeps working even after a future cap_enter() of crated.
  // Default false — operators opt in via `audit_syslog: true` in
  // crate.yml (or per-user crate.yml). The on-disk audit.log
  // continues to be written either way.
  bool        auditSyslog = false;

  // ZFS
  bool zfsEnable;                 // default: true (1.1.109: a run's own dataset)
  std::string zfsZpool;           // default: ""
  std::string zfsOptions;         // default: "-o compress=lz4 -o atime=off"

  // Networking
  std::string networkInterface;   // default: "" (auto-detect)
  std::string defaultBridge;      // default: "" (no default bridge for bridge mode)
  bool staticMacDefault;          // default: false (deterministic MAC for bridge/passthrough/netgraph)
  // CIDR pool for `network: auto` IP allocation (0.7.17). Empty
  // disables auto-allocation; specs using `network: auto` then
  // fall back to DHCP. Default unset — operators opt in by writing
  // `network_pool: 10.66.0.0/24` in /usr/local/etc/crate.yml or
  // ~/.config/crate/crate.yml.
  std::string networkPool;
  // 1.1.39: under rootless, each operator allocates from a per-uid
  // sub-block of network_pool, `network_pool_user_bits` bits narrower
  // than the pool (default 8: a /16 pool gives every uid a /24; the
  // sub-block must stay at /28 or wider). 0 disables the split (one
  // shared pool — two operators can then draw the same address, since
  // lease files are per user). Addresses keep the POOL's prefix length
  // and gateway. See PerUserNetPure::composeIpv4.
  unsigned networkPoolUserBits = 8;
  unsigned networkPool6UserBits = 16;   // same for network_pool6 (/64 -> /80 per uid)
  // 0.8.15: IPv6 ULA prefix for `network: auto` jails (Phase 1
  // hook). Currently parsed + validated but not wired into runtime
  // — full IPv6 NPTv6 / NAT66 + per-jail allocation is a future
  // release. Operators can set this today to declare intent;
  // doctor (0.8.x) will flag the gap when full implementation
  // lands. Format: ULA /64 prefix, e.g. "fd00:0:0:0::/64".
  std::string networkPool6;
  // 0.8.7: explicit firewall backend choice for auto-fw. Accepted
  // values:
  //   ""     — auto-detect via kldstat (pf preferred, then ipfw)
  //            [pre-0.8.7 behaviour]
  //   "pf"   — force pf path even if ipfw is also loaded
  //   "ipfw" — force ipfw path even if pf is also loaded
  //   "none" — never auto-load fw rules; operator owns pf/ipfw
  // Default empty — back-compat with 0.8.0..0.8.6.
  std::string firewallBackend;

  // 1.1.85: let crate (crated under rootless) switch
  // net.link.bridge.pfil_member and net.link.bridge.pfil_local_phys on
  // while a bridge jail with a `firewall:` policy runs, and back after
  // the last one. pf sees a bridge member's packets on the member only
  // with both, and both are 0 on FreeBSD 14. Off by default: they are
  // host-wide — pf then filters every bridge of the host, bhyve taps
  // included — so by default crate refuses the jail and names them.
  bool firewallBridgePfil = false;

  // Base system
  std::string bootstrapMethod;    // default: "base_txz"

  // Security defaults
  int securelevel;                // default: 2
  int childrenMax;                // default: 0

  // Search path for .crate files
  std::vector<std::string> searchPath;

  // Compression
  std::string compressXzOptions;  // default: "-T0"

  // Named networks (referenced by "network: <name>" in jail specs)
  std::map<std::string, NetworkDef> networks;
};

// Load configuration, merging system + user files
// Locations (in priority order):
//   /usr/local/etc/crate.yml   (system-wide)
//   ~/.config/crate/crate.yml  (user override, higher priority)
const Settings& load();

// Get the singleton (must call load() first or returns defaults)
const Settings& get();

// Resolve a .crate file name using search path
std::string resolveCrateFile(const std::string &name);

}
