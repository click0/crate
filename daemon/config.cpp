// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "config.h"
#include "socket_perms_pure.h"
#include "ws_pure.h"           // 1.1.99: checkConsoleTls
#include "../lib/auth_pure.h"
#include "../lib/retune_pure.h"
#include "../lib/ipfw_jail_pure.h"   // 1.1.121: rootless.inbound_ports
#include "../lib/bridge_pure.h"      // 1.1.123: rootless.bridges
#include "../lib/mounts_pure.h"      // 1.1.136: rootless.quotas.tmpfs_size
#include "../lib/privops_pure.h"     // 1.1.140: rootless.cpuset

#include <yaml-cpp/yaml.h>
#include <iostream>   // 1.1.43: override warning
#include <set>        // 1.1.140: rootless.cpuset
#include <stdexcept>

namespace Crated {

Config Config::load(const std::string &path) {
  Config cfg;
  YAML::Node root = YAML::LoadFile(path);

  if (auto listen = root["listen"]) {
    if (listen["unix"])
      cfg.unixSocket = listen["unix"].as<std::string>();
    if (listen["tcp_port"])
      cfg.tcpPort = listen["tcp_port"].as<unsigned>();
    if (listen["tcp_bind"])
      cfg.tcpBind = listen["tcp_bind"].as<std::string>();
    // 0.8.19: filesystem-perm gate
    if (listen["unix_owner"])
      cfg.unixSocketOwner = listen["unix_owner"].as<std::string>();
    if (listen["unix_group"])
      cfg.unixSocketGroup = listen["unix_group"].as<std::string>();
    if (listen["unix_mode"]) {
      auto raw = listen["unix_mode"].as<std::string>();
      unsigned m = 0;
      if (auto e = SocketPermsPure::parseUnixModeStr(raw, &m); !e.empty())
        throw std::runtime_error("listen.unix_mode: " + e);
      cfg.unixSocketMode = m;
    }
    if (auto e = SocketPermsPure::validateUnixSocketPerms(
          cfg.unixSocketOwner, cfg.unixSocketGroup, cfg.unixSocketMode);
        !e.empty())
      throw std::runtime_error("listen.unix_*: " + e);
    // 1.1.37
    if (listen["max_body_mb"]) {
      auto mb = listen["max_body_mb"].as<unsigned long long>();
      if (mb == 0 || mb > 65536)
        throw std::runtime_error("listen.max_body_mb: expected 1..65536");
      cfg.maxBodyBytes = mb * 1024ULL * 1024ULL;
    }
    if (listen["http_workers"]) {
      auto w = listen["http_workers"].as<unsigned>();
      if (w < 4 || w > 1024)
        throw std::runtime_error("listen.http_workers: expected 4..1024");
      cfg.httpWorkers = w;
    }
  }

  if (auto tls = root["tls"]) {
    if (tls["cert"])
      cfg.tlsCert = tls["cert"].as<std::string>();
    if (tls["key"])
      cfg.tlsKey = tls["key"].as<std::string>();
    if (tls["ca"])
      cfg.tlsCa = tls["ca"].as<std::string>();
    if (tls["require_client_cert"])
      cfg.requireClientCert = tls["require_client_cert"].as<bool>();
  }
  // 1.1.96: require_client_cert used to be parsed and ignored.
  {
    auto chk = AuthPure::checkTlsClientCert(cfg.requireClientCert, cfg.tlsCert,
                                            cfg.tlsKey, cfg.tlsCa);
    if (!chk.error.empty()) throw std::runtime_error(chk.error);
    if (!chk.note.empty()) std::cerr << "crated: " << chk.note << std::endl;
  }

  if (auto auth = root["auth"]) {
    if (auth["pool_separator"]) {
      auto sep = auth["pool_separator"].as<std::string>();
      if (sep.size() != 1)
        throw std::runtime_error("auth.pool_separator must be a single character, got '" + sep + "'");
      cfg.poolSeparator = sep[0];
    }
    if (auto tokens = auth["tokens"]) {
      for (auto t : tokens) {
        AuthToken at;
        at.name = t["name"].as<std::string>();
        at.tokenHash = t["token_hash"].as<std::string>();
        at.role = t["role"].as<std::string>("viewer");
        // 1.1.43: a typo such as `Admin` used to demote the token to
        // viewer silently; refuse anything but the two known roles.
        if (at.role != "admin" && at.role != "viewer")
          throw std::runtime_error("auth.tokens[" + at.name + "].role must be 'admin' or 'viewer', got '" + at.role + "'");
        if (t["expires_at"]) {
          auto raw = t["expires_at"].as<std::string>();
          auto parsed = AuthPure::parseIso8601Utc(raw);
          if (parsed < 0)
            throw std::runtime_error(
              "auth.tokens[" + at.name + "].expires_at is not a valid ISO 8601 UTC timestamp: '" + raw + "'");
          at.expiresAt = parsed;
        }
        if (t["scope"]) {
          auto sc = t["scope"];
          if (sc.IsSequence()) {
            for (auto s : sc) at.scope.push_back(s.as<std::string>());
          } else if (sc.IsScalar()) {
            at.scope.push_back(sc.as<std::string>());
          }
        }
        if (t["pools"]) {
          auto pl = t["pools"];
          if (pl.IsSequence()) {
            for (auto p : pl) at.pools.push_back(p.as<std::string>());
          } else if (pl.IsScalar()) {
            at.pools.push_back(pl.as<std::string>());
          }
        }
        cfg.tokens.push_back(at);
      }
    }
  }

  if (auto log = root["log"]) {
    if (log["file"])
      cfg.logFile = log["file"].as<std::string>();
    if (log["level"])
      cfg.logLevel = log["level"].as<std::string>();
  }

  // 1.1.91
  if (auto m = root["metrics"]) {
    if (m["cache_seconds"]) {
      auto c = m["cache_seconds"].as<unsigned>();
      if (c > 300)
        throw std::runtime_error("metrics.cache_seconds: expected 0..300");
      cfg.metricsCacheSeconds = c;
    }
    if (m["require_token"])
      cfg.metricsRequireToken = m["require_token"].as<bool>();
  }

  if (auto cons = root["console_ws"]) {
    if (cons["port"])
      cfg.consoleWsPort = cons["port"].as<unsigned>();
    if (cons["bind"])
      cfg.consoleWsBind = cons["bind"].as<std::string>();
    if (cons["tls"])   // 1.1.99
      cfg.consoleWsTls = cons["tls"].as<bool>();
  }
  if (auto e = WsPure::checkConsoleTls(cfg.consoleWsTls, cfg.tlsCert, cfg.tlsKey); !e.empty())
    throw std::runtime_error(e);   // 1.1.99

  if (auto socks = root["control_sockets"]) {
    if (!socks.IsSequence())
      throw std::runtime_error("control_sockets must be a YAML sequence");
    for (auto s : socks) {
      ControlSocketPure::ControlSocketSpec spec;
      if (s["path"])  spec.path  = s["path"].as<std::string>();
      if (s["group"]) spec.group = s["group"].as<std::string>();
      if (s["mode"]) {
        // Parse mode either as 0xxx octal string ("0660") or as a
        // YAML int (660 / 0o660). YAML's octal-int handling is
        // version-dependent; accepting a string keeps the config
        // file portable across yaml-cpp versions.
        try {
          auto raw = s["mode"].as<std::string>();
          spec.mode = std::stoul(raw, nullptr, 8);
        } catch (...) {
          spec.mode = s["mode"].as<unsigned>();
        }
      }
      if (s["role"]) {
        spec.role = s["role"].as<std::string>();
        if (spec.role != "admin" && spec.role != "viewer")   // 1.1.43
          throw std::runtime_error("control_sockets[" + spec.path + "].role must be 'admin' or 'viewer', got '" + spec.role + "'");
      }
      if (auto pl = s["pools"]) {
        if (pl.IsSequence())
          for (auto p : pl) spec.pools.push_back(p.as<std::string>());
        else if (pl.IsScalar())
          spec.pools.push_back(pl.as<std::string>());
      }
      if (auto e = ControlSocketPure::validateSocketSpec(spec); !e.empty())
        throw std::runtime_error("control_sockets[" + spec.path + "]: " + e);
      cfg.controlSockets.push_back(spec);
    }
  }

  // 0.9.12: rootless per-user namespacing knobs.
  // The toggle accepts both top-level (`rootless_per_user: true`)
  // and a nested `rootless: { per_user: true, ... }` form for
  // future grouping room.
  if (root["rootless_per_user"])
    cfg.rootlessPerUser = root["rootless_per_user"].as<bool>();
  // 1.1.121: both list keys in the nested and the top-level form, as the
  // sample has always shown share_source_prefixes (the top-level one was
  // ignored until now)
  auto readSharePrefixes = [&cfg](const YAML::Node &n) {
    if (!n["share_source_prefixes"]) return;
    cfg.shareSourcePrefixes.clear();
    for (const auto &p : n["share_source_prefixes"])
      cfg.shareSourcePrefixes.push_back(p.as<std::string>());
  };
  // 1.1.121: the host ports a per-user caller may forward
  auto readInboundPorts = [&cfg](const YAML::Node &n) {
    if (!n["inbound_ports"]) return;
    if (!n["inbound_ports"].IsSequence())
      throw std::runtime_error("inbound_ports: expected a list of ports or lo-hi ranges");
    cfg.rootlessInboundPorts.clear();
    for (const auto &p : n["inbound_ports"]) {
      std::pair<unsigned, unsigned> r;
      if (auto e = IpfwJailPure::parsePortRange(p.as<std::string>(), r); !e.empty())
        throw std::runtime_error("inbound_ports: " + e);
      cfg.rootlessInboundPorts.push_back(r);
    }
  };
  // 1.1.123: the host bridges a per-user caller may join
  auto readBridges = [&cfg](const YAML::Node &n) {
    if (!n["bridges"]) return;
    if (!n["bridges"].IsSequence())
      throw std::runtime_error("bridges: expected a list of bridge interface names");
    cfg.rootlessBridges.clear();
    for (const auto &b : n["bridges"]) {
      const auto name = b.as<std::string>();
      if (auto e = BridgePure::validateBridgeName(name); !e.empty())
        throw std::runtime_error("bridges: '" + name + "': " + e);
      cfg.rootlessBridges.push_back(name);
    }
  };
  // 1.1.126: the devfs rulesets a per-user caller may use
  auto readDevfsRulesets = [&cfg](const YAML::Node &n) {
    if (!n["devfs_rulesets"]) return;
    if (!n["devfs_rulesets"].IsSequence())
      throw std::runtime_error("devfs_rulesets: expected a list of ruleset numbers");
    cfg.rootlessDevfsRulesets.clear();
    for (const auto &v : n["devfs_rulesets"]) {
      long long r = v.as<long long>();
      if (r < 1 || r > 65535) throw std::runtime_error("devfs_rulesets: expected 1..65535");
      cfg.rootlessDevfsRulesets.push_back((unsigned)r);
    }
  };
  // 1.1.124: per-user quotas
  auto readQuotas = [&cfg](const YAML::Node &n) {
    if (!n["quotas"]) return;
    if (!n["quotas"].IsMap())
      throw std::runtime_error("quotas: expected a map of epairs / bridges / fw_slots / tmpfs_mounts / tmpfs_size"
                               " / jails / nullfs_mounts / devfs_mounts");
    for (const auto &kv : n["quotas"]) {
      const auto key = kv.first.as<std::string>();
      if (key == "tmpfs_size") {   // 1.1.136: a size, as a tmpfs takes one
        const auto size = kv.second.as<std::string>();
        uint64_t bytes = 0;
        if (size != "0" && (!MountsPure::validateTmpfsSize(size).empty() ||
                            !MountsPure::tmpfsSizeBytes(size, bytes)))
          throw std::runtime_error("quotas: tmpfs_size: expected a size like 1g or 512m (0 = no limit), got '"
                                   + size + "'");
        cfg.quotaTmpfsBytes = bytes;
        continue;
      }
      long long v = kv.second.as<long long>();
      if (v < 0 || v > 100000)
        throw std::runtime_error("quotas: " + key + ": expected 0..100000 (0 = no limit)");
      if (key == "epairs") cfg.quotaEpairs = (unsigned)v;
      else if (key == "bridges") cfg.quotaBridges = (unsigned)v;
      else if (key == "fw_slots") cfg.quotaFwSlots = (unsigned)v;
      else if (key == "tmpfs_mounts") cfg.quotaTmpfsMounts = (unsigned)v;   // 1.1.136
      else if (key == "jails") cfg.quotaJails = (unsigned)v;                 // 1.1.138
      else if (key == "nullfs_mounts") cfg.quotaNullfsMounts = (unsigned)v;
      else if (key == "devfs_mounts") cfg.quotaDevfsMounts = (unsigned)v;
      else throw std::runtime_error("quotas: unknown key '" + key
                                    + "' (epairs, bridges, fw_slots, tmpfs_mounts, tmpfs_size, jails, "
                                      "nullfs_mounts, devfs_mounts)");
    }
  };
  // 1.1.140: the CPUs a per-user caller's jails run on
  auto readCpuset = [&cfg](const YAML::Node &n) {
    if (!n["cpuset"]) return;
    std::set<unsigned> cpus;
    if (auto e = PrivOpsPure::parseCpuList(n["cpuset"].as<std::string>(), cpus); !e.empty())
      throw std::runtime_error("cpuset: " + e);
    cfg.rootlessCpuset = PrivOpsPure::formatCpuList(cpus);
  };
  if (auto rl = root["rootless"]) {
    if (rl["per_user"])
      cfg.rootlessPerUser = rl["per_user"].as<bool>();
    if (rl["zfs_master_prefix"])
      cfg.zfsMasterPrefix = rl["zfs_master_prefix"].as<std::string>();
    if (rl["path_master_prefix"])
      cfg.pathMasterPrefix = rl["path_master_prefix"].as<std::string>();
    if (rl["network_master_cidr_v4"])
      cfg.networkMasterCidr4 = rl["network_master_cidr_v4"].as<std::string>();
    if (rl["network_sub_prefix_len_v4"])
      cfg.networkSubPrefixLen4 = rl["network_sub_prefix_len_v4"].as<unsigned>();
    if (rl["network_master_cidr_v6"])
      cfg.networkMasterCidr6 = rl["network_master_cidr_v6"].as<std::string>();
    if (rl["network_sub_prefix_len_v6"])
      cfg.networkSubPrefixLen6 = rl["network_sub_prefix_len_v6"].as<unsigned>();
    // 1.1.86: replace the default allow-list of mount_nullfs source
    // prefixes when the operator lists their own (an empty list means
    // "only the caller's slice and home").
    readSharePrefixes(rl);
    readInboundPorts(rl);   // 1.1.121
    readBridges(rl);        // 1.1.123
    readQuotas(rl);         // 1.1.124
    readDevfsRulesets(rl);  // 1.1.126
    readCpuset(rl);         // 1.1.140
  }
  // Top-level shorthand (avoids the `rootless:` block for operators
  // who only flip the toggle without changing pools).
  // 1.1.43: the shorthand silently overrode the nested block; say so.
  if (auto rl = root["rootless"]) {
    for (const char *k : {"zfs_master_prefix", "path_master_prefix",
                          "network_master_cidr_v4", "network_sub_prefix_len_v4",
                          "network_master_cidr_v6", "network_sub_prefix_len_v6",
                          "share_source_prefixes", "inbound_ports",   // 1.1.121
                          "bridges", "quotas", "devfs_rulesets",      // 1.1.123..1.1.126
                          "cpuset"})                                  // 1.1.140
      if (rl[k] && root[k])
        std::cerr << "crated.conf: both rootless." << k << " and top-level " << k
                  << " are set — the top-level value wins" << std::endl;
  }
  if (root["zfs_master_prefix"])
    cfg.zfsMasterPrefix = root["zfs_master_prefix"].as<std::string>();
  if (root["path_master_prefix"])
    cfg.pathMasterPrefix = root["path_master_prefix"].as<std::string>();
  if (root["network_master_cidr_v4"])
    cfg.networkMasterCidr4 = root["network_master_cidr_v4"].as<std::string>();
  if (root["network_sub_prefix_len_v4"])
    cfg.networkSubPrefixLen4 = root["network_sub_prefix_len_v4"].as<unsigned>();
  if (root["network_master_cidr_v6"])
    cfg.networkMasterCidr6 = root["network_master_cidr_v6"].as<std::string>();
  if (root["network_sub_prefix_len_v6"])
    cfg.networkSubPrefixLen6 = root["network_sub_prefix_len_v6"].as<unsigned>();
  readSharePrefixes(root);   // 1.1.121
  readInboundPorts(root);
  readBridges(root);         // 1.1.123
  readQuotas(root);          // 1.1.124
  readDevfsRulesets(root);   // 1.1.126
  readCpuset(root);          // 1.1.140

  // 0.9.14: privops Unix-socket listener (libnv transport).
  // Top-level form `privops_socket: ...` and nested form
  // `privops: { socket: ..., group: ..., mode: ... }`. Mode
  // accepts both string ("0660") and YAML int.
  if (root["privops_socket"])
    cfg.privopsSocketPath = root["privops_socket"].as<std::string>();
  if (root["privops_socket_group"])
    cfg.privopsSocketGroup = root["privops_socket_group"].as<std::string>();
  // 1.1.96: parsed like listen.unix_mode ("660" / "0660" / "0o660",
  // 0..07777). std::stoul took trailing junk and any size, silently.
  auto parsePrivopsMode = [](const YAML::Node &n, const char *key) -> unsigned {
    unsigned m = 0;
    if (auto e = SocketPermsPure::parseUnixModeStr(n.as<std::string>(), &m); !e.empty())
      throw std::runtime_error(std::string(key) + ": " + e);
    return m;
  };
  if (root["privops_socket_mode"])
    cfg.privopsSocketMode = parsePrivopsMode(root["privops_socket_mode"], "privops_socket_mode");
  if (auto pn = root["privops"]) {
    if (pn["socket"])
      cfg.privopsSocketPath = pn["socket"].as<std::string>();
    if (pn["group"])
      cfg.privopsSocketGroup = pn["group"].as<std::string>();
    if (pn["mode"])
      cfg.privopsSocketMode = parsePrivopsMode(pn["mode"], "privops.mode");
  }

  // 0.9.29: rctl_umbrella block. Map of RCTL key -> value (string).
  // Validate against RetunePure whitelist at load time so bad
  // entries fail startup, not first jail-create.
  if (auto u = root["rctl_umbrella"]) {
    if (!u.IsMap())
      throw std::runtime_error("rctl_umbrella must be a YAML map");
    for (auto kv : u)
      cfg.rctlUmbrella.emplace_back(kv.first.as<std::string>(), kv.second.as<std::string>());
    // 1.1.139: the caps they make (an amount rctl(8) holds, a key once)
    std::vector<RetunePure::Cap> caps;
    if (auto e = RetunePure::composeCaps(cfg.rctlUmbrella, caps); !e.empty())
      throw std::runtime_error(e);
  }

  return cfg;
}

}
