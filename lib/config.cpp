// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "config.h"
#include "err.h"
#include <rang.hpp>
#include "util.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <dirent.h>
#include <string>
#include <vector>
#include <iostream>   // 1.1.46: unknown-key report

namespace Config {

static Settings g_settings;
static bool g_loaded = false;

static Settings defaults() {
  Settings s;
  s.prefix = "/var/run/crate";
  s.cache = "/var/cache/crate";
  s.logs = "/var/log/crate";
  // 1.1.109: true — it had no consumer; now a plain `crate run` (as root,
  // jails directory on ZFS) gets a dataset of its own unless it is false.
  s.zfsEnable = true;
  s.zfsZpool = "";
  s.zfsOptions = "-o compress=lz4 -o atime=off";
  s.networkInterface = "";
  s.defaultBridge = "";
  s.staticMacDefault = false;
  s.bootstrapMethod = "base_txz";
  // 1.1.46: -1 = unset. These are now the defaults for specs that leave
  // security/securelevel and security/children_max at -1 (auto); they
  // had no consumer at all before, and a hard default of 2/0 would have
  // changed every existing container the moment they were wired in.
  s.securelevel = -1;
  s.childrenMax = -1;
  s.searchPath = {".", STR(Util::Fs::getUserHomeDir() << "/.local/share/crate"),
                  "/usr/local/share/crate"};
  s.compressXzOptions = "-T0";
  return s;
}

// 1.1.46: all-or-nothing. load() catches per file; before this the keys
// parsed before a bad one were already applied and the ones after it
// skipped, so tier precedence depended on key order. Work on a copy and
// commit it only when every key parsed. Unknown keys are reported (they
// used to be ignored, so a typo such as `network_pool6_user_bit` was
// silently a no-op).
static const char *const kKnownKeys[] = {
  "prefix", "cache", "logs", "zfs_enable", "zfs_zpool", "zfs_options",
  "network_interface", "default_bridge", "static_mac_default", "network_pool",
  "network_pool_user_bits", "network_pool6_user_bits", "network_pool6",
  "firewall_backend", "firewall_bridge_pfil", "bootstrap_method", "securelevel", "children_max",
  "search_path", "compress_xz_options", "audit_syslog", "networks",
};

static void applyYaml(Settings &sOut, const YAML::Node &cfg) {
  if (!cfg.IsMap())
    return;
  for (auto kv : cfg) {
    std::string key = kv.first.as<std::string>();
    bool known = false;
    for (const char *k : kKnownKeys) if (key == k) { known = true; break; }
    if (!known)
      std::cerr << "crate.yml: unknown key '" << key << "' ignored" << std::endl;
  }
  Settings s = sOut;

  if (cfg["prefix"])           s.prefix = cfg["prefix"].as<std::string>();
  if (cfg["cache"])            s.cache = cfg["cache"].as<std::string>();
  if (cfg["logs"])             s.logs = cfg["logs"].as<std::string>();

  if (cfg["zfs_enable"])       s.zfsEnable = cfg["zfs_enable"].as<bool>();
  if (cfg["zfs_zpool"])        s.zfsZpool = cfg["zfs_zpool"].as<std::string>();
  if (cfg["zfs_options"])      s.zfsOptions = cfg["zfs_options"].as<std::string>();

  if (cfg["network_interface"]) s.networkInterface = cfg["network_interface"].as<std::string>();
  if (cfg["default_bridge"])    s.defaultBridge = cfg["default_bridge"].as<std::string>();
  if (cfg["static_mac_default"]) s.staticMacDefault = cfg["static_mac_default"].as<bool>();
  if (cfg["network_pool"])      s.networkPool = cfg["network_pool"].as<std::string>();
  if (cfg["network_pool_user_bits"]) {   // 1.1.39
    auto v = cfg["network_pool_user_bits"].as<unsigned>();
    if (v > 24) throw std::runtime_error("network_pool_user_bits must be 0..24");
    s.networkPoolUserBits = v;
  }
  if (cfg["network_pool6_user_bits"]) {
    auto v = cfg["network_pool6_user_bits"].as<unsigned>();
    if (v > 32) throw std::runtime_error("network_pool6_user_bits must be 0..32");
    s.networkPool6UserBits = v;
  }
  if (cfg["network_pool6"]) {
    auto v = cfg["network_pool6"].as<std::string>();
    // 0.8.15: validate basic shape — must contain '::' (IPv6
    // shorthand) and '/' (CIDR mark). Detailed validation lives
    // in a future Ip6AllocPure module.
    if (v.find("::") == std::string::npos)
      throw std::runtime_error(
        "network_pool6 must be an IPv6 CIDR with '::' shorthand — got '" + v + "'");
    if (v.find('/') == std::string::npos)
      throw std::runtime_error(
        "network_pool6 must include a CIDR prefix (e.g. fd00::/64) — got '" + v + "'");
    s.networkPool6 = v;
  }
  if (cfg["firewall_backend"]) {
    auto v = cfg["firewall_backend"].as<std::string>();
    if (v != "" && v != "pf" && v != "ipfw" && v != "none")
      throw std::runtime_error(
        "firewall_backend must be one of: '' (auto), 'pf', 'ipfw', 'none' — got '" + v + "'");
    s.firewallBackend = v;
  }
  if (cfg["firewall_bridge_pfil"]) s.firewallBridgePfil = cfg["firewall_bridge_pfil"].as<bool>();   // 1.1.85

  if (cfg["bootstrap_method"]) s.bootstrapMethod = cfg["bootstrap_method"].as<std::string>();

  if (cfg["securelevel"])      s.securelevel = cfg["securelevel"].as<int>();
  if (cfg["children_max"])     s.childrenMax = cfg["children_max"].as<int>();

  if (cfg["search_path"] && cfg["search_path"].IsSequence()) {
    s.searchPath.clear();
    for (auto &p : cfg["search_path"])
      s.searchPath.push_back(p.as<std::string>());
  }

  if (cfg["compress_xz_options"]) s.compressXzOptions = cfg["compress_xz_options"].as<std::string>();

  // 0.8.24: dual-write audit events to syslog when set. Routes
  // through cap_syslog (CapsicumOps::logSyslog) when HAVE_CAPSICUM
  // is built in, plain syslog(3) otherwise.
  if (cfg["audit_syslog"])     s.auditSyslog = cfg["audit_syslog"].as<bool>();

  // Named networks: map of name -> network definition
  if (cfg["networks"] && cfg["networks"].IsMap()) {
    for (auto net : cfg["networks"]) {
      auto name = net.first.as<std::string>();
      if (!net.second.IsMap())
        continue;
      NetworkDef def;
      auto &n = net.second;
      if (n["mode"])       def.mode = n["mode"].as<std::string>();
      if (n["bridge"])     def.bridge = n["bridge"].as<std::string>();
      if (n["interface"])  def.interface = n["interface"].as<std::string>();
      if (n["gateway"])    def.gateway = n["gateway"].as<std::string>();
      if (n["vlan"])       def.vlan = n["vlan"].as<int>();
      if (n["static-mac"]) def.staticMac = n["static-mac"].as<bool>();
      if (n["ip6"])        def.ip6 = n["ip6"].as<std::string>();
      s.networks[name] = std::move(def);
    }
  }
  sOut = std::move(s);   // 1.1.46: commit only after every key parsed
}

const Settings& load() {
  g_settings = defaults();

  // Load system-wide config
  const char *sysConfig = "/usr/local/etc/crate.yml";
  if (Util::Fs::fileExists(sysConfig)) {
    try {
      auto cfg = YAML::LoadFile(sysConfig);
      applyYaml(g_settings, cfg);
    } catch (const std::exception &e) {
      WARN("failed to parse system config " << sysConfig << ": " << e.what())
    } catch (...) {
      WARN("failed to parse system config " << sysConfig)
    }
  }

  // Load drop-in config fragments (override system config, alphabetical order)
  const std::string confDir = "/usr/local/etc/crate.d";
  DIR *dir = opendir(confDir.c_str());
  if (dir) {
    std::vector<std::string> fragments;
    struct dirent *ent;
    while ((ent = readdir(dir)) != nullptr) {
      std::string name = ent->d_name;
      if (name.size() > 4 && name.substr(name.size() - 4) == ".yml")
        fragments.push_back(name);
    }
    closedir(dir);
    std::sort(fragments.begin(), fragments.end());
    for (auto &f : fragments) {
      try {
        auto cfg = YAML::LoadFile(STR(confDir << "/" << f));
        applyYaml(g_settings, cfg);
      } catch (const std::exception &e) {
        WARN("failed to parse config fragment " << confDir << "/" << f << ": " << e.what())
      } catch (...) {
        WARN("failed to parse config fragment " << confDir << "/" << f)
      }
    }
  }

  // Load user config (highest priority, overrides everything)
  auto userConfig = STR(Util::Fs::getUserHomeDir() << "/.config/crate/crate.yml");
  if (Util::Fs::fileExists(userConfig)) {
    try {
      auto cfg = YAML::LoadFile(userConfig);
      applyYaml(g_settings, cfg);
    } catch (const std::exception &e) {
      WARN("failed to parse user config " << userConfig << ": " << e.what())
    } catch (...) {
      WARN("failed to parse user config " << userConfig)
    }
  }

  g_loaded = true;
  return g_settings;
}

const Settings& get() {
  if (!g_loaded)
    return load();
  return g_settings;
}

std::string resolveCrateFile(const std::string &name) {
  // If name contains path separator or has .crate extension, try as-is first
  if (name.find('/') != std::string::npos || Util::Fs::fileExists(name))
    return name;

  // Search in configured paths
  auto &settings = get();
  for (auto &dir : settings.searchPath) {
    auto expanded = Util::pathSubstituteVarsInPath(dir);
    auto candidate = STR(expanded << "/" << name);
    if (Util::Fs::fileExists(candidate))
      return candidate;
    // Try with .crate extension
    auto candidateExt = STR(candidate << ".crate");
    if (Util::Fs::fileExists(candidateExt))
      return candidateExt;
  }

  return name; // return original, let caller handle error
}

}
