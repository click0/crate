// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "epair_isolation.h"

#include "../lib/auto_fw_pure.h"
#include "../lib/bridge_pure.h"
#include "../lib/config.h"   // 1.1.147: network_pool
#include "../lib/ipfw_jail_pure.h"
#include "../lib/ipfw_ops.h"
#include "../lib/pathnames.h"
#include "../lib/pfctl_ops.h"
#include "../lib/run_net.h"
#include "../lib/run_pure.h"
#include "../lib/util.h"

#include <net/if.h>

#include <functional>
#include <iostream>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace EpairIsolation {

namespace {

std::mutex g_mutex;   // one change to the rules at a time

std::vector<std::string> ipfwArgv(const std::vector<std::string> &args) {
  std::vector<std::string> argv = {CRATE_PATH_IPFW, "-q"};
  argv.insert(argv.end(), args.begin(), args.end());
  return argv;
}

std::string ipfw(const std::vector<std::string> &args) {
  try {
    Util::execCommand(ipfwArgv(args), "ipfw (isolation)");
  } catch (const std::exception &e) {
    return e.what();
  }
  return "";
}

void ipfwIgnoring(const std::vector<std::string> &args) {
  try { Util::execCommand(ipfwArgv(args), "ipfw (isolation)"); } catch (...) {}
}

std::string ipfwListing() {
  try { return Util::execCommandGetOutput({CRATE_PATH_IPFW, "list"}, "list the ipfw rules"); }
  catch (...) { return ""; }
}

// 1.1.148: rule `n` of the isolation goes, told by its text; what else has
// the number (the policy of a stack an older crate brought up) stays.
// false when there was none.
bool ipfwDropOwn(const std::string &listing, unsigned n,
                 const std::function<bool(const std::string &)> &mine) {
  const auto lines = IpfwJailPure::ruleLines(listing, n, mine);
  if (!lines.mine) return false;
  ipfwIgnoring({"delete", std::to_string(n)});
  for (const auto &o : lines.others) {
    std::vector<std::string> args = {"add", std::to_string(n)};
    std::istringstream in(o);
    std::string w;
    while (in >> w) args.push_back(w);
    if (auto e = ipfw(args); !e.empty())
      std::cerr << "crated: isolation: ipfw rule " << n << " '" << o << "' not put back: " << e << std::endl;
  }
  return true;
}

std::string pfLoad(const std::string &anchor, const std::string &text) {
  try {
    PfctlOps::addRules(anchor, text);
  } catch (const std::exception &e) {
    return e.what();
  }
  return "";
}

// the rules only: -F all leaves an Ethernet ruleset that keeps the
// anchor listed (the isolation anchors hold no table)
void pfFlush(const std::string &anchor) {
  try { Util::execCommand({CRATE_PATH_PFCTL, "-a", anchor, "-F", "rules"}, "flush an isolation anchor"); }
  catch (...) {}
}

std::vector<std::string> pfIsolationAnchors() {
  std::vector<std::string> out;
  try {
    auto list = Util::execCommandGetOutput({CRATE_PATH_PFCTL, "-a", "crate", "-s", "Anchors"},
                                           "list crate pf anchors");
    for (const auto &name : AutoFwPure::parseCrateAnchorJailNames(list))
      if (!AutoFwPure::isolationAnchorIface(name).empty()) out.push_back(name);
  } catch (...) {}
  return out;
}

// pf evaluates crate's anchors only from `anchor "crate/*"` in the main
// ruleset: without it an isolation anchor is loaded and does nothing
bool pfEvaluatesCrateAnchors() {
  try {
    auto filter = Util::execCommandGetOutput({CRATE_PATH_PFCTL, "-sr"}, "list pf rules");
    for (const auto &m : AutoFwPure::missingCrateAnchorLines(filter, "nat-anchor \"crate/*\"\nrdr-anchor \"crate/*\"\n"))
      if (m == "anchor \"crate/*\"") return false;
    return true;
  } catch (...) {
    return false;
  }
}

bool isEpairHalf(const std::string &n, unsigned &unit) {
  return RunPure::epairUnit(n, unit) && (n.back() == 'a' || n.back() == 'b');
}

void releaseEpairLocked(const std::string &half) {
  unsigned unit = 0;
  if (!isEpairHalf(half, unit)) return;
  if (IpfwOps::present())
    if (unsigned n = IpfwJailPure::epairIsolationRule(RunNet::ipfwLayout(), unit))
      ipfwDropOwn(ipfwListing(), n, [unit](const std::string &line) {   // 1.1.148
        return IpfwJailPure::isEpairIsolationLine(line, unit);
      });
  if (PfctlOps::present()) {
    const std::string stem = "epair" + std::to_string(unit);
    for (const auto &name : pfIsolationAnchors()) {
      auto iface = AutoFwPure::isolationAnchorIface(name);
      if (iface == stem + "a" || iface == stem + "b") pfFlush("crate/" + name);
    }
  }
}

void releaseBridgeLocked(const std::string &bridge) {
  if (IpfwOps::present())
    ipfwIgnoring({"table", IpfwJailPure::kOwnBridgesTable, "delete", bridge});
  if (PfctlOps::present())
    for (const auto &name : pfIsolationAnchors())
      if (AutoFwPure::isolationAnchorIface(name) == bridge) pfFlush("crate/" + name);
}

// 1.1.147: the network_pool bridge, as create_bridge's pool_gateway knows it
struct Pool {
  std::string bridge, net4, net6;   // bridge "": no network_pool
};

Pool thePool() {
  Pool p;
  const auto &cfg = ::Config::get();
  if (cfg.networkPool.empty()) return p;
  p.bridge = cfg.defaultBridge.empty() ? std::string("crate0") : cfg.defaultBridge;
  p.net4 = cfg.networkPool;
  p.net6 = cfg.networkPool6;
  return p;
}

// The pool bridge for a routed epair's rules. "" also when the host's own
// default route leaves through it (default_bridge is the host's LAN
// bridge): everything such a jail sends and gets passes there.
std::string poolBesideTheUplink() {
  const auto p = thePool();
  if (p.bridge.empty() || p.bridge == ::Config::get().networkInterface) return "";
  try { if (RunNet::detectGateway().iface == p.bridge) return ""; } catch (...) {}   // no IPv4 default route
  try { if (RunNet::detectGateway6("").iface == p.bridge) return ""; } catch (...) {}
  return p.bridge;
}

std::string g_poolRule;            // what the pool's ipfw rule was made for
std::set<std::string> g_said;      // said once in crated's life

void sayOnce(const std::string &what) {
  if (g_said.insert(what).second) std::cerr << "crated: isolation: " << what << std::endl;
}

std::string isolatePoolLocked(const Pool &p) {
  const bool fw = IpfwOps::present(), pf = PfctlOps::present();
  const std::string open = "the jails of different users on " + p.bridge + " can reach one another through it";
  if (!fw && !pf) {
    sayOnce("neither ipfw nor pf is loaded: while the host forwards, " + open);
    return "";
  }
  if (fw) {
    const auto layout = RunNet::ipfwLayout();
    IpfwJailPure::Plan plan;
    if (auto e = IpfwJailPure::poolIsolation(layout, p.bridge, p.net4, p.net6, plan); !e.empty()) return e;
    const unsigned rule = IpfwJailPure::poolIsolationRule(layout);
    const std::string key = p.bridge + " " + p.net4 + " " + p.net6;
    const auto listing = ipfwListing();
    if (g_poolRule != key || !IpfwJailPure::ruleLines(listing, rule, IpfwJailPure::isPoolIsolationLine).mine) {
      g_poolRule.clear();
      ipfwDropOwn(listing, rule, IpfwJailPure::isPoolIsolationLine);
      for (const auto &c : plan.cmds)
        if (auto e = ipfw(c); !e.empty()) return "ipfw: " + e;
      g_poolRule = key;
    }
  }
  if (pf) {
    std::string err;
    const auto text = AutoFwPure::composePoolIsolation(p.bridge, p.net4, p.net6, err);
    int pfilBridge = 0;
    try { pfilBridge = Util::getSysctlInt("net.link.bridge.pfil_bridge"); } catch (...) {}
    if (!err.empty() || pfilBridge) {
      // with pfil_bridge pf would drop what the bridge itself carries
      if (!fw)
        sayOnce((err.empty() ? std::string("net.link.bridge.pfil_bridge is on, so pf cannot tell what the host "
                                           "forwards from what the bridge carries")
                             : err) + ": while the host forwards, " + open);
    } else {
      if (!fw && !pfEvaluatesCrateAnchors())
        sayOnce("pf's main ruleset has no `anchor \"crate/*\"` line: while the host forwards, " + open);
      if (auto e = pfLoad(AutoFwPure::isolationAnchor(p.bridge), text); !e.empty()) return "pf: " + e;
    }
  }
  return "";
}

} // namespace

bool available() {
  return IpfwOps::present() || PfctlOps::present();
}

bool onHost(const std::string &iface) {
  return ::if_nametoindex(iface.c_str()) != 0;
}

bool isBridgeMember(const std::string &iface) {
  std::string all;
  try { all = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, "-a"}, "list the interfaces"); }
  catch (...) { return false; }
  for (const auto &m : BridgePure::members(all))
    if (m == iface) return true;
  return false;
}

std::string isolateEpair(const std::string &hostHalf) {
  std::lock_guard<std::mutex> g(g_mutex);
  const bool fw = IpfwOps::present(), pf = PfctlOps::present();
  if (!fw && !pf)
    return "neither ipfw nor pf is loaded: crated isolates a per-user caller's jail with one of them";
  const std::string pool = poolBesideTheUplink();   // 1.1.147
  IpfwJailPure::Plan plan;
  if (fw)
    if (auto e = IpfwJailPure::epairIsolation(RunNet::ipfwLayout(), hostHalf, plan, pool); !e.empty())
      return e;
  std::string text, err;
  if (pf) {
    text = AutoFwPure::composeEpairIsolation(hostHalf, err, pool);
    if (!err.empty()) return err;
    if (!fw && !pfEvaluatesCrateAnchors())
      return "pf's main ruleset has no `anchor \"crate/*\"` line: crated's isolation anchor would do nothing";
  }
  releaseEpairLocked(hostHalf);   // what an earlier pair of this unit left
  if (fw)
    for (const auto &c : plan.cmds)
      if (auto e = ipfw(c); !e.empty()) {
        releaseEpairLocked(hostHalf);
        return "ipfw: " + e;
      }
  if (pf)
    if (auto e = pfLoad(AutoFwPure::isolationAnchor(hostHalf), text); !e.empty()) {
      releaseEpairLocked(hostHalf);
      return "pf: " + e;
    }
  return "";
}

void releaseEpair(const std::string &half) {
  std::lock_guard<std::mutex> g(g_mutex);
  releaseEpairLocked(half);
}

std::string isolatePool(const std::string &bridge) {
  std::lock_guard<std::mutex> g(g_mutex);
  const auto p = thePool();
  if (p.bridge.empty() || bridge != p.bridge) return "";
  return isolatePoolLocked(p);
}

std::string isolateBridge(const std::string &bridge) {
  std::lock_guard<std::mutex> g(g_mutex);
  const bool fw = IpfwOps::present(), pf = PfctlOps::present();
  if (!fw && !pf) return "";   // no IP path is filtered on this host; nothing routes a bridge without an address
  std::string text, err;
  if (pf) {
    text = AutoFwPure::composeBridgeIsolation(bridge, err);
    if (!err.empty()) return err;
  }
  if (fw) {
    const auto layout = RunNet::ipfwLayout();
    IpfwJailPure::Plan up;
    IpfwJailPure::ownBridgesUp(layout, up);
    if (up.cmds.size() != 2) return "the ipfw layout leaves no room for the isolation rules";
    // the table and its rule once (the rule stays while crated runs and after)
    if (auto e = ipfw(up.cmds.at(0)); !e.empty()) return "ipfw: " + e;
    // 1.1.148: its own rule, not any of that number — a stack's policy rule
    // there left the bridge open to the host's IP stack
    if (!IpfwJailPure::ruleLines(ipfwListing(), IpfwJailPure::isolationBase(layout),
                                 IpfwJailPure::isOwnBridgesLine).mine)
      if (auto e = ipfw(up.cmds.at(1)); !e.empty()) return "ipfw: " + e;
    ipfwIgnoring({"table", IpfwJailPure::kOwnBridgesTable, "delete", bridge});
    if (auto e = ipfw({"table", IpfwJailPure::kOwnBridgesTable, "add", bridge}); !e.empty())
      return "ipfw: " + e;
  }
  if (pf)
    if (auto e = pfLoad(AutoFwPure::isolationAnchor(bridge), text); !e.empty()) {
      releaseBridgeLocked(bridge);
      return "pf: " + e;
    }
  return "";
}

void releaseBridge(const std::string &bridge) {
  std::lock_guard<std::mutex> g(g_mutex);
  // 1.1.147: the pool bridge's rules name it whether it is there or not.
  // This runs after the bridge went; another caller may have made it
  // again and joined it by now, counting on them.
  if (bridge == thePool().bridge) return;
  releaseBridgeLocked(bridge);
}

void reconcile(bool perUser) {
  std::lock_guard<std::mutex> g(g_mutex);
  size_t dropped = 0;
  const auto pool = thePool();   // 1.1.147
  const bool poolThere = !pool.bridge.empty() && onHost(pool.bridge);
  if (IpfwOps::present()) {
    const auto layout = RunNet::ipfwLayout();
    const std::string list = ipfwListing();
    std::istringstream in(list);
    std::string line;
    unsigned lastSeen = 0;
    while (std::getline(in, line)) {
      unsigned rule = 0, unit = 0;
      try { rule = (unsigned)std::stoul(line); } catch (...) { continue; }
      if (rule == IpfwJailPure::poolIsolationRule(layout) && rule != lastSeen && !poolThere) {   // 1.1.147
        lastSeen = rule;
        if (ipfwDropOwn(list, rule, IpfwJailPure::isPoolIsolationLine)) dropped++;
        continue;
      }
      if (rule == lastSeen || !IpfwJailPure::isolationRuleUnit(layout, rule, unit)) continue;
      lastSeen = rule;
      const std::string stem = "epair" + std::to_string(unit);
      if (onHost(stem + "a") || onHost(stem + "b")) continue;
      // 1.1.148: crated's own only; until then every rule of the range
      if (ipfwDropOwn(list, rule, [unit](const std::string &l) { return IpfwJailPure::isEpairIsolationLine(l, unit); }))
        dropped++;
    }
    std::string table;
    try {
      table = Util::execCommandGetOutput({CRATE_PATH_IPFW, "table", IpfwJailPure::kOwnBridgesTable, "list"},
                                         "list the own-bridges table");
    } catch (...) {}
    std::istringstream tin(table);
    while (std::getline(tin, line)) {
      std::istringstream w(line);
      std::string name;
      w >> name;
      if (name.empty() || name.find(':') != std::string::npos || name == "---") continue;
      if (onHost(name)) continue;
      ipfwIgnoring({"table", IpfwJailPure::kOwnBridgesTable, "delete", name});
      dropped++;
    }
  }
  if (PfctlOps::present())
    for (const auto &name : pfIsolationAnchors())
      if (!onHost(AutoFwPure::isolationAnchorIface(name))) {
        pfFlush("crate/" + name);
        dropped++;
      }
  // 1.1.147: jails of an earlier crated may be on it already
  if (perUser && poolThere)
    if (auto e = isolatePoolLocked(pool); !e.empty())
      std::cerr << "crated: isolation: " << pool.bridge << ": " << e << std::endl;
  if (dropped)
    std::cerr << "crated: isolation: dropped " << dropped
              << " rule(s) / anchor(s) of interfaces that are gone" << std::endl;
}

}
