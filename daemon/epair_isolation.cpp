// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "epair_isolation.h"

#include "../lib/auto_fw_pure.h"
#include "../lib/bridge_pure.h"
#include "../lib/ipfw_jail_pure.h"
#include "../lib/ipfw_ops.h"
#include "../lib/pathnames.h"
#include "../lib/pfctl_ops.h"
#include "../lib/run_net.h"
#include "../lib/run_pure.h"
#include "../lib/util.h"

#include <net/if.h>

#include <iostream>
#include <mutex>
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
      ipfwIgnoring({"delete", std::to_string(n)});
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
  IpfwJailPure::Plan plan;
  if (fw)
    if (auto e = IpfwJailPure::epairIsolation(RunNet::ipfwLayout(), hostHalf, plan); !e.empty())
      return e;
  std::string text, err;
  if (pf) {
    text = AutoFwPure::composeEpairIsolation(hostHalf, err);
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
    bool ruleThere = false;
    try {
      Util::execCommandGetOutput({CRATE_PATH_IPFW, "list", std::to_string(IpfwJailPure::isolationBase(layout))},
                                 "look for the own-bridges rule");
      ruleThere = true;
    } catch (...) {}
    if (!ruleThere)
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
  releaseBridgeLocked(bridge);
}

void reconcile() {
  std::lock_guard<std::mutex> g(g_mutex);
  size_t dropped = 0;
  if (IpfwOps::present()) {
    const auto layout = RunNet::ipfwLayout();
    const unsigned base = IpfwJailPure::isolationBase(layout);
    const unsigned first = base + 1, last = layout.outBase - 10001;
    std::string list;
    if (base) try {
      list = Util::execCommandGetOutput({CRATE_PATH_IPFW, "list",
                                         std::to_string(first) + "-" + std::to_string(last)},
                                        "list the isolation rules");
    } catch (...) {}
    std::istringstream in(list);
    std::string line;
    unsigned lastSeen = 0;
    while (std::getline(in, line)) {
      unsigned rule = 0, unit = 0;
      try { rule = (unsigned)std::stoul(line); } catch (...) { continue; }
      if (rule == lastSeen || !IpfwJailPure::isolationRuleUnit(layout, rule, unit)) continue;
      lastSeen = rule;
      const std::string stem = "epair" + std::to_string(unit);
      if (onHost(stem + "a") || onHost(stem + "b")) continue;
      ipfwIgnoring({"delete", std::to_string(rule)});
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
  if (dropped)
    std::cerr << "crated: isolation: dropped " << dropped
              << " rule(s) / anchor(s) of interfaces that are gone" << std::endl;
}

}
