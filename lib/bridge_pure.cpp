// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "bridge_pure.h"

#include <sstream>

namespace BridgePure {

const char *const kAutoBridgeDescription = "crate-auto-bridge";

bool isClonerName(const std::string &name) {
  static const std::string kPrefix = "bridge";
  if (name.size() <= kPrefix.size() || name.compare(0, kPrefix.size(), kPrefix) != 0) return false;
  for (size_t i = kPrefix.size(); i < name.size(); i++)
    if (name[i] < '0' || name[i] > '9') return false;
  return true;
}

std::vector<std::string> createArgv(const std::string &name) {
  if (isClonerName(name)) return {name, "create"};
  return {"bridge", "create", "name", name};
}

std::string createdName(const std::string &out) {
  std::istringstream is(out);
  std::string w, extra;
  if (!(is >> w) || (is >> extra) || !isClonerName(w)) return "";
  return w;
}

std::string createCommandArgs(const std::string &name) {
  std::string s;
  for (const auto &a : createArgv(name)) s += (s.empty() ? "" : " ") + a;
  return s;
}

namespace {
// the lines of `ifconfig` output, each as its words
std::vector<std::vector<std::string>> wordsOfLines(const std::string &s) {
  std::vector<std::vector<std::string>> out;
  std::istringstream is(s);
  std::string line;
  while (std::getline(is, line)) {
    std::istringstream ls(line);
    std::vector<std::string> w;
    std::string x;
    while (ls >> x) w.push_back(x);
    out.push_back(w);
  }
  return out;
}
}

std::vector<std::string> members(const std::string &ifconfigOutput) {
  std::vector<std::string> m;
  for (const auto &w : wordsOfLines(ifconfigOutput))
    if (w.size() >= 2 && w[0] == "member:") m.push_back(w[1]);
  return m;
}

// 1.1.123: the plain mark or the per-owner one
bool isAutoCreated(const std::string &ifconfigOutput) {
  uint32_t uid = 0;
  return autoMark(ifconfigOutput, uid) != AutoMark::None;
}

std::string autoBridgeDescription(uint32_t ownerUid) {
  if (ownerUid == 0) return kAutoBridgeDescription;
  return std::string(kAutoBridgeDescription) + "-u" + std::to_string(ownerUid);
}

AutoMark autoMark(const std::string &ifconfigOutput, uint32_t &ownerUid) {
  ownerUid = 0;
  const std::string plain = kAutoBridgeDescription;
  const std::string owned = plain + "-u";
  for (const auto &w : wordsOfLines(ifconfigOutput)) {
    if (w.size() != 2 || w[0] != "description:") continue;
    if (w[1] == plain) return AutoMark::Shared;
    if (w[1].size() > owned.size() && w[1].size() <= owned.size() + 10
        && w[1].compare(0, owned.size(), owned) == 0) {
      unsigned long long v = 0;
      bool digits = true;
      for (size_t i = owned.size(); i < w[1].size(); i++) {
        if (w[1][i] < '0' || w[1][i] > '9') { digits = false; break; }
        v = v * 10 + (unsigned)(w[1][i] - '0');
      }
      if (digits && v > 0 && v <= 0xffffffffULL) {
        ownerUid = (uint32_t)v;
        return AutoMark::Owned;
      }
    }
  }
  return AutoMark::None;
}

std::string joinRefusal(const std::string &bridge, const std::vector<std::string> &allowList,
                        const std::string &ifconfigOutput, uint32_t uid) {
  for (const auto &b : allowList)
    if (b == bridge) return "";
  uint32_t owner = 0;
  switch (autoMark(ifconfigOutput, owner)) {
    case AutoMark::Shared: return "";
    case AutoMark::Owned:
      if (owner == uid) return "";
      return "bridge " + bridge + " was made for another operator";
    case AutoMark::None:
      break;
  }
  return "bridge " + bridge + " is the host's, not one crate made, and is not in crated.conf "
         "rootless.bridges";
}

// 1.1.130
std::string ownCreateRefusal(const std::string &name, const std::string &poolBridge,
                             const std::vector<std::string> &allowList) {
  if (name == poolBridge)
    return name + " is the network_pool bridge: it is created with pool_gateway, shared by every "
           "tenant, never as one tenant's own";
  for (const auto &b : allowList)
    if (b == name)
      return name + " is listed in crated.conf rootless.bridges: the host's, not a tenant's own";
  return "";
}

std::string rootJoinRefusal(const std::string &bridge, const std::string &ifconfigOutput) {
  uint32_t owner = 0;
  if (autoMark(ifconfigOutput, owner) == AutoMark::Owned && owner != 0)
    return "bridge " + bridge + " was made by crated for uid " + std::to_string(owner) +
           "'s jails: root's jail does not join a tenant's bridge (destroy it, or give the "
           "spec another bridge)";
  return "";
}

bool isUnusedAutoBridge(const std::string &ifconfigOut, const std::string &ownMember) {
  if (!isAutoCreated(ifconfigOut)) return false;   // the operator's
  for (const auto &m : members(ifconfigOut))
    if (m != ownMember) return false;              // another jail is on it
  return true;
}

bool joinsPrivately(const std::string &ifconfigOutput, uint32_t uid) {
  uint32_t owner = 0;
  return !(autoMark(ifconfigOutput, owner) == AutoMark::Owned && owner == uid);
}

std::vector<std::string> interfacesMarkedFor(const std::string &ifconfigAll, uint32_t uid) {
  std::vector<std::string> out;
  if (uid == 0) return out;
  const std::string mark = autoBridgeDescription(uid);
  std::istringstream is(ifconfigAll);
  std::string line, current;
  bool counted = false;
  while (std::getline(is, line)) {
    if (line.empty()) continue;
    if (line[0] != ' ' && line[0] != '\t') {   // "<name>: flags=..." opens a block
      const auto colon = line.find(':');
      current = colon == std::string::npos ? std::string() : line.substr(0, colon);
      counted = false;
      continue;
    }
    std::istringstream ls(line);
    std::string key, value, extra;
    if (current.empty() || counted || !(ls >> key >> value) || (ls >> extra)) continue;
    if (key == "description:" && value == mark) {
      out.push_back(current);
      counted = true;
    }
  }
  return out;
}

size_t bridgesMarkedFor(const std::string &ifconfigAll, uint32_t uid,
                        const std::vector<std::string> &kernelBridges) {
  size_t n = 0;
  for (const auto &name : interfacesMarkedFor(ifconfigAll, uid))
    for (const auto &b : kernelBridges)
      if (b == name) { n++; break; }
  return n;
}

bool hasInet4(const std::string &ifconfigOutput, const std::string &addr) {
  for (const auto &w : wordsOfLines(ifconfigOutput))
    if (w.size() >= 2 && w[0] == "inet" && w[1] == addr) return true;
  return false;
}

Action chooseAction(const Inputs &in) {
  if (in.exists) return Action::NoOp;
  return in.autoCreate ? Action::Create : Action::Error;
}

const char *actionName(Action a) {
  switch (a) {
    case Action::NoOp:   return "noop";
    case Action::Create: return "create";
    case Action::Error:  return "error";
  }
  return "unknown";
}

std::string validateBridgeName(const std::string &name) {
  if (name.empty()) return "bridge interface name is empty";
  // IFNAMSIZ on FreeBSD is 16 (including trailing NUL).
  if (name.size() > 15) return "bridge interface name is longer than 15 chars";
  bool sawAlpha = false;
  bool sawDigit = false;
  for (auto c : name) {
    bool ok = (c >= 'a' && c <= 'z')
           || (c >= 'A' && c <= 'Z')
           || (c >= '0' && c <= '9')
           || c == '_';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in bridge name";
      return os.str();
    }
    if (c >= '0' && c <= '9') sawDigit = true;
    else                      sawAlpha = true;
  }
  if (!sawAlpha) return "bridge name must contain a driver prefix";
  if (!sawDigit) return "bridge name must end with a unit number";
  return "";
}

} // namespace BridgePure
