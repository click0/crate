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

bool isAutoCreated(const std::string &ifconfigOutput) {
  for (const auto &w : wordsOfLines(ifconfigOutput))
    if (w.size() == 2 && w[0] == "description:" && w[1] == kAutoBridgeDescription) return true;
  return false;
}

bool isUnusedAutoBridge(const std::string &ifconfigOut, const std::string &ownMember) {
  if (!isAutoCreated(ifconfigOut)) return false;   // the operator's
  for (const auto &m : members(ifconfigOut))
    if (m != ownMember) return false;              // another jail is on it
  return true;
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
