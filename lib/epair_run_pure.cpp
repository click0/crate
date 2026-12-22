// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "epair_run_pure.h"
#include "iface_owner_registry_pure.h"   // isEpairName, peerHalf, hostHalf

#include <map>
#include <set>
#include <sstream>

namespace EpairRunPure {

namespace {

const std::string kPrefix = "crate-run-";

// the decimal at `s[i]`, no sign, no leading zero but "0" itself, up to
// `max`; `i` moves past it
bool number(const std::string &s, size_t &i, unsigned long long max, unsigned long long &out) {
  const size_t from = i;
  out = 0;
  for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; i++) {
    out = out * 10 + (unsigned)(s[i] - '0');
    if (out > max) return false;
  }
  return i > from && (s[from] != '0' || i == from + 1);
}

} // namespace

std::string mark(unsigned pid, uint32_t uid) {
  return kPrefix + std::to_string(pid) + "-u" + std::to_string(uid);
}

bool parseMark(const std::string &d, unsigned &pid, uint32_t &uid) {
  if (d.compare(0, kPrefix.size(), kPrefix) != 0) return false;
  size_t i = kPrefix.size();
  unsigned long long p = 0, u = 0;
  if (!number(d, i, kPidMax, p) || p == 0) return false;
  if (d.compare(i, 2, "-u") != 0) return false;
  i += 2;
  if (!number(d, i, 0xffffffffULL, u) || i != d.size()) return false;
  pid = (unsigned)p;
  uid = (uint32_t)u;
  return true;
}

std::vector<Pair> leftBehind(const std::string &ifconfigAll,
                             const std::function<bool(unsigned pid)> &runAlive) {
  std::set<std::string> names;
  std::map<std::string, std::string> bridgeOf;   // member -> bridge
  std::vector<Pair> marked;
  std::istringstream is(ifconfigAll);
  std::string line, current;
  bool described = false;
  while (std::getline(is, line)) {
    if (line.empty()) continue;
    if (line[0] != ' ' && line[0] != '\t') {   // "<name>: flags=..." opens a block
      const auto colon = line.find(':');
      current = colon == std::string::npos ? std::string() : line.substr(0, colon);
      described = false;
      if (!current.empty()) names.insert(current);
      continue;
    }
    std::istringstream ls(line);
    std::string key, value, extra;
    if (current.empty() || !(ls >> key >> value)) continue;
    if (key == "member:") {
      bridgeOf[value] = current;
    } else if (key == "description:" && !described) {
      described = true;
      Pair p;
      p.host = current;
      if (!(ls >> extra) && IfaceOwnerRegistryPure::isEpairName(current)
          && IfaceOwnerRegistryPure::hostHalf(current) == current
          && parseMark(value, p.pid, p.uid))
        marked.push_back(p);
    }
  }
  std::vector<Pair> out;
  for (auto &p : marked) {
    const auto peer = IfaceOwnerRegistryPure::peerHalf(p.host);
    if (!names.count(peer) || bridgeOf.count(peer) || runAlive(p.pid)) continue;
    if (auto b = bridgeOf.find(p.host); b != bridgeOf.end()) p.bridge = b->second;
    out.push_back(p);
  }
  return out;
}

} // namespace EpairRunPure
