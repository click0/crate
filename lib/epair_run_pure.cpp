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

// --- 1.1.172: which interface on the host is a jail's ---

namespace {

const std::string kJailPrefix = "crate:jail:";
const std::string kDescriptionKey = "description: ";

// the text of a "\tdescription: <text>" line, "" for any other line
std::string descriptionOfLine(std::string line) {
  while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
  const auto from = line.find_first_not_of(" \t");
  if (from == std::string::npos || from == 0 || line.compare(from, kDescriptionKey.size(), kDescriptionKey) != 0)
    return "";
  return line.substr(from + kDescriptionKey.size());
}

} // namespace

std::string jailLabel(int jid, const std::string &jailName) {
  return kJailPrefix + std::to_string(jid) + ":" + jailName;
}

bool isJailLabel(const std::string &w) {
  if (w.compare(0, kJailPrefix.size(), kJailPrefix) != 0) return false;
  size_t i = kJailPrefix.size();
  unsigned long long jid = 0;
  if (!number(w, i, 0x7fffffffULL, jid) || jid == 0) return false;
  if (i >= w.size() || w[i] != ':') return false;
  i++;
  if (i >= w.size()) return false;
  for (; i < w.size(); i++)
    if (w[i] == ' ' || w[i] == '\t' || w[i] == '\n' || w[i] == '\r') return false;
  return true;
}

bool parseDescription(const std::string &d, unsigned &pid, uint32_t &uid) {
  const auto space = d.find(' ');
  if (space == std::string::npos) return parseMark(d, pid, uid);
  return isJailLabel(d.substr(space + 1)) && parseMark(d.substr(0, space), pid, uid);
}

std::string withJail(const std::string &description, int jid, const std::string &jailName) {
  unsigned pid = 0;
  uint32_t uid = 0;
  const std::string label = jailLabel(jid, jailName);
  if (!parseDescription(description, pid, uid)) return label;
  return mark(pid, uid) + " " + label;
}

std::string descriptionOf(const std::string &ifconfigOne) {
  std::istringstream is(ifconfigOne);
  for (std::string line; std::getline(is, line);)
    if (auto d = descriptionOfLine(line); !d.empty()) return d;
  return "";
}

std::vector<std::string> ifacesOfJail(const std::string &ifconfigAll, int jid, const std::string &jailName) {
  std::vector<std::string> out;
  const std::string label = jailLabel(jid, jailName);
  if (!isJailLabel(label)) return out;
  std::istringstream is(ifconfigAll);
  std::string current;
  bool described = false;
  for (std::string line; std::getline(is, line);) {
    if (line.empty()) continue;
    if (line[0] != ' ' && line[0] != '\t') {   // "<name>: flags=..." opens a block
      const auto colon = line.find(':');
      current = colon == std::string::npos ? std::string() : line.substr(0, colon);
      described = false;
      continue;
    }
    const std::string d = descriptionOfLine(line);
    if (current.empty() || d.empty() || described) continue;
    described = true;
    unsigned pid = 0;
    uint32_t uid = 0;
    const auto space = d.find(' ');
    const bool mine = space == std::string::npos
      ? d == label
      : d.substr(space + 1) == label && parseMark(d.substr(0, space), pid, uid);
    if (mine) out.push_back(current);
  }
  return out;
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
    std::string key, value;
    if (current.empty() || !(ls >> key >> value)) continue;
    if (key == "member:") {
      bridgeOf[value] = current;
    } else if (key == "description:" && !described) {
      described = true;
      Pair p;
      p.host = current;
      // 1.1.172: the mark may have the label of the jail after it
      if (IfaceOwnerRegistryPure::isEpairName(current)
          && IfaceOwnerRegistryPure::hostHalf(current) == current
          && parseDescription(descriptionOfLine(line), p.pid, p.uid))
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
