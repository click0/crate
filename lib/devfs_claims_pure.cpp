// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "devfs_claims_pure.h"

namespace DevfsClaimsPure {

Reserve reserve(Table &t, unsigned ruleset, uint32_t uid,
                const std::string &mountPath, bool unlimited,
                unsigned maxPerUid, const LiveFn &live, Undo &undo) {
  undo = Undo{};
  auto it = t.find(ruleset);
  if (it != t.end() && it->second.uid != uid && live(it->second.mountPath))
    return Reserve::Taken;

  if (!unlimited) {
    unsigned held = 0;
    for (const auto &kv : t) {
      if (kv.first == ruleset) continue;                 // replaced below
      if (kv.second.uid != uid) continue;
      if (kv.second.mountPath == mountPath) continue;    // commit() drops it
      if (live(kv.second.mountPath)) held++;
    }
    if (held >= maxPerUid) return Reserve::QuotaExceeded;
  }

  if (it != t.end()) {
    undo.had = true;
    undo.previous = it->second;
  }
  t[ruleset] = Claim{uid, mountPath};
  return Reserve::Ok;
}

void rollback(Table &t, unsigned ruleset, uint32_t uid,
              const std::string &mountPath, const Undo &undo) {
  auto it = t.find(ruleset);
  if (it == t.end() || it->second.uid != uid || it->second.mountPath != mountPath)
    return;   // re-claimed by someone else since: theirs now
  if (undo.had) it->second = undo.previous;
  else t.erase(it);
}

std::vector<unsigned> commit(Table &t, unsigned ruleset,
                             const std::string &mountPath) {
  std::vector<unsigned> dropped;
  for (auto it = t.begin(); it != t.end(); ) {
    if (it->first != ruleset && it->second.mountPath == mountPath) {
      dropped.push_back(it->first);
      it = t.erase(it);
    } else {
      ++it;
    }
  }
  return dropped;
}

unsigned liveClaimsOf(const Table &t, uint32_t uid, const LiveFn &live) {
  unsigned n = 0;
  for (const auto &kv : t)
    if (kv.second.uid == uid && live(kv.second.mountPath)) n++;
  return n;
}

std::vector<unsigned> sweepDead(Table &t, const LiveFn &live) {
  std::vector<unsigned> dead;
  for (auto it = t.begin(); it != t.end(); ) {
    if (!live(it->second.mountPath)) {
      dead.push_back(it->first);
      it = t.erase(it);
    } else {
      ++it;
    }
  }
  return dead;
}

std::string serialize(const Table &t) {
  std::string out;
  for (const auto &kv : t) {
    const auto &p = kv.second.mountPath;
    if (p.empty() || p.find_first_of("\t\n\r") != std::string::npos) continue;
    out += std::to_string(kv.first) + "\t" + std::to_string(kv.second.uid) + "\t" + p + "\n";
  }
  return out;
}

Table parse(const std::string &text) {
  Table t;
  size_t pos = 0;
  auto isNum = [](const std::string &s) {
    if (s.empty() || s.size() > 10) return false;
    for (char c : s) if (c < '0' || c > '9') return false;
    return true;
  };
  while (pos < text.size()) {
    size_t nl = text.find('\n', pos);
    std::string line = text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
    pos = nl == std::string::npos ? text.size() : nl + 1;
    size_t a = line.find('\t');
    if (a == std::string::npos) continue;
    size_t b = line.find('\t', a + 1);
    if (b == std::string::npos) continue;
    std::string rs = line.substr(0, a), uid = line.substr(a + 1, b - a - 1), path = line.substr(b + 1);
    if (!isNum(rs) || !isNum(uid) || path.empty() || path[0] != '/') continue;
    unsigned long rsv = std::stoul(rs), uidv = std::stoul(uid);
    if (rsv > 0xffffffffUL || uidv > 0xffffffffUL) continue;
    t[(unsigned)rsv] = Claim{(uint32_t)uidv, path};
  }
  return t;
}

} // namespace DevfsClaimsPure
