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

} // namespace DevfsClaimsPure
