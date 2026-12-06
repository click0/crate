// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// 1.1.93: the table of private devfs rulesets crated has filled through
// apply_devfs_rules, and for whom. Pulled out of privops_handlers.cpp so
// the bookkeeping rules can be unit-tested; the caller holds the mutex
// and supplies `live` (is a devfs still mounted at this path?).
//
// Before 1.1.93 a claim was recorded BEFORE the request was validated and
// held while the claimed MOUNT lived, not while that mount still used the
// set. One live jail could therefore claim 10000..59999 (an empty `rules`
// was answered 400 but claimed), every other tenant's `crate run` got
// 32 x 403, and a root call with force overwrote a live tenant claim and
// delset its set. Now:
//   - reserve() is taken under the lock right after the authz gate (two
//     tenants racing for one number still cannot both get it), and
//     rollback() undoes it when the handler fails;
//   - commit() keeps ONE claim per mount: a devfs mount uses one ruleset
//     at a time, so the mount's earlier claims are dropped and handed
//     back to the caller to delete (a dropped set still holding rules
//     would otherwise look like root's and stay unusable until reboot);
//   - nobody — root included — takes a number another uid's live jail
//     uses; root is only exempt from the per-uid cap;
//   - a gated caller holds at most `maxPerUid` live claims.
//

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace DevfsClaimsPure {

struct Claim {
  uint32_t    uid = 0;
  std::string mountPath;
};

using Table  = std::map<unsigned, Claim>;
using LiveFn = std::function<bool(const std::string &mountPath)>;

enum class Reserve {
  Ok,
  Taken,          // another uid's live jail uses this number
  QuotaExceeded,  // the caller already holds maxPerUid live claims
};

// What reserve() replaced, so rollback() can put it back.
struct Undo {
  bool  had = false;
  Claim previous;
};

// Reserve `ruleset` for (uid, mountPath). `unlimited`: a caller the
// per-user gate does not judge (root) — not subject to maxPerUid, but
// still refused a number another uid's live jail uses. Claims that the
// coming commit() would drop (same mount) do not count toward the cap.
Reserve reserve(Table &t, unsigned ruleset, uint32_t uid,
                const std::string &mountPath, bool unlimited,
                unsigned maxPerUid, const LiveFn &live, Undo &undo);

// The handler failed: put back what reserve() replaced — unless someone
// else has re-claimed the number meanwhile.
void rollback(Table &t, unsigned ruleset, uint32_t uid,
              const std::string &mountPath, const Undo &undo);

// The handler succeeded: `mountPath` now uses `ruleset`, so its other
// claims are dropped. Returns their numbers; the caller deletes those
// sets (devfs rule -s N delset).
std::vector<unsigned> commit(Table &t, unsigned ruleset,
                             const std::string &mountPath);

// Live claims held by `uid` (claims whose mount is gone don't count).
unsigned liveClaimsOf(const Table &t, uint32_t uid, const LiveFn &live);

// 1.1.98: drop every claim whose mount is gone and return its number —
// the caller deletes those sets (`devfs rule -s N delset`). A tenant has
// no verb to delete its set when its jail ends, so before this every
// tenant set stayed (holding rules, so counted as taken) until reboot.
// Only sets crated itself filled are ever in the table.
std::vector<unsigned> sweepDead(Table &t, const LiveFn &live);

// 1.1.98: the table on disk (/var/db/crate/devfs_claims.tsv), so a crated
// restart no longer forgets whose sets are whose. One claim per line:
// "<ruleset>\t<uid>\t<mount path>\n", by ruleset. parse() skips lines
// that do not have that shape (and a path with a tab or newline cannot be
// written, so serialize() leaves such a claim out).
std::string serialize(const Table &t);
Table parse(const std::string &text);

} // namespace DevfsClaimsPure
