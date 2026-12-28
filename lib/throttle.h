// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// 1.1.161: the throttle of a jail goes with the jail (lib/throttle.cpp).
//
// `crate throttle` leaves two bind rules and two dummynet pipes numbered
// by the jid. Nothing took them away when the jail stopped: the rules
// match by the name of the host half of the jail's epair, which the next
// jail gets, so that one ran at the limit of a jail that was gone.
//

#include <set>
#include <string>

namespace Throttle {

// The binds and pipes of the jail of that jid go, when the caller is root
// and dummynet is loaded (without it there is nothing to take). Quiet,
// and nothing is thrown: it is called where a jail is removed. Returns
// how many rules and pipes it deleted.
unsigned forgetJail(int jid);

// 1.1.163: what an earlier interface of that name left — called where an
// epair is created, for its host half. A jail removed by hand
// (`jail -r`) keeps its binds, and they would shape the jail that gets
// an interface of the same name. Quiet, nothing thrown; how many went.
unsigned forgetIface(const std::string &iface);

// `crate clean`: the binds and the pipes of every jid that is not in
// `running`. Says what it does (dryRun: what it would do) and returns how
// many it deleted. 1.1.162: it lists the rules itself, under the lock the
// binds change under.
unsigned sweepGone(const std::set<int> &running, bool dryRun);
// The rule number the binds have (1.1.162), 0 when the layout has none.
unsigned bindRuleNumber();
// 1.1.170: the number binds are copied to while they move (1.1.169), 0
// when the layout has none — for `crate doctor`
unsigned scratchRuleNumber();

// `ipfw pipe show` and (1.1.163) `ipfw queue show`, or "" when dummynet
// is not loaded
std::string pipesText();

}
