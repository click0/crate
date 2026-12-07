// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.106: the teardown of a `crate run --warm-base` clone, shared by the
// run's own teardown and `crate clean` (a run that was killed before it).
// See WarmPure's "the run clone's teardown" for why it promotes.
// 1.1.109: also of a plain run's own dataset (no clone, originSnap "").

#pragma once

#include <string>

namespace WarmRun {

// Promote a dataset cloned from one of `clone`'s snapshots (so it outlives
// the run), `zfs destroy -r` the clone, then destroy `originSnap` (the
// template's @warmrun-* snapshot) unless a promoted dataset now hangs on
// it. Never throws: failures are warnings naming what was left. Progress
// lines go to stderr when `logProgress`. True when the clone is gone.
bool destroyClone(const std::string &clone, const std::string &originSnap, bool logProgress);

// 1.1.109: whether the file system mounted at `mountpoint` may be
// unmounted by force — a removed jail that is still dying (TIME_WAIT)
// holds it, no live jail is rooted there and nothing is mounted inside
// (WarmPure::heldOnlyByDyingJail).
bool mayForceUnmount(const std::string &mountpoint);

}
