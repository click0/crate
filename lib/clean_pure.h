// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// What `crate clean` may take of a `crate run` that is gone (1.1.151).
//
// A run killed with -9 leaves its jail (persist) and the directories it
// made on the host for the sockets it handed to the jail. Pure: the
// decisions; lib/clean.cpp asks the system and acts.

#pragma once

#include <string>

namespace CleanPure {

struct JailState {
  bool dirLocked  = false;  // a process holds the jail directory's flock (DirLock)
  bool pidKnown   = false;  // the kernel name says the run's pid ("web_pid4242")
  bool pidAlive   = false;
  int  processes  = -1;     // in the jail; -1: could not be told
  int  children   = 0;      // jails in it
  bool callerRoot = false;
};

enum class JailFate {
  Live,       // its run is there
  LeftAlone,  // the run is gone, the jail is not ours to remove: say so
  Remove,     // the run is gone and nothing runs in it
};

// A jail whose run is gone still does its work when its command runs on:
// it is reported and `crate stop` ends it. Only one with no process and no
// jail in it is removed, and only by root: a user may not see every
// process of the jail (security.bsd.see_other_uids).
JailFate jailFate(const JailState &s);

// The last component of a directory `crate run` makes with mkdtemp(3) for
// host sockets: crate-wl-, crate-wlraw-, crate-au-, .crate-, .crate-host-
// or .crate-sock- and 8 letters or digits (the templates of RunGuiPure).
bool isSocketDirName(const std::string &name);

// The last component of `path` ("/x/crate-au-AbCdEfGh/" -> "crate-au-AbCdEfGh")
std::string leafOf(const std::string &path);

// "/run/user/1001/" -> "/run/user/1001", "/" stays
std::string withoutTrailingSlash(std::string path);

// How old such a directory has to be: a run locks it right after mkdtemp,
// one of a crate before 1.1.151 does not and mounts it a moment later.
constexpr long kSocketDirMinAge = 10;

} // namespace CleanPure
