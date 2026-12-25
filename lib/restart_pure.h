// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// 1.1.159: the `restart:` policy of `crate run` — what follows when a run
// of the container has ended — and the name of the mark `crate stop`
// takes away (lib/restart.h).
//

#include <string>

namespace RestartPure {

// How a run ended.
struct Ended {
  int  code      = 0;      // the command's exit status
  bool signalled = false;  // crate run got SIGINT, SIGTERM or SIGHUP itself
  bool stopped   = false;  // `crate stop` took the mark away
};

enum class Next {
  Done,     // the policy asks for no other start
  Stopped,  // it was stopped: never again
  GiveUp,   // it would start again, but max_retries is used up
  Again,
};

// `attempt` is how often it has run by now (1 after the first run).
// The exit status says nothing about a stop: a command that handles
// SIGTERM exits with what it likes, one that had to be killed gives 137,
// and one may exit with 143 by itself.
Next next(const std::string &policy, unsigned maxRetries, unsigned attempt, const Ended &ended);

// Whether the policy ever starts the container again. crate's own
// "always", "unless-stopped" and "on-failure"; anything else is "no".
bool restarts(const std::string &policy);

// The mark of a run in the jail directory `jailPath`: beside it, in the
// user's tree also for a jail that runs from crated's view of it.
// "" when `jailPath` is no crate jail's.
std::string markPath(const std::string &jailPath);

// "jail-web-1a2b3c4d.restart" -> "web"; "" for any other file name
std::string containerOfMark(const std::string &fileName);

} // namespace RestartPure
