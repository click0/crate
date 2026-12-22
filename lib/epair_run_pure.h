// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// The epair pairs of a `crate run` that is gone (1.1.150).
//
// A run destroys its pair when it ends. One that was killed (-9) does not:
// the pair stayed on the host, counted toward its owner's
// rootless.quotas.epairs, and nothing told it from a pair an operator
// made. So the half that stays on the host says whose it is, in its
// interface description: the pid of the run and the uid it was made for.
//
// Pure: the mark and the reading of `ifconfig -a`. crated frees a per-user
// caller's pairs (daemon/privops_handlers.cpp), `crate clean` the rest.

#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace EpairRunPure {

// The highest pid FreeBSD gives (PID_MAX)
constexpr unsigned kPidMax = 99999;

// "crate-run-<pid>-u<uid>"
std::string mark(unsigned pid, uint32_t uid);
// Exactly what mark() writes, with a pid in 1..kPidMax
bool parseMark(const std::string &description, unsigned &pid, uint32_t &uid);

struct Pair {
  std::string host;     // "epair<N>a"
  unsigned    pid = 0;  // of the run that made it
  uint32_t    uid = 0;  // of that run's user, as the mark has it
  std::string bridge;   // the bridge `host` is a member of, "" for none
};

// From `ifconfig -a` on the host: the marked pairs whose run is gone
// (`runAlive` says no of its pid) and that no jail holds — both halves
// are on the host. A b half that is a bridge's member is in use by
// whoever put it there: crate never does. A reused pid keeps a pair until
// that process ends too.
std::vector<Pair> leftBehind(const std::string &ifconfigAll,
                             const std::function<bool(unsigned pid)> &runAlive);

} // namespace EpairRunPure
