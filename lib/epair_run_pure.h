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
// 1.1.172: a whole description — the mark, or the mark and a jail's label
// (withJail) after one space
bool parseDescription(const std::string &description, unsigned &pid, uint32_t &uid);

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

// --- 1.1.172: which interface on the host is a jail's ---
//
// `crate throttle` and `crate stats` asked the jail (its own
// /sbin/ifconfig -l: "epair<N>b" there, so "epair<N>a" here). The jail's
// root names its interface as it likes: with another jail's name the
// operator's throttle of this jail shaped the other one. So the half that
// stays on the host says that too, when the other half goes into a jail
// (IfconfigOps::moveToVnet, by root's crate run or by crated): a second
// word of its description, after the run's mark. The jail cannot reach
// the host half.

// "crate:jail:<jid>:<name>". Both are in it: a jid is not given twice
// until it wraps, and the name is the run's.
std::string jailLabel(int jid, const std::string &jailName);
// Exactly what jailLabel() writes: a jid of digits, a name without
// whitespace
bool isJailLabel(const std::string &word);
// The description of a host half whose other half goes into that jail:
// the run's mark, when `description` has one (alone or with the label of
// an earlier jail), then the label; the label alone for anything else.
std::string withJail(const std::string &description, int jid, const std::string &jailName);
// What `ifconfig <iface>` prints as the interface's description, "" for
// none
std::string descriptionOf(const std::string &ifconfigOne);
// From `ifconfig -a` on the host: the interfaces whose description is the
// jail's label, alone or after a run's mark, in the order listed
std::vector<std::string> ifacesOfJail(const std::string &ifconfigAll, int jid, const std::string &jailName);

} // namespace EpairRunPure
