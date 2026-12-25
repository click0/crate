// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for `crate throttle` — true token-bucket network
// rate limiting via FreeBSD's dummynet(4) accessed through ipfw(8).
// Sister to `crate retune` (0.7.6) which targets RCTL — that's a
// hard cap, this is sustained-rate-with-burst, the kind operators
// reach for when they don't want a torrent client starving the
// IDE container of network bandwidth.
//
// Mechanism:
//   ipfw pipe <pipeId> config bw <rate> burst <burst> queue <queue>
//   ipfw add <ruleId> pipe <pipeId> ip from <jailIp> to any out  (egress)
//   ipfw add <ruleId> pipe <pipeId> ip from any to <jailIp> in   (ingress)
//
// `bw` is the sustained rate (Firecracker's "refill rate"),
// `burst` is the bucket capacity (Firecracker's "size"). Together
// they form a textbook token bucket.
//

#include <cstdint>
#include <set>
#include <string>
#include <vector>

namespace ThrottlePure {

// --- Validators ---

// Validate a rate string in ipfw pipe(8) form. Accepts:
//   "10Mbit/s", "100Kbit/s", "1Gbit/s"  (bit/s units)
//   "10MB/s", "100KB/s"                  (byte/s — uppercase B)
//   "10000"                               (bytes/s, no suffix)
//   "1.5Mbit/s"                           (1.1.160: a fraction that is a
//                                          whole number of bit/s or B/s)
// We forbid the bare "10M" form to avoid bit-vs-byte confusion;
// ipfw itself accepts both but ambiguity bites operators.
// Returns "" on success.
std::string validateRate(const std::string &rate);

// Validate a burst size: "1MB", "100KB", "100000". Same alphabet
// as ipfw burst takes (bytes only — no /s suffix). Empty string
// allowed → no burst (strict-rate).
std::string validateBurst(const std::string &burst);

// Validate a queue size. Either a slot count (plain integer 1..1000)
// or a byte size with B suffix ("100KB"). Empty allowed (default
// dummynet queue).
std::string validateQueue(const std::string &queue);

// 1.1.160: the values as ipfw(8) reads them right. Seen on FreeBSD 14.4:
// it reads a number up to the first character it does not know, so
// `bw 1.5Mbit/s` was 1 bit/s; a bare number is bit/s, and crate's is
// bytes/s; `burst 1.5MB` was "invalid argument"; `queue 1MB` was a queue
// of 1 slot (its sizes are K and bytes). The validators above passed all
// of these.
//   rate:  a fraction as a whole number of bit/s or B/s ("1.5Mbit/s" ->
//          "1500000bit/s"), a bare number with "B/s" ("12000" -> "12000B/s")
//   burst: a fraction in bytes, 1024-based as ipfw counts ("1.5MB" -> "1572864")
//   queue: a size in bytes ("1MB" -> "1048576B"); a slot count as it is
// Anything else as it was given. The validators refuse what does not come
// out a whole number.
std::string ipfwRate(const std::string &rate);
std::string ipfwBurst(const std::string &burst);
std::string ipfwQueue(const std::string &queue);

// Validate an IPv4 address string used to bind the pipe rule.
std::string validateIp(const std::string &ip);

// --- Pipe ID allocation ---

// Map a jail JID + direction to a deterministic pipe ID. Two pipes
// per jail: one for ingress, one for egress. Range starts at
// kPipeBase to leave the low IDs for operator-defined pipes.
constexpr unsigned kPipeBase = 10000;

unsigned pipeIdForJail(int jid, bool egress);

// Companion ipfw rule ID — same allocation strategy. Distinct
// from pipe IDs so an operator listing rules sees the correspondence.
constexpr unsigned kRuleBase = 20000;

unsigned ruleIdForJail(int jid, bool egress);

// 1.1.38: "" when both pipe and rule ids for `jid` fit their 10000-
// wide ranges (jid 1..4999); otherwise the reason. jid 5000+ would
// put the rule pair at 30000+, inside the auto-fw NAT instance range.
std::string validateJidForIds(int jid);

// --- Spec ---

struct ThrottleSpec {
  std::string ingressRate;   // "10Mbit/s" — empty if no ingress throttle
  std::string ingressBurst;
  std::string egressRate;    // "5Mbit/s"  — empty if no egress throttle
  std::string egressBurst;
  std::string queue;         // optional, applies to both directions
};

// Validate the whole spec (delegates to per-field validators).
std::string validateSpec(const ThrottleSpec &s);

// True iff at least one direction has a non-empty rate.
bool hasAnyThrottle(const ThrottleSpec &s);

// 1.1.160: what one `crate throttle` does, in this order.
struct Plan {
  bool clear   = false;  // both pipes and their rules go
  bool ingress = false;  // then these are set
  bool egress  = false;
  bool show    = false;  // and the pipes are shown
  bool changes() const { return clear || ingress || egress; }
};
// "" and the plan, or why the request is refused. Everything is checked
// before anything is changed: `--clear --show` cleared and then failed
// ("at least one of --ingress…"), `--clear --ingress R` cleared and set
// nothing, and a value crate refuses was refused after the clear.
std::string planFor(const ThrottleSpec &s, bool clear, bool show, Plan &out);

// 1.1.161: what the throttle of jails that are gone left in ipfw. The
// bind of pipe P is the rule numbered P + 10000 whose action is `pipe P`
// (ruleIdForJail / pipeIdForJail); 20001 up is also the IN rule of
// firewall slot 1000 up, and anything else at those numbers is not
// crate's. A pipe of crate's range that some other rule hands packets to
// is the operator's, and is `kept`.
struct Leftovers {
  std::vector<unsigned> rules;   // binds to delete
  std::vector<unsigned> pipes;   // pipes to delete
  std::vector<unsigned> kept;    // pipes of the range another rule uses
  bool empty() const { return rules.empty() && pipes.empty(); }
};
// ipfwList: `ipfw list`; pipeShow: `ipfw pipe show`. Of the one jail:
Leftovers leftoversOfJail(const std::string &ipfwList, const std::string &pipeShow, int jid);
// and of every jid that is not in `running`:
Leftovers leftoversBut(const std::string &ipfwList, const std::string &pipeShow,
                       const std::set<int> &running);
// Is rule `ruleId` in that list a bind of crate's?
bool hasBind(const std::string &ipfwList, unsigned ruleId);

// --- Argv builders ---

// `ipfw pipe show` — every pipe (1.1.161)
std::vector<std::string> buildPipeShowAllArgv();

// `ipfw pipe <id> config bw <rate> [burst <burst>] [queue <queue>]`
// (1.1.160: the values through ipfwRate, ipfwBurst, ipfwQueue)
std::vector<std::string> buildPipeConfigArgv(unsigned pipeId,
                                              const std::string &rate,
                                              const std::string &burst,
                                              const std::string &queue);

// `ipfw add <ruleId> pipe <pipeId> ip from <jailIp> to any out`
//                                    or
// `ipfw add <ruleId> pipe <pipeId> ip from any to <jailIp> in`
std::vector<std::string> buildBindArgv(unsigned ruleId,
                                        unsigned pipeId,
                                        const std::string &jailIp,
                                        bool egress);

// 1.1.105: the same bind for a vnet jail — crate's networked jails are
// all vnet, their jls ip4 is empty, and buildBindArgv had nothing to
// match. The jail's traffic crosses the host on the host half of its
// epair: egress arrives there (`in recv <iface>`), ingress leaves there
// (`out xmit <iface>`). A bridge-mode jail's epair is a bridge member:
// ipfw sees its packets with net.link.bridge.ipfw=1. Several rules may
// share the rule number (one per interface); `ipfw delete` drops them all.
std::vector<std::string> buildBindIfaceArgv(unsigned ruleId,
                                            unsigned pipeId,
                                            const std::string &hostIface,
                                            bool egress);

// 1.1.105: the host halves of a jail's epairs from `ifconfig -l` run in
// the jail: each "epair<N>b" there is "epair<N>a" on the host. Other
// names (lo0, a renamed interface) are skipped; the caller checks the
// host side (the names come from inside the jail).
std::vector<std::string> hostEpairsFromJailIfaces(const std::string &ifconfigL);

// `ipfw delete <ruleId>` — remove the bind rule.
std::vector<std::string> buildRuleDeleteArgv(unsigned ruleId);

// `ipfw pipe <pipeId> delete` — remove the pipe.
std::vector<std::string> buildPipeDeleteArgv(unsigned pipeId);

// `ipfw pipe show <pipeId>` — for `crate throttle --show`.
std::vector<std::string> buildPipeShowArgv(unsigned pipeId);

} // namespace ThrottlePure
