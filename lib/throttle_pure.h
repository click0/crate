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
// 1.1.164: "" when the host's dummynet takes that queue, else the reason.
// validateQueue allows 1..1000 slots and any size in KB / MB; ipfw(8)
// refuses what is past net.inet.ip.dummynet.pipe_slot_limit (100) and
// pipe_byte_limit (1048576) — after `--clear` had cleared, which left
// the jail with no limit. A limit of 0 or less is not known: not checked.
std::string queueWithinLimits(const std::string &queue, long slotLimit, long byteLimit);

// Validate an IPv4 address string used to bind the pipe rule.
std::string validateIp(const std::string &ip);

// --- Pipe ID allocation ---

// Map a jail JID + direction to a deterministic pipe ID. Two pipes
// per jail: one for ingress, one for egress. Range starts at
// kPipeBase to leave the low IDs for operator-defined pipes.
constexpr unsigned kPipeBase = 10000;

unsigned pipeIdForJail(int jid, bool egress);

// The bind rules of the layout up to 1.1.161: a pair per jail at
// kRuleBase + 2*jid. Still told, so that what an older crate left goes.
constexpr unsigned kRuleBase = 20000;

unsigned ruleIdForJail(int jid, bool egress);

// 1.1.162: where the binds are now — one rule number for every jail's,
// the last of crate's OUT range (IpfwJailPure::Layout: outBase + slots *
// slotSize - 1, 64999), which no slot uses. ipfw's `pipe` ends the pass
// (net.inet.ip.fw.one_pass=1, the default): at 20000+2*jid the binds came
// before crated's isolation rules (30000), a stack's network_policy
// (40000) and the jail's own OUT rules (50000), so a throttled jail with
// `outbound: none` reached the host and a tenant's sent with any source
// address — and the numbers were those of the IN rules of firewall slots
// 1000 and up. After every rule of crate's the pipe takes what none of
// them decided. 0 when the layout leaves no such number below 65535.
unsigned bindRuleFor(unsigned outBase, unsigned slotSize, unsigned slots);

// 1.1.38: "" when the pipe ids for `jid` fit crate's range (jid
// 1..4999); otherwise the reason. (Up to 1.1.161 jid 5000+ also put the
// rule pair at 30000+.)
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

// 1.1.161: what the throttle of jails that are gone left in ipfw.
// 1.1.162: a bind is a rule whose action is `pipe P`, P a pipe of crate's
// range, at `bindRule` — or, of the layout before, at P + 10000 (20001 up
// is also the IN rule of firewall slot 1000 up; anything else at those
// numbers is not crate's). The binds share `bindRule`, and `ipfw delete N`
// takes every rule numbered N: those that go are `binds`, and what else
// is at that number is `others`, to be put back. A pipe of crate's range
// that some other rule hands packets to is the operator's, and is `kept`
// — and (1.1.163) one that a queue is on (`ipfw queue N config pipe P`):
// `pipeShow` is `ipfw pipe show` followed by `ipfw queue show`.
struct Leftovers {
  std::vector<unsigned> rules;       // binds of the old layout: `ipfw delete N` each
  std::vector<std::string> binds;    // lines at bindRule that go (the text after the number)
  std::vector<std::string> others;   // lines at bindRule that stay, in their order
  std::vector<unsigned> pipes;       // pipes to delete
  std::vector<unsigned> kept;        // pipes of the range another rule uses
  bool empty() const { return rules.empty() && binds.empty() && pipes.empty(); }
};
// ipfwList: `ipfw list`; pipeShow: `ipfw pipe show`. Of the one jail:
Leftovers leftoversOfJail(const std::string &ipfwList, const std::string &pipeShow, int jid,
                          unsigned bindRule);
// and of every jid that is not in `running`:
Leftovers leftoversBut(const std::string &ipfwList, const std::string &pipeShow,
                       const std::set<int> &running, unsigned bindRule);
// The binds of one pipe (a direction that is bound again); no pipes.
Leftovers bindsOfPipe(const std::string &ipfwList, unsigned pipeId, unsigned bindRule);
// 1.1.163: the binds that name an interface, and their pipes when no
// rule that stays uses them. An interface that was just created is
// nobody's yet: a bind that names it is of a jail whose interface had
// that name before — one removed by hand (`jail -r`, `ifconfig destroy`),
// which nothing of crate's saw go — and would shape the jail that gets
// the interface now.
Leftovers leftoversOfIface(const std::string &ipfwList, const std::string &pipeShow,
                           const std::string &iface, unsigned bindRule);
// What `ipfw list` shows of a bind after its number: the builders' argv
// past "add N".
std::string bindText(const std::vector<std::string> &bindArgv);

// --- 1.1.169: binds that go, beside binds that stay ---
//
// `ipfw delete N` takes every rule numbered N, and the binds share one
// number: one jail's went by deleting the number and putting the others
// back, and for that moment the other jails had no bind (what they sent
// went past their pipes), and an `ipfw add` that failed left them without
// one. Now the others are first copied to the number before (`scratch`,
// which no slot uses), each marked with a comment; then the number is
// deleted and filled again, and the copies go. A bind is there all the
// while. Copies that are found later are of a crate that was killed in
// between: `settleOf` says what puts them back.
extern const char *const kMovingMark;              // "crate-throttle:moving"
// bindRule - 1, or 0 when the layout's last slot uses it (a slot uses its
// first three numbers; the binds have its last)
unsigned scratchRuleFor(unsigned bindRule, unsigned slotSize);
// the rules at one number, each without the number, in their order
std::vector<std::string> linesAt(const std::string &ipfwList, unsigned number);
// a rule's text with the mark as its comment (or after the comment it has), and back
std::string withMark(const std::string &ruleText);
bool hasMark(const std::string &ruleText);
std::string withoutMark(const std::string &ruleText);
struct Settle {
  bool needed = false;                 // there are marked copies at `scratch`
  unsigned copies = 0;                 // 1.1.170: how many
  std::vector<std::string> putBack;    // to add at bindRule: copies that are not there
  std::vector<std::string> keep;       // what else is at scratch: put back there after `ipfw delete scratch`
};
Settle settleOf(const std::string &ipfwList, unsigned bindRule, unsigned scratch);
// 1.1.170: what `crate doctor` says of copies that were left, "" when there
// are none. Nothing said them: `crate doctor` counted what jails that are
// gone left, `crate clean -n` what it would delete.
std::string leftAsideNote(const Settle &s, unsigned bindRule, unsigned scratch);
// and the line of `crate clean -n`
std::string wouldSettleNote(const Settle &s, unsigned bindRule, unsigned scratch);

// --- 1.1.165: what `--show` tells ---

// One pipe, out of `ipfw pipe <id> show`:
//   10098:  10.000 Mbit/s    0 ms burst 0
//   q141170  50 sl. 0 flows (1 buckets) sched 75634 weight 0 lmax 0 pri 0 droptail
//    sched 75634 type FIFO flags 0x0 0 buckets 1 active
//   BKT Prot ___Source IP/port____ ____Dest. IP/port____ Tot_pkt/bytes Pkt/Byte Drp
//     0 ip           0.0.0.0/0             0.0.0.0/0        1      116  0    0   0
// The rate is what ipfw(8) prints, to three decimals; rateBps is that in
// bits per second (0: unlimited, -1: not understood). The flow lines are
// there while a flow is active, and dummynet forgets an idle one: they
// are what is in the pipe now, not a total.
struct PipeState {
  bool configured = false;
  std::string rate;                  // "10.000 Mbit/s", "unlimited"
  long long rateBps = -1;
  long delayMs = -1;
  std::string burst;                 // as printed: "0", "1024 K"
  std::string queue;                 // "50 sl.", "1024 KB"
  unsigned flows = 0;
  unsigned long long packets = 0, bytes = 0, queuedPackets = 0, queuedBytes = 0, drops = 0;
};
PipeState parsePipeShow(const std::string &pipeShow, unsigned pipeId);

// The binds of a pipe with their counters, out of `ipfw -a list`
// ("64999  536  539888 pipe 10098 ip from any to any out xmit epair0a"):
// what was handed to the pipe since the rule was added. No bind: the
// pipe shapes nothing.
struct BindState {
  unsigned rule = 0;
  std::string match;                 // "ip from any to any out xmit epair0a"
  unsigned long long packets = 0, bytes = 0;
};
std::vector<BindState> bindsWithCounters(const std::string &ipfwAList, unsigned pipeId, unsigned bindRule);

// One direction, and the jail's two as `--show -j` prints them (one line)
struct DirectionState {
  unsigned pipe = 0;
  PipeState state;
  std::vector<BindState> binds;
};
std::string showJson(const std::string &jailName, int jid,
                     const DirectionState &ingress, const DirectionState &egress);
// `ipfw -a list`
std::vector<std::string> buildRuleCountersArgv();

// --- Argv builders ---

// `ipfw pipe show` — every pipe (1.1.161)
std::vector<std::string> buildPipeShowAllArgv();
// `ipfw queue show` — every queue (1.1.163)
std::vector<std::string> buildQueueShowAllArgv();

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
