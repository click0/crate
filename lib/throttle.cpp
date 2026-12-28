// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

//
// `crate throttle <jail> --ingress RATE --egress RATE [--burst BYTES]
//                        [--queue N] [--clear] [--show]`
// — sets up dummynet token-bucket pipes for a running jail's
// network traffic. True sustained-rate-with-burst, in contrast
// to RCTL's hard cap (see `crate retune`).
//
// Pipe IDs are deterministic per jail (PoolPure-style) so that
// repeated invocations replace the previous config without
// orphaning rules. `--clear` removes the pipes + bind rules
// entirely.
//

#include "args.h"
#include "commands.h"
#include "ipfw_ops.h"     // 1.1.160: present()
#include "fw_lease_pure.h"   // 1.1.162: kMaxSlots
#include "run_net.h"         // 1.1.162: ipfwLayout
#include "jail_query.h"
#include "throttle.h"
#include "throttle_pure.h"
#include "util.h"
#include "pathnames.h"   // 1.1.105: CRATE_PATH_IFCONFIG
#include "err.h"

#include <rang.hpp>

#include <iostream>
#include <memory>
#include <set>
#include <sstream>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <vector>

#define ERR(msg...) ERR2("throttle", msg)

namespace {

// Best-effort delete of an existing rule/pipe — used so a repeat
// `crate throttle ... --ingress 5Mbit/s` after an earlier
// `... --ingress 10Mbit/s` cleanly replaces the older config.
void softDelete(const std::vector<std::string> &argv,
                const std::string &what) {
  // Rule/pipe may simply not exist — fine. 1.1.160: and ipfw(8) is not
  // heard saying so ("rule 20098 not found" on every first use).
  try {
    (void)Util::execCommandQuietStatus(argv, what);
  } catch (...) {
  }
}

std::string rulesText() {
  try {
    return Util::execCommandGetOutput({CRATE_PATH_IPFW, "list"}, "ipfw list");
  } catch (...) {
    return "";
  }
}

// 1.1.162: the rule number every bind has (ThrottlePure::bindRuleFor)
unsigned bindRule() {
  const auto l = RunNet::ipfwLayout();
  return ThrottlePure::bindRuleFor(l.outBase, l.slotSize, (unsigned)FwLeasePure::kMaxSlots);
}

// 1.1.162: the binds share a rule number, and one that goes is deleted
// with the others, which are put back: whoever changes the binds — crate
// throttle, a jail's teardown, crated, crate clean — holds this lock from
// before it lists the rules. Without it two of them would each put back
// the other's list.
struct BindLock {
  int fd = -1;
  BindLock() {
    static const char *path = "/var/run/crate/throttle.lock";
    ::mkdir("/var/run/crate", 0755);
    fd = ::open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd >= 0) ::flock(fd, LOCK_EX);
  }
  ~BindLock() { if (fd >= 0) ::close(fd); }
  BindLock(const BindLock &) = delete;
  BindLock &operator=(const BindLock &) = delete;
};

// 1.1.169: `ipfw -q add <number> <the rule's words>`; false, and why, when ipfw(8) refuses
bool addAt(unsigned number, const std::string &text, std::string *why = nullptr) {
  std::vector<std::string> argv = {CRATE_PATH_IPFW, "-q", "add", std::to_string(number)};
  std::istringstream words(text);
  for (std::string w; words >> w;) argv.push_back(w);
  try {
    Util::execCommand(argv, "ipfw add (put back)");
    return true;
  } catch (const std::exception &e) {
    if (why) *why = e.what();
    return false;
  }
}

// 1.1.169: the number the binds that stay are copied to while the binds'
// own is deleted (ThrottlePure::scratchRuleFor); 0: the layout has none
unsigned scratchRule(unsigned rule) {
  return ThrottlePure::scratchRuleFor(rule, RunNet::ipfwLayout().slotSize);
}

// 1.1.169: what a crate that was killed while the binds moved has left —
// marked copies at the scratch number, and the binds' own number without
// some of them. They are put back, and the copies go. The caller holds
// the BindLock, and lists the rules after this.
void settleMove(unsigned rule) {
  const unsigned scratch = scratchRule(rule);
  if (scratch == 0) return;
  const auto s = ThrottlePure::settleOf(rulesText(), rule, scratch);
  if (!s.needed) return;
  std::cerr << rang::fg::yellow << "throttle: ipfw rule " << scratch << " has copies of binds from a change that did not finish ("
            << ThrottlePure::kMovingMark << "); putting " << s.putBack.size() << " back at " << rule
            << rang::style::reset << std::endl;
  for (const auto &t : s.putBack) {
    std::string why;
    if (!addAt(rule, t, &why)) {
      std::cerr << rang::fg::yellow << "throttle: ipfw rule '" << rule << " " << t << "' was not put back: " << why
                << "; the copies stay at " << scratch << rang::style::reset << std::endl;
      return;
    }
  }
  softDelete(ThrottlePure::buildRuleDeleteArgv(scratch), "ipfw delete (copies)");
  for (const auto &k : s.keep) {   // something else came to that number meanwhile
    std::string why;
    if (!addAt(scratch, k, &why))
      std::cerr << rang::fg::yellow << "throttle: ipfw rule '" << scratch << " " << k << "' was not put back: " << why
                << rang::style::reset << std::endl;
  }
}

// 1.1.161: what is deleted is what ThrottlePure::leftovers* names — the
// binds by what they do, not by their number, and a pipe no other rule
// uses. Rules first (they reference pipes), then pipes. Returns how many
// went. The caller holds the BindLock.
unsigned dropLeftovers(const ThrottlePure::Leftovers &left, unsigned rule) {
  unsigned n = 0;
  for (auto r : left.rules) {   // the layout before 1.1.162
    softDelete(ThrottlePure::buildRuleDeleteArgv(r), "ipfw delete (rule)");
    n++;
  }
  if (!left.binds.empty()) {
    // The number goes, and what else had it is put back, each on its
    // own: one that ipfw(8) does not take again is named, and the rest
    // still return (IpfwOps::deleteRuleKeeping stops at the first, and
    // its `ipfw add` prints every rule).
    // 1.1.169: what stays is first copied to the number before, so that
    // it is in force all the while; with something already at that number
    // (not crate's), or a copy ipfw(8) refuses, it goes as before.
    unsigned aside = left.others.empty() ? 0 : scratchRule(rule);
    if (aside != 0 && !ThrottlePure::linesAt(rulesText(), aside).empty()) aside = 0;
    if (aside != 0) {
      for (const auto &o : left.others)
        if (!addAt(aside, ThrottlePure::withMark(o))) {
          softDelete(ThrottlePure::buildRuleDeleteArgv(aside), "ipfw delete (copies)");
          aside = 0;
          break;
        }
    }
    try {
      IpfwOps::deleteRule(rule);
      n += left.binds.size();
    } catch (const std::exception &e) {
      std::cerr << rang::fg::yellow << "throttle: ipfw rule " << rule << ": " << e.what()
                << rang::style::reset << std::endl;
      if (aside != 0) softDelete(ThrottlePure::buildRuleDeleteArgv(aside), "ipfw delete (copies)");
      return n;
    }
    for (const auto &o : left.others) {
      std::string why;
      if (!addAt(rule, o, &why))
        std::cerr << rang::fg::yellow << "throttle: ipfw rule '" << rule << " " << o
                  << "' was not put back: " << why << rang::style::reset << std::endl;
    }
    if (aside != 0) softDelete(ThrottlePure::buildRuleDeleteArgv(aside), "ipfw delete (copies)");
  }
  for (auto p : left.pipes) {
    softDelete(ThrottlePure::buildPipeDeleteArgv(p), "ipfw pipe delete");
    n++;
  }
  return n;
}

void clearJailThrottle(int jid, unsigned rule) {
  const auto left = ThrottlePure::leftoversOfJail(rulesText(), Throttle::pipesText(), jid, rule);
  dropLeftovers(left, rule);
  for (auto p : left.kept)
    std::cerr << rang::fg::yellow << "throttle: pipe " << p << " is used by a rule or a queue that is not crate's; left"
              << rang::style::reset << std::endl;
}

// 1.1.105: what a bind rule matches — the jail's address (a jail with
// ip4) or the host halves of its epairs (a vnet jail, every networked
// crate jail).
struct BindTarget {
  std::string ip;
  std::vector<std::string> hostIfaces;
};

void applyDirection(int jid, const BindTarget &target,
                    const std::string &rate, const std::string &burst,
                    const std::string &queue, bool egress, unsigned rule) {
  auto pipeId = ThrottlePure::pipeIdForJail(jid, egress);

  // 1.1.160: the pipe is configured where it is, and only then the rule
  // replaced. The rule and the pipe were deleted first, so a value ipfw(8)
  // refused (a queue above net.inet.ip.dummynet.pipe_slot_limit, say)
  // left the jail with no limit at all.
  std::cerr << rang::fg::cyan
            << "throttle: configuring " << (egress ? "egress" : "ingress")
            << " pipe " << pipeId << " @ " << ThrottlePure::ipfwRate(rate)
            << (burst.empty() ? "" : (" burst " + ThrottlePure::ipfwBurst(burst)))
            << (queue.empty() ? "" : (" queue " + ThrottlePure::ipfwQueue(queue)))
            << rang::style::reset << std::endl;
  Util::execCommand(
    ThrottlePure::buildPipeConfigArgv(pipeId, rate, burst, queue),
    "ipfw pipe config");

  // 1.1.162: the binds, at the one number after every rule of crate's.
  // Those that are there as wanted stay; any other of this pipe (another
  // interface, the layout before) goes first.
  std::vector<std::vector<std::string>> binds;
  if (!target.ip.empty())
    binds.push_back(ThrottlePure::buildBindArgv(rule, pipeId, target.ip, egress));
  else
    for (auto &iface : target.hostIfaces)
      binds.push_back(ThrottlePure::buildBindIfaceArgv(rule, pipeId, iface, egress));
  std::vector<std::string> wanted;
  for (auto &b : binds) wanted.push_back(ThrottlePure::bindText(b));
  const auto there = ThrottlePure::bindsOfPipe(rulesText(), pipeId, rule);
  if (there.rules.empty() && there.binds == wanted) return;
  dropLeftovers(there, rule);
  for (auto &b : binds)
    Util::execCommand(b, "ipfw add (bind)");
}

// 1.1.105: a vnet jail's epairs — "epair<N>b" in the jail, "epair<N>a" on
// the host. 1.1.172: by the labels the host halves got when the other
// halves went into the jail (JailQuery::hostIfacesOf). They were asked of
// the jail, by its own `ifconfig -l`, and root in the jail could rename
// its interface to another jail's: this jail's throttle then shaped that
// one. A jail that a crate before 1.1.172 started has no labels: it is
// still asked, and that is said.
std::vector<std::string> jailHostEpairs(const JailQuery::JailInfo &jail) {
  const int jid = jail.jid;
  try {
    auto labelled = JailQuery::hostIfacesOf(jail);
    if (!labelled.empty()) return labelled;
  } catch (const std::exception &e) {
    ERR("cannot list the host's interfaces: " << e.what())
  }
  std::string out;
  try {
    out = JailExec::execInJailGetOutput(jid, {CRATE_PATH_IFCONFIG, "-l"}, "root",
                                        "list the jail's interfaces");
  } catch (const std::exception &e) {
    ERR("cannot list the interfaces of jail " << jid << ": " << e.what())
  }
  std::vector<std::string> ifaces;
  for (auto &a : ThrottlePure::hostEpairsFromJailIfaces(out)) {
    std::string b = a;
    b.back() = 'b';
    if (Util::interfaceExists(a) && !Util::interfaceExists(b))
      ifaces.push_back(a);
  }
  if (!ifaces.empty())
    std::cerr << rang::fg::yellow << "throttle: no interface on the host is labelled as jail " << jid
              << "'s (a crate before 1.1.172 started it): taking the jail's word for its interface"
              << rang::style::reset << std::endl;
  return ifaces;
}

// Both pipes of the jail, as ipfw(8) shows them
// 1.1.165: one direction as `--show` tells it — the pipe, and the rules
// that hand packets to it with their counters. `--show` printed ipfw's
// lines of the pipe alone: whether anything was bound to it, and how much
// went through, it did not say.
ThrottlePure::DirectionState directionState(int jid, bool egress, const std::string &rulesWithCounters,
                                            unsigned rule, std::string *raw = nullptr) {
  ThrottlePure::DirectionState d;
  d.pipe = ThrottlePure::pipeIdForJail(jid, egress);
  std::string out;
  try {
    out = Util::execCommandGetOutput(ThrottlePure::buildPipeShowArgv(d.pipe), "ipfw pipe show");
  } catch (...) {
    // no such pipe, or no dummynet
  }
  d.state = ThrottlePure::parsePipeShow(out, d.pipe);
  d.binds = ThrottlePure::bindsWithCounters(rulesWithCounters, d.pipe, rule);
  if (raw) *raw = out;
  return d;
}

std::string rulesWithCounters() {
  try {
    return Util::execCommandGetOutput(ThrottlePure::buildRuleCountersArgv(), "ipfw -a list");
  } catch (...) {
    return "";
  }
}

void showPipes(const std::string &jailName, int jid, bool json) {
  const unsigned rule = bindRule();
  const auto counters = rulesWithCounters();
  if (json) {
    std::cout << ThrottlePure::showJson(jailName, jid, directionState(jid, false, counters, rule),
                                        directionState(jid, true, counters, rule))
              << std::endl;
    return;
  }
  for (bool egress : {false, true}) {
    std::string out;
    const auto d = directionState(jid, egress, counters, rule, &out);
    std::cout << "--- " << (egress ? "egress" : "ingress") << " (pipe " << d.pipe << ") ---";
    if (out.find_first_not_of(" \t\r\n") == std::string::npos) {
      std::cout << " (no pipe configured)\n";
    } else {
      std::cout << "\n" << out;
      if (!out.empty() && out.back() != '\n') std::cout << "\n";
    }
    for (const auto &b : d.binds)
      std::cout << "bound by rule " << b.rule << ": " << b.match << " (" << b.packets << " packets, "
                << b.bytes << " bytes)\n";
    if (d.binds.empty() && d.state.configured)
      std::cout << "not bound: no rule hands packets to this pipe\n";
  }
}

} // anon

// --- 1.1.161: the throttle of jails that are gone (throttle.h) ---

std::string Throttle::pipesText() {
  if (!Util::kernelModuleIsLoaded("dummynet")) return "";
  std::string text;
  try {
    text = Util::execCommandGetOutput(ThrottlePure::buildPipeShowAllArgv(), "ipfw pipe show");
  } catch (...) {
    return "";
  }
  // 1.1.163: and the queues — one on a pipe of crate's range makes that
  // pipe the operator's (ThrottlePure::Leftovers::kept)
  try {
    text += "\n" + Util::execCommandGetOutput(ThrottlePure::buildQueueShowAllArgv(), "ipfw queue show");
  } catch (...) {
  }
  return text;
}

unsigned Throttle::bindRuleNumber() { return bindRule(); }
unsigned Throttle::scratchRuleNumber() { return scratchRule(bindRule()); }   // 1.1.170

unsigned Throttle::forgetJail(int jid) {
  try {
    if (::geteuid() != 0 || !ThrottlePure::validateJidForIds(jid).empty()) return 0;
    if (!Util::kernelModuleIsLoaded("dummynet")) return 0;   // no pipe was ever set
    const unsigned rule = bindRule();
    BindLock lock;
    settleMove(rule);
    return dropLeftovers(ThrottlePure::leftoversOfJail(rulesText(), pipesText(), jid, rule), rule);
  } catch (...) {
    return 0;
  }
}

unsigned Throttle::forgetIface(const std::string &iface) {
  try {
    if (::geteuid() != 0 || iface.empty()) return 0;
    if (!Util::kernelModuleIsLoaded("dummynet")) return 0;   // no pipe was ever set
    const unsigned rule = bindRule();
    BindLock lock;
    settleMove(rule);
    return dropLeftovers(ThrottlePure::leftoversOfIface(rulesText(), pipesText(), iface, rule), rule);
  } catch (...) {
    return 0;
  }
}

unsigned Throttle::sweepGone(const std::set<int> &running, bool dryRun) {
  const unsigned rule = bindRule();
  BindLock lock;   // 1.1.162: from before the rules are listed
  if (!dryRun) settleMove(rule);
  // 1.1.170: a dry run said nothing of copies a killed crate left aside
  if (dryRun)
    if (const auto note = ThrottlePure::wouldSettleNote(
          ThrottlePure::settleOf(rulesText(), rule, scratchRule(rule)), rule, scratchRule(rule)); !note.empty())
      std::cout << "  [dry-run] " << note << std::endl;
  const auto left = ThrottlePure::leftoversBut(rulesText(), pipesText(), running, rule);
  const char *verb = dryRun ? "  [dry-run] would delete" : "  deleting";
  for (auto r : left.rules)
    std::cout << verb << " ipfw throttle bind " << r << std::endl;
  for (auto &b : left.binds)
    std::cout << verb << " ipfw throttle bind " << rule << " " << b << std::endl;
  for (auto p : left.pipes)
    std::cout << verb << " dummynet pipe " << p << " (the throttle of a jail that is gone)" << std::endl;
  const unsigned n = dryRun ? 0 : dropLeftovers(left, rule);
  for (auto p : left.kept)
    std::cout << "  dummynet pipe " << p << " is in crate's range, and a rule or a queue that is not crate's uses it — left"
              << std::endl;
  return n;
}

bool throttleCommand(const Args &args) {
  if (args.throttleTarget.empty())
    ERR("the 'throttle' command requires a jail name (positional arg)")
  if (args.throttleJson && !args.throttleShow)   // 1.1.165
    ERR("-j is how --show prints: give it with --show")

  // 1.1.160: all that was asked for is checked before anything is changed
  // (ThrottlePure::planFor). --clear came first of all, and what followed
  // it could still fail: `--clear --show` always did.
  ThrottlePure::ThrottleSpec spec;
  spec.ingressRate  = args.throttleIngressRate;
  spec.ingressBurst = args.throttleIngressBurst;
  spec.egressRate   = args.throttleEgressRate;
  spec.egressBurst  = args.throttleEgressBurst;
  spec.queue        = args.throttleQueue;
  ThrottlePure::Plan plan;
  if (auto e = ThrottlePure::planFor(spec, args.throttleClear, args.throttleShow, plan); !e.empty())
    ERR(e)

  // Resolve jail.
  auto jail = JailQuery::findContainer(args.throttleTarget);   // 1.1.70
  if (!jail) ERR("jail '" << args.throttleTarget << "' not found or not running")

  // 1.1.38: refuse ids that would leave the throttle ranges. 1.1.160:
  // for --clear as well — it deleted the rules numbered 20000+2*jid of a
  // jail past jid 4999, which are not the throttle's.
  if (plan.changes())
    if (auto e = ThrottlePure::validateJidForIds(jail->jid); !e.empty())
      ERR(e)

  // What the bind rules match: the jail's IPv4 address when jls has one,
  // else (1.1.105, a vnet jail) the host halves of its epairs.
  BindTarget target;
  if (plan.ingress || plan.egress) {
    if (ThrottlePure::validateIp(jail->ip4).empty()) {
      target.ip = jail->ip4;
    } else {
      target.hostIfaces = jailHostEpairs(*jail);
      if (target.hostIfaces.empty())
        ERR("jail '" << jail->name << "' has no IPv4 address and no epair interface to shape "
            "(a jail without networking, or one in netgraph / passthrough mode)")
      std::cerr << rang::fg::cyan << "throttle: shaping on the host side of the jail's epair: ";
      for (size_t i = 0; i < target.hostIfaces.size(); i++)
        std::cerr << (i ? ", " : "") << target.hostIfaces[i];
      std::cerr << rang::style::reset << std::endl;
    }
    // 1.1.160: dummynet is loaded here — ipfw(8) does not do it for a
    // pipe ("setsockopt(IP_DUMMYNET3): Protocol not available").
    // 1.1.164: on a host without ipfw too, the way `crate run` loads
    // ipfw_nat for NAT: ipfw's default rule is deny-all, so
    // net.inet.ip.fw.default_to_accept=1 is set first unless the operator
    // has set it (Util::ensureIpfwModuleIsLoaded). Up to 1.1.163 the
    // command stopped and named the two commands to run. (dummynet.ko
    // does not bring ipfw in, as 1.1.160 had it: both are loaded.)
    Util::ensureIpfwModuleIsLoaded("dummynet", "crate throttle");
    // 1.1.164: the queue against what this host's dummynet takes, before
    // anything is cleared or changed (ThrottlePure::queueWithinLimits);
    // ipfw(8)'s own defaults when the limits cannot be read
    if (auto e = ThrottlePure::queueWithinLimits(spec.queue,
            Util::getSysctlLong("net.inet.ip.dummynet.pipe_slot_limit", 100),
            Util::getSysctlLong("net.inet.ip.dummynet.pipe_byte_limit", 1024 * 1024)); !e.empty())
      ERR(e)
  }

  // 1.1.162: one number for every jail's binds; held while they change
  const unsigned rule = plan.changes() ? bindRule() : 0;
  if (plan.changes() && rule == 0)
    ERR("the ipfw layout (CRATE_IPFW_RULE_BASE_OUT) leaves no rule number for the throttle below 65535")
  std::unique_ptr<BindLock> lock;
  if (plan.changes()) {
    lock.reset(new BindLock);
    settleMove(rule);   // 1.1.169
  }

  // --clear strips all throttle for the jail; rates given with it are set
  // after that, so `--clear --ingress R` leaves the ingress limit and no other.
  if (plan.clear) {
    std::cerr << rang::fg::cyan
              << "throttle: clearing pipes for jail " << jail->name
              << " (jid " << jail->jid << ")"
              << rang::style::reset << std::endl;
    clearJailThrottle(jail->jid, rule);
  }

  // Apply per direction.
  if (plan.ingress)
    applyDirection(jail->jid, target,
                   spec.ingressRate, spec.ingressBurst, spec.queue,
                   /*egress*/false, rule);
  if (plan.egress)
    applyDirection(jail->jid, target,
                   spec.egressRate, spec.egressBurst, spec.queue,
                   /*egress*/true, rule);

  if (plan.show)
    showPipes(jail->name, jail->jid, args.throttleJson);

  // 1.1.165: with -j the output is the JSON alone; what was done goes
  // where the progress lines go
  std::ostream &done = args.throttleJson ? std::cerr : std::cout;
  if (plan.ingress || plan.egress)
    done << rang::fg::green
              << "throttle: " << jail->name << " (jid " << jail->jid << ")"
              << (plan.clear ? " cleared, then" : "")
              << (spec.ingressRate.empty() ? "" : (" ingress=" + spec.ingressRate))
              << (spec.egressRate.empty()  ? "" : (" egress="  + spec.egressRate))
              << rang::style::reset << std::endl;
  else if (plan.clear)
    done << rang::fg::green
              << "throttle: cleared for " << jail->name
              << rang::style::reset << std::endl;
  return true;
}
