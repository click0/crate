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
#include "jail_query.h"
#include "throttle.h"
#include "throttle_pure.h"
#include "util.h"
#include "pathnames.h"   // 1.1.105: CRATE_PATH_IFCONFIG
#include "err.h"

#include <rang.hpp>

#include <iostream>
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

// 1.1.161: what is deleted is what ThrottlePure::leftoversOfJail names —
// a bind is the rule numbered for the jail whose action is its pipe (the
// number alone is also the IN rule of a firewall slot past 999, and
// `ipfw delete N` took that), and a pipe no other rule uses. Rules first
// (they reference pipes), then pipes. Returns how many went.
unsigned dropLeftovers(const ThrottlePure::Leftovers &left) {
  unsigned n = 0;
  for (auto r : left.rules) {
    softDelete(ThrottlePure::buildRuleDeleteArgv(r), "ipfw delete (rule)");
    n++;
  }
  for (auto p : left.pipes) {
    softDelete(ThrottlePure::buildPipeDeleteArgv(p), "ipfw pipe delete");
    n++;
  }
  return n;
}

void clearJailThrottle(int jid) {
  const auto left = ThrottlePure::leftoversOfJail(rulesText(), Throttle::pipesText(), jid);
  dropLeftovers(left);
  for (auto p : left.kept)
    std::cerr << rang::fg::yellow << "throttle: pipe " << p << " is used by a rule that is not crate's; left"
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
                    const std::string &queue, bool egress) {
  auto pipeId = ThrottlePure::pipeIdForJail(jid, egress);
  auto ruleId = ThrottlePure::ruleIdForJail(jid, egress);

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
  if (ThrottlePure::hasBind(rulesText(), ruleId))   // 1.1.161: the bind, not whatever has the number
    softDelete(ThrottlePure::buildRuleDeleteArgv(ruleId), "ipfw delete (rule)");
  if (!target.ip.empty()) {
    Util::execCommand(
      ThrottlePure::buildBindArgv(ruleId, pipeId, target.ip, egress),
      "ipfw add (bind)");
    return;
  }
  for (auto &iface : target.hostIfaces)
    Util::execCommand(
      ThrottlePure::buildBindIfaceArgv(ruleId, pipeId, iface, egress),
      "ipfw add (bind)");
}

// 1.1.105: a vnet jail's epairs — "epair<N>b" in the jail, "epair<N>a" on
// the host. The names come from inside the jail, so each is checked here:
// the host half must be on the host and the jail half must not (it is in
// a vnet). Root in the jail can still rename its interface to another
// jail's; this is an operator's tool, not a boundary (TODO §7).
std::vector<std::string> jailHostEpairs(int jid) {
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
  return ifaces;
}

// Both pipes of the jail, as ipfw(8) shows them
void showPipes(int jid) {
  for (bool egress : {false, true}) {
    auto pipeId = ThrottlePure::pipeIdForJail(jid, egress);
    std::string out;
    try {
      out = Util::execCommandGetOutput(ThrottlePure::buildPipeShowArgv(pipeId), "ipfw pipe show");
    } catch (...) {
      // no such pipe, or no dummynet
    }
    std::cout << "--- " << (egress ? "egress" : "ingress") << " (pipe " << pipeId << ") ---";
    if (out.find_first_not_of(" \t\r\n") == std::string::npos)
      std::cout << " (no pipe configured)\n";
    else
      std::cout << "\n" << out;
  }
}

} // anon

// --- 1.1.161: the throttle of jails that are gone (throttle.h) ---

std::string Throttle::pipesText() {
  if (!Util::kernelModuleIsLoaded("dummynet")) return "";
  try {
    return Util::execCommandGetOutput(ThrottlePure::buildPipeShowAllArgv(), "ipfw pipe show");
  } catch (...) {
    return "";
  }
}

unsigned Throttle::forgetJail(int jid) {
  try {
    if (::geteuid() != 0 || !ThrottlePure::validateJidForIds(jid).empty()) return 0;
    const auto pipes = pipesText();   // "" without dummynet: no pipe was ever set
    if (pipes.empty()) return 0;
    return dropLeftovers(ThrottlePure::leftoversOfJail(rulesText(), pipes, jid));
  } catch (...) {
    return 0;
  }
}

unsigned Throttle::sweepGone(const std::string &ipfwList, const std::set<int> &running, bool dryRun) {
  const auto left = ThrottlePure::leftoversBut(ipfwList, pipesText(), running);
  unsigned n = 0;
  for (auto r : left.rules) {
    std::cout << (dryRun ? "  [dry-run] would delete" : "  deleting") << " ipfw throttle bind " << r << std::endl;
    if (dryRun) continue;
    softDelete(ThrottlePure::buildRuleDeleteArgv(r), "ipfw delete (rule)");
    n++;
  }
  for (auto p : left.pipes) {
    std::cout << (dryRun ? "  [dry-run] would delete" : "  deleting") << " dummynet pipe " << p
              << " (the throttle of a jail that is gone)" << std::endl;
    if (dryRun) continue;
    softDelete(ThrottlePure::buildPipeDeleteArgv(p), "ipfw pipe delete");
    n++;
  }
  for (auto p : left.kept)
    std::cout << "  dummynet pipe " << p << " is in crate's range, and a rule that is not crate's uses it — left"
              << std::endl;
  return n;
}

bool throttleCommand(const Args &args) {
  if (args.throttleTarget.empty())
    ERR("the 'throttle' command requires a jail name (positional arg)")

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
      target.hostIfaces = jailHostEpairs(jail->jid);
      if (target.hostIfaces.empty())
        ERR("jail '" << jail->name << "' has no IPv4 address and no epair interface to shape "
            "(a jail without networking, or one in netgraph / passthrough mode)")
      std::cerr << rang::fg::cyan << "throttle: shaping on the host side of the jail's epair: ";
      for (size_t i = 0; i < target.hostIfaces.size(); i++)
        std::cerr << (i ? ", " : "") << target.hostIfaces[i];
      std::cerr << rang::style::reset << std::endl;
    }
    // 1.1.160: dummynet is loaded here — ipfw(8) does not do it for a
    // pipe ("setsockopt(IP_DUMMYNET3): Protocol not available"). Not on a
    // host without ipfw, though: dummynet.ko pulls ipfw in, and ipfw's
    // default rule is deny-all (Util::ensureIpfwNatIsLoaded has the story).
    if (!IpfwOps::present())
      ERR("this host has no ipfw, which `crate throttle` shapes with. Loading it is the "
          "operator's to do — its default rule is deny-all: configure ipfw (rc.conf "
          "firewall_enable / firewall_type), or `kenv net.inet.ip.fw.default_to_accept=1 && "
          "kldload ipfw dummynet`")
    Util::ensureKernelModuleIsLoaded("dummynet");
  }

  // --clear strips all throttle for the jail; rates given with it are set
  // after that, so `--clear --ingress R` leaves the ingress limit and no other.
  if (plan.clear) {
    std::cerr << rang::fg::cyan
              << "throttle: clearing pipes for jail " << jail->name
              << " (jid " << jail->jid << ")"
              << rang::style::reset << std::endl;
    clearJailThrottle(jail->jid);
  }

  // Apply per direction.
  if (plan.ingress)
    applyDirection(jail->jid, target,
                   spec.ingressRate, spec.ingressBurst, spec.queue,
                   /*egress*/false);
  if (plan.egress)
    applyDirection(jail->jid, target,
                   spec.egressRate, spec.egressBurst, spec.queue,
                   /*egress*/true);

  if (plan.show)
    showPipes(jail->jid);

  if (plan.ingress || plan.egress)
    std::cout << rang::fg::green
              << "throttle: " << jail->name << " (jid " << jail->jid << ")"
              << (plan.clear ? " cleared, then" : "")
              << (spec.ingressRate.empty() ? "" : (" ingress=" + spec.ingressRate))
              << (spec.egressRate.empty()  ? "" : (" egress="  + spec.egressRate))
              << rang::style::reset << std::endl;
  else if (plan.clear)
    std::cout << rang::fg::green
              << "throttle: cleared for " << jail->name
              << rang::style::reset << std::endl;
  return true;
}
