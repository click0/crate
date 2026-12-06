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
#include "jail_query.h"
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
  try {
    Util::execCommand(argv, what);
  } catch (...) {
    // Rule/pipe may simply not exist — fine.
  }
}

void clearJailThrottle(int jid) {
  // Order matters: rules first (they reference pipes), then pipes.
  for (bool egress : {false, true}) {
    softDelete(ThrottlePure::buildRuleDeleteArgv(
                 ThrottlePure::ruleIdForJail(jid, egress)),
               "ipfw delete (rule)");
  }
  for (bool egress : {false, true}) {
    softDelete(ThrottlePure::buildPipeDeleteArgv(
                 ThrottlePure::pipeIdForJail(jid, egress)),
               "ipfw pipe delete");
  }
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
  // 1.1.38: refuse ids that would leave the throttle ranges.
  if (auto e = ThrottlePure::validateJidForIds(jid); !e.empty())
    ERR(e)
  auto pipeId = ThrottlePure::pipeIdForJail(jid, egress);
  auto ruleId = ThrottlePure::ruleIdForJail(jid, egress);

  // Replace any prior config: drop the existing rule + pipe first.
  softDelete(ThrottlePure::buildRuleDeleteArgv(ruleId), "ipfw delete (rule)");
  softDelete(ThrottlePure::buildPipeDeleteArgv(pipeId), "ipfw pipe delete");

  // Configure pipe + bind.
  std::cerr << rang::fg::cyan
            << "throttle: configuring " << (egress ? "egress" : "ingress")
            << " pipe " << pipeId << " @ " << rate
            << (burst.empty() ? "" : (" burst " + burst))
            << (queue.empty() ? "" : (" queue " + queue))
            << rang::style::reset << std::endl;
  Util::execCommand(
    ThrottlePure::buildPipeConfigArgv(pipeId, rate, burst, queue),
    "ipfw pipe config");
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

} // anon

bool throttleCommand(const Args &args) {
  if (args.throttleTarget.empty())
    ERR("the 'throttle' command requires a jail name (positional arg)")

  // Resolve jail.
  auto jail = JailQuery::findContainer(args.throttleTarget);   // 1.1.70
  if (!jail) ERR("jail '" << args.throttleTarget << "' not found or not running")

  // --clear strips all throttle for the jail.
  if (args.throttleClear) {
    std::cerr << rang::fg::cyan
              << "throttle: clearing pipes for jail " << jail->name
              << " (jid " << jail->jid << ")"
              << rang::style::reset << std::endl;
    clearJailThrottle(jail->jid);
    if (!args.throttleShow) {
      std::cout << rang::fg::green
                << "throttle: cleared for " << jail->name
                << rang::style::reset << std::endl;
      return true;
    }
  }

  // Build + validate spec.
  ThrottlePure::ThrottleSpec spec;
  spec.ingressRate  = args.throttleIngressRate;
  spec.ingressBurst = args.throttleIngressBurst;
  spec.egressRate   = args.throttleEgressRate;
  spec.egressBurst  = args.throttleEgressBurst;
  spec.queue        = args.throttleQueue;
  if (auto e = ThrottlePure::validateSpec(spec); !e.empty())
    ERR(e)

  // --show alone (no config + no clear): just dump current pipe state.
  if (args.throttleShow && !args.throttleClear &&
      !ThrottlePure::hasAnyThrottle(spec)) {
    for (bool egress : {false, true}) {
      auto pipeId = ThrottlePure::pipeIdForJail(jail->jid, egress);
      try {
        auto out = Util::execCommandGetOutput(
          ThrottlePure::buildPipeShowArgv(pipeId), "ipfw pipe show");
        std::cout << "--- " << (egress ? "egress" : "ingress")
                  << " (pipe " << pipeId << ") ---\n" << out;
      } catch (...) {
        std::cout << "--- " << (egress ? "egress" : "ingress")
                  << " (pipe " << pipeId << ") --- (no pipe configured)\n";
      }
    }
    return true;
  }

  if (!ThrottlePure::hasAnyThrottle(spec))
    ERR("at least one of --ingress, --egress, --clear, or --show is required")

  // What the bind rules match: the jail's IPv4 address when jls has one,
  // else (1.1.105, a vnet jail) the host halves of its epairs.
  BindTarget target;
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

  // Apply per direction.
  if (!spec.ingressRate.empty())
    applyDirection(jail->jid, target,
                   spec.ingressRate, spec.ingressBurst, spec.queue,
                   /*egress*/false);
  if (!spec.egressRate.empty())
    applyDirection(jail->jid, target,
                   spec.egressRate, spec.egressBurst, spec.queue,
                   /*egress*/true);

  if (args.throttleShow) {
    for (bool egress : {false, true}) {
      auto pipeId = ThrottlePure::pipeIdForJail(jail->jid, egress);
      try {
        auto out = Util::execCommandGetOutput(
          ThrottlePure::buildPipeShowArgv(pipeId), "ipfw pipe show");
        std::cout << "--- " << (egress ? "egress" : "ingress")
                  << " (pipe " << pipeId << ") ---\n" << out;
      } catch (...) {}
    }
  }

  std::cout << rang::fg::green
            << "throttle: " << jail->name << " (jid " << jail->jid << ")"
            << (spec.ingressRate.empty() ? "" : (" ingress=" + spec.ingressRate))
            << (spec.egressRate.empty()  ? "" : (" egress="  + spec.egressRate))
            << rang::style::reset << std::endl;
  return true;
}
