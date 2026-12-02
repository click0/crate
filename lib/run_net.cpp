// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_net.h"
#include "run_pure.h"
#include "jail_query.h"   // 1.1.82
#include "bridge_pure.h"   // 1.1.82
#include "spec.h"
#include "net.h"
#include "ctx.h"
#include "ifconfig_ops.h"
#include "netgraph_ops.h"
#include "pfctl_ops.h"
#include "pathnames.h"
#include "privops_client.h"
#include "privops_wire_pure.h"
#include "util.h"
#include "err.h"
#include "fs_beneath.h"   // 1.1.76

#include <rang.hpp>
#include <unistd.h>   // 1.1.82: usleep

#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#define ERR(msg...) ERR2("networking", msg)

// ipfw rule number layout (§18): dynamically assigned via FwSlots.
// Each crate gets a unique slot; rule numbers are: base + slot*slotSize + offset.
// IN rules use range 10000-29999, OUT rules use range 50000-64999.
// Override via environment: CRATE_IPFW_RULE_BASE_IN, CRATE_IPFW_RULE_BASE_OUT,
// CRATE_IPFW_SLOT_SIZE to avoid collisions with other jail managers.
// envOrDefault moved to lib/run_pure.cpp (RunPure::envOrDefault).
static inline unsigned envOrDefault(const char *name, unsigned def) {
  return RunPure::envOrDefault(name, def);
}
static const unsigned fwSlotSize          = envOrDefault("CRATE_IPFW_SLOT_SIZE", 10);
static const unsigned fwRuleRangeInBase   = envOrDefault("CRATE_IPFW_RULE_BASE_IN", 10000);
static const unsigned fwRuleRangeOutBase  = envOrDefault("CRATE_IPFW_RULE_BASE_OUT", 50000);

namespace RunNet {

// 0.9.20: privops-aware moveToVnet wrapper. When crated's libnv
// socket is detected, the move is sent as a `configure_iface` verb
// with empty IP/MAC/bridge fields — the daemon handler runs in
// move-only mode (added 0.9.20) and skips its `ifconfig up` step,
// which means downstream configureDhcp / configureStaticIp /
// inline jexec ifconfig commands keep working unchanged.
//
// Falls back to direct IfconfigOps::moveToVnet when no socket is
// available, preserving legacy setuid behaviour byte-identical.
static void moveToVnetPrivopsOrLocal(const std::string &iface, int jid) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildConfigureIface(jid, iface,
            /*bridge=*/"", /*ipv4=*/"", /*ipv6=*/"", /*mac=*/""));
    if (!resp.transportError.empty())
      ERR2("run_net", "privops configure_iface (move) '" << iface
           << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops configure_iface (move) '" << iface
           << "' failed (status " << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::moveToVnet(iface, jid);
}

// 0.9.23: privops-aware wrappers for setUp + disableOffload, sibling
// pattern to moveToVnetPrivopsOrLocal above.
static void setUpPrivopsOrLocal(const std::string &iface) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildSetIfaceUp(iface));
    if (!resp.transportError.empty())
      ERR2("run_net", "privops set_iface_up '" << iface
           << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops set_iface_up '" << iface
           << "' failed (status " << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::setUp(iface);
}

static void disableOffloadPrivopsOrLocal(const std::string &iface) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildDisableIfaceOffload(iface));
    if (!resp.transportError.empty())
      ERR2("run_net", "privops disable_iface_offload '" << iface
           << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops disable_iface_offload '" << iface
           << "' failed (status " << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::disableOffload(iface);
}

// 0.9.24: privops-aware wrappers for bridge add/del.
static void bridgeAddMemberPrivopsOrLocal(const std::string &bridge,
                                          const std::string &member) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildBridgeAddMember(bridge, member));
    if (!resp.transportError.empty())
      ERR2("run_net", "privops bridge_add_member '" << member << "' on '"
           << bridge << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops bridge_add_member '" << member << "' on '"
           << bridge << "' failed (status " << resp.status << "): "
           << resp.body)
    return;
  }
  IfconfigOps::bridgeAddMember(bridge, member);
}

static void bridgeDelMemberPrivopsOrLocal(const std::string &bridge,
                                          const std::string &member) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildBridgeDelMember(bridge, member));
    // Soft-fail on teardown — bridge may already be gone.
    if (!resp.transportError.empty() || resp.status >= 400) {
      std::cerr << rang::fg::yellow
                << "run_net: privops bridge_del_member '" << member
                << "' on '" << bridge << "' ignored: "
                << (resp.transportError.empty()
                      ? std::to_string(resp.status) + ": " + resp.body
                      : resp.transportError)
                << rang::style::reset << std::endl;
    }
    return;
  }
  IfconfigOps::bridgeDelMember(bridge, member);
}

// 1.1.7: privops-aware `ipfw delete <number>` for the firewall-
// rule teardown path. The cleanup callback in setupFirewallRules
// previously shelled out directly; under 1.0.0+ rootless that
// EACCES'd on each delete, leaking rules into the host's ipfw
// table on every jail teardown. Same shape as the IfconfigOps
// helpers above.
static void removeIpfwRulePrivopsOrLocal(unsigned ruleNumber,
                                          const std::string &what) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildRemoveIpfwRule(/*set=*/0, ruleNumber));
    if (!resp.transportError.empty()) {
      // Teardown soft-fail: log + continue. Leaked rules are
      // detected by `crate doctor` or future janitor.
      WARN("privops remove_ipfw_rule " << ruleNumber << " (" << what
           << ") transport error: " << resp.transportError)
      return;
    }
    if (resp.status >= 400) {
      WARN("privops remove_ipfw_rule " << ruleNumber << " (" << what
           << ") failed (status " << resp.status << "): " << resp.body)
    }
    return;
  }
  Util::execCommand({CRATE_PATH_IPFW, "delete", std::to_string(ruleNumber)},
                    what);
}

// 0.9.26: privops-aware createEpair. Returns the kernel-assigned
// pair names. Parses the daemon's JSON response body via
// PrivOpsWirePure::extractStringField — no full JSON parser
// needed for this two-field response.
static std::pair<std::string, std::string>
createEpairPrivopsOrLocal() {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildCreateEpair());
    if (!resp.transportError.empty())
      ERR2("run_net", "privops create_epair transport error: "
           << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops create_epair failed (status "
           << resp.status << "): " << resp.body)
    std::string a, b;
    auto ar = PrivOpsWirePure::extractStringField(resp.body, "a", a);
    auto br = PrivOpsWirePure::extractStringField(resp.body, "b", b);
    if (ar != PrivOpsWirePure::kPresent || br != PrivOpsWirePure::kPresent)
      ERR2("run_net", "privops create_epair response missing 'a' or 'b' "
           "fields: " << resp.body)
    return {a, b};
  }
  return IfconfigOps::createEpair();
}

// 0.9.25: privops-aware setInetAddr.
static void setInetAddrPrivopsOrLocal(const std::string &iface,
                                       const std::string &addr,
                                       int prefixLen) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildSetIfaceInetAddr(iface, addr,
                                              (unsigned)prefixLen));
    if (!resp.transportError.empty())
      ERR2("run_net", "privops set_iface_inet_addr '" << iface
           << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops set_iface_inet_addr '" << iface
           << "' failed (status " << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::setInetAddr(iface, addr, prefixLen);
}

GatewayInfo detectGateway() {
  GatewayInfo gw;

  // determine host's gateway interface
  // 1.1.26: restrict to the inet table (`-f inet`). Without it netstat
  // also prints the inet6 table, so any host with an IPv6 default route
  // (SLAAC/RA is common) produced TWO `default` lines → 8 tokens → the
  // strict `!= 4` check below failed and every NAT-mode `crate run`
  // died with "Unable to determine host's gateway". The IPv6 query in
  // run.cpp already passes `-f inet6` and tolerates >= 4; mirror that.
  auto elts = Util::splitString(
    Util::execPipelineGetOutput(
      {{CRATE_PATH_NETSTAT, "-rn", "-f", "inet"}, {CRATE_PATH_GREP, "^default"}, {CRATE_PATH_SED, "s| *| |"}},
      "determine host's gateway interface"),
    " "
  );
  if (elts.size() < 4)
    ERR("Unable to determine host's gateway IP and interface");
  elts[3] = Util::stripTrailingSpace(elts[3]);
  gw.iface = elts[3];

  // determine host's gateway interface IP and network
  auto ipv4 = Net::getIfaceIp4Addresses(gw.iface);
  if (ipv4.empty())
    ERR("Failed to determine host's gateway interface IP: no IPv4 addresses found")
  gw.hostIP  = std::get<0>(ipv4[0]);
  gw.hostLAN = std::get<2>(ipv4[0]);

  return gw;
}

// 0.8.32: file-static (was non-static in header pre-0.8.32, but had
// no external callers). Keeps the function reachable from the two
// in-file callers (createBridgeEpair) without exporting the symbol.
static std::string epairNumToIp(unsigned epairNum, unsigned ipIdx) {
  // IP allocation (§19): uses 10.0.0.0/8 private address space for container networking.
  // Each container pair (host-side + jail-side) needs 2 IPs from a /31 subnet.
  // Starting offset 100 avoids .0 (network) and .1 (common gateway).
  // Maximum concurrent containers: (2^24 - 100) / 2 = ~8,388,558.
  unsigned ip = 100 + 2*epairNum + ipIdx;
  if (ip >= (1u << 24))
    ERR("epair number " << epairNum << " exceeds 10.0.0.0/8 address space capacity")
  unsigned ip1 = ip & 0xFF;
  unsigned ip2 = (ip >> 8) & 0xFF;
  unsigned ip3 = (ip >> 16) & 0xFF;
  return STR("10." << ip3 << "." << ip2 << "." << ip1);
}

EpairInfo createEpair(int jid, const std::string &jidStr,
                      const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  EpairInfo info;

  // set the lo0 IP address (lo0 is always automatically present in vnet jails)
  execInJail({CRATE_PATH_IFCONFIG, "lo0", "inet", "127.0.0.1"}, "set up the lo0 interface in jail");

  // create networking interface (uses libifconfig with shell fallback)
  auto epairPair = createEpairPrivopsOrLocal();
  info.ifaceA = epairPair.first;
  info.ifaceB = epairPair.second;
  // 1.1.44: the names come from the privops reply (another process) —
  // parse the unit defensively instead of substr()ing blindly.
  if (!RunPure::epairUnit(info.ifaceA, info.num))
    ERR2("run_net", "create_epair returned an unexpected interface name '" << info.ifaceA << "'")

  info.ipA = epairNumToIp(info.num, 0);
  info.ipB = epairNumToIp(info.num, 1);

  // disable checksum offload on epair interfaces to work around FreeBSD 15.0 bug
  disableOffloadPrivopsOrLocal(info.ifaceA);
  disableOffloadPrivopsOrLocal(info.ifaceB);

  // transfer the interface into jail
  moveToVnetPrivopsOrLocal(info.ifaceB, jid);

  // set the IP addresses on the jail epair
  execInJail({CRATE_PATH_IFCONFIG, info.ifaceB, "inet", info.ipB, "netmask", "0xfffffffe"},
    "set up IP jail epair addresses");
  setInetAddrPrivopsOrLocal(info.ifaceA, info.ipA, 31);

  // set default route in jail
  execInJail({CRATE_PATH_ROUTE, "add", "default", info.ipA}, "set default route in jail");

  return info;
}

// 1.1.39: privops-aware interface destroy. Teardown path: warn-only,
// like the other teardown wrappers — an orphaned epair is reported by
// `crate doctor`/`crate clean`, and a thrown exception here would mask
// the real teardown error. PrivOpsClient::buildTeardownIface existed
// since 0.9.x but had no caller: every bridge/NAT teardown shelled out
// to ifconfig directly and EACCES'd under rootless, leaking one epair
// pair per run.
void teardownIface(const std::string &ifname) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildTeardownIface(ifname));
    if (!resp.transportError.empty()) {
      WARN("privops teardown_iface '" << ifname << "' transport error: "
           << resp.transportError)
      return;
    }
    if (resp.status >= 400)
      WARN("privops teardown_iface '" << ifname << "' failed (status "
           << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::destroyInterface(ifname);
}

void destroyEpair(const std::string &ifaceA) {
  teardownIface(ifaceA);
}

void removeCommonOutRule() {
  removeIpfwRulePrivopsOrLocal(fwRuleRangeOutBase, "destroy shared outbound firewall rule");
}

void setInet6AddrPrivopsOrLocal(const std::string &iface, const std::string &addr,
                                int prefixLen) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildSetIfaceInetAddr(iface, addr, (unsigned)prefixLen, /*inet6=*/true));
    if (!resp.transportError.empty())
      ERR2("run_net", "privops set_iface_inet_addr (inet6) '" << iface
           << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops set_iface_inet_addr (inet6) '" << iface
           << "' failed (status " << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::setInet6Addr(iface, addr, prefixLen);
}

RunAtEnd setupFirewallRules(const Spec &spec, const EpairInfo &epair,
                            const GatewayInfo &gw, unsigned fwSlot,
                            const std::string &nameserverIp,
                            int origIpForwarding, bool logProgress,
                            const std::string &ipv6Addr,
                            const std::string &ipv6Iface,
                            int sharedMode) {
  auto optionNet = spec.optionNet();
  if (!optionNet)
    return RunAtEnd();

  // 1.1.8: ipfw setup wrapper routes through privops when the
  // socket is detected; falls back to direct exec for legacy
  // setuid mode. Two shapes seen at call sites here:
  //   * `nat <N> config <body>` -> ConfigureIpfwNat verb
  //   * `add <N> <action> <body>` -> AddIpfwRule verb
  // Anything else (shouldn't happen in this function) falls
  // through to the bare exec path with a warning.
  auto execFW = [](const std::vector<std::string> &fwargs) {
    std::string sock = PrivOpsClient::detectSocketPath();
    if (!sock.empty()) {
      if (fwargs.size() >= 3 && fwargs[0] == "nat" && fwargs[2] == "config") {
        unsigned natNum = 0;
        try { natNum = (unsigned)std::stoul(fwargs[1]); }
        catch (...) { ERR2("run_net", "privops configure_ipfw_nat: bad nat number '" << fwargs[1] << "'") }
        std::string config;
        for (std::size_t i = 3; i < fwargs.size(); i++) {
          if (i > 3) config += " ";
          config += fwargs[i];
        }
        auto resp = PrivOpsClient::sendRequest(sock,
            PrivOpsClient::buildConfigureIpfwNat(natNum, config));
        if (!resp.transportError.empty())
          ERR2("run_net", "privops configure_ipfw_nat " << natNum
               << " transport error: " << resp.transportError)
        if (resp.status >= 400)
          ERR2("run_net", "privops configure_ipfw_nat " << natNum
               << " failed (status " << resp.status << "): " << resp.body)
        return;
      }
      if (fwargs.size() >= 3 && fwargs[0] == "add") {
        unsigned ruleNum = 0;
        try { ruleNum = (unsigned)std::stoul(fwargs[1]); }
        catch (...) { ERR2("run_net", "privops add_ipfw_rule: bad rule number '" << fwargs[1] << "'") }
        std::string action = fwargs[2];
        std::string body;
        for (std::size_t i = 3; i < fwargs.size(); i++) {
          if (i > 3) body += " ";
          body += fwargs[i];
        }
        auto resp = PrivOpsClient::sendRequest(sock,
            PrivOpsClient::buildAddIpfwRule(/*set=*/0, ruleNum, action, body));
        if (!resp.transportError.empty())
          ERR2("run_net", "privops add_ipfw_rule " << ruleNum
               << " transport error: " << resp.transportError)
        if (resp.status >= 400)
          ERR2("run_net", "privops add_ipfw_rule " << ruleNum
               << " failed (status " << resp.status << "): " << resp.body)
        return;
      }
      // Unknown shape — log and fall through to bare exec
      // (which will fail loudly under rootless rather than
      // silently dropping the firewall configuration).
      WARN("execFW: privops socket detected but argv shape unknown; "
           "falling back to bare ipfw exec (rootless will likely fail): "
           << fwargs[0])
    }
    auto argv = std::vector<std::string>{CRATE_PATH_IPFW, "-q"};
    argv.insert(argv.end(), fwargs.begin(), fwargs.end());
    Util::execCommand(argv, "firewall rule");
  };

  bool hasV6 = !ipv6Addr.empty();
  auto fwRuleInNo  = fwRuleRangeInBase + fwSlot * fwSlotSize + 1;
  auto fwNatInNo = fwRuleInNo;
  auto fwNatOutCommonNo = fwRuleRangeOutBase;
  auto fwRuleOutCommonNo = fwRuleRangeOutBase;
  auto fwRuleOutNo = fwRuleRangeOutBase + fwSlot * fwSlotSize + 1;
  auto fwRule6InNo = fwRuleRangeInBase + fwSlot * fwSlotSize + 2;

  auto ruleInS  = std::to_string(fwRuleInNo);
  auto natInS   = std::to_string(fwNatInNo);
  auto ruleOutS = std::to_string(fwRuleOutNo);
  auto ruleOutCommonS = std::to_string(fwRuleOutCommonNo);
  auto natOutCommonS  = std::to_string(fwNatOutCommonNo);

  // IN rules for this epair
  if (optionNet->allowInbound()) {
    auto rangeToStr = [](const Spec::NetOptDetails::PortRange &range) {
      return range.first == range.second ? STR(range.first) : STR(range.first << "-" << range.second);
    };
    // build nat config argv incrementally
    std::vector<std::string> natConfig = {"nat", natInS, "config"};
    for (auto &rangePair : optionNet->inboundPortsTcp) {
      natConfig.insert(natConfig.end(), {"redirect_port", "tcp",
        epair.ipB + ":" + rangeToStr(rangePair.second),
        gw.hostIP + ":" + rangeToStr(rangePair.first)});
    }
    for (auto &rangePair : optionNet->inboundPortsUdp) {
      natConfig.insert(natConfig.end(), {"redirect_port", "udp",
        epair.ipB + ":" + rangeToStr(rangePair.second),
        gw.hostIP + ":" + rangeToStr(rangePair.first)});
    }
    execFW(natConfig);
    // create firewall rules: one per port range
    for (auto &rangePair : optionNet->inboundPortsTcp) {
      execFW({"add", ruleInS, "nat", natInS, "tcp", "from", "any", "to", gw.hostIP, rangeToStr(rangePair.first), "in", "recv", gw.iface});
      execFW({"add", ruleInS, "nat", natInS, "tcp", "from", epair.ipB, rangeToStr(rangePair.second), "to", "any", "out", "xmit", gw.iface});
    }
    for (auto &rangePair : optionNet->inboundPortsUdp) {
      execFW({"add", ruleInS, "nat", natInS, "udp", "from", "any", "to", gw.hostIP, rangeToStr(rangePair.first), "in", "recv", gw.iface});
      execFW({"add", ruleInS, "nat", natInS, "udp", "from", epair.ipB, rangeToStr(rangePair.second), "to", "any", "out", "xmit", gw.iface});
    }

    // IPv6 inbound: no NAT, use ipfw fwd to forward directly to jail IPv6 addr.
    // IPv6 global addresses are routable, so we only need a forward rule.
    if (hasV6) {
      auto fwRule6InNo = fwRuleRangeInBase + fwSlot * fwSlotSize + 2;
      auto rule6InS = std::to_string(fwRule6InNo);
      for (auto &rangePair : optionNet->inboundPortsTcp) {
        execFW({"add", rule6InS, "fwd", ipv6Addr + "," + rangeToStr(rangePair.second),
                "tcp", "from", "any", "to", "me6", rangeToStr(rangePair.first), "in"});
      }
      for (auto &rangePair : optionNet->inboundPortsUdp) {
        execFW({"add", rule6InS, "fwd", ipv6Addr + "," + rangeToStr(rangePair.second),
                "udp", "from", "any", "to", "me6", rangeToStr(rangePair.first), "in"});
      }
    }
  }

  // OUT common rules
  if (optionNet->allowOutbound()) {
    if (sharedMode == 0) {
      std::unique_ptr<Ctx::FwUsers> fwUsers(Ctx::FwUsers::lock());
      if (fwUsers->isEmpty()) {
        execFW({"nat", natOutCommonS, "config", "ip", gw.hostIP});
        execFW({"add", ruleOutCommonS, "nat", natOutCommonS, "all", "from", "any", "to", gw.hostIP, "in", "recv", gw.iface});
      }
      fwUsers->add(::getpid());
      fwUsers->unlock();
    } else if (sharedMode == 1) {   // 1.1.57: first rootless user per crated
      execFW({"nat", natOutCommonS, "config", "ip", gw.hostIP});
      execFW({"add", ruleOutCommonS, "nat", natOutCommonS, "all", "from", "any", "to", gw.hostIP, "in", "recv", gw.iface});
    }
  }

  // OUT per-epair rules: 1. whitewashes, 2. bans, 3. nats
  if (optionNet->allowOutbound()) {
    if (optionNet->outboundDns) {
      execFW({"add", ruleOutS, "nat", natOutCommonS, "udp", "from", epair.ipB, "to", nameserverIp, "53", "out", "xmit", gw.iface});
      execFW({"add", ruleOutS, "allow", "udp", "from", epair.ipB, "to", nameserverIp, "53"});
    }
    execFW({"add", ruleOutS, "deny", "udp", "from", epair.ipB, "to", "any", "53"});
    if (!optionNet->outboundHost)
      execFW({"add", ruleOutS, "deny", "ip", "from", epair.ipB, "to", "me"});
    if (!optionNet->outboundLan)
      execFW({"add", ruleOutS, "deny", "ip", "from", epair.ipB, "to", gw.hostLAN});
    execFW({"add", ruleOutS, "nat", natOutCommonS, "all", "from", epair.ipB, "to", "any", "out", "xmit", gw.iface});
  }

  // IPv6 outbound rules (no NAT — IPv6 uses global addresses)
  unsigned fwRule6OutNo = 0;
  if (hasV6 && optionNet->allowOutbound()) {
    fwRule6OutNo = fwRuleRangeOutBase + fwSlot * fwSlotSize + 2;
    auto rule6S = std::to_string(fwRule6OutNo);
    auto v6Iface = ipv6Iface.empty() ? gw.iface : ipv6Iface;
    if (optionNet->outboundDns)
      execFW({"add", rule6S, "allow", "udp", "from", ipv6Addr, "to", "any", "53"});
    execFW({"add", rule6S, "deny", "udp", "from", ipv6Addr, "to", "any", "53"});
    if (!optionNet->outboundHost)
      execFW({"add", rule6S, "deny", "ip6", "from", ipv6Addr, "to", "me6"});
    execFW({"add", rule6S, "allow", "ip6", "from", ipv6Addr, "to", "any", "out", "xmit", v6Iface});
    execFW({"add", rule6S, "allow", "ip6", "from", "any", "to", ipv6Addr, "in", "recv", v6Iface});
  }

  // cleanup callback
  return RunAtEnd([fwRuleInNo, fwRule6InNo, fwRuleOutNo, fwRuleOutCommonNo, fwRule6OutNo, hasV6, optionNet, origIpForwarding, logProgress, sharedMode]() {
    if (optionNet->allowInbound()) {
      removeIpfwRulePrivopsOrLocal(fwRuleInNo, "destroy firewall rule");
      if (hasV6) {
        try {
          removeIpfwRulePrivopsOrLocal(fwRule6InNo, "destroy IPv6 inbound firewall rule");
        } catch (const std::exception &e) {
          WARN("failed to delete IPv6 inbound rule " << fwRule6InNo << ": " << e.what())
        }
      }
    }
    if (optionNet->allowOutbound()) {
      removeIpfwRulePrivopsOrLocal(fwRuleOutNo, "destroy firewall rule");
      if (hasV6 && fwRule6OutNo > 0) {
        try {
          removeIpfwRulePrivopsOrLocal(fwRule6OutNo, "destroy IPv6 firewall rule");
        } catch (const std::exception &e) {
          WARN("failed to delete IPv6 firewall rule " << fwRule6OutNo << ": " << e.what())
        }
      }
      if (sharedMode == 0) {   // 1.1.57: rootless leaves this to release_fw_lease
        std::unique_ptr<Ctx::FwUsers> fwUsers(Ctx::FwUsers::lock());
        fwUsers->del(::getpid());
        if (fwUsers->isEmpty()) {
          removeIpfwRulePrivopsOrLocal(fwRuleOutCommonNo, "destroy firewall rule");
          if (origIpForwarding == 0) {
            if (logProgress)
              std::cerr << rang::fg::gray << "restoring net.inet.ip.forwarding to 0" << rang::style::reset << std::endl;
            Util::setSysctlInt("net.inet.ip.forwarding", 0);
          }
        }
        fwUsers->unlock();
      }
    }
  });
}

//
// Passthrough mode
//

PassthroughInfo passthroughInterface(int jid, const std::string &jidStr,
    const std::string &iface,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  PassthroughInfo info;
  info.iface = iface;

  // set the lo0 IP address
  execInJail({CRATE_PATH_IFCONFIG, "lo0", "inet", "127.0.0.1"}, "set up the lo0 interface in jail");

  // pass the physical interface directly into the jail
  moveToVnetPrivopsOrLocal(iface, jid);

  return info;
}

// 1.0.5: privops-aware wrapper for moveFromVnet (jail teardown).
// Same shape as moveToVnetPrivopsOrLocal at line 51.
static void moveFromVnetPrivopsOrLocal(const std::string &iface,
                                       const std::string &jailName) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock,
        PrivOpsClient::buildReclaimIfaceFromVnet(iface, jailName));
    if (!resp.transportError.empty())
      ERR2("run_net", "privops reclaim_iface_from_vnet '" << iface
           << "' transport error: " << resp.transportError)
    if (resp.status >= 400)
      ERR2("run_net", "privops reclaim_iface_from_vnet '" << iface
           << "' failed (status " << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::moveFromVnet(iface, jailName);
}

void reclaimPassthroughInterface(const PassthroughInfo &info,
    const std::string &jailName) {
  // Reclaim the interface from the jail back to the host. Routes
  // through the reclaim_iface_from_vnet privops verb when the
  // socket is detected so rootless `crate(1)` doesn't need
  // CAP_NET_ADMIN. MUST be called before jail destruction.
  // 1.1.82: jailName is the jail's jid here (see run.cpp). When the
  // interface is on the host already — `crate stop` removed the jail and
  // the kernel returned the NIC — there is nothing to reclaim; a failure
  // is a warning, not an exception in the middle of the teardown.
  if (Util::interfaceExists(info.iface)) return;
  try {
    moveFromVnetPrivopsOrLocal(info.iface, jailName);
  } catch (const std::exception &e) {
    WARN("passthrough: " << e.what() << " — " << info.iface
         << " returns to the host when the jail's vnet is gone")
  }
}

//
// Bridge mode
//

void ensureBridgeModule() {
  Util::ensureKernelModuleIsLoaded("if_bridge");
}

void ensureNetgraphModules() {
  Util::ensureKernelModuleIsLoaded("ng_ether");
  Util::ensureKernelModuleIsLoaded("ng_bridge");
  Util::ensureKernelModuleIsLoaded("ng_eiface");
}

NetgraphInfo createNetgraphInterface(int jid, const std::string &jidStr,
    const std::string &physIface, const std::string &jailName,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  NetgraphInfo info;
  info.physIface = physIface;
  info.jid = jid;
  // 1.1.74: "crate_br_<jid>_<n>". "crate_br_<jail name>" was cut to
  // NG_NODESIZ by strlcpy (so the later "<name>:" paths missed it), could
  // hold a '.', which a netgraph name may not, and was the same for a
  // jail's main and extra netgraph interfaces — the second `connect`
  // went to the first bridge.
  static unsigned seq = 0;
  info.bridgeNode = RunPure::netgraphBridgeNodeName(jid, seq++);
  (void)jailName;

  // set the lo0 IP address
  execInJail({CRATE_PATH_IFCONFIG, "lo0", "inet", "127.0.0.1"}, "set up the lo0 interface in jail");

  // 1.1.74: every step is checked. They returned bool and were ignored,
  // so a failed connect or show went on to move a garbage name into the
  // vnet — and the ng_bridge already on the NIC's `lower` hook stayed
  // there (its teardown is armed only after this returns): the NIC's
  // inbound traffic went into it until `ngctl shutdown` or a reboot.
  bool bridgeMade = false, eifaceMade = false, nicSet = false;
  auto fail = [&](const std::string &what) {
    // 1.1.82: the eiface first, through the bridge's hook — an ng_eiface
    // outlives the bridge it hangs on (one ngeth<N> stayed per failure)
    if (eifaceMade)
      NetgraphOps::shutdown(RunPure::netgraphEifacePath(info.bridgeNode));
    if (bridgeMade) {
      if (!NetgraphOps::shutdown(STR(info.bridgeNode << ":")))
        NetgraphOps::shutdown(STR(physIface << ":lower"));
    }
    if (nicSet) {
      NetgraphOps::msg(STR(physIface << ":"), "setautosrc 1");
      NetgraphOps::msg(STR(physIface << ":"), "setpromisc 0");
    }
    ERR2("run_net", "netgraph: " << what << " (" << physIface << ")")
  };

  // Create ng_bridge node attached to the physical interface's lower hook
  if (!NetgraphOps::mkpeer(STR(physIface << ":"), "bridge", "lower", "link0"))
    fail("cannot attach an ng_bridge to the interface's lower hook");
  bridgeMade = true;

  // Name the bridge node for easier management
  if (!NetgraphOps::name(STR(physIface << ":lower"), info.bridgeNode))
    fail("cannot name the ng_bridge " + info.bridgeNode);

  // Connect the upper hook of the physical interface to the bridge
  if (!NetgraphOps::connect(STR(physIface << ":"), STR(info.bridgeNode << ":"), "upper", "link1"))
    fail("cannot connect the interface's upper hook to " + info.bridgeNode);

  // 1.1.82: the NIC takes frames for the eiface's MAC and stops
  // rewriting the source of what it sends. Without these two the jail
  // got a DHCP lease (broadcast) and then nothing: its frames left with
  // the NIC's own MAC and the answers went to the host.
  nicSet = true;
  if (!NetgraphOps::msg(STR(physIface << ":"), "setpromisc 1") ||
      !NetgraphOps::msg(STR(physIface << ":"), "setautosrc 0"))
    fail("cannot set the interface promiscuous / autosrc off");

  // Create an eiface for the jail
  if (!NetgraphOps::mkpeer(STR(info.bridgeNode << ":"), "eiface", "link2", "ether"))
    fail("cannot create the eiface");
  eifaceMade = true;

  // Get the eiface name ("  Name: ngeth0  Type: eiface  ...")
  // 1.1.82: asked of the eiface (getifname); the node's name is the
  // fallback — it is <unnamed> when another node already has that name
  info.ngIface = RunPure::ngctlIfName(
      NetgraphOps::msgReply(RunPure::netgraphEifacePath(info.bridgeNode), "getifname"));
  if (info.ngIface.empty())
    info.ngIface = RunPure::ngctlShowName(NetgraphOps::show(RunPure::netgraphEifacePath(info.bridgeNode)));
  if (info.ngIface.empty())
    fail("cannot read the eiface's name");

  // Move eiface into jail
  try {
    moveToVnetPrivopsOrLocal(info.ngIface, jid);
  } catch (const std::exception &e) {
    fail(std::string("cannot move ") + info.ngIface + " into the jail: " + e.what());
  }

  return info;
}

void destroyNetgraphInterface(const NetgraphInfo &info) {
  // 1.1.82: the eiface, then the bridge. Shutting the bridge down does
  // not remove its peers: the ng_eiface node (and its ngeth<N>
  // interface, back on the host once the jail is gone) stayed after
  // every run.
  // 1.1.82: not while the jail's vnet is being torn down. This runs
  // before `crate run` removes the jail, but `crate stop` removes it
  // first: the eiface is then on its way back to the host, and shut down
  // in that window it leaves an "ether" node named ngeth<N> without an
  // interface until the next boot. So when the jail is gone, wait for
  // the interface to arrive.
  if (info.jid > 0 && !info.ngIface.empty() && !JailQuery::getJailByJid(info.jid)) {
    for (int i = 0; i < 50 && !Util::interfaceExists(info.ngIface); i++)
      ::usleep(100000);
  }
  NetgraphOps::shutdown(RunPure::netgraphEifacePath(info.bridgeNode));
  NetgraphOps::shutdown(STR(info.bridgeNode << ":"));
  NetgraphOps::msg(STR(info.physIface << ":"), "setautosrc 1");
  NetgraphOps::msg(STR(info.physIface << ":"), "setpromisc 0");
}

BridgeInfo createBridgeEpair(int jid, const std::string &jidStr,
    const std::string &bridgeIface,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  BridgeInfo info;
  info.bridgeIface = bridgeIface;

  // set the lo0 IP address
  execInJail({CRATE_PATH_IFCONFIG, "lo0", "inet", "127.0.0.1"}, "set up the lo0 interface in jail");

  // create epair
  auto epairPair = createEpairPrivopsOrLocal();
  info.ifaceA = epairPair.first;
  info.ifaceB = epairPair.second;
  if (!RunPure::epairUnit(info.ifaceA, info.num))   // 1.1.44
    ERR2("run_net", "create_epair returned an unexpected interface name '" << info.ifaceA << "'")

  // disable checksum offload (FreeBSD 15 workaround)
  disableOffloadPrivopsOrLocal(info.ifaceA);
  disableOffloadPrivopsOrLocal(info.ifaceB);

  // bring host-side up and add to bridge
  setUpPrivopsOrLocal(info.ifaceA);
  bridgeAddMemberPrivopsOrLocal(bridgeIface, info.ifaceA);

  // move jail-side into jail
  moveToVnetPrivopsOrLocal(info.ifaceB, jid);

  return info;
}

void destroyBridgeEpair(const BridgeInfo &info) {
  // remove from bridge first, then destroy.
  // 1.1.82: the epair goes whatever the bridge says — with the bridge
  // already gone the `deletem` threw and the epair pair stayed.
  try {
    bridgeDelMemberPrivopsOrLocal(info.bridgeIface, info.ifaceA);
  } catch (const std::exception &e) {
    WARN("bridge " << info.bridgeIface << ": " << e.what())
  }
  teardownIface(info.ifaceA);
}

void destroyAutoBridgeIfUnused(const std::string &bridgeIface, const std::string &ownMember) {
  if (!Util::interfaceExists(bridgeIface)) return;
  const auto out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, bridgeIface}, "query the bridge");
  if (!BridgePure::isAutoCreated(out)) return;   // the operator's
  for (const auto &m : BridgePure::members(out))
    if (m != ownMember) return;                  // another jail is on it
  // Under rootless the bridge is host state no tenant may remove
  // (teardown_iface takes epair halves only): it stays for the next run.
  if (!PrivOpsClient::detectSocketPath().empty()) return;
  IfconfigOps::destroyInterface(bridgeIface);
}

void ensureAutoBridgeGateway(const std::string &bridgeIface, const std::string &gateway,
                             unsigned prefixLen) {
  const auto out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, bridgeIface}, "query the bridge");
  if (BridgePure::hasInet4(out, gateway)) return;
  const bool ours = BridgePure::isAutoCreated(out);
  if (ours && PrivOpsClient::detectSocketPath().empty()) {
    IfconfigOps::setInetAddr(bridgeIface, gateway, (int)prefixLen);
    return;
  }
  WARN("bridge " << bridgeIface << " does not carry the pool's gateway " << gateway
       << ": the jail's default route leads nowhere unless another host on that segment is "
       << gateway << ". As root: ifconfig " << bridgeIface << " inet " << gateway << "/" << prefixLen
       << (ours ? "" : " alias"))
}

//
// IP configuration for bridge/passthrough/netgraph modes
//

void configureDhcp(const std::string &jailSideIface,
    const std::string &jailPath, int jid, const std::string &jidStr,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  // Write SYNCDHCP config to jail's rc.conf (1.1.76: FsBeneath — no
  // symlink in the tree is followed)
  FsBeneath::appendFile(jailPath, "/etc/rc.conf",
    STR("ifconfig_" << RunPure::rcConfIfaceName(jailSideIface) << "=\"SYNCDHCP\"" << std::endl));

  // Bring interface up
  execInJail({CRATE_PATH_IFCONFIG, jailSideIface, "up"}, "bring up jail interface for DHCP");

  // 1.1.82: dhclient-script hands resolv.conf to resolvconf(8), a
  // script with a tree of helpers that a crate's base does not keep.
  // Without it the script writes /etc/resolv.conf itself.
  if (!FsBeneath::exists(jailPath, "/sbin/resolvconf"))
    FsBeneath::appendFile(jailPath, "/etc/dhclient-enter-hooks",
      "resolvconf_enable=\"NO\"   # crate: no resolvconf(8) in this jail\n");

  // 1.1.82: `dhclient <iface>`. It was `dhclient -T 10 <iface>`:
  // FreeBSD's dhclient has no -T ("illegal option -- T"), so `ip: dhcp`
  // never got as far as a DHCPDISCOVER. dhclient stays in the foreground
  // until it has a lease or its timeout (60 s) passes, and exits 0 in
  // both cases — so the address is checked.
  execInJail({CRATE_PATH_DHCLIENT, jailSideIface}, "acquire DHCP lease");
  try {
    execInJail({CRATE_PATH_SH, "-c", RunPure::ifaceHasInet4Script(), "sh", jailSideIface},
               "check the DHCP lease");
  } catch (const std::exception &) {
    ERR2("run_net", "no DHCP lease on " << jailSideIface
         << ": dhclient gave up after its timeout — is there a DHCP server on that segment?")
  }
}

void configureStaticIp(const std::string &jailSideIface,
    const std::string &ip, const std::string &gateway, int jid,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  // Parse IP and netmask from CIDR notation (e.g. "192.168.1.50/24")
  auto slashPos = ip.find('/');
  std::string addr, netmask;
  if (slashPos != std::string::npos) {
    addr = ip.substr(0, slashPos);
    auto prefixLen = Util::toUInt(ip.substr(slashPos + 1));
    // 1.1.44: `1u << (32 - prefixLen)` is undefined for prefixLen > 32
    // (and 32 itself needs the full mask) — the spec validator rejects
    // these now, this is the belt to its braces.
    if (prefixLen > 32)
      ERR2("run_net", "static IPv4 prefix length out of range (0..32): " << ip)
    // Convert prefix length to hex netmask
    uint32_t mask = prefixLen == 0 ? 0u
                  : prefixLen >= 32 ? 0xffffffffu
                  : ~((1u << (32 - prefixLen)) - 1);
    netmask = STR("0x" << std::hex << mask);
  } else {
    addr = ip;
    netmask = "0xffffff00"; // default /24
  }

  execInJail({CRATE_PATH_IFCONFIG, jailSideIface, "inet", addr, "netmask", netmask},
    "configure static IP on jail interface");

  if (!gateway.empty())
    execInJail({CRATE_PATH_ROUTE, "add", "default", gateway}, "set default route in jail");
}

//
// IPv6 SLAAC configuration
//

void configureSlaac(const std::string &jailSideIface,
    const std::string &jailPath, int jid, const std::string &jidStr,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  // Write SLAAC config to jail's rc.conf (1.1.76: FsBeneath)
  FsBeneath::appendFile(jailPath, "/etc/rc.conf",
    STR("ifconfig_" << RunPure::rcConfIfaceName(jailSideIface) << "_ipv6=\"inet6 -ifdisabled accept_rtadv\"" << std::endl));

  // Enable IPv6 and accept router advertisements on the interface
  execInJail({CRATE_PATH_IFCONFIG, jailSideIface, "inet6", "-ifdisabled", "accept_rtadv"},
    "enable IPv6 SLAAC on jail interface");

  // Solicit router advertisements (one-shot)
  execInJail({CRATE_PATH_RTSOL, jailSideIface}, "solicit IPv6 router advertisements");
}

//
// Static IPv6 configuration
//

void configureStaticIp6(const std::string &jailSideIface,
    const std::string &ip6, int jid,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  // Parse address and prefix length from CIDR notation (e.g. "fd00::50/64")
  auto slashPos = ip6.find('/');
  std::string addr;
  std::string prefixLen = "64"; // default
  if (slashPos != std::string::npos) {
    addr = ip6.substr(0, slashPos);
    prefixLen = ip6.substr(slashPos + 1);
    // 1.1.44: a bounded number, not an arbitrary token handed to ifconfig.
    if (prefixLen.empty() || prefixLen.size() > 3 ||
        prefixLen.find_first_not_of("0123456789") != std::string::npos ||
        Util::toUInt(prefixLen) > 128)
      ERR2("run_net", "static IPv6 prefix length out of range (0..128): " << ip6)
  } else {
    addr = ip6;
  }

  execInJail({CRATE_PATH_IFCONFIG, jailSideIface, "inet6", addr, "prefixlen", prefixLen},
    "configure static IPv6 on jail interface");
}

//
// Static MAC address generation (inspired by BastilleBSD generate_static_mac)
//

std::pair<std::string,std::string> generateStaticMac(
    const std::string &jailName, const std::string &ifaceName) {
  // OUI prefix: 58:9c:fc (locally administered, FreeBSD convention)
  auto hash = Util::sha256hex(ifaceName + jailName);
  // Take 5 hex chars from the hash for the last 2.5 octets
  auto suffix = hash.substr(0, 5);
  // Build base MAC: 58:9c:fc:XX:XX:X
  auto base = STR("58:9c:fc:"
    << suffix[0] << suffix[1] << ":"
    << suffix[2] << suffix[3] << ":"
    << suffix[4]);
  return {base + "a", base + "b"};
}

void setMacAddress(const std::string &iface, const std::string &mac) {
  // 1.1.41: host-side MAC through the set_iface_mac verb under rootless
  // (1.1.39 skipped it with a warning — no verb existed). The jail-side
  // half still travels in configure_iface's mac field.
  std::string sock = PrivOpsClient::detectSocketPath();
  if (!sock.empty()) {
    auto resp = PrivOpsClient::sendRequest(sock, PrivOpsClient::buildSetIfaceMac(iface, mac));
    if (!resp.transportError.empty())
      ERR("privops set_iface_mac transport error: " << resp.transportError)
    if (resp.status != 200)
      ERR("privops set_iface_mac failed (status " << resp.status << "): " << resp.body)
    return;
  }
  IfconfigOps::setMacAddr(iface, mac);
}

// 1.1.39: privops-aware ipfw for run.cpp's bridge/auto ipfw path (the
// NAT-mode setupFirewallRules has its own equivalent lambda). `args`
// is the ipfw argv WITHOUT the leading /sbin/ipfw:
//   {"nat", "<N>", "config", ...}  -> ConfigureIpfwNat
//   {"add", "<N>", "<action>", ...} -> AddIpfwRule (set 0)
//   {"delete", "<N>"}               -> RemoveIpfwRule (set 0)
// Anything else is executed directly (legacy/root) or refused under
// rootless with a clear message.
void ipfwExec(const std::vector<std::string> &args, const std::string &what) {
  std::string sock = PrivOpsClient::detectSocketPath();
  if (sock.empty()) {
    std::vector<std::string> argv{CRATE_PATH_IPFW};
    argv.insert(argv.end(), args.begin(), args.end());
    Util::execCommand(argv, what);
    return;
  }
  auto num = [&](size_t i) -> unsigned {
    try { return (unsigned)std::stoul(args.at(i)); }
    catch (...) { ERR2("run_net", what << ": bad ipfw number '" << (i < args.size() ? args[i] : "") << "'") }
  };
  auto join = [&](size_t from) {
    std::string s;
    for (size_t i = from; i < args.size(); i++) { if (i > from) s += ' '; s += args[i]; }
    return s;
  };
  PrivOpsClient::Response resp;
  if (args.size() >= 3 && args[0] == "nat" && args[2] == "config") {
    resp = PrivOpsClient::sendRequest(sock, PrivOpsClient::buildConfigureIpfwNat(num(1), join(3)));
  } else if (args.size() >= 3 && args[0] == "add") {
    resp = PrivOpsClient::sendRequest(sock, PrivOpsClient::buildAddIpfwRule(0, num(1), args[2], join(3)));
  } else if (args.size() == 2 && args[0] == "delete") {
    resp = PrivOpsClient::sendRequest(sock, PrivOpsClient::buildRemoveIpfwRule(0, num(1)));
  } else {
    ERR2("run_net", what << ": no privops verb for `ipfw " << join(0) << "` — run as root")
  }
  if (!resp.transportError.empty())
    ERR2("run_net", what << ": privops transport error: " << resp.transportError)
  if (resp.status >= 400)
    ERR2("run_net", what << ": privops failed (status " << resp.status << "): " << resp.body)
}

//
// VLAN interface creation inside jail
//

std::string createVlanInJail(int jid, const std::string &parentIface, int vlanId,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  Util::ensureKernelModuleIsLoaded("if_vlan");
  // 1.1.82: "<parent>.<id>", not "vlan<id>" — a jail's main and extra
  // interfaces may carry the same VLAN id. The parent is brought up
  // here: with the address on the VLAN nothing else does it.
  auto vlanIface = RunPure::vlanIfaceName(parentIface, vlanId);
  execInJail({CRATE_PATH_IFCONFIG, parentIface, "up"},
    CSTR("bring up " << parentIface));
  execInJail({CRATE_PATH_IFCONFIG, vlanIface, "create", "vlan", std::to_string(vlanId), "vlandev", parentIface},
    CSTR("create VLAN " << vlanId << " on " << parentIface));
  execInJail({CRATE_PATH_IFCONFIG, vlanIface, "up"},
    CSTR("bring up " << vlanIface));
  return vlanIface;
}

}
