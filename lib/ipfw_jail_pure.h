// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.121 (TODO §1 HIGH): the ipfw rules of one jail's firewall slot,
// composed from what the run asks for — never taken as text.
//
// Until 1.1.121 `crate run` sent crated `add_ipfw_rule` / `configure_ipfw_nat`
// with free-form text, any rule number and any NAT instance: a tenant in the
// privops group could `ipfw add 1 deny ip from any to any` (the host is cut
// off), `redirect_port` the host's port 22 to its jail, or delete another
// jail's rules. Now crated composes the rules itself (the set_jail_fw verb)
// from a structured request — the jail's slot comes from its fw lease, the
// jail's address from its own epair, the host side (interface, address,
// LAN, resolver) from crated's own look at the host — and root's socket-less
// `crate run` executes the same plan, so the two cannot drift apart.
//
// Pure: no I/O. The rule layout is lib/run_net.cpp's (§18): IN rules at
// inBase + slot*slotSize + 1, OUT rules at outBase + slot*slotSize + 1 (+2
// for IPv6), and the one shared outbound NAT instance at outBase.

#pragma once

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace IpfwJailPure {

struct Layout {
  unsigned inBase = 10000;
  unsigned outBase = 50000;
  unsigned slotSize = 10;
  // 1.1.180: the IN rules of a slot are inRule .. inRule + 2 (the last
  // two for the answers of forwarded UDP ports)
  unsigned inRule(unsigned slot) const { return inBase + slot * slotSize + 1; }
  unsigned outRule(unsigned slot) const { return outBase + slot * slotSize + 1; }
  unsigned out6Rule(unsigned slot) const { return outBase + slot * slotSize + 2; }
  unsigned sharedNat() const { return outBase; }
};

// One forwarded port range: host [hostLo, hostHi] -> jail [jailLo, jailHi].
struct PortMap {
  std::string proto;   // "tcp" | "udp"
  unsigned hostLo = 0, hostHi = 0;
  unsigned jailLo = 0, jailHi = 0;
  bool operator==(const PortMap &o) const {
    return proto == o.proto && hostLo == o.hostLo && hostHi == o.hostHi
        && jailLo == o.jailLo && jailHi == o.jailHi;
  }
};

// Wire / file form: "tcp/80/8080 udp/5000-5010/5000-5010" — space
// separated, proto/host/jail, a range as lo-hi or one port. Both range
// widths must match (ipfw's redirect_port maps them one to one).
std::string formatPortMaps(const std::vector<PortMap> &maps);
// "" on success; an error names the offending token.
std::string parsePortMaps(const std::string &text, std::vector<PortMap> &out);

// The host side, as whoever composes the rules finds it.
struct Host {
  std::string iface;        // the IPv4 default route's interface
  std::string ip;           // its address (the shared NAT aliases to it)
  std::string lan;          // its network, CIDR
  std::string nameserver;   // the resolver the jail's DNS rule allows ("" = none)
  std::string iface6;       // the IPv6 default route's interface ("" = iface)
  std::string lan6;         // the host's IPv6 network ("" = no LAN6 rule)
};

// A NAT-mode jail (`net:` with outbound / inbound, no bridge).
struct NatJail {
  unsigned slot = 0;
  std::string ip;            // the jail's IPv4 (its epair half)
  std::string ip6;           // the jail's IPv6, "" = none
  std::vector<PortMap> inbound;
  // allowOutbound(), and what `outbound:` lists. 1.1.149: nothing else is
  // let out through the host's interfaces to the WAN and the LAN or to
  // the host itself, also when it lists nothing (inbound only).
  // 1.1.178: nor through any other interface of the host's, unless both
  // outWan and outLan are set.
  bool outbound = false;
  bool outWan = false;       // 1.1.149: anywhere that is not the LAN or the host
  bool outDns = false;
  bool outHost = false;
  bool outLan = false;
  // 1.1.125's isolateEpair is gone: 1.1.128 has crated put the isolation
  // on every per-user epair itself (epairIsolation below), not on the
  // one a set_jail_fw request names.
  //
  // 1.1.179: the rules are written for `ip` and `ip6`, and a jail has
  // more addresses than those. `hostHalf` is the epair's half on the host
  // (epair<N>a or epair<N>b; "" = not known, nothing of this is composed):
  //   - without outHost the jail's link-local IPv6 address reaches the
  //     host no more than `ip6` does — neighbour discovery and the
  //     answers to what the host opens pass;
  //   - with `pinAddress` the jail sends from `ip` and `ip6` alone
  //     (link-local and :: as well): its root can give it any address,
  //     and no rule of the list named that one. The two rules are
  //     epairIsolation's first two, at that epair's isolation number —
  //     ahead of every slot's rules. Not for a per-user caller's jail:
  //     crated's EpairIsolation has put them there already.
  //   - 1.1.180: and the answers of a forwarded UDP port are told from
  //     what the jail sends from that port on its own, by a state the
  //     asking datagram leaves on its way out through `hostHalf`.
  std::string hostHalf;
  bool pinAddress = false;
};

struct Plan {
  // ipfw arguments, without the program ("add", "50011", "nat", ...).
  std::vector<std::vector<std::string>> cmds;
  std::vector<unsigned> rules;   // the rule numbers it adds (teardown: ipfw delete N)
  std::vector<unsigned> nats;    // the NAT instances it configures (teardown: nat N delete)
  bool sharedNat = false;        // uses the shared outbound NAT instance
};

// "" on success, else what is wrong with the input (nothing is composed).
std::string natMode(const Layout &l, const Host &h, const NatJail &j, Plan &out);

// A bridge jail on the network pool with ipfw as the backend: its
// outbound rule through the shared NAT.
std::string bridgeOutbound(const Layout &l, const Host &h, unsigned slot,
                           const std::string &jailIp, Plan &out);

// The shared outbound NAT instance and its one inbound rule.
std::string sharedNatUp(const Layout &l, const Host &h, Plan &out);

// ipfw arguments that remove what a plan added: `delete N` per rule,
// `nat N delete` per instance.
std::vector<std::vector<std::string>> teardown(const std::vector<unsigned> &rules,
                                               const std::vector<unsigned> &nats);

// 1.1.128 (TODO §1 HIGH, the data plane): crated isolates every routed
// epair of a per-user caller whose other half is in a jail — not only the
// one a set_jail_fw request names (1.1.125), and also when the tenant
// never sends one. The rules sit past every slot's IN rules and before the
// OUT range — outBase-20000 .. outBase-10001 (30000..39999), clear of the
// throttle binds of the time (20000+2*jid, up to 29999; since 1.1.162 the
// last number of the OUT range) and of the 40000 range
// `crate clean` sweeps for the auto-fw layout before 1.1.83 — one rule
// number per epair unit:
//   isolationBase      the tenant bridges' rule (ownBridgesUp below)
//   isolationBase+1+N  epair<N>'s rules
//   outBase-10001      1.1.147: the pool bridge's (poolIsolation below)
// so that they come before every slot's OUT rules (a spoofed packet
// used to match another jail's `allow`). 0 when the layout leaves no room.
unsigned isolationBase(const Layout &l);
// The rule number of epair<unit>'s rules; 0 when the unit does not fit
// before the OUT range.
unsigned epairIsolationRule(const Layout &l, unsigned unit);
// The unit an isolation rule number is for; false for any other number
// (the bridges' rule, a slot's, past the range).
bool isolationRuleUnit(const Layout &l, unsigned rule, unsigned &unit);

// The isolation of the epair whose half `hostHalf` (epair<N>a or
// epair<N>b) stays on the host while the other is in a jail. The jail's
// addresses are the other half's, as crate numbers them
// (RunPure::epairIp4 / epairIp6):
//   deny ip4 from not <jail ip> in recv <hostHalf>     the jail sends as itself
//   deny ip6 from not <jail ip6>,fe80::/10,::/128 ...  the same for IPv6 (ND passes)
//   deny ip ... out recv <hostHalf> xmit epair*        to no other jail
// 1.1.147: and with `poolBridge` (the network_pool bridge, "" = none, or
// one the host's default route leaves through):
//   deny ip ... out recv <hostHalf> xmit <poolBridge>  to no jail on it
//   deny ip ... out recv <poolBridge> xmit <hostHalf>  nor from one
// "" on success; else why (not an epair half, a unit past the range).
std::string epairIsolation(const Layout &l, const std::string &hostHalf, Plan &out,
                           const std::string &poolBridge = "");

// 1.1.147 (TODO §1): the jails of per-user callers are private members of
// the network_pool bridge, but the host forwarded what one sent to the
// pool's gateway back out the bridge, to another one. Nothing that came
// in through the bridge goes out through it to an address of the pool
// (`net4`, `net6` CIDRs, `net6` "" = none): two addresses on one link
// have no need of a router.
std::string poolIsolation(const Layout &l, const std::string &poolBridge,
                          const std::string &net4, const std::string &net6, Plan &out);
// Its rule number, the last of the isolation range; 0 when the layout
// leaves no room.
unsigned poolIsolationRule(const Layout &l);

// 1.1.128: a bridge a per-user caller created for itself carries its own
// jails at layer 2 and nothing the host routes: no address of the host's
// is on it. One rule drops what reaches the host's IP stack through such
// a bridge (a jail on it that sent to the bridge's MAC got forwarded
// with any source, past the epair rules above); the bridges are the
// entries of an ipfw table of type iface.
extern const char *const kOwnBridgesTable;   // "crate_own_bridges"
// 1.1.180: the name of the ipfw states that forwarded UDP ports leave
// (`keep-state :crate-inbound`); one name for every jail — a state is of
// its five addresses and ports, and goes with the rule that made it.
extern const char *const kInboundState;      // "crate-inbound"
// The table (created if missing) and its one rule.
void ownBridgesUp(const Layout &l, Plan &out);

// 1.1.148 (TODO §4 MED): `ipfw delete N` takes every rule numbered N,
// whoever made it, and "is there a rule N" says nothing of whose it is.
// From `ipfw list`: whether one of rule `rule`'s lines is `mine`, and the
// others without their number, to be put back after a delete.
struct RuleLines {
  bool mine = false;
  std::vector<std::string> others;
};
RuleLines ruleLines(const std::string &listing, unsigned rule,
                    const std::function<bool(const std::string &)> &mine);
// The lines of the isolation above, told by what they match on: either
// half of epair<unit>; the own-bridges table; the pool's `recv X xmit X`.
bool isEpairIsolationLine(const std::string &line, unsigned unit);
bool isOwnBridgesLine(const std::string &line);
bool isPoolIsolationLine(const std::string &line);

// Two maps claim the same host port (same proto, ranges intersect).
bool hostPortsOverlap(const PortMap &a, const PortMap &b);

// crated.conf `rootless.inbound_ports`: "80", "8000-8999". "" on success.
std::string parsePortRange(const std::string &text, std::pair<unsigned, unsigned> &out);
// The host range of `m` lies inside one of `allowed`.
bool hostPortsAllowed(const PortMap &m, const std::vector<std::pair<unsigned, unsigned>> &allowed);

}
