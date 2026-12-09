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

#include <string>
#include <utility>
#include <vector>

namespace IpfwJailPure {

struct Layout {
  unsigned inBase = 10000;
  unsigned outBase = 50000;
  unsigned slotSize = 10;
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
  bool outbound = false;     // allowOutbound()
  bool outDns = false;
  bool outHost = false;
  bool outLan = false;
  // 1.1.125 (TODO §1 HIGH, the data plane): the host-side half of the
  // jail's epair (epair<N>a), "" = no isolation rules. Given, the slot's
  // IN group starts with: nothing from the epair that is not from the
  // jail's own address (IPv4; IPv6 but for link-local and ::), and
  // nothing from the epair forwarded out another epair (jail -> jail).
  // In the IN group so that they come before every slot's OUT rules.
  std::string isolateEpair;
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

// Two maps claim the same host port (same proto, ranges intersect).
bool hostPortsOverlap(const PortMap &a, const PortMap &b);

// crated.conf `rootless.inbound_ports`: "80", "8000-8999". "" on success.
std::string parsePortRange(const std::string &text, std::pair<unsigned, unsigned> &out);
// The host range of `m` lies inside one of `allowed`.
bool hostPortsAllowed(const PortMap &m, const std::vector<std::pair<unsigned, unsigned>> &allowed);

}
