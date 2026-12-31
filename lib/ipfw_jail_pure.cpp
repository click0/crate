// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "ipfw_jail_pure.h"
#include "auto_fw_pure.h"
#include "netaddr_pure.h"
#include "run_pure.h"   // 1.1.125: epairUnit

#include <sstream>

namespace IpfwJailPure {

namespace {

constexpr unsigned kMaxRule = 65534;   // 65535 is the default rule
constexpr unsigned kMaxSlots = 1500;

bool allDigits(const std::string &s) {
  if (s.empty() || s.size() > 5) return false;
  for (char c : s)
    if (c < '0' || c > '9') return false;
  return true;
}

// "lo" or "lo-hi", each 1..65535, lo <= hi
bool parseRange(const std::string &s, unsigned &lo, unsigned &hi) {
  auto dash = s.find('-');
  std::string a = s.substr(0, dash), b = dash == std::string::npos ? a : s.substr(dash + 1);
  if (!allDigits(a) || !allDigits(b)) return false;
  lo = (unsigned)std::stoul(a);
  hi = (unsigned)std::stoul(b);
  return lo >= 1 && hi <= 65535 && lo <= hi;
}

std::string rangeStr(unsigned lo, unsigned hi) {
  return lo == hi ? std::to_string(lo) : std::to_string(lo) + "-" + std::to_string(hi);
}

// an IPv4/IPv6 network as ipfw takes it: address[/len]
bool isCidr(const std::string &s, bool v6) {
  auto slash = s.find('/');
  std::string addr = s.substr(0, slash);
  if (v6 ? !NetAddrPure::isV6(addr) : !NetAddrPure::isV4(addr)) return false;
  if (slash == std::string::npos) return true;
  std::string len = s.substr(slash + 1);
  if (len.empty() || len.size() > 3) return false;
  for (char c : len)
    if (c < '0' || c > '9') return false;
  return (unsigned)std::stoul(len) <= (v6 ? 128u : 32u);
}

std::string checkHost(const Host &h) {
  if (auto e = AutoFwPure::validateExternalIface(h.iface); !e.empty()) return "host interface: " + e;
  if (!NetAddrPure::isV4(h.ip)) return "host address '" + h.ip + "' is not IPv4";
  if (!isCidr(h.lan, false)) return "host LAN '" + h.lan + "' is not an IPv4 network";
  if (!h.nameserver.empty() && !NetAddrPure::isV4(h.nameserver))
    return "resolver '" + h.nameserver + "' is not IPv4";
  if (!h.iface6.empty())
    if (auto e = AutoFwPure::validateExternalIface(h.iface6); !e.empty()) return "host IPv6 interface: " + e;
  if (!h.lan6.empty() && !isCidr(h.lan6, true)) return "host IPv6 LAN '" + h.lan6 + "' is not an IPv6 network";
  return "";
}

std::string checkSlot(const Layout &l, unsigned slot) {
  // the IN range ends where the OUT range starts; both end at 65534.
  // kMaxSlots: FwLeasePure's (1500 slots fit 50000..64999)
  if (l.slotSize < 3) return "ipfw slot size must be at least 3";
  // 1.1.180: the IN rules take three numbers (inRule .. inRule + 2)
  if (slot >= kMaxSlots || l.inRule(slot) + 2 >= l.outBase || l.out6Rule(slot) > kMaxRule)
    return "firewall slot " + std::to_string(slot) + " is outside the ipfw rule ranges";
  return "";
}

std::string checkMap(const PortMap &m) {
  if (m.proto != "tcp" && m.proto != "udp") return "proto must be tcp or udp, got '" + m.proto + "'";
  if (m.hostLo < 1 || m.hostHi > 65535 || m.hostLo > m.hostHi
      || m.jailLo < 1 || m.jailHi > 65535 || m.jailLo > m.jailHi)
    return "bad port range in " + m.proto + " " + rangeStr(m.hostLo, m.hostHi) + " -> "
         + rangeStr(m.jailLo, m.jailHi);
  if (m.hostHi - m.hostLo != m.jailHi - m.jailLo)
    return "host range " + rangeStr(m.hostLo, m.hostHi) + " and jail range "
         + rangeStr(m.jailLo, m.jailHi) + " differ in width";
  return "";
}

void add(Plan &p, std::vector<std::string> cmd) { p.cmds.push_back(std::move(cmd)); }

void noteRule(Plan &p, unsigned n) {
  for (auto r : p.rules)
    if (r == n) return;
  p.rules.push_back(n);
}

}

std::string formatPortMaps(const std::vector<PortMap> &maps) {
  std::string out;
  for (const auto &m : maps) {
    if (!out.empty()) out += ' ';
    out += m.proto + "/" + rangeStr(m.hostLo, m.hostHi) + "/" + rangeStr(m.jailLo, m.jailHi);
  }
  return out;
}

std::string parsePortMaps(const std::string &text, std::vector<PortMap> &out) {
  out.clear();
  std::istringstream in(text);
  std::string tok;
  while (in >> tok) {
    auto s1 = tok.find('/');
    auto s2 = s1 == std::string::npos ? std::string::npos : tok.find('/', s1 + 1);
    if (s2 == std::string::npos || tok.find('/', s2 + 1) != std::string::npos)
      return "port map '" + tok + "' is not proto/host/jail";
    PortMap m;
    m.proto = tok.substr(0, s1);
    if (!parseRange(tok.substr(s1 + 1, s2 - s1 - 1), m.hostLo, m.hostHi)
        || !parseRange(tok.substr(s2 + 1), m.jailLo, m.jailHi))
      return "port map '" + tok + "': a port is 1..65535, a range lo-hi";
    if (auto e = checkMap(m); !e.empty()) return "port map '" + tok + "': " + e;
    out.push_back(m);
    if (out.size() > 64) return "more than 64 port maps";
  }
  return "";
}

// 1.1.179: what comes in through `hostHalf` is from the jail's own
// addresses (`ip6` "" = it has none; link-local and :: for neighbour
// discovery). epairIsolation's first two rules, and natMode's pinAddress.
static void addressPin(Plan &out, const std::string &n, const std::string &hostHalf,
                       const std::string &ip4, const std::string &ip6) {
  add(out, {"add", n, "deny", "ip4", "from", "not", ip4, "to", "any", "in", "recv", hostHalf});
  add(out, {"add", n, "deny", "ip6", "from", "not", (ip6.empty() ? std::string() : ip6 + ",") + "fe80::/10,::/128",
            "to", "any", "in", "recv", hostHalf});
}

std::string natMode(const Layout &l, const Host &h, const NatJail &j, Plan &out) {
  out = Plan();
  if (auto e = checkHost(h); !e.empty()) return e;
  if (auto e = checkSlot(l, j.slot); !e.empty()) return e;
  if (!NetAddrPure::isV4(j.ip)) return "jail address '" + j.ip + "' is not IPv4";
  if (!j.ip6.empty() && !NetAddrPure::isV6(j.ip6)) return "jail address '" + j.ip6 + "' is not IPv6";
  for (const auto &m : j.inbound)
    if (auto e = checkMap(m); !e.empty()) return e;
  // 1.1.179
  unsigned pinRule = 0;
  if (!j.hostHalf.empty()) {
    unsigned unit = 0;
    if (!RunPure::epairUnit(j.hostHalf, unit) || (j.hostHalf.back() != 'a' && j.hostHalf.back() != 'b'))
      return "'" + j.hostHalf + "' is not an epair half";
    if (j.pinAddress && !(pinRule = epairIsolationRule(l, unit)))
      return "epair unit " + std::to_string(unit) + " is past the rules that hold a jail to its address";
  } else if (j.pinAddress) {
    return "the jail cannot be held to its address: its epair is not named";
  }
  // ahead of every `allow`: a jail that takes another jail's address
  // would be let out by that one's rules
  if (pinRule) {
    addressPin(out, std::to_string(pinRule), j.hostHalf, j.ip, j.ip6);
    noteRule(out, pinRule);
  }

  const auto inS = std::to_string(l.inRule(j.slot));
  const auto outS = std::to_string(l.outRule(j.slot));
  const auto sharedS = std::to_string(l.sharedNat());
  const bool dns = j.outbound && j.outDns, host = j.outbound && j.outHost;
  const bool lan = j.outbound && j.outLan, wan = j.outbound && j.outWan;

  // 1.1.180: an answer from a forwarded UDP port is what goes to a peer
  // that has sent to it. The rule for the answers was `nat ... udp from
  // <jail> <port> to any out xmit <iface>` — UDP has no `established` —
  // so a datagram the jail sent from that port on its own, to anywhere,
  // left as the host's, past the list. Now the datagram that reaches the
  // jail's port leaves a state (on its way out through the jail's epair,
  // behind the NAT), and what the jail sends back to that peer is taken
  // to the NAT rule; the rest of what it sends from the port goes there
  // only where the list lets the jail go, and to the list's own rules
  // otherwise. A state lives net.inet.ip.fw.dyn_udp_lifetime seconds
  // (10) past the last datagram either way. A jail with wan and lan both
  // has nowhere it may not send: its rule is the old one. Needs the
  // epair's name; without it, the old rule as well.
  const bool udpState = !j.hostHalf.empty() && !(wan && lan);
  const auto in2S = std::to_string(l.inRule(j.slot) + 1), in3S = std::to_string(l.inRule(j.slot) + 2);
  const auto pastInS = std::to_string(l.inRule(j.slot) + 3);
  bool udpRules = false;

  // IN: one NAT instance per jail with its redirect_port table, and the
  // rules that hand it what arrives for those host ports and what the
  // jail answers from them
  if (!j.inbound.empty()) {
    std::vector<std::string> cfg = {"nat", inS, "config"};
    for (const char *proto : {"tcp", "udp"})
      for (const auto &m : j.inbound)
        if (m.proto == proto)
          cfg.insert(cfg.end(), {"redirect_port", m.proto,
                                 j.ip + ":" + rangeStr(m.jailLo, m.jailHi),
                                 h.ip + ":" + rangeStr(m.hostLo, m.hostHi)});
    add(out, cfg);
    out.nats.push_back(l.inRule(j.slot));
    for (const char *proto : {"tcp", "udp"})
      for (const auto &m : j.inbound) {
        if (m.proto != proto) continue;
        add(out, {"add", inS, "nat", inS, m.proto, "from", "any", "to", h.ip,
                  rangeStr(m.hostLo, m.hostHi), "in", "recv", h.iface});
        if (m.proto == "udp" && udpState) {   // 1.1.180
          add(out, {"add", inS, "skipto", in3S, "udp", "from", "any", "to", j.ip, rangeStr(m.jailLo, m.jailHi),
                    "out", "xmit", j.hostHalf, "keep-state", std::string(":") + kInboundState});
          udpRules = true;
          continue;
        }
        std::vector<std::string> reply = {"add", inS, "nat", inS, m.proto, "from", j.ip,
                                          rangeStr(m.jailLo, m.jailHi), "to", "any", "out", "xmit", h.iface};
        // 1.1.149: answers only — from its forwarded port the jail could
        // open connections past `outbound:` (UDP does not tell)
        if (m.proto == "tcp") reply.push_back("established");
        add(out, reply);
      }
    noteRule(out, l.inRule(j.slot));
    if (udpRules) {
      // what is no answer: to the NAT rule where the list lets the jail
      // go, past it otherwise
      for (const auto &m : j.inbound) {
        if (m.proto != "udp") continue;
        std::vector<std::string> own = {"add", in2S, "skipto", in3S, "udp", "from", j.ip,
                                        rangeStr(m.jailLo, m.jailHi), "to"};
        if (wan) own.insert(own.end(), {"not", h.lan});
        else if (lan) own.push_back(h.lan);
        if (wan || lan) {
          own.insert(own.end(), {"out", "xmit", h.iface});
          add(out, own);
        }
      }
      for (const auto &m : j.inbound)
        if (m.proto == "udp")
          add(out, {"add", in2S, "skipto", pastInS, "udp", "from", j.ip, rangeStr(m.jailLo, m.jailHi), "to", "any"});
      noteRule(out, l.inRule(j.slot) + 1);
      for (const auto &m : j.inbound)
        if (m.proto == "udp")
          add(out, {"add", in3S, "nat", inS, "udp", "from", j.ip, rangeStr(m.jailLo, m.jailHi),
                    "to", "any", "out", "xmit", h.iface});
      noteRule(out, l.inRule(j.slot) + 2);
    }
  }

  // 1.1.149 (TODO §3 MED): `outbound:` is the list of what the jail may
  // reach. Every list that was not empty ended in a NAT rule to anywhere
  // (`dns` reached the whole WAN), and a jail with inbound ports only had
  // no rule here at all. What the jail answers is no outbound connection:
  // the ban of the LAN is on the way out, past the IN rules above (it was
  // also on the way in, and a forwarded port did not answer the LAN), and
  // the host gets the replies to the connections it opens.
  auto toSharedNat = [&](std::vector<std::string> match) {
    std::vector<std::string> cmd = {"add", outS, "nat", sharedS};
    cmd.insert(cmd.end(), match.begin(), match.end());
    add(out, cmd);
    out.sharedNat = true;
  };

  // OUT: the resolver, then the bans, then the NAT
  if (dns && !h.nameserver.empty())
    for (const char *proto : {"udp", "tcp"}) {   // tcp: 1.1.149, the final NAT rule let it out
      toSharedNat({proto, "from", j.ip, "to", h.nameserver, "53", "out", "xmit", h.iface});
      add(out, {"add", outS, "allow", proto, "from", j.ip, "to", h.nameserver, "53"});
    }
  add(out, {"add", outS, "deny", "udp", "from", j.ip, "to", "any", "53"});
  if (!host) {
    add(out, {"add", outS, "allow", "tcp", "from", j.ip, "to", "me", "established"});
    add(out, {"add", outS, "deny", "ip", "from", j.ip, "to", "me"});
  }
  // 1.1.178: the last ban names no interface. It was `out xmit <the
  // default route's>`, and with wan there was none: what the host routes
  // through another interface (a VPN, a second NIC, another jail's epair)
  // left there untranslated, whatever the list — `none` as well. Only a
  // jail with wan and lan both is not held there (and is still not
  // translated there: the NAT instance is the default route's).
  if (wan) {
    if (!lan)
      add(out, {"add", outS, "deny", "ip", "from", j.ip, "to", h.lan, "out"});
    toSharedNat({"all", "from", j.ip, "to", "any", "out", "xmit", h.iface});
    if (!lan)
      add(out, {"add", outS, "deny", "ip", "from", j.ip, "to", "any", "out"});
  } else {
    if (lan)
      toSharedNat({"all", "from", j.ip, "to", h.lan, "out", "xmit", h.iface});
    add(out, {"add", outS, "deny", "ip", "from", j.ip, "to", "any", "out"});
  }
  noteRule(out, l.outRule(j.slot));

  // 1.1.179: the jail's link-local address is not `ip6`, and the bans of
  // the host below are for `ip6`: with it the jail reached every service
  // of the host's that listens on IPv6, whatever the list (a jail without
  // `ipv6:` too, where the host's side of the epair has IPv6 switched on).
  const auto o6 = std::to_string(l.out6Rule(j.slot));
  bool rules6 = false;
  if (!j.hostHalf.empty() && !host) {
    add(out, {"add", o6, "allow", "ipv6-icmp", "from", "fe80::/10", "to", "any",
              "icmp6types", "133,135,136", "in", "recv", j.hostHalf});
    add(out, {"add", o6, "allow", "tcp", "from", "fe80::/10", "to", "any", "established", "in", "recv", j.hostHalf});
    add(out, {"add", o6, "deny", "ip6", "from", "fe80::/10", "to", "any", "in", "recv", j.hostHalf});
    rules6 = true;
  }

  // IPv6: no NAT (pf translates it, run.cpp) — the same bans
  if (!j.ip6.empty()) {
    const auto &if6 = h.iface6.empty() ? h.iface : h.iface6;
    for (const auto &m : j.inbound) {   // 1.1.149: the answers of pf's rdr6 ports
      // 1.1.180: of a UDP port — to the peers that sent to it (no NAT
      // here, so whatever the list: the rest is for the rules below)
      if (m.proto == "udp" && !j.hostHalf.empty()) {
        add(out, {"add", o6, "allow", "udp", "from", "any", "to", j.ip6, rangeStr(m.jailLo, m.jailHi),
                  "out", "xmit", j.hostHalf, "keep-state", std::string(":") + kInboundState});
        continue;
      }
      std::vector<std::string> reply = {"add", o6, "allow", m.proto, "from", j.ip6,
                                        rangeStr(m.jailLo, m.jailHi), "to", "any"};
      if (m.proto == "tcp") reply.push_back("established");
      add(out, reply);
    }
    // 1.1.177: `dns` allows nothing here. The resolver a jail is given is
    // an IPv4 address (checkHost), and over IPv4 `dns` is that resolver
    // alone; over IPv6 it was UDP to port 53 of any address, let out
    // ahead of every ban below.
    add(out, {"add", o6, "deny", "udp", "from", j.ip6, "to", "any", "53"});
    if (!host) {
      add(out, {"add", o6, "allow", "tcp", "from", j.ip6, "to", "me6", "established"});
      // 1.1.149: the host asks for the jail's MAC, and the jail for the host's
      add(out, {"add", o6, "allow", "ipv6-icmp", "from", j.ip6, "to", "me6", "icmp6types", "135,136"});
      add(out, {"add", o6, "deny", "ip6", "from", j.ip6, "to", "me6"});
    }
    if (wan) {
      if (!lan && !h.lan6.empty())
        add(out, {"add", o6, "deny", "ip6", "from", j.ip6, "to", h.lan6, "out"});
      add(out, {"add", o6, "allow", "ip6", "from", j.ip6, "to", "any", "out", "xmit", if6});
      if (!lan)   // 1.1.178: through no other interface
        add(out, {"add", o6, "deny", "ip6", "from", j.ip6, "to", "any", "out"});
    } else {
      if (lan && !h.lan6.empty())
        add(out, {"add", o6, "allow", "ip6", "from", j.ip6, "to", h.lan6, "out", "xmit", if6});
      add(out, {"add", o6, "deny", "ip6", "from", j.ip6, "to", "any", "out"});   // 1.1.178: was `xmit if6`
    }
    add(out, {"add", o6, "allow", "ip6", "from", "any", "to", j.ip6, "in", "recv", if6});
    rules6 = true;
  }
  if (rules6) noteRule(out, l.out6Rule(j.slot));
  return "";
}

std::string bridgeOutbound(const Layout &l, const Host &h, unsigned slot,
                           const std::string &jailIp, Plan &out) {
  out = Plan();
  if (auto e = AutoFwPure::validateExternalIface(h.iface); !e.empty()) return "host interface: " + e;
  if (!NetAddrPure::isV4(h.ip)) return "host address '" + h.ip + "' is not IPv4";
  if (auto e = checkSlot(l, slot); !e.empty()) return e;
  if (!NetAddrPure::isV4(jailIp)) return "jail address '" + jailIp + "' is not IPv4";
  add(out, {"add", std::to_string(l.outRule(slot)), "nat", std::to_string(l.sharedNat()),
            "all", "from", jailIp, "to", "any", "out", "xmit", h.iface});
  noteRule(out, l.outRule(slot));
  out.sharedNat = true;
  return "";
}

// --- 1.1.128: the isolation of a per-user caller's epairs and bridges ---

const char *const kOwnBridgesTable = "crate_own_bridges";
const char *const kInboundState = "crate-inbound";   // 1.1.180

namespace {
// [base, end): the isolation range; both 0 when the layout leaves no room
// between the last slot's IN rules and the OUT range
std::pair<unsigned, unsigned> isolationRange(const Layout &l) {
  if (l.outBase < 20000 || l.outBase > kMaxRule) return {0, 0};
  const unsigned base = l.outBase - 20000, end = l.outBase - 10000;
  const unsigned long long inEnd = (unsigned long long)l.inBase + (unsigned long long)kMaxSlots * l.slotSize;
  if (base < inEnd) return {0, 0};
  return {base, end};
}
}

unsigned isolationBase(const Layout &l) {
  return isolationRange(l).first;
}

unsigned epairIsolationRule(const Layout &l, unsigned unit) {
  const auto r = isolationRange(l);
  if (!r.first) return 0;
  const unsigned long long n = (unsigned long long)r.first + 1ull + unit;
  if (n >= poolIsolationRule(l)) return 0;   // 1.1.147: the last one is the pool's
  return (unsigned)n;
}

unsigned poolIsolationRule(const Layout &l) {
  const auto r = isolationRange(l);
  return r.first ? r.second - 1 : 0;
}

bool isolationRuleUnit(const Layout &l, unsigned rule, unsigned &unit) {
  const auto r = isolationRange(l);
  if (!r.first || rule <= r.first || rule >= poolIsolationRule(l)) return false;
  unit = rule - r.first - 1;
  return true;
}

std::string epairIsolation(const Layout &l, const std::string &hostHalf, Plan &out,
                           const std::string &poolBridge) {
  out = Plan();
  if (!poolBridge.empty())
    if (auto e = AutoFwPure::validateExternalIface(poolBridge); !e.empty()) return "pool bridge: " + e;
  unsigned unit = 0;
  if (!RunPure::epairUnit(hostHalf, unit) || (hostHalf.back() != 'a' && hostHalf.back() != 'b'))
    return "'" + hostHalf + "' is not an epair half";
  const unsigned rule = epairIsolationRule(l, unit);
  if (!rule) {
    const auto r = isolationRange(l);
    if (!r.first) return "the ipfw layout leaves no room for the isolation rules before the OUT range";
    return "epair unit " + std::to_string(unit) + " is past the isolation rules (" +
           std::to_string(r.first + 1) + ".." + std::to_string(r.second - 2) + ")";
  }
  const unsigned jailIdx = hostHalf.back() == 'a' ? 1 : 0;   // the other half's
  const std::string ip4 = RunPure::epairIp4(unit, jailIdx);
  const std::string ip6 = RunPure::epairIp6(unit, jailIdx);
  if (ip4.empty()) return "epair unit " + std::to_string(unit) + " is past the NAT address space";
  const auto n = std::to_string(rule);
  addressPin(out, n, hostHalf, ip4, ip6);
  add(out, {"add", n, "deny", "ip", "from", "any", "to", "any", "out", "recv", hostHalf, "xmit", "epair*"});
  if (!poolBridge.empty()) {   // 1.1.147
    add(out, {"add", n, "deny", "ip", "from", "any", "to", "any", "out", "recv", hostHalf, "xmit", poolBridge});
    add(out, {"add", n, "deny", "ip", "from", "any", "to", "any", "out", "recv", poolBridge, "xmit", hostHalf});
  }
  noteRule(out, rule);
  return "";
}

std::string poolIsolation(const Layout &l, const std::string &poolBridge,
                          const std::string &net4, const std::string &net6, Plan &out) {
  out = Plan();
  if (auto e = AutoFwPure::validateExternalIface(poolBridge); !e.empty()) return "pool bridge: " + e;
  if (!isCidr(net4, false)) return "network_pool '" + net4 + "' is not an IPv4 network";
  if (!net6.empty() && !isCidr(net6, true)) return "network_pool6 '" + net6 + "' is not an IPv6 network";
  const unsigned rule = poolIsolationRule(l);
  if (!rule) return "the ipfw layout leaves no room for the isolation rules before the OUT range";
  const auto n = std::to_string(rule);
  add(out, {"add", n, "deny", "ip4", "from", "any", "to", net4, "out", "recv", poolBridge, "xmit", poolBridge});
  if (!net6.empty())
    add(out, {"add", n, "deny", "ip6", "from", "any", "to", net6, "out", "recv", poolBridge, "xmit", poolBridge});
  noteRule(out, rule);
  return "";
}

void ownBridgesUp(const Layout &l, Plan &out) {
  out = Plan();
  if (!isolationBase(l)) return;
  const auto n = std::to_string(isolationBase(l));
  add(out, {"table", kOwnBridgesTable, "create", "type", "iface", "missing"});
  add(out, {"add", n, "deny", "ip", "from", "any", "to", "any", "in", "recv",
            std::string("table(") + kOwnBridgesTable + ")"});
  noteRule(out, isolationBase(l));
}

// --- 1.1.148: whose rule is it ---

namespace {
std::vector<std::string> words(const std::string &line) {
  std::istringstream in(line);
  std::vector<std::string> out;
  std::string w;
  while (in >> w) out.push_back(w);
  return out;
}
// the word after the first `key`, "" when there is none
std::string wordAfter(const std::vector<std::string> &ws, const std::string &key) {
  for (size_t i = 0; i + 1 < ws.size(); i++)
    if (ws[i] == key) return ws[i + 1];
  return "";
}
}

RuleLines ruleLines(const std::string &listing, unsigned rule,
                    const std::function<bool(const std::string &)> &mine) {
  RuleLines out;
  std::istringstream in(listing);
  std::string line;
  while (std::getline(in, line)) {
    const auto ws = words(line);
    if (ws.size() < 2 || !allDigits(ws[0]) || std::stoul(ws[0]) != rule) continue;
    if (mine(line)) {
      out.mine = true;
      continue;
    }
    std::string rest;
    for (size_t i = 1; i < ws.size(); i++) rest += (i > 1 ? " " : "") + ws[i];
    out.others.push_back(rest);
  }
  return out;
}

bool isEpairIsolationLine(const std::string &line, unsigned unit) {
  const auto ws = words(line);
  const std::string stem = "epair" + std::to_string(unit);
  for (const char *key : {"recv", "xmit"}) {
    const auto iface = wordAfter(ws, key);
    if (iface == stem + "a" || iface == stem + "b") return true;
  }
  return false;
}

bool isOwnBridgesLine(const std::string &line) {
  return wordAfter(words(line), "recv") == std::string("table(") + kOwnBridgesTable + ")";
}

bool isPoolIsolationLine(const std::string &line) {
  const auto ws = words(line);
  const auto in = wordAfter(ws, "recv");
  return !in.empty() && in == wordAfter(ws, "xmit");
}

std::string sharedNatUp(const Layout &l, const Host &h, Plan &out) {
  out = Plan();
  if (auto e = AutoFwPure::validateExternalIface(h.iface); !e.empty()) return "host interface: " + e;
  if (!NetAddrPure::isV4(h.ip)) return "host address '" + h.ip + "' is not IPv4";
  const auto n = std::to_string(l.sharedNat());
  add(out, {"nat", n, "config", "ip", h.ip});
  add(out, {"add", n, "nat", n, "all", "from", "any", "to", h.ip, "in", "recv", h.iface});
  out.nats.push_back(l.sharedNat());
  noteRule(out, l.sharedNat());
  return "";
}

std::vector<std::vector<std::string>> teardown(const std::vector<unsigned> &rules,
                                               const std::vector<unsigned> &nats) {
  std::vector<std::vector<std::string>> cmds;
  for (auto r : rules) cmds.push_back({"delete", std::to_string(r)});
  for (auto n : nats) cmds.push_back({"nat", std::to_string(n), "delete"});
  return cmds;
}

bool hostPortsOverlap(const PortMap &a, const PortMap &b) {
  return a.proto == b.proto && a.hostLo <= b.hostHi && b.hostLo <= a.hostHi;
}

std::string parsePortRange(const std::string &text, std::pair<unsigned, unsigned> &out) {
  if (!parseRange(text, out.first, out.second))
    return "'" + text + "' is not a port (1..65535) or a range lo-hi";
  return "";
}

bool hostPortsAllowed(const PortMap &m, const std::vector<std::pair<unsigned, unsigned>> &allowed) {
  for (const auto &a : allowed)
    if (m.hostLo >= a.first && m.hostHi <= a.second) return true;
  return false;
}

}
