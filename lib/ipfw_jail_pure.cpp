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
  if (slot >= kMaxSlots || l.inRule(slot) >= l.outBase || l.out6Rule(slot) > kMaxRule)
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

std::string natMode(const Layout &l, const Host &h, const NatJail &j, Plan &out) {
  out = Plan();
  if (auto e = checkHost(h); !e.empty()) return e;
  if (auto e = checkSlot(l, j.slot); !e.empty()) return e;
  if (!NetAddrPure::isV4(j.ip)) return "jail address '" + j.ip + "' is not IPv4";
  if (!j.ip6.empty() && !NetAddrPure::isV6(j.ip6)) return "jail address '" + j.ip6 + "' is not IPv6";
  for (const auto &m : j.inbound)
    if (auto e = checkMap(m); !e.empty()) return e;

  const auto inS = std::to_string(l.inRule(j.slot));
  const auto outS = std::to_string(l.outRule(j.slot));
  const auto sharedS = std::to_string(l.sharedNat());

  // 1.1.125: the jail sends as itself and to no other jail
  if (!j.isolateEpair.empty()) {
    unsigned unit = 0;
    if (!RunPure::epairUnit(j.isolateEpair, unit) || j.isolateEpair.back() != 'a')
      return "epair '" + j.isolateEpair + "' is not a host-side half epair<N>a";
    const auto &e = j.isolateEpair;
    add(out, {"add", inS, "deny", "ip4", "from", "not", j.ip, "to", "any", "in", "recv", e});
    add(out, {"add", inS, "deny", "ip6", "from", "not",
              (j.ip6.empty() ? std::string() : j.ip6 + ",") + "fe80::/10,::/128",
              "to", "any", "in", "recv", e});
    add(out, {"add", inS, "deny", "ip", "from", "any", "to", "any", "out", "recv", e, "xmit", "epair*"});
    noteRule(out, l.inRule(j.slot));
  }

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
        add(out, {"add", inS, "nat", inS, m.proto, "from", j.ip, rangeStr(m.jailLo, m.jailHi),
                  "to", "any", "out", "xmit", h.iface});
      }
    noteRule(out, l.inRule(j.slot));
  }

  if (!j.outbound) return "";
  out.sharedNat = true;

  // OUT: the resolver, then the bans, then the NAT
  if (j.outDns && !h.nameserver.empty()) {
    add(out, {"add", outS, "nat", sharedS, "udp", "from", j.ip, "to", h.nameserver, "53",
              "out", "xmit", h.iface});
    add(out, {"add", outS, "allow", "udp", "from", j.ip, "to", h.nameserver, "53"});
  }
  add(out, {"add", outS, "deny", "udp", "from", j.ip, "to", "any", "53"});
  if (!j.outHost)
    add(out, {"add", outS, "deny", "ip", "from", j.ip, "to", "me"});
  if (!j.outLan)
    add(out, {"add", outS, "deny", "ip", "from", j.ip, "to", h.lan});
  add(out, {"add", outS, "nat", sharedS, "all", "from", j.ip, "to", "any", "out", "xmit", h.iface});
  noteRule(out, l.outRule(j.slot));

  // IPv6: no NAT (pf translates it, run.cpp) — the same bans
  if (!j.ip6.empty()) {
    const auto o6 = std::to_string(l.out6Rule(j.slot));
    const auto &if6 = h.iface6.empty() ? h.iface : h.iface6;
    if (j.outDns)
      add(out, {"add", o6, "allow", "udp", "from", j.ip6, "to", "any", "53"});
    add(out, {"add", o6, "deny", "udp", "from", j.ip6, "to", "any", "53"});
    if (!j.outHost)
      add(out, {"add", o6, "deny", "ip6", "from", j.ip6, "to", "me6"});
    if (!j.outLan && !h.lan6.empty())
      add(out, {"add", o6, "deny", "ip6", "from", j.ip6, "to", h.lan6});
    add(out, {"add", o6, "allow", "ip6", "from", j.ip6, "to", "any", "out", "xmit", if6});
    add(out, {"add", o6, "allow", "ip6", "from", "any", "to", j.ip6, "in", "recv", if6});
    noteRule(out, l.out6Rule(j.slot));
  }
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
