// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "auto_fw_pure.h"
#include "netaddr_pure.h"
#include "run_pure.h"   // 1.1.128: epairUnit / epairIp4 / epairIp6

#include <sstream>
#include <utility>

namespace AutoFwPure {

namespace {

bool isAlnum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
      || (c >= '0' && c <= '9');
}

} // anon

std::string validateExternalIface(const std::string &iface) {
  if (iface.empty()) return "external interface is empty";
  if (iface.size() > 15) return "external interface name longer than 15 chars (FreeBSD IFNAMSIZ)";
  for (char c : iface) {
    bool ok = isAlnum(c) || c == '.' || c == '_';
    if (!ok)
      return "external interface contains invalid character '" + std::string(1, c) + "'";
  }
  return "";
}

std::string validateRuleAddress(const std::string &addr) {
  if (addr.empty()) return "rule address is empty";
  if (addr.size() > 18) return "rule address longer than 18 chars (max '255.255.255.255/32')";
  bool sawSlash = false;
  for (char c : addr) {
    if (c == '/') {
      if (sawSlash) return "rule address has more than one '/'";
      sawSlash = true;
      continue;
    }
    bool ok = (c >= '0' && c <= '9') || c == '.';
    if (!ok)
      return "rule address contains invalid character '" + std::string(1, c) + "'";
  }
  return "";
}

std::string formatSnatRule(const std::string &externalIface,
                           const std::string &jailAddr) {
  std::ostringstream o;
  o << "nat on " << externalIface
    << " inet from " << jailAddr
    << " to ! " << jailAddr
    << " -> (" << externalIface << ")";
  return o.str();
}

std::string validatePolicyCidr(const std::string &cidr) {
  const auto slash = cidr.find('/');
  const std::string addr = cidr.substr(0, slash);
  const std::string len = slash == std::string::npos ? "" : cidr.substr(slash + 1);
  const bool v4 = NetAddrPure::isV4(addr), v6 = NetAddrPure::isV6(addr);
  bool lenOk = slash == std::string::npos;
  if (!lenOk && !len.empty() && len.size() <= 3 && len.find_first_not_of("0123456789") == std::string::npos) {
    unsigned n = (unsigned)std::stoul(len);
    lenOk = v4 ? n <= 32 : n <= 128;
  }
  if ((!v4 && !v6) || !lenOk)
    return "firewall/block-ip: '" + cidr + "' is not an IPv4/IPv6 address or CIDR";
  return "";
}

std::string composeFirewallPolicyRules(const std::vector<std::string> &blockIp,
                                       const std::vector<unsigned> &allowTcp,
                                       const std::vector<unsigned> &allowUdp,
                                       const std::string &defaultPolicy,
                                       const std::vector<std::string> &hostIfaces, bool dhcp,
                                       std::string &err) {
  err.clear();
  if (hostIfaces.empty()) { err = "no host-side interface of the jail to scope the policy on"; return ""; }
  for (const auto &cidr : blockIp)
    if (auto e = validatePolicyCidr(cidr); !e.empty()) { err = e; return ""; }
  for (auto port : allowTcp)
    if (auto e = validatePort(port); !e.empty()) { err = "firewall/allow-tcp: " + e; return ""; }
  for (auto port : allowUdp)
    if (auto e = validatePort(port); !e.empty()) { err = "firewall/allow-udp: " + e; return ""; }
  std::ostringstream pf;
  for (const auto &ifn : hostIfaces) {
    if (auto e = validateExternalIface(ifn); !e.empty()) { err = "host-side interface '" + ifn + "': " + e; return ""; }
    const std::string on = " in quick on " + ifn;
    for (const auto &cidr : blockIp) {
      const bool v4 = NetAddrPure::isV4(cidr.substr(0, cidr.find('/')));
      pf << "block drop" << on << (v4 ? " inet" : " inet6") << " from any to " << cidr << "\n";
    }
    for (auto port : allowTcp)
      pf << "pass" << on << " proto tcp from any to any port " << port << "\n";
    for (auto port : allowUdp)
      pf << "pass" << on << " proto udp from any to any port " << port << "\n";
    if (defaultPolicy == "block") {
      // what an interface needs to stay one: neighbour discovery, and
      // the renewal of the lease it was configured from
      for (const char *type : {"neighbrsol", "neighbradv", "routersol"})
        pf << "pass" << on << " inet6 proto ipv6-icmp all icmp6-type " << type << " no state\n";
      if (dhcp)
        pf << "pass" << on << " inet proto udp from any port 68 to any port 67\n";
      pf << "block drop" << on << " all\n";
    }
  }
  return pf.str();
}

std::string bridgePolicyMissingSysctls(int pfilMember, int pfilLocalPhys) {
  std::string out;
  if (pfilMember == 0) out = "net.link.bridge.pfil_member=1";
  if (pfilLocalPhys == 0) out += std::string(out.empty() ? "" : " ") + "net.link.bridge.pfil_local_phys=1";
  return out;
}

std::string formatSnatAnchorLine(const std::string &externalIface,
                                 const std::string &jailAddr) {
  return formatSnatRule(externalIface, jailAddr) + "\n";
}

// --- Port-forward (rdr) ---

std::string validateProto(const std::string &proto) {
  if (proto.empty()) return "proto is empty";
  if (proto != "tcp" && proto != "udp")
    return "proto must be 'tcp' or 'udp', got '" + proto + "'";
  return "";
}

std::string validatePort(unsigned port) {
  if (port == 0)     return "port 0 is invalid";
  if (port > 65535)  return "port " + std::to_string(port) + " > 65535";
  return "";
}

namespace {

std::string formatPortToken(unsigned lo, unsigned hi) {
  if (lo == hi) return std::to_string(lo);
  std::ostringstream o;
  o << lo << ":" << hi;
  return o.str();
}

} // anon

std::string formatRdrRule(const std::string &externalIface,
                          const std::string &proto,
                          unsigned hostPortLo, unsigned hostPortHi,
                          const std::string &jailAddr,
                          unsigned jailPortLo, unsigned jailPortHi) {
  std::ostringstream o;
  o << "rdr on " << externalIface
    << " inet proto " << proto
    << " from any to (" << externalIface << ")"
    << " port " << formatPortToken(hostPortLo, hostPortHi)
    << " -> " << jailAddr
    << " port " << formatPortToken(jailPortLo, jailPortHi);
  return o.str();
}

std::string formatRdrAnchorLine(const std::string &externalIface,
                                const std::string &proto,
                                unsigned hostPortLo, unsigned hostPortHi,
                                const std::string &jailAddr,
                                unsigned jailPortLo, unsigned jailPortHi) {
  return formatRdrRule(externalIface, proto, hostPortLo, hostPortHi,
                       jailAddr, jailPortLo, jailPortHi) + "\n";
}

// An IPv6 network as pf and ipfw take it: <address>/<0..128>
static bool isNet6(const std::string &cidr) {
  const auto slash = cidr.find('/');
  if (slash == std::string::npos || !NetAddrPure::isV6(cidr.substr(0, slash))) return false;
  const std::string len = cidr.substr(slash + 1);
  if (len.empty() || len.size() > 3 || len.find_first_not_of("0123456789") != std::string::npos) return false;
  return std::stoul(len) <= 128;
}

std::string formatSnat6AnchorLine(const std::string &externalIface,
                                  const std::string &jailAddr6,
                                  const std::string &hostAddr6,
                                  const std::string &dest,
                                  const std::string &lan6) {
  if (!validateExternalIface(externalIface).empty()
      || !NetAddrPure::isV6(jailAddr6) || !NetAddrPure::isV6(hostAddr6))
    return "";
  // 1.1.177: where the jail's `outbound:` lets it go
  std::string to = "any";
  if (dest == "lan" || dest == "wan") {
    if (!isNet6(lan6)) return "";
    to = (dest == "wan" ? "! " : "") + lan6;
  } else if (!dest.empty()) {
    return "";
  }
  return "nat on " + externalIface + " inet6 from " + jailAddr6 + " to " + to + " -> " + hostAddr6 + "\n";
}

bool nat66Dest(bool wan, bool lan, std::string &dest) {
  dest = wan && lan ? "" : wan ? "wan" : "lan";
  return wan || lan;
}

std::string formatRdr6AnchorLine(const std::string &proto,
                                 const std::string &hostAddr6,
                                 unsigned hostPortLo, unsigned hostPortHi,
                                 const std::string &jailAddr6,
                                 unsigned jailPortLo, unsigned jailPortHi) {
  if (!validateProto(proto).empty()
      || !NetAddrPure::isV6(jailAddr6) || !NetAddrPure::isV6(hostAddr6)
      || !validatePort(hostPortLo).empty() || !validatePort(hostPortHi).empty()
      || !validatePort(jailPortLo).empty() || !validatePort(jailPortHi).empty()
      || hostPortLo > hostPortHi || jailPortLo > jailPortHi)
    return "";
  return "rdr inet6 proto " + proto + " from any to " + hostAddr6
       + " port " + formatPortToken(hostPortLo, hostPortHi)
       + " -> " + jailAddr6 + " port " + formatPortToken(jailPortLo, jailPortHi) + "\n";
}

// --- ipfw alternative backend ---

namespace {

// Reserved high-number ranges (matches throttle's 10000/20000 bases).
//
// 1.1.38: rule ids are 40000 + 2*jid (main) / 40001 + 2*jid (host-
// loopback hairpin). The 0.8.39 layout was 40000+jid / 41000+jid,
// which made ruleIdForJail(1000) == loopbackRuleIdForJail(0) — jids are
// monotonic per host, so after ~1000 jail creations the main rule of a
// new jail landed on the loopback id of an old one and `ipfw delete`
// at teardown removed both. The interleaved layout is collision-free
// up to jid 9999, which is also where the NAT instance range
// (30000+jid, must stay below 40000) runs out; kIpfwMaxJid pins both.
constexpr unsigned kIpfwNatBase           = 30000;
constexpr unsigned kIpfwRuleBase          = 40000;
// exclusive. 1.1.128: was 60000 — 50000 up is the slot layout's OUT range
// since 1.1.83 (the shared NAT rule 50000, slot N's 50000+10N+1/+2), and
// `crate clean` deleted every rule there whose "jid" (n-40000)/2 was not
// running: the outbound rules of every live NAT jail. The layout this
// range belongs to is not written since 1.1.83; what is left of it past
// 50000 cannot be told from a slot's rules.
constexpr unsigned kIpfwRuleRangeEnd      = 50000;
constexpr unsigned kIpfwIdMax             = 65535;  // ipfw rule numbers are 16-bit
constexpr int      kIpfwMaxJid            = 9999;

} // anon

unsigned natIdForJail(int jid) {
  // Cast through unsigned so a negative jid (which shouldn't happen
  // in practice) doesn't underflow the base.
  unsigned u = static_cast<unsigned>(jid);
  return kIpfwNatBase + u;
}

unsigned ruleIdForJail(int jid) {
  unsigned u = static_cast<unsigned>(jid);
  return kIpfwRuleBase + 2 * u;
}

unsigned loopbackRuleIdForJail(int jid) {
  // 0.8.39 (bug#239590): host-loopback NAT rule, adjacent to the main
  // rule since 1.1.38 (see the range comment above).
  unsigned u = static_cast<unsigned>(jid);
  return kIpfwRuleBase + 2 * u + 1;
}

std::string validateIpfwIdsForJid(int jid) {
  if (jid < 1) return "jid must be >= 1";
  if (jid > kIpfwMaxJid)
    return "jid " + std::to_string(jid) + " exceeds the ipfw auto-fw id space (max jid "
           + std::to_string(kIpfwMaxJid) + "): NAT instance would reach the rule range";
  return "";
}

std::string validateIpfwNatId(unsigned id) {
  if (id < kIpfwNatBase) return "ipfw NAT id below 30000 reserved range";
  if (id > kIpfwIdMax)   return "ipfw NAT id exceeds 16-bit max";
  return "";
}

std::vector<std::string> buildIpfwNatConfigArgv(unsigned natId,
                                                const std::string &externalIface) {
  return {"/sbin/ipfw", "nat", std::to_string(natId),
          "config", "if", externalIface};
}

std::vector<std::string> buildIpfwNatConfigWithRedirsArgv(
    unsigned natId,
    const std::string &externalIface,
    const std::vector<RedirPort> &redirs) {
  auto argv = buildIpfwNatConfigArgv(natId, externalIface);
  for (const auto &r : redirs) {
    // ipfw redir_port format:
    //   redir_port <proto> <jailIp>:<jailLo>[-<jailHi>] <hostLo>[-<hostHi>]
    argv.push_back("redir_port");
    argv.push_back(r.proto);
    std::string jailPortToken =
      (r.jailPortLo == r.jailPortHi)
        ? std::to_string(r.jailPortLo)
        : (std::to_string(r.jailPortLo) + "-" + std::to_string(r.jailPortHi));
    argv.push_back(r.jailAddr + ":" + jailPortToken);
    std::string hostPortToken =
      (r.hostPortLo == r.hostPortHi)
        ? std::to_string(r.hostPortLo)
        : (std::to_string(r.hostPortLo) + "-" + std::to_string(r.hostPortHi));
    argv.push_back(hostPortToken);
  }
  return argv;
}

std::vector<std::string> buildIpfwNatRuleArgv(unsigned ruleId,
                                              unsigned natId,
                                              const std::string &jailAddr,
                                              const std::string &externalIface) {
  return {"/sbin/ipfw", "add", std::to_string(ruleId),
          "nat", std::to_string(natId),
          "ip", "from", jailAddr, "to", "any",
          "out", "via", externalIface};
}

std::vector<std::string> buildIpfwRuleDeleteArgv(unsigned ruleId) {
  return {"/sbin/ipfw", "delete", std::to_string(ruleId)};
}

std::vector<std::string> buildIpfwNatDeleteArgv(unsigned natId) {
  return {"/sbin/ipfw", "nat", std::to_string(natId), "delete"};
}

std::vector<std::string> buildIpfwHostLoopbackNatArgv(unsigned ruleId,
                                                     unsigned natId) {
  // 0.8.39 (bug#239590): hairpin NAT rule for host-loopback traffic.
  // Reproducer: jail listens on 8080 with `inbound-tcp: 8080`;
  // external LAN clients connect fine, but `nc <host-LAN-IP> 8080`
  // FROM THE HOST ITSELF gets connection-refused.
  //
  // Why: the NAT-activation rule is `from <jail> to any out via em0`
  // for outbound, plus `redir_port` config that reverse-translates
  // incoming traffic on em0. Host-self packets to the host's LAN IP
  // never traverse em0 — the kernel routes them through lo0 — so
  // neither rule fires, packet hits the host's local TCP stack on
  // port 8080 (unbound), gets RST.
  //
  // Fix: this extra rule catches `from me to me` TCP and runs it
  // through the same NAT instance. The redir_port table inside
  // that NAT then matches dst-port and rewrites destination
  // address+port to the jail. udp host-loopback is intentionally
  // not handled here — operators rarely need it; tracked for a
  // followup if a real ask comes in.
  return {"/sbin/ipfw", "add", std::to_string(ruleId),
          "nat", std::to_string(natId),
          "tcp", "from", "me", "to", "me"};
}

namespace {

// Parse the leading whitespace-separated token of `line` as an
// unsigned integer. Returns -1 on non-digit / empty input.
long parseLeadingNumber(const std::string &line) {
  if (line.empty()) return -1;
  size_t i = 0;
  // Skip leading whitespace (rare in `ipfw -q list` output but be
  // defensive for `ipfw list` without -q).
  while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) i++;
  if (i >= line.size() || line[i] < '0' || line[i] > '9') return -1;
  long n = 0;
  while (i < line.size() && line[i] >= '0' && line[i] <= '9') {
    n = n * 10 + (line[i] - '0');
    i++;
    if (n > 99999) return -1;   // ipfw rule numbers are 5-digit max
  }
  return n;
}

} // anon

std::vector<unsigned> pickOrphanIpfwRulesByJid(
  const std::string &ipfwListOutput,
  const std::set<int> &runningJids) {
  std::vector<unsigned> orphans;
  std::istringstream is(ipfwListOutput);
  std::string line;
  while (std::getline(is, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    long n = parseLeadingNumber(line);
    if (n < (long)kIpfwRuleBase || n >= (long)kIpfwRuleRangeEnd) continue;
    {   // 1.1.148: a rule of that layout hands packets to its NAT instance
      std::istringstream words(line);
      std::string number, action;
      unsigned long nat = 0;
      if (!(words >> number >> action >> nat) || action != "nat"
          || nat < kIpfwNatBase || nat >= kIpfwRuleBase)
        continue;
    }
    // 1.1.38 layout: main rule 40000+2*jid, loopback 40001+2*jid. Both
    // halves of a pair map back to the same jid by integer division.
    int jid = static_cast<int>((n - kIpfwRuleBase) / 2);
    if (runningJids.count(jid) == 0)
      orphans.push_back(static_cast<unsigned>(n));
  }
  return orphans;
}

// --- 1.1.38: pf anchor / rdr introspection parsers (for run + clean) ---

std::vector<std::string> missingCrateAnchorLines(const std::string &filterRules,
                                                 const std::string &natRules) {
  auto has = [](const std::string &rules, const std::string &keyword) {
    std::istringstream is(rules);
    std::string line;
    const std::string want = keyword + " \"crate/*\"";
    while (std::getline(is, line)) {
      const auto b = line.find_first_not_of(" \t");
      if (b != std::string::npos && line.compare(b, want.size(), want) == 0) return true;
    }
    return false;
  };
  std::vector<std::string> missing;
  if (!has(natRules, "nat-anchor"))  missing.push_back("nat-anchor \"crate/*\"");
  if (!has(natRules, "rdr-anchor"))  missing.push_back("rdr-anchor \"crate/*\"");
  if (!has(filterRules, "anchor"))   missing.push_back("anchor \"crate/*\"");
  return missing;
}

std::vector<std::string> parseCrateAnchorJailNames(const std::string &pfctlAnchorsOutput) {
  // `pfctl -a crate -s Anchors` prints one nested anchor per line,
  // "  crate/<jail>" (leading whitespace varies by version). Keep the
  // part after "crate/"; ignore the root "crate" line, blanks, and
  // anything else.
  std::vector<std::string> names;
  std::istringstream is(pfctlAnchorsOutput);
  std::string line;
  while (std::getline(is, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    size_t b = line.find_first_not_of(" \t");
    if (b == std::string::npos) continue;
    size_t e = line.find_last_not_of(" \t");
    std::string tok = line.substr(b, e - b + 1);
    static const std::string kPrefix = "crate/";
    if (tok.size() <= kPrefix.size() || tok.compare(0, kPrefix.size(), kPrefix) != 0) continue;
    std::string name = tok.substr(kPrefix.size());
    if (name.find('/') != std::string::npos) continue;   // deeper nesting: not ours
    names.push_back(name);
  }
  return names;
}

// 1.1.181
namespace {

bool isHostAddress(const std::string &s) {
  return NetAddrPure::isV4(s) || NetAddrPure::isV6(s);
}

void addOnce(std::vector<std::string> &v, const std::string &s) {
  for (const auto &x : v)
    if (x == s) return;
  v.push_back(s);
}

// `addr` as a whole address in a line of `pfctl -ss`: "10.0.0.5:22",
// "fd00::5[22]", "(10.0.0.5:22)", or bare (ICMP's "10.0.0.5:1" is the
// first shape too)
bool lineNamesAddress(const std::string &line, const std::string &addr) {
  const bool v6 = addr.find(':') != std::string::npos;
  for (size_t at = line.find(addr); at != std::string::npos; at = line.find(addr, at + 1)) {
    if (at > 0 && line[at - 1] != ' ' && line[at - 1] != '(' && line[at - 1] != '\t') continue;
    const size_t end = at + addr.size();
    if (end == line.size()) return true;
    const char c = line[end];
    if (c == ' ' || c == ')' || c == '[' || c == '\t') return true;
    if (!v6 && c == ':') return true;
  }
  return false;
}

} // anon

std::vector<std::string> TranslatedHosts::all() const {
  std::vector<std::string> out = sources;
  for (const auto &t : targets) addOnce(out, t);
  return out;
}

TranslatedHosts parseTranslatedHosts(const std::string &pfctlNatOutput) {
  // normalised by pfctl, e.g.
  //   nat on em0 inet6 from fd00:c7a7:e::106 to ! 2001:db8:1::/64 -> 2001:db8:1::2
  //   nat on em0 inet from 10.66.0.5 to any -> (em0) round-robin
  //   rdr inet6 proto udp from any to 2001:db8:1::2 port = 8082 -> fd00:c7a7:e::106 port 8083
  TranslatedHosts out;
  std::istringstream is(pfctlNatOutput);
  std::string line;
  while (std::getline(is, line)) {
    std::istringstream ls(line);
    std::vector<std::string> w;
    for (std::string t; ls >> t;) w.push_back(t);
    if (w.empty()) continue;
    if (w[0] == "nat") {
      for (size_t i = 1; i + 1 < w.size(); i++)
        if (w[i] == "from") {
          if (isHostAddress(w[i + 1])) addOnce(out.sources, w[i + 1]);
          break;
        }
    } else if (w[0] == "rdr") {
      for (size_t i = 1; i + 1 < w.size(); i++)
        if (w[i] == "->") {
          if (isHostAddress(w[i + 1])) addOnce(out.targets, w[i + 1]);
          break;
        }
    }
  }
  return out;
}

std::vector<std::vector<std::string>> stateKillArgs(const std::string &addr) {
  if (!isHostAddress(addr)) return {};
  const std::string any = NetAddrPure::isV4(addr) ? "0.0.0.0/0" : "::/0";
  return {{"-k", addr}, {"-k", any, "-k", addr}, {"-k", "nat", "-k", addr}};
}

std::vector<std::string> stateIdsNaming(const std::string &pfctlStatesVerbose,
                                        const std::vector<std::string> &addrs) {
  // `pfctl -ss -vv`: a state's line starts in the first column, its
  // details are indented —
  //   all udp 2001:db8:1::2[8082] (fd00:c7a7:e::106[8083]) <- 2001:db8:1::1[40000]   NO_TRAFFIC:SINGLE
  //      age 00:00:01, expires in 00:00:59, 1:0 pkts, 63:0 bytes, rule 0
  //      id: 000000006594d7a1 creatorid: 6f3c2a10
  std::vector<std::string> out;
  std::istringstream is(pfctlStatesVerbose);
  std::string line;
  bool wanted = false;
  while (std::getline(is, line)) {
    if (line.empty()) continue;
    if (line[0] != ' ' && line[0] != '\t') {
      wanted = false;
      for (const auto &a : addrs)
        if (isHostAddress(a) && lineNamesAddress(line, a)) { wanted = true; break; }
      continue;
    }
    if (!wanted) continue;
    std::istringstream ls(line);
    std::string t, prev;
    while (ls >> t) {
      if (prev == "id:") {
        bool hex = !t.empty() && t.size() <= 16;
        for (char c : t)
          if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) hex = false;
        if (hex) out.push_back(t);
        wanted = false;   // one id a state
        break;
      }
      prev = t;
    }
  }
  return out;
}

std::vector<RdrHostPort> parseRdrHostPorts(const std::string &pfctlNatOutput) {
  // `pfctl -sn` prints translation rules normalised, e.g.
  //   rdr on em0 inet proto tcp from any to (em0) port = 80 -> 10.66.0.5 port 80
  //   rdr on em0 inet proto udp from any to (em0) port 5000:5010 -> 10.66.0.5 port 5000:5010
  // Take the protocol and the HOST port token (the first "port " before
  // "->"). Lines without "rdr", a proto or an arrow are skipped.
  std::vector<RdrHostPort> out;
  std::istringstream is(pfctlNatOutput);
  std::string line;
  while (std::getline(is, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.find("rdr") == std::string::npos) continue;
    size_t arrow = line.find("->");
    if (arrow == std::string::npos) continue;
    std::string proto;
    if (line.find("proto tcp") != std::string::npos) proto = "tcp";
    else if (line.find("proto udp") != std::string::npos) proto = "udp";
    else continue;
    size_t p = line.find(" port ");
    if (p == std::string::npos || p > arrow) continue;
    size_t i = p + 6;
    while (i < arrow && line[i] == ' ') i++;
    if (i < arrow && line[i] == '=') { i++; while (i < arrow && line[i] == ' ') i++; }
    auto readNum = [&](unsigned &v) -> bool {
      size_t start = i;
      unsigned acc = 0;
      while (i < arrow && line[i] >= '0' && line[i] <= '9') {
        acc = acc * 10 + (unsigned)(line[i] - '0');
        if (acc > 65535) return false;
        i++;
      }
      if (i == start) return false;
      v = acc;
      return true;
    };
    RdrHostPort r;
    r.proto = proto;
    if (!readNum(r.lo)) continue;
    r.hi = r.lo;
    if (i < arrow && line[i] == ':') { i++; if (!readNum(r.hi)) continue; }
    if (r.hi < r.lo) std::swap(r.lo, r.hi);
    out.push_back(r);
  }
  return out;
}

bool rdrHostPortTaken(const std::vector<RdrHostPort> &taken, const std::string &proto,
                      unsigned lo, unsigned hi) {
  if (hi < lo) std::swap(lo, hi);
  for (const auto &t : taken)
    if (t.proto == proto && t.lo <= hi && lo <= t.hi) return true;
  return false;
}

std::vector<unsigned> pickOrphanIpfwNatIds(
  const std::string &ipfwNatListOutput,
  const std::set<int> &runningJids) {
  // `ipfw nat list` output (per FreeBSD 13+):
  //   ipfw nat 30001 config if em0 redir_port tcp 10.66.0.1:80 8080
  //   ipfw nat 30002 config if em0
  // The interesting token is the 3rd whitespace-separated field.
  std::vector<unsigned> orphans;
  std::istringstream is(ipfwNatListOutput);
  std::string line;
  while (std::getline(is, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    // Tokenize first 3 fields.
    std::istringstream ls(line);
    std::string tok1, tok2, tok3;
    if (!(ls >> tok1 >> tok2 >> tok3)) continue;
    if (tok1 != "ipfw" || tok2 != "nat") continue;
    long n = -1;
    if (!tok3.empty()) {
      n = 0;
      bool digits = true;
      for (char c : tok3) {
        if (c < '0' || c > '9') { digits = false; break; }
        n = n * 10 + (c - '0');
        if (n > 99999) { digits = false; break; }
      }
      if (!digits) n = -1;
    }
    if (n < 30000 || n >= 40000) continue;
    int jid = static_cast<int>(n) - 30000;
    if (runningJids.count(jid) == 0)
      orphans.push_back(static_cast<unsigned>(n));
  }
  return orphans;
}

// --- 1.1.122: a jail's anchor from values ---

std::string composeJailAnchor(const JailAnchor &a, std::string &err) {
  err.clear();
  std::string text;
  if (!a.snatIp.empty()) {
    if (auto e = validateExternalIface(a.extIface); !e.empty()) { err = "external interface: " + e; return ""; }
    if (!NetAddrPure::isV4(a.snatIp)) { err = "SNAT address '" + a.snatIp + "' is not IPv4"; return ""; }
    text += formatSnatAnchorLine(a.extIface, a.snatIp);
  }
  if (!a.jail6.empty()) {
    if (a.out6) {
      auto line = formatSnat6AnchorLine(a.ext6, a.jail6, a.host6, a.out6To, a.lan6);
      if (line.empty()) {
        err = "NAT66: bad interface '" + a.ext6 + "' or address ('" + a.jail6 + "', '" + a.host6 + "')";
        if (!a.out6To.empty())   // 1.1.177
          err += ", or destination '" + a.out6To + "' of the network '" + a.lan6 + "'";
        return "";
      }
      text += line;
    }
    for (const auto &m : a.rdr6) {
      auto line = formatRdr6AnchorLine(m.proto, a.host6, m.hostLo, m.hostHi, a.jail6, m.jailLo, m.jailHi);
      if (line.empty()) {
        err = "rdr6: bad " + m.proto + " forward " + std::to_string(m.hostLo) + " or address ('"
            + a.jail6 + "', '" + a.host6 + "')";
        return "";
      }
      text += line;
    }
  } else if (a.out6 || !a.rdr6.empty()) {
    err = "NAT66 lines without the jail's IPv6 address";
    return "";
  }
  if (a.policy) {
    auto rules = composeFirewallPolicyRules(a.blockIp, a.allowTcp, a.allowUdp, a.policyDefault,
                                            a.ifaces, a.dhcp, err);
    if (!err.empty()) return "";
    text += rules;
  }
  if (text.empty()) err = "nothing to load into the anchor";
  return text;
}

} // namespace AutoFwPure

// --- 1.1.128: crated's isolation anchors ---

namespace AutoFwPure {

namespace {
const char kIsolationPrefix[] = "-iso-";

bool ifaceNameOk(const std::string &n) {
  if (n.empty() || n.size() > 15) return false;   // IFNAMSIZ - 1
  for (char c : n)
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
  return true;
}
}

std::string isolationAnchor(const std::string &iface) {
  return std::string("crate/") + kIsolationPrefix + iface;
}

std::string isolationAnchorIface(const std::string &name) {
  const std::string p = kIsolationPrefix;
  if (name.size() <= p.size() || name.compare(0, p.size(), p) != 0) return "";
  const std::string iface = name.substr(p.size());
  return ifaceNameOk(iface) ? iface : "";
}

std::string composeEpairIsolation(const std::string &hostHalf, std::string &err,
                                  const std::string &poolBridge) {
  err.clear();
  if (!poolBridge.empty())
    if (err = validateExternalIface(poolBridge); !err.empty()) return "";
  unsigned unit = 0;
  if (!ifaceNameOk(hostHalf) || !RunPure::epairUnit(hostHalf, unit)
      || (hostHalf.back() != 'a' && hostHalf.back() != 'b')) {
    err = "'" + hostHalf + "' is not an epair half";
    return "";
  }
  const unsigned jailIdx = hostHalf.back() == 'a' ? 1 : 0;
  const std::string ip4 = RunPure::epairIp4(unit, jailIdx);
  const std::string ip6 = RunPure::epairIp6(unit, jailIdx);
  if (ip4.empty()) {
    err = "epair unit " + std::to_string(unit) + " is past the NAT address space";
    return "";
  }
  // IPv6: what may come in (the jail's ULA, link-local and :: for
  // neighbour discovery) is tagged, the rest dropped. Not a table: an
  // anchor that held one stays listed after its flush.
  std::ostringstream o;
  o << "match in on " << hostHalf << " inet6 from fe80::/10 to any tag CRATE_ISO6\n"
    << "match in on " << hostHalf << " inet6 from ::/128 to any tag CRATE_ISO6\n"
    << "match in on " << hostHalf << " inet6 from " << ip6 << " to any tag CRATE_ISO6\n"
    << "block drop in quick on " << hostHalf << " inet from ! " << ip4 << " to any\n"
    << "block drop in quick on " << hostHalf << " inet6 all ! tagged CRATE_ISO6\n"
    << "block drop out quick on epair inet from " << ip4 << " to any\n"
    << "block drop out quick on epair inet6 from " << ip6 << " to any\n";
  // 1.1.147: the jail's address is pinned above, and it is not on the
  // bridge: what comes in there for it is another jail's
  if (!poolBridge.empty())
    o << "block drop out quick on " << poolBridge << " inet from " << ip4 << " to any\n"
      << "block drop out quick on " << poolBridge << " inet6 from " << ip6 << " to any\n"
      << "block drop in quick on " << poolBridge << " inet from any to " << ip4 << "\n"
      << "block drop in quick on " << poolBridge << " inet6 from any to " << ip6 << "\n";
  return o.str();
}

std::string composePoolIsolation(const std::string &poolBridge, const std::string &net4,
                                 const std::string &net6, std::string &err) {
  err.clear();
  if (!ifaceNameOk(poolBridge)) {
    err = "'" + poolBridge + "' cannot name an isolation anchor (a-z, 0-9)";
    return "";
  }
  auto cidr = [](const std::string &s, bool v6) {
    const auto slash = s.find('/');
    if (slash == std::string::npos) return false;
    const std::string addr = s.substr(0, slash), len = s.substr(slash + 1);
    if (len.empty() || len.size() > 3 || len.find_first_not_of("0123456789") != std::string::npos
        || std::stoul(len) > (v6 ? 128u : 32u))
      return false;
    return v6 ? NetAddrPure::isV6(addr) : NetAddrPure::isV4(addr);
  };
  if (!cidr(net4, false)) { err = "network_pool '" + net4 + "' is not an IPv4 network"; return ""; }
  if (!net6.empty() && !cidr(net6, true)) { err = "network_pool6 '" + net6 + "' is not an IPv6 network"; return ""; }
  std::ostringstream o;
  o << "match in on " << poolBridge << " all tag CRATE_POOL\n"
    << "block drop out quick on " << poolBridge << " inet from any to " << net4 << " tagged CRATE_POOL\n";
  if (!net6.empty())
    o << "block drop out quick on " << poolBridge << " inet6 from any to " << net6 << " tagged CRATE_POOL\n";
  return o.str();
}

std::string composeBridgeIsolation(const std::string &bridge, std::string &err) {
  err.clear();
  if (!ifaceNameOk(bridge)) {
    err = "'" + bridge + "' is not an interface name";
    return "";
  }
  return "block drop in quick on " + bridge + " all\n";
}

} // namespace AutoFwPure
