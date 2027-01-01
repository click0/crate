// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for auto-firewall rule generation (0.8.0).
//
// When `mode: auto` (0.7.18) allocates an IP from the network pool
// (0.7.17), the jail also needs an SNAT rule to actually reach the
// outside world — without that, a packet leaves the jail with a
// 10.66.0.x source address that never gets translated, and replies
// can't be routed back. Pre-0.8.0 operators wrote pf.conf entries
// by hand:
//
//   nat on em0 inet from 10.66.0.0/24 to ! 10.66.0.0/24 -> (em0)
//
// This module formats those rules per-jail (one rule per allocated
// IP) for loading into the existing per-jail pf anchor
// `crate/<jailname>`. PfctlOps::addRules + flushRules already
// cover the lifecycle.
//
// Pure: no shell-out, no system probing. Detection of the external
// interface and pf-vs-ipfw is in lib/auto_fw.cpp.
//

#include "ipfw_jail_pure.h"   // 1.1.122: PortMap (composeJailAnchor)

#include <set>
#include <string>
#include <vector>

namespace AutoFwPure {

// Validate the external interface name a jail's SNAT rule will pin
// to (host-side). Same rules as Util::validIfaceName but inlined
// here so this module stays standalone:
//   - 1..15 chars (FreeBSD IFNAMSIZ minus terminator)
//   - alnum + '.' (for vlan0.100) + '_'
//   - no shell metacharacters, no whitespace
// Returns "" on success.
std::string validateExternalIface(const std::string &iface);

// Validate a jail-side IPv4 address as it appears in an SNAT rule.
// We accept dotted-quad with optional `/<prefix>` suffix because
// pf rules accept both "10.66.0.5" and "10.66.0.0/24".
//   - 1..18 chars
//   - digits + dots + optional slash + digits
// Detailed CIDR validation is in IpAllocPure; here we just gate
// against shell injection / weird input.
std::string validateRuleAddress(const std::string &addr);

// Format the SNAT rule for one jail. Output:
//
//   nat on <externalIface> inet from <jailAddr> to ! <jailAddr> -> (<externalIface>)
//
// The "to !<jailAddr>" exclusion prevents NAT'ing intra-jail
// traffic — replies between two jails on the same bridge stay on
// the bridge instead of being source-NAT'd to the host's address.
//
// Caller is responsible for invoking the validators above first.
// The format helper itself does no validation (purely string-
// formatting) so a typo in the validator surfaces in tests rather
// than as a malformed pf rule at runtime.
std::string formatSnatRule(const std::string &externalIface,
                           const std::string &jailAddr);

// Format a single per-jail SNAT line so it can be injected into
// the pf anchor crate/<jailname>. Trailing newline included so
// multiple lines concat cleanly.
// A jail's `firewall:` policy as pf rules.
// 1.1.74 scoped every rule to the jail's own address (`from <jail
// ip>`); before that it ended in `pass all` / `block drop all`, which
// the host evaluates for ITS packets too.
// 1.1.84: scoped on the jail's HOST-SIDE INTERFACES instead (`in quick
// on epair<N>a`). An address is the jail's to change — root in a vnet
// jail runs ifconfig on its own interface — and with another address
// of the subnet a bridged jail was past every rule; the host's end of
// the epair is not the jail's to touch. Per interface: block-ip
// (validated CIDRs), the allowed ports, and for `default: block` a
// block of everything else the jail sends, after the three ICMPv6
// neighbour-discovery types an IPv6 interface cannot do without (no
// state) and, with `dhcp`, the lease renewal (udp 68 -> 67). `default:
// allow` adds no rule — the host's ruleset decides. Replies to what
// the host let in go out on the interface and are not touched. "" with
// `err` set on a bad block-ip entry, port or interface name, or when
// there is no interface.
// 1.1.74: a firewall/block-ip entry — an IPv4/IPv6 address or CIDR
// ("" when fine). It went into the pf text unchecked.
std::string validatePolicyCidr(const std::string &cidr);
std::string composeFirewallPolicyRules(const std::vector<std::string> &blockIp,
                                       const std::vector<unsigned> &allowTcp,
                                       const std::vector<unsigned> &allowUdp,
                                       const std::string &defaultPolicy,
                                       const std::vector<std::string> &hostIfaces, bool dhcp,
                                       std::string &err);

// 1.1.84: what keeps pf from seeing a bridge member's packets on the
// member itself — "" when it does. pfil_member lets pf filter frames
// the bridge forwards; pfil_local_phys, with it, the ones addressed to
// the host (a jail's default gateway on the bridge). Both are 0 on
// FreeBSD 14.
std::string bridgePolicyMissingSysctls(int pfilMember, int pfilLocalPhys);

std::string formatSnatAnchorLine(const std::string &externalIface,
                                 const std::string &jailAddr);

// --- Port-forward (rdr) rules (0.8.1) ---

// Validate the proto field for an rdr rule. Returns "" on success,
// human-readable error otherwise. Accepted: "tcp", "udp".
std::string validateProto(const std::string &proto);

// Validate a port number for an rdr rule (1..65535). Returns "" on
// success.
std::string validatePort(unsigned port);

// Format a single rdr rule. The host-side and jail-side ports can
// be either single ports (a == b) or ranges (a < b). Output:
//
//   rdr on em0 inet proto tcp from any to (em0) port 8080 -> 10.66.0.5 port 80
//   rdr on em0 inet proto tcp from any to (em0) port 8080:8090 -> 10.66.0.5 port 80:90
//
// Range/single decision is per-side: the spec parser produces
// `pair<unsigned,unsigned>` host + jail tuples where first==second
// for a single port and first<second for a range. We mirror that
// in the rule output by switching to "X:Y" syntax only when needed.
//
// Caller is responsible for invoking the validators above first.
std::string formatRdrRule(const std::string &externalIface,
                          const std::string &proto,
                          unsigned hostPortLo, unsigned hostPortHi,
                          const std::string &jailAddr,
                          unsigned jailPortLo, unsigned jailPortHi);

// Same with trailing newline for clean line concatenation.
std::string formatRdrAnchorLine(const std::string &externalIface,
                                const std::string &proto,
                                unsigned hostPortLo, unsigned hostPortHi,
                                const std::string &jailAddr,
                                unsigned jailPortLo, unsigned jailPortHi);

// 1.1.83: NAT-mode `ipv6: true`. The jail's address is a unique-local
// one, so nothing beyond the host answers it untranslated. pf lines for
// the jail's anchor:
//   nat on <ext> inet6 from <jail6> to any -> <host6>
//   rdr inet6 proto <p> from any to <host6> port <h> -> <jail6> port <j>
// The rdr names no interface: a neighbour jail reaches the forwarded
// port as well. Both return "" when an address is not IPv6, the
// interface name is bad or a port is out of range.
//
// 1.1.177: the nat line goes where `outbound:` lets the jail go. `dest`
// is "" (anywhere: the list has wan and lan), "lan" (to the host's IPv6
// network `lan6` alone) or "wan" (anywhere but it):
//   nat on <ext> inet6 from <jail6> to <lan6> -> <host6>
//   nat on <ext> inet6 from <jail6> to ! <lan6> -> <host6>
// It was `to any` with wan in the list and no line without: `lan` alone
// left the jail's unique-local address on the LAN, which has no route
// back to it. And `to any` with wan alone translated what goes to the
// LAN too — ipfw has the ban of the LAN, on the way out, and where pf
// comes before it there the packet is no longer the jail's. "" as well
// when `dest` is none of the three or `lan6` is not an IPv6 network.
std::string formatSnat6AnchorLine(const std::string &externalIface,
                                  const std::string &jailAddr6,
                                  const std::string &hostAddr6,
                                  const std::string &dest = "",
                                  const std::string &lan6 = "");
// 1.1.177: whether a NAT-mode jail's IPv6 is translated at all, and
// `dest` for the line above, from what its `outbound:` has.
bool nat66Dest(bool wan, bool lan, std::string &dest);
std::string formatRdr6AnchorLine(const std::string &proto,
                                 const std::string &hostAddr6,
                                 unsigned hostPortLo, unsigned hostPortHi,
                                 const std::string &jailAddr6,
                                 unsigned jailPortLo, unsigned jailPortHi);

// --- ipfw alternative backend (0.8.2) ---
//
// Operators using ipfw instead of pf get the same auto-fw via
// `ipfw nat` instances. Each jail gets its own NAT instance id
// (derived from JID) and one rule that activates it.
//
// Conventions (1.1.38 layout):
//   natIdFor(jid)          = 30000 + jid        (jid <= 9999)
//   ruleIdFor(jid)         = 40000 + 2*jid
//   loopbackRuleIdFor(jid) = 40001 + 2*jid
//   (high numbers leave the low ranges for operator-defined rules.)
// The pre-1.1.38 layout (40000+jid / 41000+jid) collided once a host
// had created ~1000 jails: ruleIdFor(1000) == loopbackRuleIdFor(0).
//
// We use SHELL ARGV form here (matching how `lib/throttle_pure.cpp`
// builds ipfw invocations) — much simpler than parsing an
// ipfw.conf chunk like pf needs.

unsigned natIdForJail(int jid);
unsigned ruleIdForJail(int jid);

// 0.8.39 (bug#239590): rule ID for the host-loopback hairpin NAT
// rule; adjacent to the main rule since 1.1.38.
unsigned loopbackRuleIdForJail(int jid);

// 1.1.38: "" when all three ids for `jid` fit their ranges (1..9999),
// otherwise the reason. run.cpp refuses the ipfw auto-fw path (with a
// warning, not a failed run) instead of emitting colliding ids.
std::string validateIpfwIdsForJid(int jid);

// 1.1.38: pf introspection parsers shared by run.cpp (rdr collision
// warning) and clean.cpp (stale anchor sweep).
//
// `pfctl -a crate -s Anchors` -> jail names of the nested per-jail
// anchors ("crate/<name>" -> "<name>"); root "crate" and deeper
// nesting are ignored.
std::vector<std::string> parseCrateAnchorJailNames(const std::string &pfctlAnchorsOutput);

// 1.1.82: the pf.conf lines, of the three that make pf evaluate crate's
// per-jail anchors, that the main ruleset lacks — from `pfctl -sr`
// (filter) and `pfctl -sn` (translation) output. Empty when all three
// are there.
std::vector<std::string> missingCrateAnchorLines(const std::string &filterRules,
                                                 const std::string &natRules);

// `pfctl -a 'crate/*' -sn` -> the host-side port (range) of every rdr
// rule, with its protocol. Accepts the normalised "port = N" and
// "port N:M" spellings.
struct RdrHostPort {
  std::string proto;   // "tcp" | "udp"
  unsigned lo = 0, hi = 0;
};
std::vector<RdrHostPort> parseRdrHostPorts(const std::string &pfctlNatOutput);

// True when [lo,hi] for `proto` overlaps any entry of `taken`.
bool rdrHostPortTaken(const std::vector<RdrHostPort> &taken, const std::string &proto,
                      unsigned lo, unsigned hi);

// 1.1.181: what pf remembers of a jail. Flushing an anchor removes its
// rules; the states they made stay, and the next jail on that epair
// number has the same addresses — a packet of its own with the ports
// of such a state was translated by it, ahead of whatever holds the new
// jail (seen in the smoke of 1.1.180). So the anchor's states go with
// it, found by the addresses its translation rules name.
//
// `pfctl -a <anchor> -sn` -> the single hosts that the nat rules
// translate (`from <host>`) and the rdr rules forward to (`-> <host>`):
// a jail's own addresses. Networks, tables, `any` and interface names
// are not taken — nothing is killed by a guess.
struct TranslatedHosts {
  std::vector<std::string> sources;   // of nat rules
  std::vector<std::string> targets;   // of rdr rules
  std::vector<std::string> all() const;   // both, each once
};
TranslatedHosts parseTranslatedHosts(const std::string &pfctlNatOutput);

// The pfctl(8) arguments (after the program's name) that kill the
// states of one address: those it starts (`-k <a>`), those that reach
// it (`-k <any> -k <a>`) and those a nat rule translated from it
// (`-k nat -k <a>`: the address before translation). Empty when `addr`
// is not an address.
std::vector<std::vector<std::string>> stateKillArgs(const std::string &addr);

// pfctl(8) has no -k for a state whose destination was translated (an
// rdr's: it is keyed by the host's address and the peer's). Those are
// found in `pfctl -ss -vv` by the address in their line and killed by
// id (`-k id -k <id>`): the ids of the states that name one of `addrs`.
std::vector<std::string> stateIdsNaming(const std::string &pfctlStatesVerbose,
                                        const std::vector<std::string> &addrs);

// Validate the NAT instance id range. Returns "" on success.
// Caller passes the result of natIdForJail; this is a sanity belt.
std::string validateIpfwNatId(unsigned id);

// Build argv for `ipfw nat <id> config if <iface>` — installs the
// NAT instance for outbound translation. No port redirects in this
// release (port-forward via ipfw is deferred to 0.8.3).
std::vector<std::string> buildIpfwNatConfigArgv(unsigned natId,
                                                const std::string &externalIface);

// 0.8.3: one redir_port clause for the ipfw nat config command.
// Mirrors the spec's inboundPortsTcp/Udp pair shape.
struct RedirPort {
  std::string proto;        // "tcp" or "udp"
  unsigned    hostPortLo = 0;
  unsigned    hostPortHi = 0;
  std::string jailAddr;     // "10.66.0.5"
  unsigned    jailPortLo = 0;
  unsigned    jailPortHi = 0;
};

// Build argv for the full nat config including redirects:
//
//   ipfw nat <natId> config if <iface>
//     redir_port tcp 10.66.0.5:80 8080
//     redir_port udp 10.66.0.5:5000-5099 5000-5099
//     ...
//
// (All on one ipfw invocation — chains of `redir_port` are part of
// the same nat config command.) Empty `redirs` is equivalent to
// the SNAT-only buildIpfwNatConfigArgv form.
//
// Range form is emitted only when lo != hi (per side independently),
// matching the pf rdr behaviour from 0.8.1.
std::vector<std::string> buildIpfwNatConfigWithRedirsArgv(
  unsigned natId,
  const std::string &externalIface,
  const std::vector<RedirPort> &redirs);

// Build argv for the rule that activates the NAT for the jail's
// outbound traffic:
//   ipfw add <ruleId> nat <natId> ip from <jailAddr> to any out via <iface>
std::vector<std::string> buildIpfwNatRuleArgv(unsigned ruleId,
                                              unsigned natId,
                                              const std::string &jailAddr,
                                              const std::string &externalIface);

// Build argv for cleanup at jail teardown:
//   ipfw delete <ruleId>
//   ipfw nat <natId> delete
std::vector<std::string> buildIpfwRuleDeleteArgv(unsigned ruleId);
std::vector<std::string> buildIpfwNatDeleteArgv(unsigned natId);

// 0.8.39 (bug#239590): rule that loops host-self TCP traffic
// through the jail's NAT instance, so `nc <host-LAN-IP> <hostPort>`
// from the host itself reaches the jail's <jailPort> — same as
// from another LAN host. Without this rule, host-self traffic
// takes the kernel's lo0 shortcut and never traverses the
// external interface, so the existing redir_port table never
// gets a chance to translate.
//   ipfw add <ruleId> nat <natId> tcp from me to me
// UDP host-loopback isn't covered here; operators rarely need it
// (DNS / discovery protocols don't typically loopback this way).
std::vector<std::string> buildIpfwHostLoopbackNatArgv(unsigned ruleId,
                                                     unsigned natId);

// 0.8.37: orphan-rule scan helpers, used by `crate doctor`
// (warn-only since 0.8.14) and `crate clean` (delete since this
// release). Pure parsers — no shell-out — so the same logic
// drives both surfaces.

// Parse `ipfw -q list` output and return rule numbers in the
// auto-fw reserved range (40000..49999) whose derived jid
// ((rulenum - 40000) / 2, 1.1.38 layout) is NOT in `runningJids`.
// 1.1.148: only that layout's rules, each `nat <30000..39999> ...`; the
// range is where a stack's network_policy (allow / deny) lives now.
// Tolerates blank lines, lines without a leading numeric (skipped),
// CRLF.
std::vector<unsigned> pickOrphanIpfwRulesByJid(
  const std::string &ipfwListOutput,
  const std::set<int> &runningJids);

// (The throttle's binds, 20000..29999, and pipes: ThrottlePure::leftoversBut
// since 1.1.161.)

// Parse `ipfw nat list` output and return NAT instance numbers
// in the auto-fw range (30000..39999) whose derived jid
// (natId - 30000) is NOT in `runningJids`. ipfw nat list
// formats each instance on a "ipfw nat <id> config ..." line.
std::vector<unsigned> pickOrphanIpfwNatIds(
  const std::string &ipfwNatListOutput,
  const std::set<int> &runningJids);

// 1.1.122 (TODO §1 HIGH): the whole text of a jail's pf anchor
// crate/<jail>, from values, not from text: what crated loads for the
// set_jail_pf verb and what crate(1) loads itself without crated. In
// pf's order — translation (the bridge SNAT line, the NAT66 line, the
// rdr6 lines), then the `firewall:` policy on the jail's host-side
// interfaces. Every address and name is checked; "" with `err` set when
// one is bad or there is nothing to load.
struct JailAnchor {
  // bridge jail on the network pool: SNAT through the host's interface
  std::string extIface;
  std::string snatIp;                         // the jail's IPv4 ("" = no SNAT)
  // NAT mode with ipv6: NAT66 to the host's global address
  std::string ext6, host6;
  std::string jail6;                          // the jail's ULA ("" = no NAT66)
  bool out6 = false;                          // the nat line (outbound)
  std::string out6To, lan6;                   // 1.1.177: formatSnat6AnchorLine's dest and lan6
  std::vector<IpfwJailPure::PortMap> rdr6;    // forwarded host ports
  // the `firewall:` policy (composeFirewallPolicyRules)
  bool policy = false;
  std::vector<std::string> ifaces, blockIp;
  std::vector<unsigned> allowTcp, allowUdp;
  std::string policyDefault;                  // "block" | "allow"
  bool dhcp = false;
};
std::string composeJailAnchor(const JailAnchor &a, std::string &err);

// 1.1.128 (TODO §1 HIGH): the pf side of IpfwJailPure::epairIsolation —
// crated's anchor crate/-iso-<iface> for a per-user caller's epair half
// on the host (its other half in a jail) or its own bridge. The name
// sorts before every jail's anchor under `anchor "crate/*"` (no jail
// anchor starts with '-'), it ends in neither _pid<N> (a root run's) nor
// _u<uid> (a tenant's), so no tenant can flush it.
std::string isolationAnchor(const std::string &iface);
// The interface of an isolation anchor, given the part after "crate/";
// "" for any other.
std::string isolationAnchorIface(const std::string &name);
// An epair half: the jail sends as itself (RunPure::epairIp4 / epairIp6
// of the other half; IPv6 link-local and :: pass for neighbour
// discovery, tagged CRATE_ISO6 by `match` rules), and nothing from its
// address leaves through another epair. pf here has no received-on, so
// the second part goes by the address the first part pins.
// 1.1.147: with `poolBridge` ("" = none) nothing passes between the jail
// and the network_pool bridge either (IpfwJailPure::epairIsolation).
std::string composeEpairIsolation(const std::string &hostHalf, std::string &err,
                                  const std::string &poolBridge = "");
// 1.1.147: the pf side of IpfwJailPure::poolIsolation, in the anchor of
// the pool bridge: what came in through the bridge is tagged CRATE_POOL
// and does not go out through it to an address of the pool. Not for a
// host with net.link.bridge.pfil_bridge on: pf then sees the frames the
// bridge carries at layer 2 in and out on it as well.
std::string composePoolIsolation(const std::string &poolBridge, const std::string &net4,
                                 const std::string &net6, std::string &err);
// A tenant's own bridge: nothing in through it reaches the host.
std::string composeBridgeIsolation(const std::string &bridge, std::string &err);

} // namespace AutoFwPure
