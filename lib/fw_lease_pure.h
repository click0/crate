// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.57: shared firewall state for NAT / bridge mode, daemon-owned.
//
// Root-mode `crate run` coordinates two host-wide things through files in
// /var/run/crate (Ctx::FwSlots, Ctx::FwUsers): the ipfw rule-number SLOT
// of each running container and the refcount of containers that need
// net.inet.ip.forwarding / net.inet6.ip6.forwarding switched on. Neither
// is reachable from an unprivileged crate, so rootless NAT mode was
// refused (1.1.39). This module is the data model crated keeps instead:
// one lease per jid, reconciled against the live jails, with the
// original sysctl values remembered so the last user can restore them.
// Pure: no I/O, no sysctls — lib/fw_lease_registry.cpp adds both.

#pragma once

#include "ipfw_jail_pure.h"

#include <cstddef>
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace FwLeasePure {

// 1.1.121: the ipfw rules crated added for a lease (set_jail_fw). They
// are the lease's: release, destroy_jail and a reconcile that finds the
// jail dead remove them before the slot is free again — until 1.1.120
// the client removed them, after its lease was gone, and a client that
// died left them for the next jail drawing the slot.
struct Fw {
  bool installed = false;
  bool sharedNat = false;                        // uses the shared outbound NAT
  std::vector<unsigned> rules;                   // teardown: ipfw delete N
  std::vector<unsigned> nats;                    // teardown: ipfw nat N delete
  std::vector<IpfwJailPure::PortMap> inbound;    // the host ports it forwards
};

// 1.1.122: the pf anchor crated loaded for a lease (set_jail_pf), flushed
// with the lease like the ipfw rules above.
struct Pf {
  std::string anchor;                            // crate/<jail>; "" = none
  std::vector<IpfwJailPure::PortMap> rdr6;       // the host ports its rdr6 lines take
};

struct Entry {
  int  slot = -1;       // ipfw rule slot (>= 0) or -1 when not requested
  bool fwd4 = false;    // holds a net.inet.ip.forwarding reference
  bool fwd6 = false;    // holds a net.inet6.ip6.forwarding reference
  bool pfil = false;    // 1.1.85: holds a reference on the two bridge pfil sysctls
  Fw   fw;              // 1.1.121
  Pf   pf;              // 1.1.122
  // 1.1.144: the name of the jail the lease was taken for ("" = not
  // known: a lease from before 1.1.144, or root's book, which records
  // none). A jid is the kernel's to give again — after a reboot, or to a
  // jail made with jid=N — and up to 1.1.143 the next jail of that
  // number held a lease that was gone, with its slot, the numbers of its
  // rules and its pf anchor.
  std::string jail;
};

// 1.1.144: whether a lease's jail is still there, given the jid and the
// name it recorded (Entry::jail). crated's: a live jail at that jid,
// named so when a name was recorded (sameJail).
using LiveProbe = std::function<bool(unsigned jid, const std::string &jail)>;

// 1.1.144: is the live jail named `live` the one a lease recorded as
// `recorded`? A lease with no name is taken by its jid alone.
bool sameJail(const std::string &recorded, const std::string &live);

// 1.1.144: a name the book keeps: 1..255 bytes, no control byte (the
// file is tab-separated lines). Another is not recorded.
bool storableJailName(const std::string &name);

struct State {
  std::map<unsigned, Entry> leases;   // jid -> lease
  // Value of the sysctl before the daemon switched it on for the first
  // user; -1 = the daemon has not touched it (nobody holds a reference,
  // or it was already 1 when the first user arrived).
  int orig4 = -1;
  int orig6 = -1;
  // 1.1.83: net.inet6.ip6.rfc6204w3, switched on together with IPv6
  // forwarding — a forwarding host otherwise drops the default router of
  // every RA (FreeBSD's nd6_ra_input), i.e. its own IPv6 default route.
  int origRa6 = -1;
  // 1.1.85: net.link.bridge.pfil_member / pfil_local_phys, switched on
  // for bridge jails with a `firewall:` policy when crate.yml says
  // firewall_bridge_pfil: true (pf sees a bridge member's packets on
  // the member only with both).
  int origPfilMember = -1;
  int origPfilLocal = -1;
  // 1.1.121: the shared outbound NAT instance crated set up (its rule
  // and instance numbers), empty while it is not up. It goes with the
  // last lease whose rules use it.
  std::vector<unsigned> sharedRules;
  std::vector<unsigned> sharedNats;
};

struct Counts {
  unsigned fwd4 = 0;
  unsigned fwd6 = 0;
  unsigned slots = 0;   // 1.1.83: leases that hold a slot — the NAT-mode jails
  unsigned pfil = 0;    // 1.1.85
};

// What an acquire/release/reconcile changed about the shared sysctls.
struct Transition {
  bool first4 = false;   // fwd4 refcount went 0 -> 1
  bool last4  = false;   // fwd4 refcount went 1 -> 0
  bool first6 = false;
  bool last6  = false;
  bool firstPfil = false;   // 1.1.85
  bool lastPfil  = false;
};

// ipfw rule layout (lib/run_net.cpp): IN rules 10000..29999 and OUT rules
// 50000..64999, `slot * slotSize(10)` inside each — 1500 slots fit the
// OUT range. The daemon refuses an acquire beyond this with a clear
// error instead of handing out a slot that would collide.
constexpr int kMaxSlots = 1500;
// 1.1.127 (the privops audit): root's `crate run` never goes through
// crated (it has no privops socket at euid 0) and keeps its own slot
// book (Ctx::FwSlots); crated kept this one. Both counted from 0, so a
// tenant's set_jail_fw deleted and rewrote the rule numbers of a root
// jail in the same slot. Root takes the slots below kCratedFirstSlot,
// crated the ones from it up.
constexpr int kCratedFirstSlot = 750;
// 1.1.83: FreeBSD's JAIL_MAX. parse() took jids up to 65535 only, so a
// lease of a later jail was written and then refused at the next start
// of crated ("bad field value").
constexpr long long kMaxJid = 999999;

Counts counts(const State &s);

// Lowest slot >= 0 not held by any lease, or -1 when all are taken.
int lowestFreeSlot(const State &s, int maxSlots = kMaxSlots, int minSlot = 0);

// Acquire (or re-acquire — idempotent per jid: an existing lease keeps
// its slot and gains any newly requested references). `out` is the lease
// after the call. Returns false with `err` set only when a slot was
// requested and none is free.
// 1.1.144: `jail` — the name of the jail at `jid`, recorded when the
// lease has none and the name is storable. A lease of another jail at
// that jid is the reconcile's to drop first (FwLeaseRegistry::acquire).
bool acquire(State &s, unsigned jid, bool wantSlot, bool want4, bool want6,
             Entry &out, Transition &t, std::string &err, bool wantPfil = false,
             int minSlot = 0,   // 1.1.127: crated's book starts at kCratedFirstSlot
             const std::string &jail = "");

// Release everything held by `jid`. `found` tells whether a lease
// existed. The transition reports last4/last6 when the counts hit zero.
Transition release(State &s, unsigned jid, bool &found);

// Drop every lease whose jid `isLive` rejects. `dropped` receives the
// count; the transition reports last4/last6 when the counts hit zero.
// 1.1.121: `droppedEntries`, when given, receives what was dropped (its
// firewall rules are still to be removed).
// 1.1.144: `isLive` gets the name the lease recorded too.
Transition reconcile(State &s, const LiveProbe &isLive,
                     size_t &dropped,
                     std::vector<std::pair<unsigned, Entry>> *droppedEntries = nullptr);

// 1.1.121: leases whose installed rules use the shared NAT.
unsigned sharedNatUsers(const State &s);
// 1.1.124: leases other than `exceptJid` that hold a slot and whose jid
// `isOwners` accepts.
unsigned slotsHeldBy(const State &s, const std::function<bool(unsigned jid)> &isOwners,
                     unsigned exceptJid);
// 1.1.121: the jid of another lease that already forwards a host port
// `m` claims (same proto, ranges intersect), or 0.
// 1.1.122: its rdr6 lines (pf) count too.
unsigned inboundClash(const State &s, unsigned jid, const IpfwJailPure::PortMap &m);

// 1.1.122: "crate/<name>", the name a jail's (1..255 of [A-Za-z0-9_.-],
// not starting with '.' or '-').
bool isJailAnchor(const std::string &anchor);

// 1.1.127 (the privops audit): the anchor crated loads for a jail. A
// per-user caller's is crate/<name>_u<uid>: root's runs name their anchor
// crate/<spec>_pid<pid>, and a tenant that named its own jail
// <spec>_pid<pid> (root's had no name then) had set_jail_pf replace
// root's anchor and flush_pf_anchor flush it. Root's anchors end in
// _pid<digits>, a tenant's in _u<digits> — neither can be the other.
std::string jailAnchor(const std::string &jailName, bool perUser, unsigned long uid);

// 1.1.127: the jail name and uid of a per-user anchor, given the part
// after "crate/" ("<jail>_u<uid>"); false for any other.
bool tenantAnchor(const std::string &rest, std::string &jail, unsigned long &uid);
// 1.1.154: whether that part is the anchor of the running jail `jailName`,
// root's or a per-user one.
bool isAnchorOf(const std::string &rest, const std::string &jailName);

// On-disk form (TSV):
//   # crate fw leases v1
//   orig4\t<int>\torig6\t<int>[\torigra6\t<int>[\torigpfm\t<int>\torigpfl\t<int>]]
//   <jid>\t<slot>\t<fwd4 0|1>\t<fwd6 0|1>[\t<pfil 0|1>]
// origra6: 1.1.83. origpfm / origpfl and the lease's fifth field: 1.1.85,
// written only when a lease holds a pfil reference — a file without one
// is still readable by an older crated.
// 1.1.121, after the leases, only when crated installed rules:
//   sharednat\t<rules csv>\t<nats csv>
//   fw\t<jid>\t<shared 0|1>\t<rules csv|->\t<nats csv|->\t<inbound port maps|->
// 1.1.122, likewise:
//   pf\t<jid>\t<anchor>\t<rdr6 port maps|->
// 1.1.144, for a lease that recorded its jail:
//   jail\t<jid>\t<name>
std::string serialize(const State &s);
bool parse(const std::string &text, State &out, std::string &err);

}
