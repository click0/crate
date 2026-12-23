// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "fw_lease_pure.h"
#include "fw_lease_registry.h"

#include <atf-c++.hpp>

#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace FwLeasePure;

ATF_TEST_CASE_WITHOUT_HEAD(acquire_allocates_lowest_slot_and_counts);
ATF_TEST_CASE_BODY(acquire_allocates_lowest_slot_and_counts) {
  State s;
  Entry e; Transition t; std::string err;
  ATF_REQUIRE(acquire(s, 10, true, true, false, e, t, err));
  ATF_REQUIRE_EQ(e.slot, 0);
  ATF_REQUIRE(t.first4); ATF_REQUIRE(!t.first6); ATF_REQUIRE(!t.last4);
  ATF_REQUIRE(acquire(s, 11, true, true, true, e, t, err));
  ATF_REQUIRE_EQ(e.slot, 1);
  ATF_REQUIRE(!t.first4); ATF_REQUIRE(t.first6);
  // bridge mode: forwarding only, no slot
  ATF_REQUIRE(acquire(s, 12, false, true, false, e, t, err));
  ATF_REQUIRE_EQ(e.slot, -1);
  auto c = counts(s);
  ATF_REQUIRE_EQ(c.fwd4, 3u); ATF_REQUIRE_EQ(c.fwd6, 1u);
  // re-acquire is idempotent: same slot, extra reference added
  ATF_REQUIRE(acquire(s, 10, true, true, true, e, t, err));
  ATF_REQUIRE_EQ(e.slot, 0);
  ATF_REQUIRE_EQ(counts(s).fwd6, 2u);
  ATF_REQUIRE_EQ(s.leases.size(), 3u);
  // slot reuse after release: 11 goes, next slot request gets 1
  bool found = false;
  t = release(s, 11, found);
  ATF_REQUIRE(found); ATF_REQUIRE(!t.last4); ATF_REQUIRE(!t.last6);
  ATF_REQUIRE(acquire(s, 13, true, false, false, e, t, err));
  ATF_REQUIRE_EQ(e.slot, 1);
}

ATF_TEST_CASE_WITHOUT_HEAD(release_reports_last_and_unknown);
ATF_TEST_CASE_BODY(release_reports_last_and_unknown) {
  State s;
  Entry e; Transition t; std::string err;
  ATF_REQUIRE(acquire(s, 5, true, true, true, e, t, err));
  bool found = true;
  t = release(s, 999, found);
  ATF_REQUIRE(!found); ATF_REQUIRE(!t.last4);
  t = release(s, 5, found);
  ATF_REQUIRE(found); ATF_REQUIRE(t.last4); ATF_REQUIRE(t.last6);
  ATF_REQUIRE(s.leases.empty());
  ATF_REQUIRE_EQ(lowestFreeSlot(s), 0);
}

ATF_TEST_CASE_WITHOUT_HEAD(slot_exhaustion);
ATF_TEST_CASE_BODY(slot_exhaustion) {
  State s;
  Entry e; Transition t; std::string err;
  for (int i = 0; i < kMaxSlots; i++)
    ATF_REQUIRE(acquire(s, (unsigned)(i + 1), true, false, false, e, t, err));
  ATF_REQUIRE(!acquire(s, 60000, true, false, false, e, t, err));
  ATF_REQUIRE(err.find("no free firewall slot") != std::string::npos);
  // a forwarding-only lease still works when slots are gone
  ATF_REQUIRE(acquire(s, 60000, false, true, false, e, t, err));
  ATF_REQUIRE_EQ(e.slot, -1);
}

ATF_TEST_CASE_WITHOUT_HEAD(reconcile_drops_dead_and_reports_last);
ATF_TEST_CASE_BODY(reconcile_drops_dead_and_reports_last) {
  State s;
  Entry e; Transition t; std::string err;
  acquire(s, 1, true, true, false, e, t, err);
  acquire(s, 2, true, true, true, e, t, err);
  acquire(s, 3, false, false, true, e, t, err);
  size_t dropped = 0;
  t = reconcile(s, [](unsigned jid, const std::string &) { return jid == 2; }, dropped);
  ATF_REQUIRE_EQ(dropped, 2u);
  ATF_REQUIRE(!t.last4); ATF_REQUIRE(!t.last6);   // jid 2 still holds both
  t = reconcile(s, [](unsigned, const std::string &) { return false; }, dropped);
  ATF_REQUIRE_EQ(dropped, 1u);
  ATF_REQUIRE(t.last4); ATF_REQUIRE(t.last6);
}

ATF_TEST_CASE_WITHOUT_HEAD(serialize_parse_round_trip_and_rejects);
ATF_TEST_CASE_BODY(serialize_parse_round_trip_and_rejects) {
  State s;
  Entry e; Transition t; std::string err;
  acquire(s, 7, true, true, false, e, t, err);
  acquire(s, 9, false, true, true, e, t, err);
  s.orig4 = 0; s.orig6 = -1;
  auto text = serialize(s);
  State back;
  ATF_REQUIRE(parse(text, back, err));
  ATF_REQUIRE_EQ(back.orig4, 0); ATF_REQUIRE_EQ(back.orig6, -1);
  ATF_REQUIRE_EQ(back.leases.size(), 2u);
  ATF_REQUIRE_EQ(back.leases[7].slot, 0);
  ATF_REQUIRE(back.leases[7].fwd4); ATF_REQUIRE(!back.leases[7].fwd6);
  ATF_REQUIRE_EQ(back.leases[9].slot, -1);
  ATF_REQUIRE(back.leases[9].fwd6);
  // empty / comments only
  ATF_REQUIRE(parse("", back, err)); ATF_REQUIRE(back.leases.empty());
  ATF_REQUIRE(parse("# just a comment\n", back, err));
  // rejects
  ATF_REQUIRE(!parse("7\t0\t1\n", back, err));                 // 3 fields
  ATF_REQUIRE(!parse("0\t0\t1\t0\n", back, err));              // jid 0
  ATF_REQUIRE(!parse("7\t1500\t1\t0\n", back, err));           // slot >= kMaxSlots
  ATF_REQUIRE(!parse("7\t0\t2\t0\n", back, err));              // bool out of range
  ATF_REQUIRE(!parse("7\t0\t1\t0\n7\t1\t1\t0\n", back, err));  // duplicate jid
  ATF_REQUIRE(!parse("7\t0\t1\t0\n8\t0\t1\t0\n", back, err));  // slot held twice
  ATF_REQUIRE(err.find("slot 0") != std::string::npos);
  ATF_REQUIRE(!parse("orig4\t5\torig6\t0\n", back, err));      // orig out of range

  // 1.1.83: origra6 travels with the other two; a file of 1.1.57..1.1.82
  // has no such field
  s.origRa6 = 0;
  ATF_REQUIRE(serialize(s).find("orig4\t0\torig6\t-1\torigra6\t0\n") != std::string::npos);
  ATF_REQUIRE(parse(serialize(s), back, err));
  ATF_REQUIRE_EQ(back.origRa6, 0);
  ATF_REQUIRE(parse("orig4\t0\torig6\t0\n7\t0\t1\t1\n", back, err));
  ATF_REQUIRE_EQ(back.orig6, 0); ATF_REQUIRE_EQ(back.origRa6, -1);
  ATF_REQUIRE(!parse("orig4\t0\torig6\t0\torigra6\t7\n", back, err));
  ATF_REQUIRE(!parse("orig4\t0\torig6\t0\tother\t0\n", back, err));
  // 1.1.83: jids go to JAIL_MAX, not to 65535
  ATF_REQUIRE(parse("70000\t0\t1\t0\n999999\t-1\t1\t0\n", back, err));
  ATF_REQUIRE_EQ(back.leases.size(), 2u);
  ATF_REQUIRE(!parse("1000000\t0\t1\t0\n", back, err));
  // 1.1.83: the NAT-mode jails are the leases with a slot
  State n;
  acquire(n, 1, false, true, false, e, t, err);    // a bridge jail on a pool
  ATF_REQUIRE_EQ(counts(n).fwd4, 1u); ATF_REQUIRE_EQ(counts(n).slots, 0u);
  acquire(n, 2, true, true, false, e, t, err);     // the first NAT jail
  ATF_REQUIRE_EQ(counts(n).fwd4, 2u); ATF_REQUIRE_EQ(counts(n).slots, 1u);
}

// Registry with fake sysctls: first user switches forwarding on only
// when it was 0, last user restores only what was changed, and the
// state survives a reload from disk.
ATF_TEST_CASE_WITHOUT_HEAD(registry_flips_sysctls_and_persists);
ATF_TEST_CASE_BODY(registry_flips_sysctls_and_persists) {
  std::map<std::string, int> sysctl = {{"net.inet.ip.forwarding", 0},
                                       {"net.inet6.ip6.forwarding", 1}};
  FwLeaseRegistry::SysctlIo io;
  io.get = [&sysctl](const char *n) { return sysctl.at(n); };
  io.set = [&sysctl](const char *n, int v) { sysctl.at(n) = v; };
  const char *path = "fw_leases.tsv";
  std::remove(path);
  {
    FwLeaseRegistry reg(path, io);
    FwLeaseRegistry::Result r;
    ATF_REQUIRE_EQ(reg.acquire(41, true, true, true, r), std::string());
    ATF_REQUIRE_EQ(r.slot, 0);
    ATF_REQUIRE_EQ(r.fwd4Users, 1u); ATF_REQUIRE_EQ(r.fwd6Users, 1u);
    ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);     // switched on
    ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 1);   // was already on
    ATF_REQUIRE_EQ(reg.acquire(42, false, true, false, r), std::string());
    ATF_REQUIRE_EQ(r.slot, -1);
    ATF_REQUIRE_EQ(r.fwd4Users, 2u);
  }
  // daemon restart: state reloaded, orig4 remembered as 0
  {
    FwLeaseRegistry reg(path, io);
    ATF_REQUIRE_EQ(reg.size(), 2u);
    auto r = reg.release(41);
    ATF_REQUIRE(r.released);
    ATF_REQUIRE_EQ(r.fwd4Users, 1u); ATF_REQUIRE_EQ(r.fwd6Users, 0u);
    ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 1);   // not ours to restore
    ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);     // 42 still holds it
    r = reg.release(42);
    ATF_REQUIRE(r.released);
    ATF_REQUIRE_EQ(r.fwd4Users, 0u);
    ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 0);     // restored
    r = reg.release(42);
    ATF_REQUIRE(!r.released);
    ATF_REQUIRE_EQ(reg.size(), 0u);
  }
  // reconcile restores too: lease taken, jail "dies", probe drops it
  {
    FwLeaseRegistry reg(path, io);
    FwLeaseRegistry::Result r;
    ATF_REQUIRE_EQ(reg.acquire(50, true, true, false, r), std::string());
    ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
    reg.setLiveProbe([](unsigned, const std::string &) { return false; });
    ATF_REQUIRE_EQ(reg.reconcile(), 1u);
    ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 0);
  }
  // a malformed file is an error the operator sees
  {
    FILE *f = std::fopen(path, "w");
    ATF_REQUIRE(f != nullptr);
    std::fputs("garbage line\n", f);
    std::fclose(f);
    bool threw = false;
    try { FwLeaseRegistry reg(path, io); } catch (const std::exception &) { threw = true; }
    ATF_REQUIRE(threw);
  }
  std::remove(path);
}

// 1.1.87: acquire reconciles dead jails before it takes a new lease, so
// a jail that died without a clean stop no longer pins forwarding / a
// slot until the next crated restart.
ATF_TEST_CASE_WITHOUT_HEAD(acquire_reconciles_dead_first);
ATF_TEST_CASE_BODY(acquire_reconciles_dead_first) {
  std::map<std::string, int> sysctl = {{"net.inet.ip.forwarding", 0}};
  FwLeaseRegistry::SysctlIo io;
  io.get = [&sysctl](const char *n) { return sysctl.at(n); };
  io.set = [&sysctl](const char *n, int v) { sysctl.at(n) = v; };
  const char *path = "fw_leases_recacq.tsv";
  std::remove(path);
  std::set<unsigned> live = {60};
  FwLeaseRegistry reg(path, io);
  reg.setLiveProbe([&live](unsigned jid, const std::string &) { return live.count(jid) != 0; });
  FwLeaseRegistry::Result r;
  // jid 60 takes a slot and ipv4 forwarding
  ATF_REQUIRE_EQ(reg.acquire(60, true, true, false, r), std::string());
  ATF_REQUIRE_EQ(r.slot, 0);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  // 60 dies uncleanly (no release). 61 arrives wanting only a slot.
  live = {61};
  ATF_REQUIRE_EQ(reg.acquire(61, true, false, false, r), std::string());
  // 60's lease was reconciled away: forwarding restored (61 doesn't ask
  // for it), its slot 0 reused, and only 61 remains.
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 0);
  ATF_REQUIRE_EQ(r.slot, 0);
  ATF_REQUIRE_EQ(reg.size(), 1u);
  std::remove(path);
}

// 1.1.83: IPv6 forwarding takes net.inet6.ip6.rfc6204w3 with it — a
// forwarding host drops the default router of every RA otherwise — and
// puts both back; the root path keeps the same state in a flock'ed file.
ATF_TEST_CASE_WITHOUT_HEAD(ipv6_forwarding_keeps_router_advertisements);
ATF_TEST_CASE_BODY(ipv6_forwarding_keeps_router_advertisements) {
  std::map<std::string, int> sysctl = {{"net.inet.ip.forwarding", 0},
                                       {"net.inet6.ip6.forwarding", 0},
                                       {"net.inet6.ip6.rfc6204w3", 0}};
  std::vector<std::string> order;
  FwLeaseRegistry::SysctlIo io;
  io.get = [&sysctl](const char *n) { return sysctl.at(n); };
  io.set = [&sysctl, &order](const char *n, int v) { sysctl.at(n) = v; order.push_back(std::string(n) + "=" + std::to_string(v)); };
  auto live = [](unsigned jid) { return jid != 99; };
  const char *path = "ctx-forwarding";
  std::remove(path);

  // an IPv4-only jail does not touch the IPv6 sysctls
  auto r = FwLeaseFile::acquire(path, io, 3, true, false, live);
  ATF_REQUIRE_EQ(r.fwd4Users, 1u); ATF_REQUIRE_EQ(r.fwd6Users, 0u);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 0);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.rfc6204w3"], 0);

  // the first IPv6 jail: rfc6204w3 first, then forwarding
  order.clear();
  r = FwLeaseFile::acquire(path, io, 4, true, true, live);
  ATF_REQUIRE_EQ(r.fwd4Users, 2u); ATF_REQUIRE_EQ(r.fwd6Users, 1u);
  ATF_REQUIRE_EQ(order.size(), 2u);
  ATF_REQUIRE_EQ(order[0], std::string("net.inet6.ip6.rfc6204w3=1"));
  ATF_REQUIRE_EQ(order[1], std::string("net.inet6.ip6.forwarding=1"));

  // a second one, and the first leaves: nothing changes under the second
  FwLeaseFile::acquire(path, io, 5, true, true, live);
  order.clear();
  r = FwLeaseFile::release(path, io, 4, live);
  ATF_REQUIRE(r.released); ATF_REQUIRE_EQ(r.fwd6Users, 1u);
  ATF_REQUIRE(order.empty());
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 1);

  // the last IPv6 jail: both back, IPv4 stays for jail 3
  r = FwLeaseFile::release(path, io, 5, live);
  ATF_REQUIRE_EQ(r.fwd6Users, 0u); ATF_REQUIRE_EQ(r.fwd4Users, 1u);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 0);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.rfc6204w3"], 0);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  r = FwLeaseFile::release(path, io, 5, live);
  ATF_REQUIRE(!r.released);
  r = FwLeaseFile::release(path, io, 3, live);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 0);

  // a jail whose `crate run` was killed: the next call drops its lease
  FwLeaseFile::acquire(path, io, 99, true, true, [](unsigned) { return true; });
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 1);
  r = FwLeaseFile::release(path, io, 1234, live);   // not ours, but 99 is dead
  ATF_REQUIRE(!r.released);
  ATF_REQUIRE_EQ(r.fwd4Users, 0u); ATF_REQUIRE_EQ(r.fwd6Users, 0u);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 0);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 0);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.rfc6204w3"], 0);

  // what the operator had set stays: forwarding on before us, rfc6204w3 on before us
  sysctl["net.inet6.ip6.forwarding"] = 1;
  order.clear();
  FwLeaseFile::acquire(path, io, 6, false, true, live);
  FwLeaseFile::release(path, io, 6, live);
  ATF_REQUIRE(order.empty());
  sysctl["net.inet6.ip6.forwarding"] = 0; sysctl["net.inet6.ip6.rfc6204w3"] = 1;
  FwLeaseFile::acquire(path, io, 7, false, true, live);
  FwLeaseFile::release(path, io, 7, live);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.rfc6204w3"], 1);
  ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.forwarding"], 0);

  // a malformed file is replaced, not fatal for the run
  { FILE *f = std::fopen(path, "w"); ATF_REQUIRE(f != nullptr); std::fputs("garbage line\n", f); std::fclose(f); }
  r = FwLeaseFile::acquire(path, io, 8, true, false, live);
  ATF_REQUIRE_EQ(r.fwd4Users, 1u);
  FwLeaseFile::release(path, io, 8, live);

  // the registry (crated) does the same and reports the NAT users
  std::remove(path);
  {
    FwLeaseRegistry reg(path, io);
    FwLeaseRegistry::Result res;
    ATF_REQUIRE_EQ(reg.acquire(11, false, true, false, res), std::string());
    ATF_REQUIRE_EQ(res.fwd4Users, 1u); ATF_REQUIRE_EQ(res.natUsers, 0u);
    ATF_REQUIRE_EQ(reg.acquire(12, true, true, true, res), std::string());
    ATF_REQUIRE_EQ(res.fwd4Users, 2u); ATF_REQUIRE_EQ(res.natUsers, 1u);   // the first NAT jail
    ATF_REQUIRE_EQ(sysctl["net.inet6.ip6.rfc6204w3"], 1);
    res = reg.release(12);
    ATF_REQUIRE_EQ(res.natUsers, 0u); ATF_REQUIRE_EQ(res.fwd4Users, 1u);
    reg.release(11);
  }
  std::remove(path);
}

// 1.1.85: a third kind of reference — the two bridge sysctls that let pf
// see a bridge member's packets on the member (crate.yml
// firewall_bridge_pfil). On with the first holder, each as it was after
// the last; what the operator had set stays.
ATF_TEST_CASE_WITHOUT_HEAD(bridge_pfil_references);
ATF_TEST_CASE_BODY(bridge_pfil_references) {
  using namespace FwLeasePure;
  const char *M = "net.link.bridge.pfil_member", *L = "net.link.bridge.pfil_local_phys";
  // pure: counted like the others
  State s; Entry e; Transition t; std::string err;
  ATF_REQUIRE(acquire(s, 3, false, true, false, e, t, err));           // a pool jail without a policy
  ATF_REQUIRE(!t.firstPfil); ATF_REQUIRE_EQ(counts(s).pfil, 0u);
  ATF_REQUIRE(acquire(s, 4, false, true, false, e, t, err, true));
  ATF_REQUIRE(t.firstPfil); ATF_REQUIRE(e.pfil); ATF_REQUIRE_EQ(counts(s).pfil, 1u);
  ATF_REQUIRE(acquire(s, 5, false, false, false, e, t, err, true));    // bridged to a LAN: nothing else to ask
  ATF_REQUIRE(!t.firstPfil); ATF_REQUIRE_EQ(counts(s).pfil, 2u);
  bool found = false;
  t = release(s, 4, found); ATF_REQUIRE(found); ATF_REQUIRE(!t.lastPfil);
  // the file: the pfil fields appear with the first holder ...
  s.origPfilMember = 0; s.origPfilLocal = -1;
  auto text = serialize(s);
  ATF_REQUIRE(text.find("origra6\t-1\torigpfm\t0\torigpfl\t-1\n") != std::string::npos);
  ATF_REQUIRE(text.find("5\t-1\t0\t0\t1\n") != std::string::npos);
  ATF_REQUIRE(text.find("3\t-1\t1\t0\t0\n") != std::string::npos);
  State back;
  ATF_REQUIRE(parse(text, back, err));
  ATF_REQUIRE(back.leases[5].pfil); ATF_REQUIRE(!back.leases[3].pfil);
  ATF_REQUIRE_EQ(back.origPfilMember, 0); ATF_REQUIRE_EQ(back.origPfilLocal, -1);
  t = release(s, 5, found); ATF_REQUIRE(t.lastPfil);
  // ... and go with the last: an older crated reads that file
  s.origPfilMember = s.origPfilLocal = -1;
  ATF_REQUIRE(serialize(s).find("origpf") == std::string::npos);
  ATF_REQUIRE(serialize(s).find("3\t-1\t1\t0\n") != std::string::npos);
  // rejects
  ATF_REQUIRE(!parse("orig4\t0\torig6\t0\torigra6\t0\torigpfm\t0\n", back, err));            // half a pair
  ATF_REQUIRE(!parse("orig4\t0\torig6\t0\torigra6\t0\torigpfm\t2\torigpfl\t0\n", back, err));
  ATF_REQUIRE(!parse("7\t0\t1\t0\t2\n", back, err));
  ATF_REQUIRE(!parse("7\t0\t1\t0\t1\t1\n", back, err));

  // the sysctls, through the root path's file
  std::map<std::string, int> sysctl = {{"net.inet.ip.forwarding", 1}, {"net.inet6.ip6.forwarding", 1},
                                       {"net.inet6.ip6.rfc6204w3", 1}, {M, 0}, {L, 0}};
  std::vector<std::string> order;
  FwLeaseRegistry::SysctlIo io;
  io.get = [&sysctl](const char *n) { return sysctl.at(n); };
  io.set = [&sysctl, &order](const char *n, int v) { sysctl.at(n) = v; order.push_back(std::string(n) + "=" + std::to_string(v)); };
  auto live = [](unsigned) { return true; };
  const char *path = "ctx-forwarding-pfil";
  std::remove(path);
  FwLeaseFile::acquire(path, io, 3, true, false, live);                // no policy: untouched
  ATF_REQUIRE_EQ(sysctl[M], 0); ATF_REQUIRE_EQ(sysctl[L], 0);
  FwLeaseFile::acquire(path, io, 4, true, false, live, true);
  ATF_REQUIRE_EQ(sysctl[M], 1); ATF_REQUIRE_EQ(sysctl[L], 1);
  FwLeaseFile::acquire(path, io, 5, false, false, live, true);
  order.clear();
  FwLeaseFile::release(path, io, 4, live);
  ATF_REQUIRE(order.empty());                                          // 5 still holds them
  FwLeaseFile::release(path, io, 5, live);
  ATF_REQUIRE_EQ(sysctl[M], 0); ATF_REQUIRE_EQ(sysctl[L], 0);
  FwLeaseFile::release(path, io, 3, live);
  // one of the two was the operator's: it stays on
  sysctl[M] = 1;
  FwLeaseFile::acquire(path, io, 6, false, false, live, true);
  ATF_REQUIRE_EQ(sysctl[L], 1);
  FwLeaseFile::release(path, io, 6, live);
  ATF_REQUIRE_EQ(sysctl[M], 1); ATF_REQUIRE_EQ(sysctl[L], 0);
  // a jail whose run was killed gives them back at the next call
  sysctl[M] = 0;
  FwLeaseFile::acquire(path, io, 7, false, false, live, true);
  ATF_REQUIRE_EQ(sysctl[M], 1);
  FwLeaseFile::release(path, io, 99, [](unsigned) { return false; });
  ATF_REQUIRE_EQ(sysctl[M], 0); ATF_REQUIRE_EQ(sysctl[L], 0);
  // if_bridge is not loaded (the sysctl cannot be read): nothing is set
  std::map<std::string, int> none;
  FwLeaseRegistry::SysctlIo io2;
  io2.get = [&none](const char *n) { return none.at(n); };
  io2.set = [&order](const char *n, int v) { order.push_back(std::string(n) + "=" + std::to_string(v)); };
  order.clear();
  FwLeaseFile::acquire(path, io2, 8, false, false, live, true);
  FwLeaseFile::release(path, io2, 8, live);
  ATF_REQUIRE(order.empty());
  std::remove(path);

  // crated's registry: the same, asked through acquire()
  {
    FwLeaseRegistry reg(path, io);
    FwLeaseRegistry::Result res;
    ATF_REQUIRE_EQ(reg.acquire(11, false, true, false, res, true), std::string());
    ATF_REQUIRE_EQ(sysctl[M], 1); ATF_REQUIRE_EQ(sysctl[L], 1);
    ATF_REQUIRE_EQ(reg.acquire(12, false, true, false, res), std::string());   // not asked: no reference
    reg.release(11);
    ATF_REQUIRE_EQ(sysctl[M], 0); ATF_REQUIRE_EQ(sysctl[L], 0);
    reg.release(12);
  }
  std::remove(path);
}

// 1.1.121: the rules crated installed travel with the lease in the file —
// a restarted crated still knows what to remove when the jail goes
ATF_TEST_CASE_WITHOUT_HEAD(fw_rules_round_trip);
ATF_TEST_CASE_BODY(fw_rules_round_trip) {
  State s;
  Entry e;
  Transition t;
  std::string err;
  ATF_REQUIRE(acquire(s, 7, true, true, false, e, t, err));
  ATF_REQUIRE(acquire(s, 8, true, false, false, e, t, err));
  auto &fw = s.leases[7].fw;
  fw.installed = fw.sharedNat = true;
  fw.rules = {10001, 50001};
  fw.nats = {10001};
  fw.inbound = {{"tcp", 8080, 8080, 80, 80}, {"udp", 5000, 5010, 5000, 5010}};
  s.sharedRules = {50000};
  s.sharedNats = {50000};
  State back;
  ATF_REQUIRE(parse(serialize(s), back, err));
  ATF_REQUIRE(back.leases[7].fw.installed);
  ATF_REQUIRE(back.leases[7].fw.sharedNat);
  ATF_REQUIRE(back.leases[7].fw.rules == std::vector<unsigned>({10001, 50001}));
  ATF_REQUIRE(back.leases[7].fw.nats == std::vector<unsigned>({10001}));
  ATF_REQUIRE(back.leases[7].fw.inbound == fw.inbound);
  ATF_REQUIRE(!back.leases[8].fw.installed);
  ATF_REQUIRE(back.sharedRules == std::vector<unsigned>({50000}));
  ATF_REQUIRE_EQ(sharedNatUsers(back), 1u);
  // a host port another lease forwards
  ATF_REQUIRE_EQ(inboundClash(back, 8, {"tcp", 8080, 8090, 1, 11}), 7u);
  ATF_REQUIRE_EQ(inboundClash(back, 7, {"tcp", 8080, 8080, 1, 1}), 0u);   // its own
  ATF_REQUIRE_EQ(inboundClash(back, 8, {"udp", 8080, 8080, 1, 1}), 0u);
  // corrupt or orphaned fw lines are refused
  for (auto bad : {"9\t0\t0\t0\nfw\t10\t0\t-\t-\t-\n",            // no such lease
                   "9\t0\t0\t0\nfw\t9\t0\t70000\t-\t-\n",          // rule number
                   "9\t0\t0\t0\nfw\t9\t2\t-\t-\t-\n",              // shared flag
                   "9\t0\t0\t0\nfw\t9\t0\t-\t-\ttcp/22\n",         // port map
                   "sharednat\tx\t-\n"})
    ATF_REQUIRE(!parse(bad, back, err));
}

namespace {
struct FakeIpfw {
  std::vector<std::string> ran;
  std::string failOn;   // a command that fails
  FwLeaseRegistry::FwIo io() {
    FwLeaseRegistry::FwIo f;
    f.ipfw = [this](const std::vector<std::string> &a) {
      std::string line;
      for (auto &x : a) line += (line.empty() ? "" : " ") + x;
      ran.push_back(line);
      return line == failOn ? std::string("ipfw: failed") : std::string();
    };
    return f;
  }
  bool has(const std::string &l) const {
    for (auto &r : ran) if (r == l) return true;
    return false;
  }
};

FwLeaseRegistry::FwInstall natInstall(unsigned slot, const std::string &ip,
                                      std::vector<IpfwJailPure::PortMap> in = {}) {
  IpfwJailPure::Host h;
  h.iface = "em0"; h.ip = "192.168.1.10"; h.lan = "192.168.1.0/24";
  IpfwJailPure::NatJail j;
  j.slot = slot; j.ip = ip; j.outbound = j.outWan = true; j.inbound = in;
  FwLeaseRegistry::FwInstall r;
  IpfwJailPure::natMode(IpfwJailPure::Layout(), h, j, r.plan);
  IpfwJailPure::sharedNatUp(IpfwJailPure::Layout(), h, r.sharedUp);
  r.inbound = in;
  return r;
}
}

// 1.1.121: crated installs a lease's rules, brings the shared NAT up with
// the first user and down with the last, and removes a lease's rules
// before its slot is free — on release and when the jail died
ATF_TEST_CASE_WITHOUT_HEAD(registry_owns_the_rules);
ATF_TEST_CASE_BODY(registry_owns_the_rules) {
  FwLeaseRegistry::SysctlIo io;
  const char *path = "fw_leases_rules.tsv";
  std::remove(path);
  std::set<unsigned> live = {70, 71};
  FakeIpfw ipfw;
  FwLeaseRegistry reg(path, io);
  reg.setLiveProbe([&live](unsigned jid, const std::string &) { return live.count(jid) != 0; });
  int status = 0;
  // no lease, no rules
  ATF_REQUIRE(!reg.installFw(70, [](auto &, auto &, auto &) { return std::string(); }, status).empty());
  ATF_REQUIRE_EQ(status, 409);
  FwLeaseRegistry::Result r;
  ATF_REQUIRE_EQ(reg.acquire(70, true, false, false, r), std::string());
  ATF_REQUIRE_EQ(reg.acquire(71, true, false, false, r), std::string());
  // no ipfw to run: refused, not silently "installed"
  ATF_REQUIRE(!reg.installFw(70, [](auto &, auto &, auto &) { return std::string(); }, status).empty());
  ATF_REQUIRE_EQ(status, 503);
  reg.setFwIo(ipfw.io());

  auto compose = [](const std::string &ip, std::vector<IpfwJailPure::PortMap> in) {
    return [ip, in](const State &st, const Entry &e, FwLeaseRegistry::FwInstall &out) {
      for (auto &m : in)
        if (unsigned other = inboundClash(st, 0, m))
          return "host port taken by jid " + std::to_string(other);
      out = natInstall((unsigned)e.slot, ip, in);
      return std::string();
    };
  };
  ATF_REQUIRE_EQ(reg.installFw(70, compose("10.0.0.101", {{"tcp", 8080, 8080, 80, 80}}), status),
                 std::string());
  ATF_REQUIRE_EQ(status, 200);
  ATF_REQUIRE(ipfw.has("nat 50000 config ip 192.168.1.10"));          // the first user
  ATF_REQUIRE(ipfw.has("add 50001 nat 50000 all from 10.0.0.101 to any out xmit em0"));
  ATF_REQUIRE(ipfw.has("delete 50001"));                               // stale numbers cleared first
  ipfw.ran.clear();
  // a clash on the host port: refused before anything runs
  ATF_REQUIRE(!reg.installFw(71, compose("10.0.0.103", {{"tcp", 8080, 8080, 80, 80}}), status).empty());
  ATF_REQUIRE_EQ(status, 409);
  ATF_REQUIRE(ipfw.ran.empty());
  ATF_REQUIRE_EQ(reg.installFw(71, compose("10.0.0.103", {}), status), std::string());
  ATF_REQUIRE(!ipfw.has("nat 50000 config ip 192.168.1.10"));         // already up
  ipfw.ran.clear();

  // the release removes 70's rules; the shared NAT stays for 71
  reg.release(70);
  ATF_REQUIRE(ipfw.has("delete 10001"));
  ATF_REQUIRE(ipfw.has("delete 50001"));
  ATF_REQUIRE(ipfw.has("nat 10001 delete"));
  ATF_REQUIRE(!ipfw.has("delete 50000"));
  ipfw.ran.clear();

  // a restarted crated knows 71's rules; 71 dies without a release
  {
    FwLeaseRegistry reg2(path, io);
    reg2.setFwIo(ipfw.io());
    reg2.setLiveProbe([](unsigned, const std::string &) { return false; });
    ATF_REQUIRE_EQ(reg2.reconcile(), 1u);
    ATF_REQUIRE(ipfw.has("delete 50011"));
    ATF_REQUIRE(ipfw.has("delete 50000"));        // the last user: shared NAT down
    ATF_REQUIRE(ipfw.has("nat 50000 delete"));
  }
  ipfw.ran.clear();

  // a failing command takes back what was added
  FwLeaseRegistry reg3(path, io);
  reg3.setFwIo(ipfw.io());
  ATF_REQUIRE_EQ(reg3.acquire(72, true, false, false, r), std::string());
  ipfw.failOn = "add 50001 nat 50000 all from 10.0.0.105 to any out xmit em0";
  ATF_REQUIRE(!reg3.installFw(72, compose("10.0.0.105", {}), status).empty());
  ATF_REQUIRE_EQ(status, 500);
  ATF_REQUIRE(ipfw.has("nat 50000 delete"));   // brought up for it, taken down again
  ipfw.ran.clear();
  ipfw.failOn.clear();
  reg3.release(72);
  ATF_REQUIRE(ipfw.ran.empty());               // nothing was left to remove
  std::remove(path);
}

// 1.1.122: the pf anchor set_jail_pf loaded is the lease's too: on disk,
// in the clash check, and flushed with the lease (release, reconcile)
ATF_TEST_CASE_WITHOUT_HEAD(registry_owns_the_pf_anchor);
ATF_TEST_CASE_BODY(registry_owns_the_pf_anchor) {
  ATF_REQUIRE(isJailAnchor("crate/web_pid12"));
  ATF_REQUIRE(isJailAnchor("crate/7"));
  for (auto bad : {"crate", "crate/", "crate/a/b", "crate/*", "crate/a b", "crate/-a", "crate/.a",
                   "other/web", "crate/web\npass all"})
    ATF_REQUIRE(!isJailAnchor(bad));

  State s;
  Entry e7, e8;
  e7.fwd4 = true;
  e7.pf.anchor = "crate/web_pid12";
  e7.pf.rdr6 = {{"tcp", 8080, 8080, 80, 80}};
  e8.fwd4 = true;
  s.leases[7] = e7;
  s.leases[8] = e8;
  std::string err;
  State back;
  ATF_REQUIRE(parse(serialize(s), back, err));
  ATF_REQUIRE_EQ(back.leases[7].pf.anchor, std::string("crate/web_pid12"));
  ATF_REQUIRE(back.leases[7].pf.rdr6 == e7.pf.rdr6);
  ATF_REQUIRE(back.leases[8].pf.anchor.empty());
  ATF_REQUIRE_EQ(inboundClash(back, 8, {"tcp", 8080, 8080, 1, 1}), 7u);   // rdr6 ports count
  ATF_REQUIRE_EQ(inboundClash(back, 7, {"tcp", 8080, 8080, 1, 1}), 0u);
  for (auto bad : {"9\t-1\t1\t0\npf\t10\tcrate/x\t-\n",          // no such lease
                   "9\t-1\t1\t0\npf\t9\tcrate/x y\t-\n",         // anchor
                   "9\t-1\t1\t0\npf\t9\tcrate\t-\n",
                   "9\t-1\t1\t0\npf\t9\tcrate/x\ttcp/22\n",      // port map
                   "9\t-1\t1\t0\npf\t9\tcrate/x\t-\npf\t9\tcrate/x\t-\n"})   // twice
    ATF_REQUIRE(!parse(bad, back, err));

  FwLeaseRegistry::SysctlIo io;
  io.get = [](const char *) { return 1; };
  io.set = [](const char *, int) {};
  const char *path = "fw_leases_pf.tsv";
  std::remove(path);
  std::vector<std::string> loaded, flushed;
  std::string failLoad;
  FwLeaseRegistry::FwIo fio;
  fio.pfLoad = [&](const std::string &a, const std::string &t) {
    loaded.push_back(a + "|" + t);
    return a == failLoad ? std::string("pfctl: syntax error") : std::string();
  };
  fio.pfFlush = [&](const std::string &a) { flushed.push_back(a); return std::string(); };
  std::set<unsigned> live = {70, 71};
  FwLeaseRegistry reg(path, io);
  reg.setLiveProbe([&live](unsigned jid, const std::string &) { return live.count(jid) != 0; });
  int status = 0;
  auto compose = [](const std::string &text, std::vector<IpfwJailPure::PortMap> r6) {
    return [text, r6](const State &st, const Entry &, FwLeaseRegistry::PfInstall &out) {
      for (auto &m : r6)
        if (unsigned other = inboundClash(st, 0, m)) return "taken by jid " + std::to_string(other);
      out.text = text;
      out.rdr6 = r6;
      return std::string();
    };
  };
  // no lease
  ATF_REQUIRE(!reg.installPf(70, "crate/a", compose("x\n", {}), status).empty());
  ATF_REQUIRE_EQ(status, 409);
  FwLeaseRegistry::Result r;
  ATF_REQUIRE_EQ(reg.acquire(70, false, true, false, r), std::string());   // a lease without a slot
  ATF_REQUIRE_EQ(reg.acquire(71, false, true, false, r), std::string());
  // no pf
  ATF_REQUIRE(!reg.installPf(70, "crate/a", compose("x\n", {}), status).empty());
  ATF_REQUIRE_EQ(status, 503);
  reg.setFwIo(fio);
  // not an anchor of crate's
  ATF_REQUIRE(!reg.installPf(70, "crate", compose("x\n", {}), status).empty());
  ATF_REQUIRE_EQ(status, 400);
  ATF_REQUIRE(loaded.empty());
  ATF_REQUIRE_EQ(reg.installPf(70, "crate/a", compose("nat on vtnet0 ...\n", {{"tcp", 8080, 8080, 80, 80}}),
                               status), std::string());
  ATF_REQUIRE_EQ(status, 200);
  ATF_REQUIRE_EQ(loaded.back(), std::string("crate/a|nat on vtnet0 ...\n"));
  // 71 cannot take 8080 for its rdr6
  ATF_REQUIRE(!reg.installPf(71, "crate/b", compose("y\n", {{"tcp", 8080, 8080, 80, 80}}), status).empty());
  ATF_REQUIRE_EQ(loaded.size(), 1u);
  // a failed load flushes what it half-loaded and records nothing
  failLoad = "crate/b";
  ATF_REQUIRE(!reg.installPf(71, "crate/b", compose("y\n", {}), status).empty());
  ATF_REQUIRE_EQ(status, 500);
  ATF_REQUIRE_EQ(flushed.back(), std::string("crate/b"));
  flushed.clear();
  reg.release(71);
  ATF_REQUIRE(flushed.empty());              // 71 kept no anchor
  // the release flushes 70's anchor
  reg.release(70);
  ATF_REQUIRE(flushed.size() == 1 && flushed[0] == "crate/a");
  flushed.clear();
  // a restarted crated flushes the anchor of a jail that died meanwhile
  ATF_REQUIRE_EQ(reg.acquire(70, false, true, false, r), std::string());
  failLoad.clear();
  ATF_REQUIRE_EQ(reg.installPf(70, "crate/a", compose("z\n", {}), status), std::string());
  {
    FwLeaseRegistry reg2(path, io);
    reg2.setFwIo(fio);
    reg2.setLiveProbe([](unsigned, const std::string &) { return false; });
    ATF_REQUIRE_EQ(reg2.reconcile(), 1u);
    ATF_REQUIRE(flushed.size() == 1 && flushed[0] == "crate/a");
  }
  std::remove(path);
}

// 1.1.144: a lease keeps the name of the jail it was taken for, and the
// live probe sees it — the next jail of a reused jid does not inherit it
ATF_TEST_CASE_WITHOUT_HEAD(lease_is_its_jails_by_name);
ATF_TEST_CASE_BODY(lease_is_its_jails_by_name) {
  ATF_REQUIRE(sameJail("", "web"));        // a lease written before 1.1.144
  ATF_REQUIRE(sameJail("web", "web"));
  ATF_REQUIRE(!sameJail("web", "web2"));
  ATF_REQUIRE(!sameJail("web", ""));
  ATF_REQUIRE(storableJailName("web_pid12"));
  ATF_REQUIRE(storableJailName("a b"));
  ATF_REQUIRE(storableJailName(std::string(255, 'x')));
  for (auto bad : {std::string(), std::string(256, 'x'), std::string("a\tb"), std::string("a\nb"),
                   std::string("a\x7f"), std::string("a\rb")})
    ATF_REQUIRE(!storableJailName(bad));

  // acquire records the name once; a second acquire does not rename it
  State s;
  Entry e; Transition t; std::string err;
  ATF_REQUIRE(acquire(s, 4, true, true, false, e, t, err, false, 0, "web"));
  ATF_REQUIRE_EQ(s.leases[4].jail, std::string("web"));
  ATF_REQUIRE(acquire(s, 4, true, true, false, e, t, err, false, 0, "other"));
  ATF_REQUIRE_EQ(s.leases[4].jail, std::string("web"));
  ATF_REQUIRE(acquire(s, 5, false, true, false, e, t, err, false, 0, "a\tb"));   // not kept
  ATF_REQUIRE(s.leases[5].jail.empty());
  ATF_REQUIRE(acquire(s, 6, false, false, true, e, t, err));
  ATF_REQUIRE(s.leases[6].jail.empty());

  // the file keeps it; a file without jail lines reads as before
  State back;
  auto text = serialize(s);
  ATF_REQUIRE(text.find("jail\t4\tweb\n") != std::string::npos);
  ATF_REQUIRE(text.find("jail\t5") == std::string::npos);
  ATF_REQUIRE(parse(text, back, err));
  ATF_REQUIRE_EQ(back.leases[4].jail, std::string("web"));
  ATF_REQUIRE(back.leases[5].jail.empty());
  ATF_REQUIRE(serialize(back) == text);
  ATF_REQUIRE(parse("4\t0\t1\t1\n", back, err));
  ATF_REQUIRE(back.leases[4].jail.empty());
  for (auto bad : {"4\t0\t1\t1\njail\t5\tweb\n",              // no such lease
                   "jail\t4\tweb\n4\t0\t1\t1\n",              // before its lease
                   "4\t0\t1\t1\njail\t4\tweb\njail\t4\tweb\n",   // twice
                   "4\t0\t1\t1\njail\t4\t\n",                 // empty
                   "4\t0\t1\t1\njail\t4\n",
                   "4\t0\t1\t1\njail\t4\tweb\tx\n",
                   "4\t0\t1\t1\njail\t0\tweb\n",
                   "4\t0\t1\t1\njail\tx\tweb\n"})
    ATF_REQUIRE(!parse(bad, back, err));

  // the probe sees the name: a lease of jid 4 taken for "web" goes when
  // jid 4 is a jail of another name
  size_t dropped = 0;
  std::map<unsigned, std::string> live = {{4, "web2"}, {5, "x"}, {6, "y"}};
  auto probe = [&live](unsigned jid, const std::string &jail) {
    auto it = live.find(jid);
    return it != live.end() && sameJail(jail, it->second);
  };
  reconcile(s, probe, dropped);
  ATF_REQUIRE_EQ(dropped, 1u);
  ATF_REQUIRE(s.leases.count(4) == 0 && s.leases.count(5) == 1 && s.leases.count(6) == 1);

  // the registry: a reused jid takes a lease of its own, and the old
  // one's slot, rules and anchor go first
  FwLeaseRegistry::SysctlIo io;
  io.get = [](const char *) { return 1; };
  io.set = [](const char *, int) {};
  const char *path = "fw_leases_name.tsv";
  std::remove(path);
  std::vector<std::string> flushed;
  std::vector<std::vector<std::string>> ipfw;
  FwLeaseRegistry::FwIo fio;
  fio.ipfw = [&](const std::vector<std::string> &a) { ipfw.push_back(a); return std::string(); };
  fio.pfLoad = [](const std::string &, const std::string &) { return std::string(); };
  fio.pfFlush = [&](const std::string &a) { flushed.push_back(a); return std::string(); };
  live = {{40, "first"}};
  int status = 0;
  auto composePf = [](const State &, const Entry &, FwLeaseRegistry::PfInstall &out) {
    out.text = "pass\n";
    return std::string();
  };
  {
    FwLeaseRegistry reg(path, io);
    reg.setFwIo(fio);
    reg.setLiveProbe(probe);
    FwLeaseRegistry::Result r;
    ATF_REQUIRE_EQ(reg.acquire(40, true, true, false, r, false, {}, 0, nullptr, "first"), std::string());
    ATF_REQUIRE_EQ(r.slot, 0);
    ATF_REQUIRE_EQ(reg.installPf(40, "crate/first", composePf, status), std::string());
  }
  // a reboot: jid 40 is now another jail; the old lease is still on disk
  live = {{40, "second"}};
  {
    FwLeaseRegistry reg(path, io);
    reg.setFwIo(fio);
    reg.setLiveProbe(probe);
    // set_jail_pf for jid 40 finds no lease of "second"'s
    ATF_REQUIRE(!reg.installPf(40, "crate/second", composePf, status).empty());
    ATF_REQUIRE_EQ(status, 409);
    ATF_REQUIRE(flushed.size() == 1 && flushed[0] == "crate/first");   // the stale anchor went
    ATF_REQUIRE_EQ(reg.size(), 0u);
  }
  // a lease taken before the fix (no name) is the jid's, as before
  {
    FILE *f = std::fopen(path, "w");
    std::fputs("40\t0\t1\t0\n", f);
    std::fclose(f);
    FwLeaseRegistry reg(path, io);
    reg.setLiveProbe(probe);
    ATF_REQUIRE_EQ(reg.reconcile(), 0u);
    ATF_REQUIRE_EQ(reg.size(), 1u);
    // and acquire for a jail of a new name keeps the lease (and names it)
    FwLeaseRegistry::Result r;
    ATF_REQUIRE_EQ(reg.acquire(40, true, true, false, r, false, {}, 0, nullptr, "second"), std::string());
    ATF_REQUIRE_EQ(r.slot, 0);
    live = {{40, "third"}};
    ATF_REQUIRE_EQ(reg.reconcile(), 1u);
  }
  // acquire drops the stale lease before it takes the new one
  {
    std::remove(path);
    FwLeaseRegistry reg(path, io);
    reg.setLiveProbe(probe);
    FwLeaseRegistry::Result r;
    live = {{40, "fourth"}};
    ATF_REQUIRE_EQ(reg.acquire(40, false, true, false, r, false, {}, 0, nullptr, "fourth"), std::string());
    live = {{40, "fifth"}};
    ATF_REQUIRE_EQ(reg.acquire(40, true, false, false, r, false, {}, 0, nullptr, "fifth"), std::string());
    ATF_REQUIRE_EQ(r.fwd4Users, 0u);   // "fourth"'s forwarding reference is gone
    ATF_REQUIRE_EQ(r.natUsers, 1u);
  }
  std::remove(path);
}

// 1.1.124: an operator's jails share its slot quota
ATF_TEST_CASE_WITHOUT_HEAD(slot_quota_per_owner);
ATF_TEST_CASE_BODY(slot_quota_per_owner) {
  State s;
  Entry a, b, c, d;
  a.slot = 0; b.slot = 1; c.slot = 2; d.slot = -1; d.fwd4 = true;
  s.leases[10] = a; s.leases[11] = b; s.leases[20] = c; s.leases[12] = d;
  auto mine = [](unsigned jid) { return jid >= 10 && jid < 20; };   // 10, 11, 12 are the caller's
  ATF_REQUIRE_EQ(slotsHeldBy(s, mine, 0), 2u);    // 12 holds no slot, 20 is another's
  ATF_REQUIRE_EQ(slotsHeldBy(s, mine, 10), 1u);
  ATF_REQUIRE_EQ(slotsHeldBy(s, {}, 0), 0u);

  FwLeaseRegistry::SysctlIo io;
  io.get = [](const char *) { return 1; };
  io.set = [](const char *, int) {};
  const char *path = "fw_leases_quota.tsv";
  std::remove(path);
  FwLeaseRegistry reg(path, io);
  reg.setLiveProbe([](unsigned, const std::string &) { return true; });
  FwLeaseRegistry::Result r;
  bool hit = true;
  ATF_REQUIRE_EQ(reg.acquire(10, true, false, false, r, false, mine, 2, &hit), std::string());
  ATF_REQUIRE(!hit);
  ATF_REQUIRE_EQ(reg.acquire(11, true, false, false, r, false, mine, 2, &hit), std::string());
  ATF_REQUIRE_EQ(reg.acquire(20, true, false, false, r, false, [](unsigned j) { return j >= 20; }, 2, &hit),
                 std::string());   // another operator's own count
  // the third slot of the caller: refused, and said to be the quota
  ATF_REQUIRE(!reg.acquire(12, true, false, false, r, false, mine, 2, &hit).empty());
  ATF_REQUIRE(hit);
  // a lease without a slot is not limited; one that has its slot keeps it
  ATF_REQUIRE_EQ(reg.acquire(12, false, true, false, r, false, mine, 2, &hit), std::string());
  ATF_REQUIRE_EQ(reg.acquire(11, true, true, false, r, false, mine, 2, &hit), std::string());
  ATF_REQUIRE_EQ(r.slot, 1);
  // a release frees one; 0 is no limit
  reg.release(10);
  ATF_REQUIRE_EQ(reg.acquire(13, true, false, false, r, false, mine, 2, &hit), std::string());
  ATF_REQUIRE_EQ(reg.acquire(14, true, false, false, r, false, mine, 0, &hit), std::string());
  std::remove(path);
}

// 1.1.127 (the privops audit): crated's slots start where root's end, and
// a per-user caller's pf anchor is crate/<jail>_u<uid> — never a root
// run's crate/<spec>_pid<pid>
ATF_TEST_CASE_WITHOUT_HEAD(crated_slots_and_tenant_anchors);
ATF_TEST_CASE_BODY(crated_slots_and_tenant_anchors) {
  State s;
  Entry e; Transition t; std::string err;
  ATF_REQUIRE(acquire(s, 10, true, false, false, e, t, err, false, kCratedFirstSlot));
  ATF_REQUIRE_EQ(e.slot, kCratedFirstSlot);
  ATF_REQUIRE(acquire(s, 11, true, false, false, e, t, err, false, kCratedFirstSlot));
  ATF_REQUIRE_EQ(e.slot, kCratedFirstSlot + 1);
  ATF_REQUIRE_EQ(lowestFreeSlot(s), 0);                          // root's range untouched
  ATF_REQUIRE_EQ(lowestFreeSlot(s, kMaxSlots, kCratedFirstSlot), kCratedFirstSlot + 2);
  // a lease from before the split keeps its slot
  Entry old; old.slot = 3;
  s.leases[12] = old;
  ATF_REQUIRE(acquire(s, 12, true, true, false, e, t, err, false, kCratedFirstSlot));
  ATF_REQUIRE_EQ(e.slot, 3);
  // the range runs out at kMaxSlots
  State full;
  for (int i = kCratedFirstSlot; i < kMaxSlots; i++)
    ATF_REQUIRE(acquire(full, (unsigned)(i + 1), true, false, false, e, t, err, false, kCratedFirstSlot));
  ATF_REQUIRE(!acquire(full, 99999, true, false, false, e, t, err, false, kCratedFirstSlot));
  ATF_REQUIRE(err.find("no free firewall slot") != std::string::npos);

  ATF_REQUIRE_EQ(jailAnchor("web_pid12", false, 0), std::string("crate/web_pid12"));
  ATF_REQUIRE_EQ(jailAnchor("web_pid12", true, 1002), std::string("crate/web_pid12_u1002"));
  ATF_REQUIRE(isJailAnchor(jailAnchor("web_pid12", true, 1002)));
  std::string jail;
  unsigned long uid = 0;
  ATF_REQUIRE(tenantAnchor("web_pid12_u1002", jail, uid));
  ATF_REQUIRE_EQ(jail, std::string("web_pid12"));
  ATF_REQUIRE_EQ(uid, 1002ul);
  ATF_REQUIRE(tenantAnchor("a_u7_u0", jail, uid));               // the last _u counts
  ATF_REQUIRE_EQ(jail, std::string("a_u7"));
  ATF_REQUIRE_EQ(uid, 0ul);
  // a root run's anchor never reads as a tenant's, whatever its spec name
  for (auto bad : {"web_pid12", "u1002_pid5", "x_u1002_pid5", "_u1002", "web_u", "web_u01",
                   "web_u12a", "web_u99999999999", "web_u4294967296", "web"})
    ATF_REQUIRE(!tenantAnchor(bad, jail, uid));
  // 1.1.154: the anchor of a running jail, for crate doctor
  ATF_REQUIRE(FwLeasePure::isAnchorOf("web_pid12", "web_pid12"));          // root's
  ATF_REQUIRE(FwLeasePure::isAnchorOf("web_pid12_u1002", "web_pid12"));    // a user's
  ATF_REQUIRE(!FwLeasePure::isAnchorOf("web_pid123", "web_pid12"));
  ATF_REQUIRE(!FwLeasePure::isAnchorOf("web_pid12", "web"));
  ATF_REQUIRE(!FwLeasePure::isAnchorOf("", ""));
}

namespace {
// what root's book says, for the registry (FwIo::withRootBook)
struct FakeRootBook {
  FwLeaseRegistry::RootBook rb;
  unsigned calls = 0;
  void into(FwLeaseRegistry::FwIo &io) {
    io.withRootBook = [this](const std::function<void(const FwLeaseRegistry::RootBook &)> &fn) {
      calls++;
      fn(rb);
    };
  }
};
}

// 1.1.127: crated neither brings up nor takes down the shared NAT root's
// jails use, and its last user leaves forwarding on while root's jails
// still forward
ATF_TEST_CASE_WITHOUT_HEAD(registry_shares_the_host_with_root);
ATF_TEST_CASE_BODY(registry_shares_the_host_with_root) {
  std::map<std::string, int> sysctl = {{"net.inet.ip.forwarding", 0},
                                       {"net.inet6.ip6.forwarding", 0},
                                       {"net.inet6.ip6.rfc6204w3", 0}};
  FwLeaseRegistry::SysctlIo io;
  io.get = [&sysctl](const char *n) { return sysctl.at(n); };
  io.set = [&sysctl](const char *n, int v) { sysctl.at(n) = v; };
  const char *path = "fw_leases_root.tsv";
  std::remove(path);
  FakeIpfw ipfw;
  FakeRootBook root;
  auto fio = ipfw.io();
  root.into(fio);
  FwLeaseRegistry reg(path, io);
  reg.setFirstSlot(kCratedFirstSlot);
  reg.setLiveProbe([](unsigned, const std::string &) { return true; });
  reg.setFwIo(fio);
  int status = 0;
  auto compose = [](const std::string &ip) {
    return [ip](const State &, const Entry &e, FwLeaseRegistry::FwInstall &out) {
      out = natInstall((unsigned)e.slot, ip);
      return std::string();
    };
  };

  // root's jails have the shared NAT up: crated leaves it as it is
  root.rb.sharedNat = true;
  FwLeaseRegistry::Result r;
  ATF_REQUIRE_EQ(reg.acquire(70, true, true, false, r), std::string());
  ATF_REQUIRE_EQ(r.slot, kCratedFirstSlot);
  ATF_REQUIRE_EQ(reg.installFw(70, compose("10.0.0.101"), status), std::string());
  ATF_REQUIRE(!ipfw.has("nat 50000 config ip 192.168.1.10"));
  ATF_REQUIRE(!ipfw.has("delete 50000"));
  ATF_REQUIRE(ipfw.has("add 57501 nat 50000 all from 10.0.0.101 to any out xmit em0"));
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  ipfw.ran.clear();
  // the last tenant goes while root's jails use both: neither is undone
  root.rb.fwd4 = 1;
  reg.release(70);
  ATF_REQUIRE(ipfw.has("delete 57501"));
  ATF_REQUIRE(!ipfw.has("delete 50000"));
  ATF_REQUIRE(!ipfw.has("nat 50000 delete"));
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  ipfw.ran.clear();

  // root's jails are gone: crated brings it up and takes it down itself
  root.rb = FwLeaseRegistry::RootBook{};
  sysctl["net.inet.ip.forwarding"] = 0;
  ATF_REQUIRE_EQ(reg.acquire(71, true, true, false, r), std::string());
  ATF_REQUIRE_EQ(reg.installFw(71, compose("10.0.0.103"), status), std::string());
  ATF_REQUIRE(ipfw.has("nat 50000 config ip 192.168.1.10"));
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  reg.release(71);
  ATF_REQUIRE(ipfw.has("delete 50000"));
  ATF_REQUIRE(ipfw.has("nat 50000 delete"));
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 0);   // restored
  ATF_REQUIRE(root.calls > 0);
  std::remove(path);

  // root's file book spares crated's users the same way (FwLeaseFile)
  const char *rootPath = "ctx_forwarding_root.tsv";
  std::remove(rootPath);
  sysctl["net.inet.ip.forwarding"] = 0;
  auto live = [](unsigned) { return true; };
  FwLeasePure::Counts crated;
  auto others = [&crated] { return crated; };
  FwLeaseFile::acquire(rootPath, io, 5, true, false, live, false, others);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  crated.fwd4 = 1;                                         // a tenant forwards too
  FwLeaseFile::release(rootPath, io, 5, live, others);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 1);
  crated.fwd4 = 0;
  sysctl["net.inet.ip.forwarding"] = 0;
  FwLeaseFile::acquire(rootPath, io, 6, true, false, live, false, others);
  FwLeaseFile::release(rootPath, io, 6, live, others);
  ATF_REQUIRE_EQ(sysctl["net.inet.ip.forwarding"], 0);    // nobody else: restored
  // what crated reads of it, under its lock
  FwLeaseFile::acquire(rootPath, io, 7, true, false, live, false, others);
  unsigned seen = 0;
  FwLeaseFile::withLocked(rootPath, [&seen](const State &st) { seen = counts(st).fwd4; });
  ATF_REQUIRE_EQ(seen, 1u);
  std::remove(rootPath);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, lease_is_its_jails_by_name);   // 1.1.144
  ATF_ADD_TEST_CASE(tcs, crated_slots_and_tenant_anchors);      // 1.1.127
  ATF_ADD_TEST_CASE(tcs, registry_shares_the_host_with_root);   // 1.1.127
  ATF_ADD_TEST_CASE(tcs, slot_quota_per_owner);   // 1.1.124
  ATF_ADD_TEST_CASE(tcs, registry_owns_the_pf_anchor);   // 1.1.122
  ATF_ADD_TEST_CASE(tcs, acquire_allocates_lowest_slot_and_counts);
  ATF_ADD_TEST_CASE(tcs, release_reports_last_and_unknown);
  ATF_ADD_TEST_CASE(tcs, slot_exhaustion);
  ATF_ADD_TEST_CASE(tcs, reconcile_drops_dead_and_reports_last);
  ATF_ADD_TEST_CASE(tcs, serialize_parse_round_trip_and_rejects);
  ATF_ADD_TEST_CASE(tcs, registry_flips_sysctls_and_persists);
  ATF_ADD_TEST_CASE(tcs, acquire_reconciles_dead_first);
  ATF_ADD_TEST_CASE(tcs, ipv6_forwarding_keeps_router_advertisements);
  ATF_ADD_TEST_CASE(tcs, bridge_pfil_references);
  ATF_ADD_TEST_CASE(tcs, fw_rules_round_trip);
  ATF_ADD_TEST_CASE(tcs, registry_owns_the_rules);
}
