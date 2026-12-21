// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "iface_owner_registry.h"
#include "iface_owner_registry_pure.h"

#include <atf-c++.hpp>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <string>

using IfaceOwnerRegistryPure::EntryMap;
using IfaceOwnerRegistryPure::hostHalf;
using IfaceOwnerRegistryPure::isEpairName;
using IfaceOwnerRegistryPure::parse;
using IfaceOwnerRegistryPure::peerHalf;
using IfaceOwnerRegistryPure::reconcile;
using IfaceOwnerRegistryPure::serialize;

ATF_TEST_CASE_WITHOUT_HEAD(epair_name_shape);
ATF_TEST_CASE_BODY(epair_name_shape) {
  ATF_REQUIRE(isEpairName("epair0a"));
  ATF_REQUIRE(isEpairName("epair0b"));
  ATF_REQUIRE(isEpairName("epair123a"));
  ATF_REQUIRE(!isEpairName("epair"));        // no unit, no half
  ATF_REQUIRE(!isEpairName("epair0"));       // no half
  ATF_REQUIRE(!isEpairName("epaira"));       // no unit
  ATF_REQUIRE(!isEpairName("epair0c"));      // not a/b
  ATF_REQUIRE(!isEpairName("epair0ab"));     // trailing junk
  ATF_REQUIRE(!isEpairName("em0"));          // host NIC
  ATF_REQUIRE(!isEpairName("bridge0"));
  ATF_REQUIRE(!isEpairName("vlan0"));
  ATF_REQUIRE(!isEpairName(""));
  ATF_REQUIRE(!isEpairName("xepair0a"));

  ATF_REQUIRE_EQ(peerHalf("epair3a"), std::string("epair3b"));
  ATF_REQUIRE_EQ(peerHalf("epair3b"), std::string("epair3a"));
  ATF_REQUIRE_EQ(peerHalf("em0"), std::string());
  ATF_REQUIRE_EQ(hostHalf("epair3b"), std::string("epair3a"));
  ATF_REQUIRE_EQ(hostHalf("epair3a"), std::string("epair3a"));
  ATF_REQUIRE_EQ(hostHalf("bridge0"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(serialize_parse_round_trip);
ATF_TEST_CASE_BODY(serialize_parse_round_trip) {
  EntryMap m;
  m["epair7a"] = {1000, ""};
  m["epair7b"] = {1000, ""};
  m["epair12a"] = {1001, ""};
  std::string s = serialize(m);
  // sorted by name (std::map), one line each, trailing newline
  ATF_REQUIRE_EQ(s, std::string("epair12a\t1001\nepair7a\t1000\nepair7b\t1000\n"));
  EntryMap back; std::string err;
  ATF_REQUIRE(parse(s, back, err));
  ATF_REQUIRE(back == m);
  ATF_REQUIRE_EQ(serialize(EntryMap{}), std::string());
  ATF_REQUIRE(parse("", back, err) && back.empty());
  // comments and blank lines are fine
  ATF_REQUIRE(parse("# header\n\nepair1a\t5\n", back, err));
  ATF_REQUIRE_EQ(back.at("epair1a").uid, 5u);
}

ATF_TEST_CASE_WITHOUT_HEAD(parse_fails_closed);
ATF_TEST_CASE_BODY(parse_fails_closed) {
  EntryMap out; std::string err;
  // not an epair half
  ATF_REQUIRE(!parse("em0\t1000\n", out, err));
  ATF_REQUIRE(out.empty() && err.find("epair") != std::string::npos);
  // wrong column count
  ATF_REQUIRE(!parse("epair0a\t1000\tEXTRA\n", out, err));
  ATF_REQUIRE(!parse("epair0a\t1000\t\n", out, err));
  ATF_REQUIRE(!parse("epair0a\t1000\tx\ty\n", out, err));
  ATF_REQUIRE(!parse("epair0a 1000\n", out, err));
  ATF_REQUIRE(!parse("\t1000\n", out, err));
  // uid garbage / overflow
  ATF_REQUIRE(!parse("epair0a\tabc\n", out, err));
  ATF_REQUIRE(!parse("epair0a\t99999999999\n", out, err));
  // duplicate
  ATF_REQUIRE(!parse("epair0a\t1\nepair0a\t2\n", out, err));
  ATF_REQUIRE(err.find("duplicate") != std::string::npos);
  // a good line before the bad one does not survive (whole parse fails)
  ATF_REQUIRE(!parse("epair0a\t1\nbogus\n", out, err));
  ATF_REQUIRE(out.empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(reconcile_probes_host_half_and_drops_pairs);
ATF_TEST_CASE_BODY(reconcile_probes_host_half_and_drops_pairs) {
  EntryMap m;
  m["epair1a"] = {1000, ""}; m["epair1b"] = {1000, ""};    // alive
  m["epair2a"] = {1001, ""}; m["epair2b"] = {1001, ""};    // gone
  m["epair3b"] = {1002, ""};                         // only the b half recorded, pair gone
  std::set<std::string> probed;
  auto live = [&](const std::string &n) { probed.insert(n); return std::string(n == "epair1a" ? "b.1" : ""); };
  size_t dropped = reconcile(m, live);
  ATF_REQUIRE_EQ(dropped, 3u);
  ATF_REQUIRE_EQ(m.size(), 2u);
  ATF_REQUIRE(m.count("epair1a") && m.count("epair1b"));
  // the b halves were probed through their a half — never asked about
  // a name the host cannot see
  ATF_REQUIRE(probed.count("epair3a") && !probed.count("epair3b"));
  ATF_REQUIRE(!probed.count("epair1b"));
  // no probe -> nothing dropped
  EntryMap m2 = m;
  ATF_REQUIRE_EQ(reconcile(m2, nullptr), 0u);
  ATF_REQUIRE(m2 == m);
}

// 1.1.124: the pairs one operator holds, for its epair quota
ATF_TEST_CASE_WITHOUT_HEAD(pairs_owned_by);
ATF_TEST_CASE_BODY(pairs_owned_by) {
  using namespace IfaceOwnerRegistryPure;
  EntryMap m{{"epair0a", {1002, ""}}, {"epair0b", {1002, ""}}, {"epair3a", {1002, ""}}, {"epair3b", {1002, ""}},
             {"epair5a", {1003, ""}}, {"epair5b", {1003, ""}}, {"epair7b", {1002, ""}}};
  ATF_REQUIRE_EQ(pairsOwnedBy(m, 1002), 2u);   // a lone b half is not a pair of its own
  ATF_REQUIRE_EQ(pairsOwnedBy(m, 1003), 1u);
  ATF_REQUIRE_EQ(pairsOwnedBy(m, 1004), 0u);
  ATF_REQUIRE_EQ(pairsOwnedBy(EntryMap(), 1002), 0u);
}

// 1.1.146: an entry is for one epair, not for any of its name
ATF_TEST_CASE_WITHOUT_HEAD(stamp_tells_epairs_apart);
ATF_TEST_CASE_BODY(stamp_tells_epairs_apart) {
  using namespace IfaceOwnerRegistryPure;
  ATF_REQUIRE(isStamp("00ff.12") && isStamp(std::string(64, 'a')));
  for (auto bad : {std::string(), std::string(65, 'a'), std::string("A"), std::string("a b"),
                   std::string("a\n"), std::string("a\tb")})
    ATF_REQUIRE(!isStamp(bad));

  Entry e{1002, "boot.10"};
  ATF_REQUIRE(holds(e, "boot.10"));
  ATF_REQUIRE(!holds(e, "boot.12"));     // made again later
  ATF_REQUIRE(!holds(e, "other.10"));    // after a reboot, at the same uptime
  ATF_REQUIRE(!holds(e, ""));            // gone
  Entry old{1002, ""};                   // from a file before 1.1.146: by name, once
  ATF_REQUIRE(!holds(old, "") && old.stamp.empty());
  ATF_REQUIRE(holds(old, "boot.10"));
  ATF_REQUIRE_EQ(old.stamp, std::string("boot.10"));
  ATF_REQUIRE(!holds(old, "boot.12"));

  EntryMap m{{"epair0a", {1002, "b.5"}}, {"epair0b", {1002, "b.5"}},
             {"epair1a", {1003, "b.6"}}, {"epair1b", {1003, "b.6"}},
             {"epair2a", {1004, ""}}};
  ATF_REQUIRE_EQ(serialize(m), std::string("epair0a\t1002\tb.5\nepair0b\t1002\tb.5\n"
                                           "epair1a\t1003\tb.6\nepair1b\t1003\tb.6\nepair2a\t1004\n"));
  EntryMap back; std::string err;
  ATF_REQUIRE(parse(serialize(m), back, err));
  ATF_REQUIRE(back == m);
  bool stamped = false;
  auto probe = [](const std::string &n) {   // epair0 made again
    return std::string(n == "epair0a" ? "b.9" : n == "epair1a" ? "b.6" : n == "epair2a" ? "b.7" : "");
  };
  ATF_REQUIRE_EQ(reconcile(m, probe, &stamped), 2u);
  ATF_REQUIRE(stamped);
  ATF_REQUIRE(!m.count("epair0a") && !m.count("epair0b") && m.count("epair1b"));
  ATF_REQUIRE_EQ(m.at("epair2a").stamp, std::string("b.7"));
  ATF_REQUIRE_EQ(reconcile(m, probe, &stamped), 0u);
  ATF_REQUIRE(!stamped);
}

// 1.1.146: the registry over its file
ATF_TEST_CASE_WITHOUT_HEAD(registry_forgets_a_reused_name);
ATF_TEST_CASE_BODY(registry_forgets_a_reused_name) {
  const char *path = "iface_owners_test.tsv";
  std::remove(path);
  std::map<std::string, std::string> host{{"epair0a", "b.1"}};
  auto probe = [&host](const std::string &n) { return host.count(n) ? host[n] : std::string(); };
  {
    IfaceOwnerRegistry reg(path);
    reg.setLiveProbe(probe);
    reg.recordEpair("epair0a", "epair0b", 1002);
    ATF_REQUIRE(reg.lookup("epair0b").known);   // probed by its a half
    ATF_REQUIRE_EQ(reg.lookup("epair0a").uid, 1002u);
    ATF_REQUIRE_EQ(reg.pairsOwnedBy(1002), 1u);
  }
  {
    IfaceOwnerRegistry reg(path);   // a crated restart keeps it
    reg.setLiveProbe(probe);
    ATF_REQUIRE_EQ(reg.reconcile(), 0u);
    ATF_REQUIRE(reg.lookup("epair0a").known);
    host["epair0a"] = "b.7";        // destroyed and made again meanwhile
    ATF_REQUIRE(!reg.lookup("epair0a").known);
    ATF_REQUIRE_EQ(reg.size(), 0u);
  }
  // a file from before 1.1.146 takes the stamps of what is there
  { std::ofstream f(path); f << "epair0a\t1002\nepair0b\t1002\n"; }
  {
    IfaceOwnerRegistry reg(path);
    reg.setLiveProbe(probe);
    ATF_REQUIRE_EQ(reg.reconcile(), 0u);
  }
  std::ifstream f(path);
  std::string text((std::istreambuf_iterator<char>(f)), {});
  ATF_REQUIRE_EQ(text, std::string("epair0a\t1002\tb.7\nepair0b\t1002\tb.7\n"));
  std::remove(path);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, stamp_tells_epairs_apart);         // 1.1.146
  ATF_ADD_TEST_CASE(tcs, registry_forgets_a_reused_name);   // 1.1.146
  ATF_ADD_TEST_CASE(tcs, pairs_owned_by);   // 1.1.124
  ATF_ADD_TEST_CASE(tcs, epair_name_shape);
  ATF_ADD_TEST_CASE(tcs, serialize_parse_round_trip);
  ATF_ADD_TEST_CASE(tcs, parse_fails_closed);
  ATF_ADD_TEST_CASE(tcs, reconcile_probes_host_half_and_drops_pairs);
}
