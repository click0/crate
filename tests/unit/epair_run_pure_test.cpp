// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "epair_run_pure.h"

#include <atf-c++.hpp>

#include <string>

using namespace EpairRunPure;

ATF_TEST_CASE_WITHOUT_HEAD(mark_round_trip);
ATF_TEST_CASE_BODY(mark_round_trip) {
  unsigned pid = 0;
  uint32_t uid = 7;
  ATF_REQUIRE_EQ(mark(4242, 1002), std::string("crate-run-4242-u1002"));
  ATF_REQUIRE(parseMark(mark(4242, 1002), pid, uid));
  ATF_REQUIRE_EQ(pid, 4242u);
  ATF_REQUIRE_EQ(uid, 1002u);
  ATF_REQUIRE(parseMark(mark(kPidMax, 0xffffffffu), pid, uid));
  ATF_REQUIRE_EQ(uid, 0xffffffffu);
  ATF_REQUIRE(parseMark(mark(1, 0), pid, uid));
  ATF_REQUIRE_EQ(uid, 0u);
}

ATF_TEST_CASE_WITHOUT_HEAD(mark_takes_nothing_else);
ATF_TEST_CASE_BODY(mark_takes_nothing_else) {
  unsigned pid = 0;
  uint32_t uid = 0;
  for (const char *s : {"", "crate-run-", "crate-run-5", "crate-run-5-u", "crate-run--u5", "crate-run-0-u5",
                        "crate-run-100000-u5", "crate-run-05-u5", "crate-run-5-u05", "crate-run-5-u5x",
                        "crate-run-5-u4294967296", "crate-run-+5-u5", "xcrate-run-5-u5", "crate-auto-bridge-u5",
                        "crate-run-99999999999999999999999-u5"})
    if (parseMark(s, pid, uid)) ATF_FAIL(std::string("taken for a mark: ") + s);
}

static const char *const kHost =
  "em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
  "\tdescription: crate-run-100-u0\n"                       // no epair
  "\tether 58:9c:fc:00:00:01\n"
  "epair0a: flags=1008843<UP> metric 0 mtu 1500\n"          // free
  "\tdescription: crate-run-100-u1002\n"
  "\toptions=200009<RXCSUM,VLAN_MTU,RXCSUM_IPV6>\n"
  "\tinet 10.0.0.0 netmask 0xfffffffe broadcast 255.255.255.255\n"
  "epair0b: flags=1008842<BROADCAST> metric 0 mtu 1500\n"
  "epair1a: flags=1008843<UP> metric 0 mtu 1500\n"          // its jail has the b half
  "\tdescription: crate-run-100-u1002\n"
  "epair2a: flags=1008843<UP> metric 0 mtu 1500\n"          // its run lives
  "\tdescription: crate-run-200-u1002\n"
  "epair2b: flags=1008842<BROADCAST> metric 0 mtu 1500\n"
  "epair3a: flags=1008843<UP> metric 0 mtu 1500\n"          // the operator's
  "epair3b: flags=1008842<BROADCAST> metric 0 mtu 1500\n"
  "epair4a: flags=1008843<UP> metric 0 mtu 1500\n"          // the b half has a use
  "\tdescription: crate-run-100-u0\n"
  "epair4b: flags=1008842<BROADCAST> metric 0 mtu 1500\n"
  "epair5a: flags=1008843<UP> metric 0 mtu 1500\n"          // free, on a bridge
  "\tdescription: crate-run-101-u0\n"
  "epair5b: flags=1008842<BROADCAST> metric 0 mtu 1500\n"
  "epair6a: flags=1008843<UP> metric 0 mtu 1500\n"          // more than the mark
  "\tdescription: crate-run-100-u0 mine\n"
  "epair6b: flags=1008842<BROADCAST> metric 0 mtu 1500\n"
  "epair7a: flags=1008843<UP> metric 0 mtu 1500\n"          // the mark on the wrong half
  "epair7b: flags=1008842<BROADCAST> metric 0 mtu 1500\n"
  "\tdescription: crate-run-100-u0\n"
  "bridge0: flags=1008843<UP> metric 0 mtu 1500\n"
  "\tdescription: crate-auto-bridge\n"
  "\tmember: epair5a flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n"
  "\t        ifmaxaddr 0 port 9 priority 128 path cost 2000\n"
  "bridge1: flags=1008843<UP> metric 0 mtu 1500\n"
  "\tmember: epair4b flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n";

ATF_TEST_CASE_WITHOUT_HEAD(left_behind_only_what_nothing_holds);
ATF_TEST_CASE_BODY(left_behind_only_what_nothing_holds) {
  const auto v = leftBehind(kHost, [](unsigned pid) { return pid == 200; });
  ATF_REQUIRE_EQ(v.size(), 2u);
  ATF_REQUIRE_EQ(v[0].host, std::string("epair0a"));
  ATF_REQUIRE_EQ(v[0].pid, 100u);
  ATF_REQUIRE_EQ(v[0].uid, 1002u);
  ATF_REQUIRE_EQ(v[0].bridge, std::string());
  ATF_REQUIRE_EQ(v[1].host, std::string("epair5a"));
  ATF_REQUIRE_EQ(v[1].uid, 0u);
  ATF_REQUIRE_EQ(v[1].bridge, std::string("bridge0"));
}

ATF_TEST_CASE_WITHOUT_HEAD(left_behind_none);
ATF_TEST_CASE_BODY(left_behind_none) {
  ATF_REQUIRE(leftBehind("", [](unsigned) { return false; }).empty());
  ATF_REQUIRE(leftBehind(kHost, [](unsigned) { return true; }).empty());
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, mark_round_trip);
  ATF_ADD_TEST_CASE(tcs, mark_takes_nothing_else);
  ATF_ADD_TEST_CASE(tcs, left_behind_only_what_nothing_holds);
  ATF_ADD_TEST_CASE(tcs, left_behind_none);
}
