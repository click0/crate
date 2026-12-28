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

// 1.1.172: a jail's interface on the host is the epair half labelled for
// it — a second word of the description, after the run's mark, which
// still frees the pair of a killed run
ATF_TEST_CASE_WITHOUT_HEAD(jail_label_after_the_mark);
ATF_TEST_CASE_BODY(jail_label_after_the_mark) {
  ATF_REQUIRE_EQ(jailLabel(19, "smoke_pid2754"), std::string("crate:jail:19:smoke_pid2754"));
  ATF_REQUIRE(isJailLabel("crate:jail:19:smoke_pid2754"));
  ATF_REQUIRE(isJailLabel("crate:jail:1:19"));               // a jail named by its jid
  for (const char *no : {"", "crate:jail:", "crate:jail:19", "crate:jail:19:", "crate:jail:0:x", "crate:jail:019:x",
                         "crate:jail:-1:x", "crate:jail:x:y", "crate:jail:19:a b", "crate:jail:19:a\tb",
                         "crate:jail:99999999999:x", "Crate:jail:19:x", " crate:jail:19:x", "crate-run-5-u0"})
    ATF_REQUIRE(!isJailLabel(no));

  // the description of the half that stays: the mark first, the label after it
  const std::string m = mark(13394, 0);
  ATF_REQUIRE_EQ(withJail(m, 60, "smokenet_pid13394"), m + " crate:jail:60:smokenet_pid13394");
  // the label of an earlier jail gives way; the mark stays
  ATF_REQUIRE_EQ(withJail(m + " crate:jail:59:old_pid1", 60, "new_pid2"), m + " crate:jail:60:new_pid2");
  // no mark of crate's (none, an operator's text, a mark with something else after it): the label alone
  ATF_REQUIRE_EQ(withJail("", 60, "x_pid1"), std::string("crate:jail:60:x_pid1"));
  ATF_REQUIRE_EQ(withJail("uplink to rack 4", 60, "x_pid1"), std::string("crate:jail:60:x_pid1"));
  ATF_REQUIRE_EQ(withJail(m + " mine", 60, "x_pid1"), std::string("crate:jail:60:x_pid1"));
  ATF_REQUIRE_EQ(withJail("crate:jail:59:old_pid1", 60, "x_pid1"), std::string("crate:jail:60:x_pid1"));

  unsigned pid = 0;
  uint32_t uid = 7;
  ATF_REQUIRE(parseDescription(m, pid, uid) && pid == 13394 && uid == 0);
  ATF_REQUIRE(parseDescription(mark(77, 1001) + " crate:jail:60:x_pid77", pid, uid) && pid == 77 && uid == 1001);
  for (const std::string &no : {std::string(""), m + " ", m + "  crate:jail:60:x", m + " mine", m + " crate:jail:60:x y",
                                std::string("crate:jail:60:x"), "x " + m, m + " crate:jail:60:x " + m})
    ATF_REQUIRE(!parseDescription(no, pid, uid));

  ATF_REQUIRE_EQ(descriptionOf("epair0a: flags=8843<UP> metric 0 mtu 1500\n"
                               "\tdescription: crate-run-13394-u0 crate:jail:60:smokenet_pid13394\n"
                               "\toptions=8<VLAN_MTU>\n"),
                 std::string("crate-run-13394-u0 crate:jail:60:smokenet_pid13394"));
  ATF_REQUIRE_EQ(descriptionOf("epair0a: flags=8843<UP> metric 0 mtu 1500\n\tether 02:00:00:00:00:0a\n"), std::string());
  ATF_REQUIRE_EQ(descriptionOf("description: at the start of a line is no description\n"), std::string());
  ATF_REQUIRE_EQ(descriptionOf(""), std::string());

  const std::string listing =
    "em0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"
    "\tdescription: uplink crate:jail:60:smokenet_pid13394\n"           // not after a mark of crate's
    "\tether 00:11:22:33:44:55\n"
    "epair0a: flags=1008943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n"
    "\tdescription: crate-run-13394-u0 crate:jail:60:smokenet_pid13394\n"
    "\tether 02:c3:7e:11:22:0a\n"
    "\tgroups: epair\n"
    "epair1a: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"
    "\tdescription: crate-run-13614-u1001 crate:jail:61:smokenet_pid13614\r\n"
    "epair2a: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"
    "        description: crate:jail:60:smokenet_pid13394   \n"           // the label alone; spaces for the tab
    "epair3a: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"
    "\tdescription: crate-run-13394-u0\n"                                 // marked, in no jail yet
    "epair4a: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"
    "\tdescription: crate-run-13394-u0 crate:jail:60:smokenet_pid133940\n"
    "epair4b: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n";
  auto mine = ifacesOfJail(listing, 60, "smokenet_pid13394");
  ATF_REQUIRE_EQ(mine.size(), (size_t)2);
  ATF_REQUIRE_EQ(mine[0], std::string("epair0a"));
  ATF_REQUIRE_EQ(mine[1], std::string("epair2a"));
  auto other = ifacesOfJail(listing, 61, "smokenet_pid13614");
  ATF_REQUIRE_EQ(other.size(), (size_t)1);
  ATF_REQUIRE_EQ(other[0], std::string("epair1a"));
  // the same name under another jid, the same jid under another name
  ATF_REQUIRE(ifacesOfJail(listing, 62, "smokenet_pid13394").empty());
  ATF_REQUIRE(ifacesOfJail(listing, 60, "smokenet_pid1339").empty());
  ATF_REQUIRE(ifacesOfJail(listing, 60, "").empty());
  ATF_REQUIRE(ifacesOfJail("", 60, "smokenet_pid13394").empty());

  // the pair of a killed run is still freed with the jail's label on it:
  // both halves on the host, the run gone
  auto left = leftBehind(listing, [](unsigned) { return false; });
  ATF_REQUIRE_EQ(left.size(), (size_t)1);
  ATF_REQUIRE_EQ(left[0].host, std::string("epair4a"));
  ATF_REQUIRE_EQ(left[0].pid, 13394u);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, mark_round_trip);
  ATF_ADD_TEST_CASE(tcs, mark_takes_nothing_else);
  ATF_ADD_TEST_CASE(tcs, left_behind_only_what_nothing_holds);
  ATF_ADD_TEST_CASE(tcs, left_behind_none);
  ATF_ADD_TEST_CASE(tcs, jail_label_after_the_mark);
}
