// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "restart_pure.h"

#include <atf-c++.hpp>

#include <string>

using namespace RestartPure;

static Ended code(int c) { Ended e; e.code = c; return e; }

ATF_TEST_CASE_WITHOUT_HEAD(policies);
ATF_TEST_CASE_BODY(policies) {
  for (const std::string p : {"always", "unless-stopped"}) {
    ATF_REQUIRE(next(p, 3, 1, code(0)) == Next::Again);
    ATF_REQUIRE(next(p, 3, 1, code(1)) == Next::Again);
  }
  ATF_REQUIRE(next("on-failure", 3, 1, code(1)) == Next::Again);
  ATF_REQUIRE(next("on-failure", 3, 1, code(0)) == Next::Done);
  for (const std::string p : {"no", "", "sometimes"}) {
    ATF_REQUIRE(!restarts(p));
    ATF_REQUIRE(next(p, 3, 1, code(1)) == Next::Done);
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(max_retries);
ATF_TEST_CASE_BODY(max_retries) {
  ATF_REQUIRE(next("always", 2, 2, code(1)) == Next::Again);
  ATF_REQUIRE(next("always", 2, 3, code(1)) == Next::GiveUp);
  ATF_REQUIRE(next("always", 0, 1, code(1)) == Next::GiveUp);
  ATF_REQUIRE(next("on-failure", 2, 3, code(0)) == Next::Done);
}

// `crate stop`: whatever the command makes of SIGTERM
ATF_TEST_CASE_WITHOUT_HEAD(stopped);
ATF_TEST_CASE_BODY(stopped) {
  for (const std::string p : {"always", "unless-stopped", "on-failure"})
    for (int c : {0, 7, 137, 143}) {
      auto e = code(c);
      e.stopped = true;
      ATF_REQUIRE(next(p, 3, 1, e) == Next::Stopped);
      e.stopped = false;
      e.signalled = true;
      ATF_REQUIRE(next(p, 3, 1, e) == Next::Stopped);
    }
}

// a command's own 130 and 143 are failures like others
ATF_TEST_CASE_WITHOUT_HEAD(own_exit_status);
ATF_TEST_CASE_BODY(own_exit_status) {
  for (int c : {129, 130, 137, 143}) {
    ATF_REQUIRE(next("always", 3, 1, code(c)) == Next::Again);
    ATF_REQUIRE(next("on-failure", 3, 1, code(c)) == Next::Again);
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(mark_path);
ATF_TEST_CASE_BODY(mark_path) {
  ATF_REQUIRE_EQ(markPath("/var/run/crate/0/jail-web-1a2b3c4d"), "/var/run/crate/0/jail-web-1a2b3c4d.restart");
  // crated knows a user's jail by its view, the run by the user's tree
  ATF_REQUIRE_EQ(markPath("/var/run/crate/.view/1001/jail-web-1a2b3c4d"),
                 "/var/run/crate/1001/jail-web-1a2b3c4d.restart");
  for (const std::string p : {"", "/", "/jails/web", "/var/run/crate/1001", "/var/run/crate/1001/jail-web-1a2b3c4d/x",
                              "/var/run/crate/../jail-x"})
    ATF_REQUIRE_EQ(markPath(p), "");
}

ATF_TEST_CASE_WITHOUT_HEAD(container_of_mark);
ATF_TEST_CASE_BODY(container_of_mark) {
  ATF_REQUIRE_EQ(containerOfMark("jail-web-1a2b3c4d.restart"), "web");
  ATF_REQUIRE_EQ(containerOfMark("jail-my.app-2-1a2b3c4d.restart"), "my.app-2");
  for (const std::string n : {"", ".restart", "jail-web-1a2b3c4d", "jail-web-1a2b3c4d.cow", "web.restart",
                              "jail-web.restart", "jail--1a2b3c4d.restart", "x/jail-web-1a2b3c4d.restart",
                              "chroot-create-web-1a2b3c4d.restart"})
    ATF_REQUIRE_EQ(containerOfMark(n), "");
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, policies);
  ATF_ADD_TEST_CASE(tcs, max_retries);
  ATF_ADD_TEST_CASE(tcs, stopped);
  ATF_ADD_TEST_CASE(tcs, own_exit_status);
  ATF_ADD_TEST_CASE(tcs, mark_path);
  ATF_ADD_TEST_CASE(tcs, container_of_mark);
}
