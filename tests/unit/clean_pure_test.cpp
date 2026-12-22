// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "clean_pure.h"
#include "run_gui_pure.h"

#include <atf-c++.hpp>

#include <string>

using namespace CleanPure;

static JailState empty() {   // of a run that is gone, nothing in it, asked by root
  JailState s;
  s.processes = 0;
  s.callerRoot = true;
  return s;
}

ATF_TEST_CASE_WITHOUT_HEAD(jail_fate);
ATF_TEST_CASE_BODY(jail_fate) {
  auto s = empty();
  ATF_REQUIRE(jailFate(s) == JailFate::Remove);
  s.pidKnown = true;
  ATF_REQUIRE(jailFate(s) == JailFate::Remove);
  s.pidAlive = true;
  ATF_REQUIRE(jailFate(s) == JailFate::Live);
  s = empty(); s.dirLocked = true;
  ATF_REQUIRE(jailFate(s) == JailFate::Live);
  s = empty(); s.processes = 1;
  ATF_REQUIRE(jailFate(s) == JailFate::LeftAlone);
  s = empty(); s.processes = -1;   // unknown is not none
  ATF_REQUIRE(jailFate(s) == JailFate::LeftAlone);
  s = empty(); s.children = 1;
  ATF_REQUIRE(jailFate(s) == JailFate::LeftAlone);
  s = empty(); s.callerRoot = false;
  ATF_REQUIRE(jailFate(s) == JailFate::LeftAlone);
  ATF_REQUIRE(jailFate(JailState{}) == JailFate::LeftAlone);
}

ATF_TEST_CASE_WITHOUT_HEAD(socket_dir_names);
ATF_TEST_CASE_BODY(socket_dir_names) {
  // every template crate run gives mkdtemp(3)
  for (auto t : {RunGuiPure::waylandContextDirTemplate("/x"), RunGuiPure::waylandRawDirTemplate("/x"),
                 RunGuiPure::audioSocketDirTemplate("/x"), RunGuiPure::ownXSocketDirTemplate(),
                 RunGuiPure::hostXSocketDirTemplate(), RunGuiPure::hostSocketDirTemplate("/var/run/seatd.sock")})
    if (!isSocketDirName(leafOf(t))) ATF_FAIL("not taken for crate's: " + t);
  ATF_REQUIRE(isSocketDirName("crate-wl-aB3dE6gH"));
  for (const char *n : {"", "crate-wl-", "crate-wl-mine", "crate-wl-aB3dE6g", "crate-wl-aB3dE6gHi", "crate-wl-aB3d/6gH",
                        "crate-wl-aB3d.6gH", "crate-aB3dE6gH", "xcrate-wl-aB3dE6gH", "pulse", "wayland-0",
                        ".crate-other-aB3dE6gH", "aB3dE6gH"})
    if (isSocketDirName(n)) ATF_FAIL(std::string("taken for crate's: ") + n);
}

ATF_TEST_CASE_WITHOUT_HEAD(leaf_of);
ATF_TEST_CASE_BODY(leaf_of) {
  ATF_REQUIRE_EQ(leafOf("/run/user/1001/crate-au-AbCdEfGh"), std::string("crate-au-AbCdEfGh"));
  ATF_REQUIRE_EQ(leafOf("/x/crate-au-AbCdEfGh//"), std::string("crate-au-AbCdEfGh"));
  ATF_REQUIRE_EQ(leafOf("name"), std::string("name"));
  ATF_REQUIRE_EQ(leafOf("/"), std::string());
  ATF_REQUIRE_EQ(leafOf(""), std::string());
  ATF_REQUIRE_EQ(withoutTrailingSlash("/run/user/1001//"), std::string("/run/user/1001"));
  ATF_REQUIRE_EQ(withoutTrailingSlash("/"), std::string("/"));
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, jail_fate);
  ATF_ADD_TEST_CASE(tcs, socket_dir_names);
  ATF_ADD_TEST_CASE(tcs, leaf_of);
}
