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

ATF_TEST_CASE_WITHOUT_HEAD(left_mounts);
ATF_TEST_CASE_BODY(left_mounts) {
  const std::string root = "/var/run/crate/0/jail-web-0badcafe";
  const std::string tree = "/var/run/crate/1001/jail-web-0badcafe", view = "/var/run/crate/.view/1001/jail-web-0badcafe";
  auto names = [](const std::vector<Util::Fs::MountEntry> &v) {
    std::string s;
    for (auto &m : v) s += m.fsid + " ";
    return s;
  };
  const std::vector<Util::Fs::MountEntry> all = {
    {"zfs", "/", "zroot/ROOT/default", "1"},
    {"nullfs", "/var/run/crate/1001", "/var/run/crate/1001", "2"},
    {"nullfs", "/var/run/crate/.view/1001", "/var/run/crate/1001", "3"},
    {"zfs", root, "zroot/jails/jail-web-0badcafe", "4"},
    {"unionfs", root, "<above>:" + root + ".cow", "5"},
    {"devfs", root + "/dev", "devfs", "6"},
    {"nullfs", root + "/mnt/share", "/home/op/share", "7"},
    {"nullfs", root + "/mnt/share", "/home/op/other", "8"},   // twice on one
    {"tmpfs", root + "/mnt/share/t", "tmpfs", "9"},
    {"zfs", root + "/data", "tank/data", "10"},
    {"fdescfs", root + "/dev/fd", "fdescfs", "11"},
    {"nullfs", root + "0/mnt", "/home", "12"},                // another directory
    {"nullfs", tree + "/mnt", "/home", "13"},
    {"nullfs", view + "/mnt", "/home", "14"},
    {"devfs", view + "/dev", "devfs", "15"},
    {"nullfs", tree, "/home", "16"},                          // on the directory: nothing crate does
    {"nullfs", view, "/home", "17"},
  };
  ATF_REQUIRE_EQ(names(leftMounts(all, root, "")), std::string("9 8 7 6 5 "));
  ATF_REQUIRE_EQ(names(leftMounts(all, tree, view)), std::string("15 14 13 "));
  ATF_REQUIRE_EQ(names(leftMounts(all, "/var/run/crate/0/jail-we-0badcafe", "")), std::string());
  ATF_REQUIRE_EQ(names(leftMounts(all, "", "")), std::string());
  ATF_REQUIRE(isUnder("/a/b", "/a") && isUnder("/a", "/a"));
  ATF_REQUIRE(!isUnder("/ab", "/a") && !isUnder("/", "/a") && !isUnder("/a", ""));
}

ATF_TEST_CASE_WITHOUT_HEAD(socket_dir_shown);
ATF_TEST_CASE_BODY(socket_dir_shown) {
  const std::string on = "/var/run/crate/0/jail-web-0badcafe/srv/.crate-sock-db.sock";
  auto shown = [&on](const std::string &type, const std::string &from) {
    return socketDirShown({type, on, from, "1"});
  };
  ATF_REQUIRE_EQ(shown("nullfs", "/srv/db/.crate-sock-aB3dE6gH"), std::string("/srv/db/.crate-sock-aB3dE6gH"));
  ATF_REQUIRE_EQ(shown("nullfs", "/run/user/1001/crate-au-aB3dE6gH/"), std::string("/run/user/1001/crate-au-aB3dE6gH"));
  ATF_REQUIRE_EQ(shown("nullfs", "/srv/db"), std::string());
  ATF_REQUIRE_EQ(shown("nullfs", "/srv/db/.crate-sock-db.sock"), std::string());
  ATF_REQUIRE_EQ(shown("nullfs", ".crate-sock-aB3dE6gH"), std::string());
  ATF_REQUIRE_EQ(shown("nullfs", ""), std::string());
  ATF_REQUIRE_EQ(shown("tmpfs", "/srv/db/.crate-sock-aB3dE6gH"), std::string());
  // crated's mirror of a mount for a socket named "aB3dE6gH"
  ATF_REQUIRE_EQ(shown("nullfs", "/var/run/crate/1001/jail-web-0badcafe/srv/.crate-sock-aB3dE6gH"), std::string());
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
  ATF_ADD_TEST_CASE(tcs, left_mounts);
  ATF_ADD_TEST_CASE(tcs, socket_dir_shown);
  ATF_ADD_TEST_CASE(tcs, leaf_of);
}
