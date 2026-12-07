// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "cow_pure.h"

#include <atf-c++.hpp>

#include <string>
#include <vector>

using namespace CowPure;
using V = std::vector<std::string>;

static const std::string kSha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// 1.1.110: where cow images and states live, and what they are called
ATF_TEST_CASE_WITHOUT_HEAD(names);
ATF_TEST_CASE_BODY(names)
{
  ATF_REQUIRE_EQ(poolOf("zroot/ROOT/default"), std::string("zroot"));
  ATF_REQUIRE_EQ(poolOf("tank"), std::string("tank"));
  const auto root = cowRoot("zroot");
  ATF_REQUIRE_EQ(root, std::string("zroot/crate/cow"));
  ATF_REQUIRE_EQ(nameDataset(root, "web"), std::string("zroot/crate/cow/web"));
  ATF_REQUIRE_EQ(imageDataset(root, "web", kSha), std::string("zroot/crate/cow/web/img-0123456789abcdef"));
  ATF_REQUIRE_EQ(imageSnapshot(root, "web", kSha), std::string("zroot/crate/cow/web/img-0123456789abcdef@img"));
  ATF_REQUIRE_EQ(stateDataset(root, "web"), std::string("zroot/crate/cow/web/state"));
  ATF_REQUIRE_EQ(unionUpperPersistent("web"), std::string("/var/db/crate/cow/web"));
  ATF_REQUIRE_EQ(unionUpperEphemeral("/var/run/crate/0/jail-web-1a2b3c4d"),
                 std::string("/var/run/crate/0/jail-web-1a2b3c4d.cow"));
  ATF_REQUIRE_EQ(baseSnapshot("zroot/ROOT/default/jail-dev-00ff00ff", "1a2b3c4d"),
                 std::string("zroot/ROOT/default/jail-dev-00ff00ff@crate-base-1a2b3c4d"));
}

ATF_TEST_CASE_WITHOUT_HEAD(sha_and_origin);
ATF_TEST_CASE_BODY(sha_and_origin)
{
  ATF_REQUIRE_EQ(parseSha256(kSha + "\n"), kSha);
  ATF_REQUIRE_EQ(parseSha256("  " + kSha + " \r\n"), kSha);
  for (const char *bad : {"", "abc", "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
                          "sha256: no such file"})
    ATF_REQUIRE_EQ(parseSha256(bad), std::string(""));
  ATF_REQUIRE_EQ(parseSha256(kSha + "0"), std::string(""));

  const auto root = cowRoot("zroot");
  ATF_REQUIRE_EQ(imageShaOfOrigin(imageSnapshot(root, "web", kSha), root, "web"), std::string("0123456789abcdef"));
  // another container's image, another snapshot, no clone at all
  for (const auto &o : V{imageSnapshot(root, "db", kSha), root + "/web/img-0123456789abcdef@warm",
                         "-", "", root + "/web/img-0123456789abcdeX@img", root + "/web/img-0123@img",
                         root + "/web/state@img"})
    ATF_REQUIRE_EQ(imageShaOfOrigin(o, root, "web"), std::string(""));
}

ATF_TEST_CASE_WITHOUT_HEAD(stale_images);
ATF_TEST_CASE_BODY(stale_images)
{
  const auto root = cowRoot("tank");
  const std::string listing =
    "tank/crate/cow/web\n"
    "tank/crate/cow/web/img-0123456789abcdef\n"
    "tank/crate/cow/web/img-ffffffffffffffff\n"
    "tank/crate/cow/web/img-aaaaaaaaaaaaaaaa\r\n"
    "tank/crate/cow/web/state\n"
    "tank/crate/cow/web/img-short\n"
    "tank/crate/cow/webx/img-bbbbbbbbbbbbbbbb\n";
  ATF_REQUIRE(staleImages(listing, root, "web", kSha)
              == (V{"tank/crate/cow/web/img-ffffffffffffffff", "tank/crate/cow/web/img-aaaaaaaaaaaaaaaa"}));
  ATF_REQUIRE(staleImages("", root, "web", kSha).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(state_dataset_for_clean);
ATF_TEST_CASE_BODY(state_dataset_for_clean)
{
  ATF_REQUIRE(isStateDataset("zroot/crate/cow/web/state"));
  ATF_REQUIRE(isStateDataset("tank/crate/cow/my-app_1/state"));
  for (const char *no : {"zroot/crate/cow/state", "zroot/crate/cow/web/state/x", "zroot/x/cow/web/state",
                         "zroot/crate/cow/web/img-0123456789abcdef", "zroot/ROOT/default/jail-web-1a2b3c4d",
                         "zroot/a/crate/cow/web/state", "state", "zroot/crate/cow/web@s/state", ""})
    ATF_REQUIRE(!isStateDataset(no));
}

ATF_TEST_CASE_WITHOUT_HEAD(who_may);
ATF_TEST_CASE_BODY(who_may)
{
  ATF_REQUIRE_EQ(whyNoZfsRootfs("cow/backend: zfs", false, true, true, "zroot/ROOT/default"), std::string(""));
  ATF_REQUIRE(whyNoZfsRootfs("base_container", true, true, true, "zroot/x").find("--warm-base") != std::string::npos);
  ATF_REQUIRE(whyNoZfsRootfs("cow/backend: zfs", false, false, true, "zroot/x").find("zfs_enable") != std::string::npos);
  ATF_REQUIRE(whyNoZfsRootfs("cow/backend: zfs", false, true, false, "zroot/x").find("root") != std::string::npos);
  ATF_REQUIRE(whyNoZfsRootfs("base_container", false, true, true, "").find("on ZFS") != std::string::npos);
  ATF_REQUIRE(whyNoZfsRootfs("base_container", false, true, true, "").find("base_container") == 0);

  for (const char *ok : {"web", "42", "web_pid4242", "my-app.v2"})
    ATF_REQUIRE_EQ(validateBaseContainerName(ok), std::string(""));
  for (const char *bad : {"", ".", "..", "a/b", "a b", "-rf;", "x\n"})
    ATF_REQUIRE(!validateBaseContainerName(bad).empty());
  ATF_REQUIRE(!validateBaseContainerName(std::string(129, 'a')).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(argv);
ATF_TEST_CASE_BODY(argv)
{
  ATF_REQUIRE(createArgv("zroot/crate", V{"-o", "canmount=off"}) == (V{"/sbin/zfs", "create", "-o", "canmount=off", "zroot/crate"}));
  ATF_REQUIRE(mountArgv("zroot/crate/cow/web/state") == (V{"/sbin/zfs", "mount", "zroot/crate/cow/web/state"}));
  ATF_REQUIRE(unmountArgv("d", false) == (V{"/sbin/zfs", "unmount", "d"}));
  ATF_REQUIRE(unmountArgv("d", true) == (V{"/sbin/zfs", "unmount", "-f", "d"}));
  ATF_REQUIRE(setArgv("d", "mountpoint=none") == (V{"/sbin/zfs", "set", "mountpoint=none", "d"}));
  ATF_REQUIRE(snapshotArgv("d@img") == (V{"/sbin/zfs", "snapshot", "d@img"}));
  ATF_REQUIRE(cloneArgv("i@img", "zroot/ROOT/default/jail-web-1a2b3c4d", V{"-o", "mountpoint=/j"})
              == (V{"/sbin/zfs", "clone", "-o", "mountpoint=/j", "i@img", "zroot/ROOT/default/jail-web-1a2b3c4d"}));
  ATF_REQUIRE(existsArgv("d@img") == (V{"/sbin/zfs", "list", "-H", "-o", "name", "-t", "filesystem,snapshot", "d@img"}));
  ATF_REQUIRE(childrenArgv("d") == (V{"/sbin/zfs", "list", "-H", "-o", "name", "-t", "filesystem", "-d", "1", "d"}));
  ATF_REQUIRE(originArgv("d") == (V{"/sbin/zfs", "get", "-H", "-o", "value", "origin", "d"}));
  ATF_REQUIRE(peekArgv("/root/web.crate", "/var/run/crate/0/.peek-web-1a2b3c4d", "./+CRATE.SPEC")
              == (V{"/usr/bin/tar", "-xqf", "/root/web.crate", "-C", "/var/run/crate/0/.peek-web-1a2b3c4d",
                    "./+CRATE.SPEC"}));
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, names);
  ATF_ADD_TEST_CASE(tcs, sha_and_origin);
  ATF_ADD_TEST_CASE(tcs, stale_images);
  ATF_ADD_TEST_CASE(tcs, state_dataset_for_clean);
  ATF_ADD_TEST_CASE(tcs, who_may);
  ATF_ADD_TEST_CASE(tcs, argv);
}
