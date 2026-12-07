// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_dataset_pure.h"

#include <atf-c++.hpp>

#include <stdexcept>
#include <string>
#include <vector>

using namespace RunDatasetPure;
using V = std::vector<std::string>;

// 1.1.109: whether a plain `crate run` gets a dataset of its own
ATF_TEST_CASE_WITHOUT_HEAD(why_no_dataset);
ATF_TEST_CASE_BODY(why_no_dataset)
{
  ATF_REQUIRE_EQ(whyNoDataset(true, true, "zroot/ROOT/default"), std::string(""));
  ATF_REQUIRE(whyNoDataset(false, true, "zroot/ROOT/default").find("zfs_enable") != std::string::npos);
  ATF_REQUIRE(whyNoDataset(true, false, "zroot/ROOT/default").find("rootless") != std::string::npos);
  ATF_REQUIRE(whyNoDataset(true, true, "").find("not on ZFS") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(zfs_options);
ATF_TEST_CASE_BODY(zfs_options)
{
  // the crate.yml default
  ATF_REQUIRE(parseZfsOptions("-o compress=lz4 -o atime=off") == (V{"-o", "compress=lz4", "-o", "atime=off"}));
  ATF_REQUIRE(parseZfsOptions("").empty());
  ATF_REQUIRE(parseZfsOptions("  \t ").empty());
  ATF_REQUIRE(parseZfsOptions("-o  recordsize=16K\n-o org.example:owner=ops -o exec=on")
              == (V{"-o", "recordsize=16K", "-o", "org.example:owner=ops", "-o", "exec=on"}));
  // only -o pairs; mountpoint/canmount are crate's; nothing that is a flag
  // or leaves the word
  for (const char *bad : {"-p", "compress=lz4", "-o", "-o compress", "-o =lz4", "-o Compress=lz4",
                          "-o 1x=y", "-o x y=z", "-o compress=", "-o compress=-lz4",
                          "-o mountpoint=/", "-o canmount=off", "-o a=b -o", "-o a=b -O c=d",
                          "-o a=\"b\"", "-o a=b'c", "-o a=b\\c", "-o compress=lz4 -r"})
    ATF_REQUIRE_THROW(std::runtime_error, parseZfsOptions(bad));
}

ATF_TEST_CASE_WITHOUT_HEAD(create_argv);
ATF_TEST_CASE_BODY(create_argv)
{
  ATF_REQUIRE(buildCreateArgv("zroot/ROOT/default/jail-web-1a2b3c4d", "/var/run/crate/0/jail-web-1a2b3c4d",
                              V{"-o", "compress=lz4", "-o", "atime=off"})
              == (V{"/sbin/zfs", "create", "-o", "mountpoint=/var/run/crate/0/jail-web-1a2b3c4d",
                    "-o", "compress=lz4", "-o", "atime=off", "zroot/ROOT/default/jail-web-1a2b3c4d"}));
  ATF_REQUIRE(buildCreateArgv("tank/j/jail-x-00000000", "/j/jail-x-00000000", V{})
              == (V{"/sbin/zfs", "create", "-o", "mountpoint=/j/jail-x-00000000", "tank/j/jail-x-00000000"}));
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, why_no_dataset);
  ATF_ADD_TEST_CASE(tcs, zfs_options);
  ATF_ADD_TEST_CASE(tcs, create_argv);
}
