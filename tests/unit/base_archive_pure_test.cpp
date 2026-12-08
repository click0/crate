// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "base_archive_pure.h"

#include <atf-c++.hpp>

#include <string>
#include <vector>

using namespace BaseArchivePure;

// 1.1.115: base.txz is published per release, not per kernel patch level
ATF_TEST_CASE_WITHOUT_HEAD(release_of);
ATF_TEST_CASE_BODY(release_of)
{
  ATF_REQUIRE_EQ(releaseOf("14.4-RELEASE-p3"), std::string("14.4-RELEASE"));
  ATF_REQUIRE_EQ(releaseOf("14.4-RELEASE-p12"), std::string("14.4-RELEASE"));
  ATF_REQUIRE_EQ(releaseOf("14.4-RELEASE"), std::string("14.4-RELEASE"));
  ATF_REQUIRE_EQ(releaseOf("15.2-RC1-p1"), std::string("15.2-RC1"));
  ATF_REQUIRE_EQ(releaseOf("15.2-STABLE"), std::string("15.2-STABLE"));
  ATF_REQUIRE_EQ(releaseOf("16.0-CURRENT"), std::string("16.0-CURRENT"));
  // "-p" with no digits, or other letters, is not a patch level
  ATF_REQUIRE_EQ(releaseOf("14.4-RELEASE-p"), std::string("14.4-RELEASE-p"));
  ATF_REQUIRE_EQ(releaseOf("14.4-RELEASE-pre"), std::string("14.4-RELEASE-pre"));
  ATF_REQUIRE_EQ(releaseOf("15.0-PRERELEASE"), std::string("15.0-PRERELEASE"));
  ATF_REQUIRE_EQ(releaseOf(""), std::string(""));
}

ATF_TEST_CASE_WITHOUT_HEAD(release_builds);
ATF_TEST_CASE_BODY(release_builds)
{
  for (const char *r : {"14.4-RELEASE", "15.2-RC1", "15.2-RC2", "15.0-BETA3", "15.0-RC"})
    ATF_REQUIRE(isReleaseBuild(r));
  for (const char *r : {"15.2-STABLE", "16.0-CURRENT", "15.0-ALPHA2", "15.0-PRERELEASE",
                        "15.0-RCX", "14.4", ""})
    ATF_REQUIRE(!isReleaseBuild(r));
}

ATF_TEST_CASE_WITHOUT_HEAD(urls_to_try);
ATF_TEST_CASE_BODY(urls_to_try)
{
  // a patched kernel: the release's base.txz, then the archive (14.2 and
  // 14.3 are only there by now)
  ATF_REQUIRE(urls("14.4-RELEASE-p3", "amd64") == (std::vector<std::string>{
    "https://download.freebsd.org/releases/amd64/14.4-RELEASE/base.txz",
    "https://archive.freebsd.org/old-releases/amd64/14.4-RELEASE/base.txz"}));
  // an RC is under releases/ (it was looked for under snapshots/)
  ATF_REQUIRE(urls("15.2-RC2", "arm64") == (std::vector<std::string>{
    "https://download.freebsd.org/releases/arm64/15.2-RC2/base.txz",
    "https://archive.freebsd.org/old-releases/arm64/15.2-RC2/base.txz"}));
  // a branch build: snapshots/ only
  ATF_REQUIRE(urls("15.2-STABLE", "amd64") == (std::vector<std::string>{
    "https://download.freebsd.org/snapshots/amd64/15.2-STABLE/base.txz"}));
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, release_of);
  ATF_ADD_TEST_CASE(tcs, release_builds);
  ATF_ADD_TEST_CASE(tcs, urls_to_try);
}
