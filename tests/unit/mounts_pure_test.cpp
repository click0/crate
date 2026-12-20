// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "mounts_pure.h"

#include <atf-c++.hpp>

#include <string>

using namespace MountsPure;

ATF_TEST_CASE_WITHOUT_HEAD(ro_suffix_and_flag);
ATF_TEST_CASE_BODY(ro_suffix_and_flag) {
  std::string p = "$HOME/Documents:ro";
  ATF_REQUIRE(splitRoSuffix(p));
  ATF_REQUIRE_EQ(p, std::string("$HOME/Documents"));
  p = "/mnt/music:rw";
  ATF_REQUIRE(!splitRoSuffix(p));
  ATF_REQUIRE_EQ(p, std::string("/mnt/music"));
  p = "/mnt/music";
  ATF_REQUIRE(!splitRoSuffix(p));
  ATF_REQUIRE_EQ(p, std::string("/mnt/music"));
  p = ":ro";                       // nothing before the suffix: not a suffix
  ATF_REQUIRE(!splitRoSuffix(p));
  ATF_REQUIRE_EQ(p, std::string(":ro"));
  p = "/srv/x:ro:ro";              // one suffix stripped only
  ATF_REQUIRE(splitRoSuffix(p));
  ATF_REQUIRE_EQ(p, std::string("/srv/x:ro"));

  bool ro = false; std::string err;
  ATF_REQUIRE(parseRoFlag("ro", ro, err)); ATF_REQUIRE(ro);
  ATF_REQUIRE(parseRoFlag("rw", ro, err)); ATF_REQUIRE(!ro);
  ATF_REQUIRE(!parseRoFlag("readonly", ro, err));
  ATF_REQUIRE(err.find("readonly") != std::string::npos);
  ATF_REQUIRE(!parseRoFlag("", ro, err));
}

ATF_TEST_CASE_WITHOUT_HEAD(tmpfs_size_and_path);
ATF_TEST_CASE_BODY(tmpfs_size_and_path) {
  ATF_REQUIRE_EQ(validateTmpfsSize(""), std::string());
  ATF_REQUIRE_EQ(validateTmpfsSize("512m"), std::string());
  ATF_REQUIRE_EQ(validateTmpfsSize("2G"), std::string());
  ATF_REQUIRE_EQ(validateTmpfsSize("1024"), std::string());
  ATF_REQUIRE_EQ(validateTmpfsSize("64k"), std::string());
  ATF_REQUIRE(!validateTmpfsSize("0").empty());
  ATF_REQUIRE(!validateTmpfsSize("00m").empty());
  ATF_REQUIRE(!validateTmpfsSize("m").empty());
  ATF_REQUIRE(!validateTmpfsSize("512mb").empty());
  ATF_REQUIRE(!validateTmpfsSize("512 m").empty());
  ATF_REQUIRE(!validateTmpfsSize("-5").empty());
  ATF_REQUIRE(!validateTmpfsSize("1t").empty());
  ATF_REQUIRE(!validateTmpfsSize("123456789012345678901").empty());
  // 1.1.136: a leading 0 is octal to the kernel, "08m" no size at all
  ATF_REQUIRE(validateTmpfsSize("08m").find("octal") != std::string::npos);
  ATF_REQUIRE(validateTmpfsSize("010m").find("octal") != std::string::npos);
  ATF_REQUIRE(validateTmpfsSize("0512") .find("octal") != std::string::npos);
  // over 4 EiB: past what the kernel holds to, or wrapping in its int64
  ATF_REQUIRE(validateTmpfsSize("99999999999999999999").find("4 EiB") != std::string::npos);
  ATF_REQUIRE(validateTmpfsSize("17179869184g").find("4 EiB") != std::string::npos);   // 2^64
  ATF_REQUIRE(validateTmpfsSize("4294967297g").find("4 EiB") != std::string::npos);    // 2^62 + 1g
  ATF_REQUIRE_EQ(validateTmpfsSize("4294967296g"), std::string());                     // 2^62
  ATF_REQUIRE_EQ(validateTmpfsSize("4611686018427387904"), std::string());             // 2^62
  ATF_REQUIRE(!validateTmpfsSize("4611686018427387905").empty());

  ATF_REQUIRE_EQ(validateTmpfsPath("/tmp"), std::string());
  ATF_REQUIRE_EQ(validateTmpfsPath("/var/tmp"), std::string());
  ATF_REQUIRE_EQ(validateTmpfsPath("$HOME/.cache"), std::string());
  ATF_REQUIRE_EQ(validateTmpfsPath("$HOME/.cache/mozilla"), std::string());
  ATF_REQUIRE_EQ(validateTmpfsPath("/usr/local/www/tmp"), std::string());
  ATF_REQUIRE(!validateTmpfsPath("").empty());
  ATF_REQUIRE(!validateTmpfsPath("tmp").empty());
  ATF_REQUIRE(!validateTmpfsPath("/").empty());
  ATF_REQUIRE(!validateTmpfsPath("/tmp/").empty());
  ATF_REQUIRE(!validateTmpfsPath("/tmp/../etc").empty());
  ATF_REQUIRE(!validateTmpfsPath("/tmp//x").empty());
  ATF_REQUIRE(!validateTmpfsPath("$HOME").empty());
  ATF_REQUIRE(!validateTmpfsPath("$HOMEx/y").empty());
  for (const char *f : {"/dev", "/proc", "/etc", "/bin", "/sbin", "/lib", "/libexec", "/usr", "/usr/local", "/var/run"})
    ATF_REQUIRE(validateTmpfsPath(f).find("hide") != std::string::npos);
}

// 1.1.136
ATF_TEST_CASE_WITHOUT_HEAD(tmpfs_size_bytes);
ATF_TEST_CASE_BODY(tmpfs_size_bytes) {
  uint64_t b = 0;
  ATF_REQUIRE(tmpfsSizeBytes("1024", b)); ATF_REQUIRE_EQ(b, 1024u);
  ATF_REQUIRE(tmpfsSizeBytes("64k", b));  ATF_REQUIRE_EQ(b, 65536u);
  ATF_REQUIRE(tmpfsSizeBytes("64M", b));  ATF_REQUIRE_EQ(b, 64ull << 20);
  ATF_REQUIRE(tmpfsSizeBytes("3g", b));   ATF_REQUIRE_EQ(b, 3ull << 30);
  ATF_REQUIRE(tmpfsSizeBytes("4294967296G", b)); ATF_REQUIRE_EQ(b, kTmpfsSizeMax);
  b = 7;
  for (const char *bad : {"", "0", "08m", "m", "1t", "1mb", "1 m", "-1", "4294967297g",
                          "99999999999999999999", "123456789012345678901"}) {
    ATF_REQUIRE(!tmpfsSizeBytes(bad, b));
    ATF_REQUIRE_EQ(b, 7u);
  }

  ATF_REQUIRE_EQ(formatTmpfsSize(64ull << 20), std::string("64m"));
  ATF_REQUIRE_EQ(formatTmpfsSize(1ull << 30), std::string("1g"));
  ATF_REQUIRE_EQ(formatTmpfsSize(1536ull << 20), std::string("1536m"));
  ATF_REQUIRE_EQ(formatTmpfsSize(1536), std::string("1536"));
  ATF_REQUIRE_EQ(formatTmpfsSize(2048), std::string("2k"));
  ATF_REQUIRE_EQ(formatTmpfsSize(0), std::string("0"));
  for (uint64_t v : std::initializer_list<uint64_t>{1, 4096, 3ull << 30, 5ull << 20, 1000, kTmpfsSizeMax}) {
    ATF_REQUIRE(tmpfsSizeBytes(formatTmpfsSize(v), b));
    ATF_REQUIRE_EQ(b, v);
  }
}

// 1.1.136: the size a per-user tmpfs mounts with
ATF_TEST_CASE_WITHOUT_HEAD(per_user_tmpfs_size);
ATF_TEST_CASE_BODY(per_user_tmpfs_size) {
  std::string eff;
  const uint64_t cap = 64ull << 20;
  ATF_REQUIRE_EQ(perUserTmpfsSize("", cap, eff), std::string());
  ATF_REQUIRE_EQ(eff, std::string("64m"));                 // none asked: the cap
  ATF_REQUIRE_EQ(perUserTmpfsSize("1m", cap, eff), std::string());
  ATF_REQUIRE_EQ(eff, std::string("1m"));
  ATF_REQUIRE_EQ(perUserTmpfsSize("64m", cap, eff), std::string());
  ATF_REQUIRE_EQ(perUserTmpfsSize("65536k", cap, eff), std::string());
  ATF_REQUIRE_EQ(eff, std::string("65536k"));
  auto e = perUserTmpfsSize("128m", cap, eff);
  ATF_REQUIRE(e.find("128m") != std::string::npos && e.find("64m") != std::string::npos);
  ATF_REQUIRE(!perUserTmpfsSize("67108865", cap, eff).empty());   // a byte over
  ATF_REQUIRE(!perUserTmpfsSize("1g", cap, eff).empty());
  ATF_REQUIRE(!perUserTmpfsSize("08m", cap, eff).empty());        // not a size
  // no cap: as asked, none stays none
  ATF_REQUIRE_EQ(perUserTmpfsSize("", 0, eff), std::string());
  ATF_REQUIRE_EQ(eff, std::string());
  ATF_REQUIRE_EQ(perUserTmpfsSize("8g", 0, eff), std::string());
  ATF_REQUIRE_EQ(eff, std::string("8g"));
}

ATF_TEST_CASE_WITHOUT_HEAD(etc_keep_names);
ATF_TEST_CASE_BODY(etc_keep_names) {
  for (const char *ok : {"localtime", "hosts", "resolv.conf", "ssl", "pkg", "login.conf", "X11", "rc.conf.d", "mail.rc", "crontab@x"})
    ATF_REQUIRE_EQ(validateEtcKeepName(ok), std::string());
  ATF_REQUIRE(!validateEtcKeepName("").empty());
  ATF_REQUIRE(!validateEtcKeepName(".").empty());
  ATF_REQUIRE(!validateEtcKeepName("..").empty());
  ATF_REQUIRE(!validateEtcKeepName("ssl/certs").empty());     // one component only
  ATF_REQUIRE(!validateEtcKeepName("../passwd").empty());
  ATF_REQUIRE(!validateEtcKeepName("/etc/hosts").empty());
  ATF_REQUIRE(!validateEtcKeepName("hosts; rm -rf /").empty());
  ATF_REQUIRE(!validateEtcKeepName("a b").empty());
  ATF_REQUIRE(!validateEtcKeepName(std::string(129, 'a')).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(under_and_params);
ATF_TEST_CASE_BODY(under_and_params) {
  ATF_REQUIRE(isUnder("/home/alice/.cache", "/home/alice"));
  ATF_REQUIRE(isUnder("/home/alice", "/home/alice"));
  ATF_REQUIRE(!isUnder("/home/alicex/.cache", "/home/alice"));
  ATF_REQUIRE(!isUnder("/tmp", "/home/alice"));
  ATF_REQUIRE(isUnder("/anything", "/"));
  ATF_REQUIRE(!isUnder("/x", ""));

  auto home = tmpfsParams("256m", true, 1001, 1001);
  ATF_REQUIRE_EQ(home.size(), 4u);
  ATF_REQUIRE_EQ(home[0].first, std::string("size")); ATF_REQUIRE_EQ(home[0].second, std::string("256m"));
  ATF_REQUIRE_EQ(home[1].first, std::string("uid"));  ATF_REQUIRE_EQ(home[1].second, std::string("1001"));
  ATF_REQUIRE_EQ(home[2].first, std::string("gid"));
  ATF_REQUIRE_EQ(home[3].first, std::string("mode")); ATF_REQUIRE_EQ(home[3].second, std::string("0700"));
  auto tmp = tmpfsParams("", false, 1001, 1001);
  ATF_REQUIRE_EQ(tmp.size(), 1u);
  ATF_REQUIRE_EQ(tmp[0].first, std::string("mode")); ATF_REQUIRE_EQ(tmp[0].second, std::string("01777"));

  ATF_REQUIRE_EQ(validateDecimal("0", "uid"), std::string());
  ATF_REQUIRE_EQ(validateDecimal("4294967295", "uid"), std::string());
  ATF_REQUIRE(!validateDecimal("", "uid").empty());
  ATF_REQUIRE(!validateDecimal("-1", "uid").empty());
  ATF_REQUIRE(!validateDecimal("12345678901", "uid").empty());
  ATF_REQUIRE_EQ(validateOctalMode("0700"), std::string());
  ATF_REQUIRE_EQ(validateOctalMode("01777"), std::string());
  ATF_REQUIRE_EQ(validateOctalMode("755"), std::string());
  ATF_REQUIRE(!validateOctalMode("8").empty());
  ATF_REQUIRE(!validateOctalMode("0778").empty());
  ATF_REQUIRE(!validateOctalMode("017777").empty());
  ATF_REQUIRE(!validateOctalMode("rwx").empty());
}

// 1.1.70: which tmpfs entries go in before the X11 setup
ATF_TEST_CASE_WITHOUT_HEAD(tmpfs_before_gui);
ATF_TEST_CASE_BODY(tmpfs_before_gui) {
  using MountsPure::tmpfsMountedBeforeGui;
  ATF_REQUIRE(tmpfsMountedBeforeGui("/tmp"));              // the profiles' case
  ATF_REQUIRE(tmpfsMountedBeforeGui("/tmp/.X11-unix"));
  ATF_REQUIRE(tmpfsMountedBeforeGui("/tmp/wayland"));
  ATF_REQUIRE(!tmpfsMountedBeforeGui("/tmp/cache"));       // beside them, not above
  ATF_REQUIRE(!tmpfsMountedBeforeGui("/tmpx"));
  ATF_REQUIRE(!tmpfsMountedBeforeGui("/home/alice/.cache"));
  ATF_REQUIRE(!tmpfsMountedBeforeGui("/var/tmp"));
}

// 1.1.77: the form Mount compares with realpath(3).
ATF_TEST_CASE_WITHOUT_HEAD(normalize_mount_point);
ATF_TEST_CASE_BODY(normalize_mount_point) {
  using MountsPure::normalizeMountPoint;
  ATF_REQUIRE_EQ(normalizeMountPoint("/var/run/crate/0/jail-a/dev"), std::string("/var/run/crate/0/jail-a/dev"));
  ATF_REQUIRE_EQ(normalizeMountPoint("/j//home/u/"), std::string("/j/home/u"));
  ATF_REQUIRE_EQ(normalizeMountPoint("/j/./tmp/.X11-unix"), std::string("/j/tmp/.X11-unix"));
  ATF_REQUIRE_EQ(normalizeMountPoint("/j/a/../b"), std::string("/j/a/../b"));   // kept: realpath decides
  ATF_REQUIRE_EQ(normalizeMountPoint("/"), std::string("/"));
  ATF_REQUIRE_EQ(normalizeMountPoint("///"), std::string("/"));
  ATF_REQUIRE_EQ(normalizeMountPoint(""), std::string(""));
  ATF_REQUIRE_EQ(normalizeMountPoint("/j/.hidden/x"), std::string("/j/.hidden/x"));
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, tmpfs_before_gui);   // 1.1.70
  ATF_ADD_TEST_CASE(tcs, ro_suffix_and_flag);
  ATF_ADD_TEST_CASE(tcs, tmpfs_size_and_path);
  ATF_ADD_TEST_CASE(tcs, tmpfs_size_bytes);      // 1.1.136
  ATF_ADD_TEST_CASE(tcs, per_user_tmpfs_size);   // 1.1.136
  ATF_ADD_TEST_CASE(tcs, etc_keep_names);
  ATF_ADD_TEST_CASE(tcs, under_and_params);
  ATF_ADD_TEST_CASE(tcs, normalize_mount_point);
}
