// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "console_log_pure.h"

#include <atf-c++.hpp>

#include <string>

using namespace ConsoleLogPure;

// 1.1.111: where the console logs are
ATF_TEST_CASE_WITHOUT_HEAD(paths);
ATF_TEST_CASE_BODY(paths)
{
  ATF_REQUIRE_EQ(containerLogPath("/var/log/crate", "web"), std::string("/var/log/crate/web/console.log"));
  ATF_REQUIRE_EQ(containerLogPath("/var/log/crate//", "web"), std::string("/var/log/crate/web/console.log"));
  ATF_REQUIRE_EQ(rootlessLogPath(1001, "web"), std::string("/var/run/crate/1001/logs/web/console.log"));
  ATF_REQUIRE_EQ(std::string(kDaemonLog), std::string("/var/log/crate/console.log"));

  for (const char *ok : {"web", "my-app_1.2", "a"})
    ATF_REQUIRE_EQ(validateContainer(ok), std::string(""));
  // a directory under the logs directory: nothing that leaves it
  for (const char *bad : {"", ".", "..", "a/b", "../x", "a b", "web\n"})
    ATF_REQUIRE(!validateContainer(bad).empty());
  ATF_REQUIRE(!validateContainer(std::string(129, 'a')).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(markers);
ATF_TEST_CASE_BODY(markers)
{
  // 2026-12-07T10:00:00Z
  const time_t t = 1796637600;
  ATF_REQUIRE_EQ(startMarker(t, "web", "/root/web.crate", 12, 4242),
                 std::string("=== 2026-12-07T10:00:00Z web: started from /root/web.crate (jid 12, crate pid 4242) ===\n"));
  ATF_REQUIRE_EQ(endMarker(t, "web", 0, "exited normally"),
                 std::string("=== 2026-12-07T10:00:00Z web: exited with code 0 ===\n"));
  ATF_REQUIRE_EQ(endMarker(t, "web", 137, "killed by signal 9 (memoryuse limit?)"),
                 std::string("=== 2026-12-07T10:00:00Z web: exited with code 137 (killed by signal 9 (memoryuse limit?)) ===\n"));
  ATF_REQUIRE_EQ(endMarker(t, "web", 1, ""), std::string("=== 2026-12-07T10:00:00Z web: exited with code 1 ===\n"));
}

ATF_TEST_CASE_WITHOUT_HEAD(rotation);
ATF_TEST_CASE_BODY(rotation)
{
  // the same file: nothing to do (truncated in place included)
  ATF_REQUIRE(!rotated(true, 1, 100, 1, 100));
  // renamed away and a new file there (newsyslog, logrotate create)
  ATF_REQUIRE(rotated(true, 1, 101, 1, 100));
  // renamed away, nothing there yet
  ATF_REQUIRE(rotated(false, 0, 0, 1, 100));
  // another file system at the path
  ATF_REQUIRE(rotated(true, 2, 100, 1, 100));
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, paths);
  ATF_ADD_TEST_CASE(tcs, markers);
  ATF_ADD_TEST_CASE(tcs, rotation);
}
