// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "history_pure.h"

#include <atf-c++.hpp>

#include <string>
#include <vector>

using namespace HistoryPure;

// 1.1.114: what the hub's store keeps, and for how long
ATF_TEST_CASE_WITHOUT_HEAD(retention);
ATF_TEST_CASE_BODY(retention)
{
  ATF_REQUIRE_EQ(clampRetentionHours(48), 48L);
  ATF_REQUIRE_EQ(clampRetentionHours(0), 1L);
  ATF_REQUIRE_EQ(clampRetentionHours(-5), 1L);
  ATF_REQUIRE_EQ(clampRetentionHours(1000000), kMaxRetentionHours);
  // a history request: 24 h by default, never past the retention
  ATF_REQUIRE_EQ(historyHours(0, 48), 24L);
  ATF_REQUIRE_EQ(historyHours(-1, 48), 24L);
  ATF_REQUIRE_EQ(historyHours(6, 48), 6L);
  ATF_REQUIRE_EQ(historyHours(100, 48), 48L);
  ATF_REQUIRE_EQ(historyHours(0, 12), 12L);
}

ATF_TEST_CASE_WITHOUT_HEAD(container_json_only_when_changed);
ATF_TEST_CASE_BODY(container_json_only_when_changed)
{
  ATF_REQUIRE(storeContainers(false, "", "[]"));            // the node's first
  ATF_REQUIRE(!storeContainers(true, "[{\"jid\":1}]", "[{\"jid\":1}]"));
  ATF_REQUIRE(storeContainers(true, "[{\"jid\":1}]", "[{\"jid\":2}]"));
}

ATF_TEST_CASE_WITHOUT_HEAD(render);
ATF_TEST_CASE_BODY(render)
{
  ATF_REQUIRE_EQ(renderJson({}), std::string("[]"));
  Sample a;
  a.ts = 1796637600;
  a.node = "al\"pha";
  a.reachable = true;
  a.containers = 3;
  Sample b;
  b.ts = 1796637615;
  b.node = "beta";
  ATF_REQUIRE_EQ(renderJson({a, b}),
    std::string("[{\"node\":\"al\\\"pha\",\"ts\":1796637600,\"reachable\":true,\"containers\":3},"
                "{\"node\":\"beta\",\"ts\":1796637615,\"reachable\":false,\"containers\":null}]"));
}

ATF_INIT_TEST_CASES(tcs)
{
  ATF_ADD_TEST_CASE(tcs, retention);
  ATF_ADD_TEST_CASE(tcs, container_json_only_when_changed);
  ATF_ADD_TEST_CASE(tcs, render);
}
