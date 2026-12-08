// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "routes_pure.h"

#include <atf-c++.hpp>

#include <string>

using RoutesPure::StatsInput;
using RoutesPure::formatStatsSseEvent;
using RoutesPure::validateSnapshotName;
using RoutesPure::extractStringField;

// --- formatStatsSseEvent ---

ATF_TEST_CASE_WITHOUT_HEAD(stats_sse_basic_shape);
ATF_TEST_CASE_BODY(stats_sse_basic_shape) {
  StatsInput in;
  in.name = "myjail";
  in.jid = 7;
  in.ip = "10.0.0.5";
  in.usage = {
    {"cputime", "120"},
    {"memoryuse", "12345678"},
  };
  auto frame = formatStatsSseEvent(in, 1730000000L);
  // SSE frame must start with "data: " and end with the double newline.
  ATF_REQUIRE(frame.rfind("data: ", 0) == 0);
  ATF_REQUIRE(frame.size() >= 4);
  ATF_REQUIRE_EQ(frame.substr(frame.size() - 2), std::string("\n\n"));
  // All scheduled fields are present.
  ATF_REQUIRE(frame.find("\"name\":\"myjail\"")    != std::string::npos);
  ATF_REQUIRE(frame.find("\"jid\":7")              != std::string::npos);
  ATF_REQUIRE(frame.find("\"ip\":\"10.0.0.5\"")    != std::string::npos);
  ATF_REQUIRE(frame.find("\"ts\":1730000000")      != std::string::npos);
  // Numeric usage values are unquoted.
  ATF_REQUIRE(frame.find("\"cputime\":120")        != std::string::npos);
  ATF_REQUIRE(frame.find("\"memoryuse\":12345678") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(stats_sse_quotes_non_numeric_values);
ATF_TEST_CASE_BODY(stats_sse_quotes_non_numeric_values) {
  StatsInput in;
  in.name = "j";
  in.jid = 1;
  in.ip = "0.0.0.0";
  // RCTL very rarely emits non-numeric, but be defensive.
  in.usage = {{"someflag", "yes"}};
  auto frame = formatStatsSseEvent(in, 0);
  ATF_REQUIRE(frame.find("\"someflag\":\"yes\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(stats_sse_escapes_special_chars_in_name);
ATF_TEST_CASE_BODY(stats_sse_escapes_special_chars_in_name) {
  StatsInput in;
  in.name = "weird\"name\\with\nnewline";
  in.jid = 99;
  in.ip = "1.2.3.4";
  auto frame = formatStatsSseEvent(in, 1);
  // Embedded quote is escaped, not raw.
  ATF_REQUIRE(frame.find("\"name\":\"weird\\\"name\\\\with\\nnewline\"") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(stats_sse_handles_empty_usage);
ATF_TEST_CASE_BODY(stats_sse_handles_empty_usage) {
  StatsInput in;
  in.name = "j";
  in.jid = 1;
  in.ip = "127.0.0.1";
  auto frame = formatStatsSseEvent(in, 42);
  // No trailing comma before the closing brace.
  ATF_REQUIRE(frame.find(",}\n\n") == std::string::npos);
  ATF_REQUIRE(frame.find("\"ts\":42") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(stats_sse_handles_negative_and_decimal_numbers);
ATF_TEST_CASE_BODY(stats_sse_handles_negative_and_decimal_numbers) {
  StatsInput in;
  in.name = "j"; in.jid = 1; in.ip = "x";
  in.usage = {{"k1", "-7"}, {"k2", "1.5"}, {"k3", "1.2.3"}};
  auto f = formatStatsSseEvent(in, 0);
  // "-7" and "1.5" are numeric. "1.2.3" is NOT numeric, must be quoted.
  ATF_REQUIRE(f.find("\"k1\":-7")      != std::string::npos);
  ATF_REQUIRE(f.find("\"k2\":1.5")     != std::string::npos);
  ATF_REQUIRE(f.find("\"k3\":\"1.2.3\"") != std::string::npos);
}

// --- validateSnapshotName ---

ATF_TEST_CASE_WITHOUT_HEAD(snapshot_name_empty_is_rejected);
ATF_TEST_CASE_BODY(snapshot_name_empty_is_rejected) {
  ATF_REQUIRE(!validateSnapshotName("").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(snapshot_name_too_long_is_rejected);
ATF_TEST_CASE_BODY(snapshot_name_too_long_is_rejected) {
  std::string name(65, 'a');
  ATF_REQUIRE(!validateSnapshotName(name).empty());
  std::string atLimit(64, 'a');
  ATF_REQUIRE_EQ(validateSnapshotName(atLimit), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(snapshot_name_reserved_dot_and_dotdot);
ATF_TEST_CASE_BODY(snapshot_name_reserved_dot_and_dotdot) {
  ATF_REQUIRE(!validateSnapshotName(".").empty());
  ATF_REQUIRE(!validateSnapshotName("..").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(snapshot_name_invalid_chars);
ATF_TEST_CASE_BODY(snapshot_name_invalid_chars) {
  // Forbidden characters include /, @, space, and shell metachars.
  ATF_REQUIRE(!validateSnapshotName("foo/bar").empty());
  ATF_REQUIRE(!validateSnapshotName("foo@bar").empty());
  ATF_REQUIRE(!validateSnapshotName("foo bar").empty());
  ATF_REQUIRE(!validateSnapshotName("foo;rm").empty());
  ATF_REQUIRE(!validateSnapshotName("foo`x`").empty());
  ATF_REQUIRE(!validateSnapshotName("foo$bar").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(snapshot_name_valid_examples);
ATF_TEST_CASE_BODY(snapshot_name_valid_examples) {
  ATF_REQUIRE_EQ(validateSnapshotName("backup-1"),         std::string());
  ATF_REQUIRE_EQ(validateSnapshotName("v0.6.1"),           std::string());
  ATF_REQUIRE_EQ(validateSnapshotName("auto_2026-05-01"),  std::string());
  ATF_REQUIRE_EQ(validateSnapshotName("a"),                std::string());
  ATF_REQUIRE_EQ(validateSnapshotName("0"),                std::string());
}

// --- extractStringField ---

ATF_TEST_CASE_WITHOUT_HEAD(extract_simple_field);
ATF_TEST_CASE_BODY(extract_simple_field) {
  ATF_REQUIRE_EQ(extractStringField(R"({"name":"backup-1"})", "name"),
                 std::string("backup-1"));
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_field_with_whitespace);
ATF_TEST_CASE_BODY(extract_field_with_whitespace) {
  ATF_REQUIRE_EQ(extractStringField(R"({  "name"  :  "x"  })", "name"),
                 std::string("x"));
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_field_decodes_escapes);
ATF_TEST_CASE_BODY(extract_field_decodes_escapes) {
  ATF_REQUIRE_EQ(extractStringField(R"({"k":"a\"b\\c\nd"})", "k"),
                 std::string("a\"b\\c\nd"));
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_missing_field_returns_empty);
ATF_TEST_CASE_BODY(extract_missing_field_returns_empty) {
  ATF_REQUIRE(extractStringField(R"({"other":"x"})", "name").empty());
  ATF_REQUIRE(extractStringField("", "name").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_non_string_value_returns_empty);
ATF_TEST_CASE_BODY(extract_non_string_value_returns_empty) {
  // Numeric value — we only extract strings.
  ATF_REQUIRE(extractStringField(R"({"name":42})", "name").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(extract_unterminated_string_returns_empty);
ATF_TEST_CASE_BODY(extract_unterminated_string_returns_empty) {
  // Malformed body must not crash and must not return a partial value.
  ATF_REQUIRE(extractStringField(R"({"name":"oops)", "name").empty());
}

// 1.1.88: GET /api/v1/containers pool filtering.
ATF_TEST_CASE_WITHOUT_HEAD(filter_containers_unrestricted_is_unchanged);
ATF_TEST_CASE_BODY(filter_containers_unrestricted_is_unchanged) {
  const std::string body =
    R"({"jail-information":{"jail":[{"jid":1,"name":"alice-web","path":"/a"},{"jid":2,"name":"bob-db","path":"/b"}]}})";
  // empty pools = admin/unix peer = no change
  ATF_REQUIRE_EQ(RoutesPure::filterContainersByPool(body, {}, '-'), body);
  // explicit "*" wildcard also keeps everything
  ATF_REQUIRE_EQ(RoutesPure::filterContainersByPool(body, {"*"}, '-'), body);
}

ATF_TEST_CASE_WITHOUT_HEAD(filter_containers_keeps_only_own_pool);
ATF_TEST_CASE_BODY(filter_containers_keeps_only_own_pool) {
  // A path with a comma and a brace exercises the string-aware split.
  const std::string body =
    R"({"jail-information":{"jail":[)"
    R"({"jid":1,"name":"alice-web","path":"/p/a,{x}"},)"
    R"({"jid":2,"name":"bob-db","path":"/p/b"},)"
    R"({"jid":3,"name":"alice-db","path":"/p/c"},)"
    R"({"jid":4,"name":"hostjail","path":"/p/h"})"
    R"(]}})";
  auto out = RoutesPure::filterContainersByPool(body, {"alice"}, '-');
  ATF_REQUIRE(out.find("alice-web") != std::string::npos);
  ATF_REQUIRE(out.find("alice-db")  != std::string::npos);
  ATF_REQUIRE(out.find("bob-db")    == std::string::npos);   // other tenant
  ATF_REQUIRE(out.find("hostjail")  == std::string::npos);   // no pool: unrestricted only
  ATF_REQUIRE(out.find("/p/a,{x}")  != std::string::npos);   // kept object intact
  ATF_REQUIRE(out.find("\"jail-information\"") != std::string::npos);  // wrapper preserved
}

ATF_TEST_CASE_WITHOUT_HEAD(filter_containers_empty_array_and_non_jls);
ATF_TEST_CASE_BODY(filter_containers_empty_array_and_non_jls) {
  const std::string empty = R"({"jail-information":{"jail":[]}})";
  ATF_REQUIRE_EQ(RoutesPure::filterContainersByPool(empty, {"alice"}, '-'), empty);
  // a body that is not jls json is returned unchanged (fail-open; the
  // route already passed the viewer auth gate)
  const std::string junk = R"({"something":"else"})";
  ATF_REQUIRE_EQ(RoutesPure::filterContainersByPool(junk, {"alice"}, '-'), junk);
  // all dropped -> empty array, wrapper intact
  const std::string b = R"({"jail-information":{"jail":[{"jid":1,"name":"bob-x","path":"/b"}]}})";
  auto out = RoutesPure::filterContainersByPool(b, {"alice"}, '-');
  ATF_REQUIRE(out.find("bob-x") == std::string::npos);
  ATF_REQUIRE(out.find("\"jail\":[]") != std::string::npos);
}

// 1.1.97: one client cannot hold the whole streaming cap.
ATF_TEST_CASE_WITHOUT_HEAD(stream_slots_per_key_share);
ATF_TEST_CASE_BODY(stream_slots_per_key_share) {
  using R = RoutesPure::StreamSlots::Result;
  RoutesPure::StreamSlots s;
  for (int i = 0; i < 4; i++) ATF_REQUIRE(s.tryAcquire("tok:a", 4, 8) == R::Ok);
  ATF_REQUIRE(s.tryAcquire("tok:a", 4, 8) == R::KeyFull);   // a's share is used up
  for (int i = 0; i < 4; i++) ATF_REQUIRE(s.tryAcquire("tok:b", 4, 8) == R::Ok);
  ATF_REQUIRE_EQ(s.total(), 8u);
  ATF_REQUIRE(s.tryAcquire("tok:c", 4, 8) == R::TotalFull);  // the daemon cap still holds
  s.release("tok:a");
  ATF_REQUIRE(s.tryAcquire("tok:c", 4, 8) == R::Ok);         // a freed slot is anyone's
  ATF_REQUIRE_EQ(s.count("tok:a"), 3u);
  // releasing a key that holds nothing never underflows the total
  s.release("tok:zzz");
  ATF_REQUIRE_EQ(s.total(), 8u);
  for (int i = 0; i < 3; i++) s.release("tok:a");
  for (int i = 0; i < 4; i++) s.release("tok:b");
  s.release("tok:c");
  ATF_REQUIRE_EQ(s.total(), 0u);
  ATF_REQUIRE_EQ(s.count("tok:a"), 0u);
}

// 1.1.114: GET /api/v1/containers by crated — names, container names,
// addresses; the libxo shape kept for the hub and other readers
ATF_TEST_CASE_WITHOUT_HEAD(containers_json_rows);
ATF_TEST_CASE_BODY(containers_json_rows) {
  RoutesPure::ContainerRow web;
  web.jid = 3;
  web.name = "3";
  web.container = "dev-web";
  web.hostname = "web.example";
  web.path = "/var/run/crate/0/jail-dev-web-1a2b3c4d";
  web.ipv4All = {"10.0.0.101", "10.0.0.102"};
  web.ipv4 = "10.0.0.101";
  web.ipv6All = {"fd00::5"};
  web.ipv6 = "fd00::5";
  RoutesPure::ContainerRow db;
  db.jid = 7;
  db.name = "prod-db_pid42";
  db.container = "prod-db";
  db.path = "/var/run/crate/0/jail-prod-db-00ff00ff";
  auto j = RoutesPure::renderContainersJson({web, db});
  const std::string head = "{\"__version\": \"2\", \"jail-information\": {\"jail\": [";
  ATF_REQUIRE_EQ(j.compare(0, head.size(), head), 0);
  ATF_REQUIRE(j.find("\"name\":\"3\",\"container\":\"dev-web\",\"hostname\":\"web.example\"") != std::string::npos);
  ATF_REQUIRE(j.find("\"ipv4\":\"10.0.0.101\",\"ipv6\":\"fd00::5\",\"ipv4_addrs\":[\"10.0.0.101\",\"10.0.0.102\"],\"ipv6_addrs\":[\"fd00::5\"]") != std::string::npos);
  ATF_REQUIRE(j.find("\"name\":\"prod-db_pid42\",\"container\":\"prod-db\"") != std::string::npos);
  ATF_REQUIRE(j.find("\"ipv4\":\"\",\"ipv6\":\"\",\"ipv4_addrs\":[],\"ipv6_addrs\":[]") != std::string::npos);
  ATF_REQUIRE_EQ(j.substr(j.size() - 3), std::string("]}}"));
  ATF_REQUIRE_EQ(RoutesPure::renderContainersJson({}),
                 std::string("{\"__version\": \"2\", \"jail-information\": {\"jail\": []}}"));

  // a pool-scoped token: by the container name (a root-path jail's
  // kernel name is its jid, which names no pool)
  auto dev = RoutesPure::filterRowsByPool({web, db}, {"dev"}, '-');
  ATF_REQUIRE_EQ(dev.size(), (size_t)1);
  ATF_REQUIRE_EQ(dev[0].container, std::string("dev-web"));
  ATF_REQUIRE_EQ(RoutesPure::filterRowsByPool({web, db}, {}, '-').size(), (size_t)2);
  ATF_REQUIRE_EQ(RoutesPure::filterRowsByPool({web, db}, {"*"}, '-').size(), (size_t)2);
  ATF_REQUIRE(RoutesPure::filterRowsByPool({web, db}, {"stage"}, '-').empty());
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, containers_json_rows);
  ATF_ADD_TEST_CASE(tcs, stream_slots_per_key_share);
  ATF_ADD_TEST_CASE(tcs, filter_containers_unrestricted_is_unchanged);
  ATF_ADD_TEST_CASE(tcs, filter_containers_keeps_only_own_pool);
  ATF_ADD_TEST_CASE(tcs, filter_containers_empty_array_and_non_jls);
  ATF_ADD_TEST_CASE(tcs, stats_sse_basic_shape);
  ATF_ADD_TEST_CASE(tcs, stats_sse_quotes_non_numeric_values);
  ATF_ADD_TEST_CASE(tcs, stats_sse_escapes_special_chars_in_name);
  ATF_ADD_TEST_CASE(tcs, stats_sse_handles_empty_usage);
  ATF_ADD_TEST_CASE(tcs, stats_sse_handles_negative_and_decimal_numbers);
  ATF_ADD_TEST_CASE(tcs, snapshot_name_empty_is_rejected);
  ATF_ADD_TEST_CASE(tcs, snapshot_name_too_long_is_rejected);
  ATF_ADD_TEST_CASE(tcs, snapshot_name_reserved_dot_and_dotdot);
  ATF_ADD_TEST_CASE(tcs, snapshot_name_invalid_chars);
  ATF_ADD_TEST_CASE(tcs, snapshot_name_valid_examples);
  ATF_ADD_TEST_CASE(tcs, extract_simple_field);
  ATF_ADD_TEST_CASE(tcs, extract_field_with_whitespace);
  ATF_ADD_TEST_CASE(tcs, extract_field_decodes_escapes);
  ATF_ADD_TEST_CASE(tcs, extract_missing_field_returns_empty);
  ATF_ADD_TEST_CASE(tcs, extract_non_string_value_returns_empty);
  ATF_ADD_TEST_CASE(tcs, extract_unterminated_string_returns_empty);
}
