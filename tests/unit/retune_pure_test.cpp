// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "retune_pure.h"
#include "pathnames.h"   // 1.1.141: CRATE_PATH_RCTL

#include <atf-c++.hpp>

#include <string>
#include <vector>

using RetunePure::RctlPair;
using RetunePure::buildClearArgv;
using RetunePure::buildSetArgv;
using RetunePure::buildShowArgv;
using RetunePure::validatePairs;
using RetunePure::validateRctlKey;
using RetunePure::validateRctlValue;

// --- validateRctlKey ---

ATF_TEST_CASE_WITHOUT_HEAD(key_known_accepted);
ATF_TEST_CASE_BODY(key_known_accepted) {
  for (auto k : {"pcpu", "memoryuse", "vmemoryuse",
                 "readbps", "writebps", "readiops", "writeiops",
                 "maxproc", "openfiles", "nthr"}) {
    ATF_REQUIRE_EQ(validateRctlKey(k), std::string());
  }
}

// 1.1.102: all 25 rctl(8) resources (the spec's `limits` list), with a
// value format each; "cpuset" is no rctl resource.
ATF_TEST_CASE_WITHOUT_HEAD(key_all_rctl_resources);
ATF_TEST_CASE_BODY(key_all_rctl_resources) {
  for (const char *k : {"cputime", "wallclock", "coredumpsize", "pseudoterminals",
                        "msgqqueued", "msgqsize", "nmsgq", "nsem", "nsemop", "nshm"})
    ATF_REQUIRE_EQ(validateRctlKey(k), std::string());
  ATF_REQUIRE_EQ(RetunePure::rctlResources().size(), 25u);
  ATF_REQUIRE(!validateRctlKey("cpuset").empty());
  // seconds and counts: digits only; sizes: K/M/G/T
  ATF_REQUIRE_EQ(validateRctlValue("cputime", "3600"), std::string());
  ATF_REQUIRE(!validateRctlValue("wallclock", "1h").empty());
  ATF_REQUIRE_EQ(validateRctlValue("nsem", "64"), std::string());
  ATF_REQUIRE_EQ(validateRctlValue("msgqsize", "1M"), std::string());
  ATF_REQUIRE_EQ(validateRctlValue("coredumpsize", "0"), std::string());
  // the help names every key, the new ones included
  auto err = validateRctlKey("nosuch");
  for (auto &k : RetunePure::rctlResources())
    ATF_REQUIRE(err.find(k) != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(key_unknown_rejected_with_help);
ATF_TEST_CASE_BODY(key_unknown_rejected_with_help) {
  // Typos should produce an error that names the supported set
  // — operators look at this, not the source code.
  auto err = validateRctlKey("witebps");           // common typo
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err.find("supported") != std::string::npos);
  ATF_REQUIRE(err.find("writebps") != std::string::npos);
  ATF_REQUIRE(!validateRctlKey("").empty());
  ATF_REQUIRE(!validateRctlKey("rm -rf /").empty());
}

// --- validateRctlValue ---

ATF_TEST_CASE_WITHOUT_HEAD(value_pcpu_percentage);
ATF_TEST_CASE_BODY(value_pcpu_percentage) {
  ATF_REQUIRE_EQ(validateRctlValue("pcpu", "0"),    std::string());
  ATF_REQUIRE_EQ(validateRctlValue("pcpu", "50"),   std::string());
  ATF_REQUIRE_EQ(validateRctlValue("pcpu", "100"),  std::string());
  // 1.1.102: percent of ONE core — 200 is two cores (rctl took 1000 on
  // a 4-CPU 14.5); out of range past kMaxPcpu, no suffix.
  ATF_REQUIRE_EQ(validateRctlValue("pcpu", "200"),  std::string());
  ATF_REQUIRE_EQ(validateRctlValue("pcpu", "102400"), std::string());
  ATF_REQUIRE(!validateRctlValue("pcpu", "102401").empty());
  ATF_REQUIRE(!validateRctlValue("pcpu", "99999999").empty());
  ATF_REQUIRE(!validateRctlValue("pcpu", "50M").empty());
  ATF_REQUIRE(!validateRctlValue("pcpu", "").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(value_byte_rates_with_suffix);
ATF_TEST_CASE_BODY(value_byte_rates_with_suffix) {
  ATF_REQUIRE_EQ(validateRctlValue("writebps", "1024"),    std::string());
  ATF_REQUIRE_EQ(validateRctlValue("writebps", "1K"),      std::string());
  ATF_REQUIRE_EQ(validateRctlValue("writebps", "10M"),     std::string());
  ATF_REQUIRE_EQ(validateRctlValue("writebps", "1.5G"),    std::string());
  ATF_REQUIRE_EQ(validateRctlValue("memoryuse", "512M"),   std::string());
  // Lowercase suffix accepted.
  ATF_REQUIRE_EQ(validateRctlValue("writebps", "10m"),     std::string());
  // Garbage suffix rejected.
  ATF_REQUIRE(!validateRctlValue("writebps", "10X").empty());
  // Pure suffix without digits rejected.
  ATF_REQUIRE(!validateRctlValue("writebps", "M").empty());
  // Empty rejected.
  ATF_REQUIRE(!validateRctlValue("writebps", "").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(value_iops_no_suffix);
ATF_TEST_CASE_BODY(value_iops_no_suffix) {
  ATF_REQUIRE_EQ(validateRctlValue("readiops", "500"),  std::string());
  ATF_REQUIRE_EQ(validateRctlValue("maxproc", "200"),    std::string());
  // Suffix forbidden for IOPS / counts.
  ATF_REQUIRE(!validateRctlValue("readiops", "1K").empty());
  ATF_REQUIRE(!validateRctlValue("maxproc", "1.5K").empty());
}

// --- validatePairs ---

ATF_TEST_CASE_WITHOUT_HEAD(pairs_typical_accepted);
ATF_TEST_CASE_BODY(pairs_typical_accepted) {
  std::vector<RctlPair> p = {
    {"pcpu", "20"},
    {"writebps", "1M"},
    {"readiops", "500"},
  };
  ATF_REQUIRE_EQ(validatePairs(p), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(pairs_empty_rejected);
ATF_TEST_CASE_BODY(pairs_empty_rejected) {
  ATF_REQUIRE(!validatePairs({}).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(pairs_index_in_error);
ATF_TEST_CASE_BODY(pairs_index_in_error) {
  // Second pair has bad value — error should say rctl[1].
  std::vector<RctlPair> p = {
    {"pcpu", "20"},
    {"pcpu", "200000"},   // out of range (1.1.102: past kMaxPcpu)
  };
  auto err = validatePairs(p);
  ATF_REQUIRE(!err.empty());
  ATF_REQUIRE(err.find("rctl[1]") != std::string::npos);
}

// --- argv builders ---

ATF_TEST_CASE_WITHOUT_HEAD(set_argv_shape);
ATF_TEST_CASE_BODY(set_argv_shape) {
  RctlPair p{"writebps", "10M"};
  auto v = buildSetArgv(42, p);
  ATF_REQUIRE_EQ(v.size(), (size_t)3);
  ATF_REQUIRE_EQ(v[0], std::string("/usr/bin/rctl"));
  ATF_REQUIRE_EQ(v[1], std::string("-a"));
  // 1.1.102: the I/O rates throttle — rctl refuses deny for them
  ATF_REQUIRE_EQ(v[2], std::string("jail:42:writebps:throttle=10M"));
}

// 1.1.102: the action per resource, as FreeBSD 14.5 takes it
ATF_TEST_CASE_WITHOUT_HEAD(rctl_action_per_resource);
ATF_TEST_CASE_BODY(rctl_action_per_resource) {
  for (const char *k : {"readbps", "writebps", "readiops", "writeiops"})
    ATF_REQUIRE_EQ(std::string(RetunePure::rctlAction(k)), "throttle");
  for (const char *k : {"cputime", "wallclock"})
    ATF_REQUIRE_EQ(std::string(RetunePure::rctlAction(k)), "sigkill");
  for (auto &k : RetunePure::rctlResources()) {
    std::string a = RetunePure::rctlAction(k);
    ATF_REQUIRE(a == "deny" || a == "throttle" || a == "sigkill");
  }
  ATF_REQUIRE_EQ(std::string(RetunePure::rctlAction("memoryuse")), "deny");
  ATF_REQUIRE_EQ(RetunePure::rctlRule("loginclass:crate-1000", "readiops", "100"),
                 "loginclass:crate-1000:readiops:throttle=100");
  ATF_REQUIRE_EQ(RetunePure::rctlRule("jail:web", "cputime", "3600"),
                 "jail:web:cputime:sigkill=3600");
  ATF_REQUIRE_EQ(RetunePure::rctlRuleFilter("jail:7", "pcpu"), "jail:7:pcpu:deny");
}

ATF_TEST_CASE_WITHOUT_HEAD(set_argv_passes_raw_suffix_to_rctl);
ATF_TEST_CASE_BODY(set_argv_passes_raw_suffix_to_rctl) {
  // The runtime feeds the operator's raw value through to rctl(8)
  // unchanged — rctl itself handles K/M/G/T. No double-conversion.
  RctlPair p{"memoryuse", "1.5G"};
  auto v = buildSetArgv(7, p);
  // 1.1.160: in digits — rctl(8) takes no fraction
  ATF_REQUIRE_EQ(v.back(), std::string("jail:7:memoryuse:deny=1610612736"));
}

ATF_TEST_CASE_WITHOUT_HEAD(clear_argv_shape);
ATF_TEST_CASE_BODY(clear_argv_shape) {
  auto v = buildClearArgv(42, "writebps");
  ATF_REQUIRE_EQ(v.size(), (size_t)3);
  ATF_REQUIRE_EQ(v[1], std::string("-r"));
  ATF_REQUIRE_EQ(v[2], std::string("jail:42:writebps:throttle"));   // 1.1.102
}

ATF_TEST_CASE_WITHOUT_HEAD(show_argv_shape);
ATF_TEST_CASE_BODY(show_argv_shape) {
  auto v = buildShowArgv(42);
  ATF_REQUIRE_EQ(v.size(), (size_t)3);
  ATF_REQUIRE_EQ(v[1], std::string("-u"));
  ATF_REQUIRE_EQ(v[2], std::string("jail:42"));
}

// --- 1.1.139: jails by name, caps ---

// 1.1.141: what crate(1) and crated read a running jail's rules and
// usage by — its name, or its jid when the name cannot be a subject
ATF_TEST_CASE_WITHOUT_HEAD(jail_subject_of_a_running_jail);
ATF_TEST_CASE_BODY(jail_subject_of_a_running_jail) {
  using RetunePure::jailSubjectOf;
  ATF_REQUIRE_EQ(jailSubjectOf("smoke_pid4242", 5), std::string("jail:smoke_pid4242"));
  ATF_REQUIRE_EQ(jailSubjectOf("5", 5), std::string("jail:5"));   // crate(1)'s jail_setv path
  ATF_REQUIRE_EQ(jailSubjectOf("", 7), std::string("jail:7"));    // gone, or not known
  ATF_REQUIRE_EQ(jailSubjectOf("a:b", 7), std::string("jail:7"));
  ATF_REQUIRE_EQ(jailSubjectOf("a b", 7), std::string("jail:7"));
  auto v = RetunePure::buildShowArgv(std::string("jail:web_pid9"));
  ATF_REQUIRE_EQ(v.size(), (size_t)3);
  ATF_REQUIRE_EQ(v[0], std::string(CRATE_PATH_RCTL));
  ATF_REQUIRE_EQ(v[1], std::string("-u"));
  ATF_REQUIRE_EQ(v[2], std::string("jail:web_pid9"));
}

ATF_TEST_CASE_WITHOUT_HEAD(jail_subject_is_the_name);
ATF_TEST_CASE_BODY(jail_subject_is_the_name) {
  using RetunePure::jailSubject;
  ATF_REQUIRE_EQ(jailSubject("web_pid42"), std::string("jail:web_pid42"));
  ATF_REQUIRE_EQ(jailSubject("7"), std::string("jail:7"));   // crate(1)'s own: named by its jid
  ATF_REQUIRE_EQ(jailSubject("parent.child"), std::string("jail:parent.child"));
  ATF_REQUIRE_EQ(jailSubject(std::string(255, 'a')), "jail:" + std::string(255, 'a'));
  for (const std::string &bad : std::vector<std::string>{"", "a:b", "a/b", "a=b", "a,b", "a b",
                                                          "a\tb", "a\nb", std::string(256, 'a')})
    ATF_REQUIRE_EQ(jailSubject(bad), std::string());
  RctlPair p{"memoryuse", "1G"};
  auto set = buildSetArgv(std::string("jail:web"), p);
  ATF_REQUIRE_EQ(set.size(), (size_t)3);
  ATF_REQUIRE_EQ(set[1], std::string("-a"));
  ATF_REQUIRE_EQ(set[2], std::string("jail:web:memoryuse:deny=1G"));
  auto clr = buildClearArgv(std::string("jail:web"), "writebps");
  ATF_REQUIRE_EQ(clr[1], std::string("-r"));
  ATF_REQUIRE_EQ(clr[2], std::string("jail:web:writebps:throttle"));
  auto ls = RetunePure::buildListArgv("jail:web", "cputime");
  ATF_REQUIRE_EQ(ls.size(), (size_t)3);
  ATF_REQUIRE_EQ(ls[1], std::string("-n"));
  ATF_REQUIRE_EQ(ls[2], std::string("jail:web:cputime:sigkill"));
}

ATF_TEST_CASE_WITHOUT_HEAD(rctl_amount_checks_overflow);
ATF_TEST_CASE_BODY(rctl_amount_checks_overflow) {
  using RetunePure::rctlAmount;
  unsigned long long v = 0;
  ATF_REQUIRE(rctlAmount("0", v) && v == 0);
  ATF_REQUIRE(rctlAmount("100", v) && v == 100);
  ATF_REQUIRE(rctlAmount("4G", v) && v == 4ull << 30);
  ATF_REQUIRE(rctlAmount("4096m", v) && v == 4ull << 30);
  ATF_REQUIRE(rctlAmount("1.5G", v) && v == 1610612736ull);
  ATF_REQUIRE(rctlAmount("0.5k", v) && v == 512);
  ATF_REQUIRE(rctlAmount("9223372036854775807", v) && v == 0x7fffffffffffffffull);
  ATF_REQUIRE(rctlAmount("8388607T", v) && v == 8388607ull << 40);
  // more than an int64
  for (const char *bad : {"9223372036854775808", "18446744073709551616", "99999999999999999999",
                          "8388608T", "", "G", ".", "1..2", "1.2.3",
                          "1.0000000001", "-1", "1e3", "1GB", " 1", "1 "})
    ATF_REQUIRE(!rctlAmount(bad, v));
  ATF_REQUIRE(rctlAmount("8388607.5T", v) && v == (8388607ull << 40) + (1ull << 39));
}

ATF_TEST_CASE_WITHOUT_HEAD(caps_compose_and_refuse);
ATF_TEST_CASE_BODY(caps_compose_and_refuse) {
  using RetunePure::Cap;
  std::vector<Cap> caps;
  ATF_REQUIRE_EQ(RetunePure::composeCaps({{"memoryuse", "4G"}, {"maxproc", "64"},
                                          {"writebps", "10M"}}, caps), std::string());
  ATF_REQUIRE_EQ(caps.size(), (size_t)3);
  ATF_REQUIRE_EQ(caps[0].amount, 4ull << 30);
  ATF_REQUIRE_EQ(caps[0].raw, std::string("4G"));
  ATF_REQUIRE(RetunePure::findCap(caps, "maxproc") && RetunePure::findCap(caps, "maxproc")->amount == 64);
  ATF_REQUIRE(!RetunePure::findCap(caps, "pcpu"));
  std::vector<Cap> none;
  ATF_REQUIRE(!RetunePure::composeCaps({{"cpuset", "1"}}, none).empty());
  ATF_REQUIRE(!RetunePure::composeCaps({{"maxproc", "x"}}, none).empty());
  ATF_REQUIRE(!RetunePure::composeCaps({{"memoryuse", "99999999999999999999"}}, none).empty());
  ATF_REQUIRE(!RetunePure::composeCaps({{"maxproc", "1"}, {"maxproc", "2"}}, none).empty());
  ATF_REQUIRE(none.empty());
  ATF_REQUIRE_EQ(RetunePure::composeCaps({}, none), std::string());

  using RetunePure::capRefusal;
  ATF_REQUIRE_EQ(capRefusal(caps, "memoryuse", "4G"), std::string());
  ATF_REQUIRE_EQ(capRefusal(caps, "memoryuse", "4096M"), std::string());
  ATF_REQUIRE_EQ(capRefusal(caps, "memoryuse", "1.5G"), std::string());
  ATF_REQUIRE(!capRefusal(caps, "memoryuse", "4097M").empty());
  ATF_REQUIRE(capRefusal(caps, "memoryuse", "8G").find("rctl_umbrella.memoryuse: 4G") != std::string::npos);
  ATF_REQUIRE(!capRefusal(caps, "maxproc", "65").empty());
  ATF_REQUIRE(!capRefusal(caps, "maxproc", "18446744073709551680").empty());   // wraps to 64
  ATF_REQUIRE_EQ(capRefusal(caps, "pcpu", "100000"), std::string());          // no cap on it
}

ATF_TEST_CASE_WITHOUT_HEAD(cap_rule_and_the_rules_beside_it);
ATF_TEST_CASE_BODY(cap_rule_and_the_rules_beside_it) {
  RetunePure::Cap mem{"memoryuse", "4G", 4ull << 30};
  RetunePure::Cap wr{"writebps", "10M", 10ull << 20};
  ATF_REQUIRE_EQ(RetunePure::capRule("jail:web", mem), std::string("jail:web:memoryuse:deny=4294967296"));
  ATF_REQUIRE_EQ(RetunePure::capRule("jail:web", wr), std::string("jail:web:writebps:throttle=10485760"));
  // a throttle rule of the tenant's stands beside the cap; one with a
  // "/<per>", another jail's, another resource are not this one's
  const std::string listing =
    "jail:web:writebps:throttle=10485760\n"
    "jail:web:writebps:throttle=1048576\n"
    "jail:web:writebps:throttle=2097152/process\n"
    "jail:web2:writebps:throttle=1\n"
    "jail:web:readbps:throttle=5\n"
    "jail:web:writebps:throttle=3145728\r\n";
  auto drop = RetunePure::rulesBesideCap(listing, "jail:web", wr);
  ATF_REQUIRE_EQ(drop.size(), (size_t)2);
  ATF_REQUIRE_EQ(drop[0], std::string("jail:web:writebps:throttle=1048576"));
  ATF_REQUIRE_EQ(drop[1], std::string("jail:web:writebps:throttle=3145728"));
  ATF_REQUIRE(RetunePure::rulesBesideCap("jail:web:memoryuse:deny=4294967296\n", "jail:web", mem).empty());
  ATF_REQUIRE(RetunePure::rulesBesideCap("", "jail:web", mem).empty());
}

// 1.1.160
ATF_TEST_CASE_WITHOUT_HEAD(fractions_reach_rctl_in_digits);
ATF_TEST_CASE_BODY(fractions_reach_rctl_in_digits) {
  using RetunePure::rctlValue;
  using RetunePure::rctlRule;
  ATF_REQUIRE_EQ(rctlValue("memoryuse", "1.5G"), std::string("1610612736"));
  ATF_REQUIRE_EQ(rctlValue("writebps", "0.5k"), std::string("512"));
  ATF_REQUIRE_EQ(rctlValue("memoryuse", "2.0M"), std::string("2097152"));
  // whole amounts stay as they were written
  for (const char *v : {"4G", "512M", "100", "0"})
    ATF_REQUIRE_EQ(rctlValue("memoryuse", v), std::string(v));
  ATF_REQUIRE_EQ(rctlValue("pcpu", "50"), std::string("50"));
  ATF_REQUIRE_EQ(rctlValue("maxproc", "100"), std::string("100"));
  ATF_REQUIRE_EQ(rctlRule("jail:web", "memoryuse", "1.5G"), std::string("jail:web:memoryuse:deny=1610612736"));
  ATF_REQUIRE_EQ(rctlRule("jail:web", "writebps", "2.5M"), std::string("jail:web:writebps:throttle=2621440"));
  ATF_REQUIRE_EQ(rctlRule("jail:web", "memoryuse", "4G"), std::string("jail:web:memoryuse:deny=4G"));
}

ATF_TEST_CASE_WITHOUT_HEAD(amounts_past_int64_are_refused);
ATF_TEST_CASE_BODY(amounts_past_int64_are_refused) {
  ATF_REQUIRE_EQ(validateRctlValue("memoryuse", "8388607T"), std::string());
  ATF_REQUIRE_EQ(validateRctlValue("memoryuse", "9223372036854775807"), std::string());
  ATF_REQUIRE_EQ(validateRctlValue("maxproc", "9223372036854775807"), std::string());
  for (const char *v : {"8388608T", "99999999999T", "9223372036854775808", "99999999999999999999"})
    ATF_REQUIRE(validateRctlValue("memoryuse", v).find("more than rctl(8) holds") != std::string::npos);
  ATF_REQUIRE(validateRctlValue("maxproc", "9223372036854775808").find("more than rctl(8) holds") != std::string::npos);
  ATF_REQUIRE(validateRctlValue("memoryuse", "1.0000000001G").find("9 digits") != std::string::npos);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, fractions_reach_rctl_in_digits);
  ATF_ADD_TEST_CASE(tcs, amounts_past_int64_are_refused);
  ATF_ADD_TEST_CASE(tcs, jail_subject_is_the_name);
  ATF_ADD_TEST_CASE(tcs, jail_subject_of_a_running_jail);   // 1.1.141            // 1.1.139
  ATF_ADD_TEST_CASE(tcs, rctl_amount_checks_overflow);         // 1.1.139
  ATF_ADD_TEST_CASE(tcs, caps_compose_and_refuse);             // 1.1.139
  ATF_ADD_TEST_CASE(tcs, cap_rule_and_the_rules_beside_it);    // 1.1.139
  ATF_ADD_TEST_CASE(tcs, key_all_rctl_resources);
  ATF_ADD_TEST_CASE(tcs, rctl_action_per_resource);
  ATF_ADD_TEST_CASE(tcs, key_known_accepted);
  ATF_ADD_TEST_CASE(tcs, key_unknown_rejected_with_help);
  ATF_ADD_TEST_CASE(tcs, value_pcpu_percentage);
  ATF_ADD_TEST_CASE(tcs, value_byte_rates_with_suffix);
  ATF_ADD_TEST_CASE(tcs, value_iops_no_suffix);
  ATF_ADD_TEST_CASE(tcs, pairs_typical_accepted);
  ATF_ADD_TEST_CASE(tcs, pairs_empty_rejected);
  ATF_ADD_TEST_CASE(tcs, pairs_index_in_error);
  ATF_ADD_TEST_CASE(tcs, set_argv_shape);
  ATF_ADD_TEST_CASE(tcs, set_argv_passes_raw_suffix_to_rctl);
  ATF_ADD_TEST_CASE(tcs, clear_argv_shape);
  ATF_ADD_TEST_CASE(tcs, show_argv_shape);
}
