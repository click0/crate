// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "mac_pure.h"

#include <atf-c++.hpp>

using namespace MacPure;

ATF_TEST_CASE_WITHOUT_HEAD(format_and_split);
ATF_TEST_CASE_BODY(format_and_split) {
  ATF_REQUIRE_EQ(formatPortaclRule(0, "tcp", 80), std::string("uid:0:tcp:80"));
  auto v = splitPortaclRules(" uid:0:tcp:80, uid:0:udp:80 ,,gid:5:tcp:443,");
  ATF_REQUIRE_EQ(v.size(), 3u);
  ATF_REQUIRE_EQ(v[0], std::string("uid:0:tcp:80"));
  ATF_REQUIRE_EQ(v[1], std::string("uid:0:udp:80"));
  ATF_REQUIRE_EQ(v[2], std::string("gid:5:tcp:443"));
  ATF_REQUIRE(splitPortaclRules("").empty());
  ATF_REQUIRE(splitPortaclRules(" , ").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(merge_keeps_others_and_dedups);
ATF_TEST_CASE_BODY(merge_keeps_others_and_dedups) {
  // operator's own rule + another container's rule survive; ours are
  // appended once even if asked twice or already present
  std::string cur = "gid:80:tcp:443,uid:0:tcp:8080";
  auto merged = mergePortaclRules(cur, {"uid:0:tcp:80", "uid:0:udp:80", "uid:0:tcp:80", "uid:0:tcp:8080"});
  ATF_REQUIRE_EQ(merged, std::string("gid:80:tcp:443,uid:0:tcp:8080,uid:0:tcp:80,uid:0:udp:80"));
  // empty current -> just ours
  ATF_REQUIRE_EQ(mergePortaclRules("", {"uid:0:tcp:80"}), std::string("uid:0:tcp:80"));
  // nothing to add -> unchanged (normalised)
  ATF_REQUIRE_EQ(mergePortaclRules(" uid:0:tcp:80 ,", {}), std::string("uid:0:tcp:80"));
}

ATF_TEST_CASE_WITHOUT_HEAD(remove_takes_only_ours);
ATF_TEST_CASE_BODY(remove_takes_only_ours) {
  std::string cur = "gid:80:tcp:443,uid:0:tcp:80,uid:0:udp:80,uid:0:tcp:8080";
  ATF_REQUIRE_EQ(removePortaclRules(cur, {"uid:0:tcp:80", "uid:0:udp:80"}),
                 std::string("gid:80:tcp:443,uid:0:tcp:8080"));
  // removing what is not there is a no-op
  ATF_REQUIRE_EQ(removePortaclRules(cur, {"uid:0:tcp:1"}), cur);
  // removing everything -> empty value (sysctl accepts "")
  ATF_REQUIRE_EQ(removePortaclRules("uid:0:tcp:80", {"uid:0:tcp:80"}), std::string());
  // round trip: merge then remove restores the original list
  std::string orig = "gid:80:tcp:443";
  auto m = mergePortaclRules(orig, {"uid:0:tcp:80"});
  ATF_REQUIRE_EQ(removePortaclRules(m, {"uid:0:tcp:80"}), orig);
}

// 1.1.176
ATF_TEST_CASE_WITHOUT_HEAD(ugidfw_rule_held_to_a_jail);
ATF_TEST_CASE_BODY(ugidfw_rule_held_to_a_jail) {
  typedef std::vector<std::string> V;
  ATF_REQUIRE_EQ(checkUgidfwRule("subject uid 65534 object uid 0 mode rsx"), std::string());
  ATF_REQUIRE(ugidfwRuleForJail("subject uid 65534 object uid 0 mode rsx", 7) ==
              V({"subject", "uid", "65534", "jailid", "7", "object", "uid", "0", "mode", "rsx"}));
  // every process of the jail: a subject clause with nothing in it
  ATF_REQUIRE_EQ(checkUgidfwRule("subject object filesys /data type r mode n"), std::string());
  ATF_REQUIRE(ugidfwRuleForJail("  subject   object filesys /data\ttype r mode n ", 12) ==
              V({"subject", "jailid", "12", "object", "filesys", "/data", "type", "r", "mode", "n"}));
  // a condition negated by itself stays as written
  ATF_REQUIRE_EQ(checkUgidfwRule("subject ! uid 0 gid 5 object not uid 0 mode rx"), std::string());
  ATF_REQUIRE(ugidfwRuleForJail("subject ! uid 0 gid 5 object not uid 0 mode rx", 3) ==
              V({"subject", "!", "uid", "0", "gid", "5", "jailid", "3", "object", "not", "uid", "0", "mode", "rx"}));

  ATF_REQUIRE(!checkUgidfwRule("").empty());
  ATF_REQUIRE(!checkUgidfwRule("   ").empty());
  ATF_REQUIRE(checkUgidfwRule("uid 5 object uid 0 mode n").find("starts with 'subject'") != std::string::npos);
  ATF_REQUIRE(checkUgidfwRule("add subject uid 5 object uid 0 mode n").find("starts with 'subject'") != std::string::npos);
  ATF_REQUIRE(checkUgidfwRule("subject uid 5 mode n").find("no 'object'") != std::string::npos);
  ATF_REQUIRE(checkUgidfwRule("subject uid 5 object uid 0").find("no 'mode'") != std::string::npos);
  ATF_REQUIRE(checkUgidfwRule("subject mode n object uid 0").find("no 'mode'") != std::string::npos);
  ATF_REQUIRE(checkUgidfwRule("subject uid 5 object uid 0 object gid 0 mode n").find("twice") != std::string::npos);
  // the jail is crate's to name: the spec's would be of another jail
  ATF_REQUIRE(checkUgidfwRule("subject uid 5 jailid 3 object uid 0 mode n").find("'jailid' is crate's") != std::string::npos);
  ATF_REQUIRE(checkUgidfwRule("subject jailid 3 object uid 0 mode n").find("'jailid' is crate's") != std::string::npos);
  // `not` first negates every condition of the subject — the jail too
  ATF_REQUIRE(checkUgidfwRule("subject not uid 0 object uid 0 mode n").find("'subject not'") != std::string::npos);
  ATF_REQUIRE(!checkUgidfwRule("subject uid 5 ! object uid 0 mode n").empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(ugidfw_rules_of_a_jail_by_slot);
ATF_TEST_CASE_BODY(ugidfw_rules_of_a_jail_by_slot) {
  typedef std::vector<int> S;
  // as ugidfw(8) prints: a count first, then the slot before each rule;
  // slot 1 is free and 3 follows 2
  const std::string list =
    "4 slots, 3 rules\n"
    "0 subject uid 60001 object uid 60004 mode n\n"
    "2 subject uid nobody jailid 7 object uid root mode rsx\n"
    "3 subject uid 60003 object uid 60004 mode n\n";
  // the rule of jail 7 is in slot 2. Its line is the third (index 2 by
  // luck here), and with slot 1 taken it would be index 3: the place in
  // the output is not the slot
  ATF_REQUIRE(ugidfwSlotsOfJail(list, 7) == S({2}));
  ATF_REQUIRE(ugidfwSlotsOfJail(list, 70).empty());
  ATF_REQUIRE(ugidfwSlotsOfJail(list, 60001).empty());   // a uid is not a jail
  ATF_REQUIRE(ugidfwSlotsOfJail("", 7).empty());
  ATF_REQUIRE(ugidfwSlotsOfJail("0 slots, 0 rules\n", 0).empty());

  const std::string more =
    "9 slots, 6 rules\n"
    "0 subject jailid 1 object uid 0 mode n\n"
    "1 subject uid 5 jailid 12 object uid 0 mode n\n"
    "4 subject ! jailid 12 object uid 0 mode n\n"
    "5 subject not uid 5 jailid 12 object uid 0 mode n\n"
    "7 subject gid 5 jailid 12 object filesys /jailid type r mode rx\n"
    "8 subject uid 5 object uid 0 filesys /x/jailid 12 mode n\n";
  // a word, not a prefix: jail 1 has one rule, 12 has two
  ATF_REQUIRE(ugidfwSlotsOfJail(more, 1) == S({0}));
  // not where the rule is of every jail but 12, and not from the object
  ATF_REQUIRE(ugidfwSlotsOfJail(more, 12) == S({1, 7}));
  ATF_REQUIRE(ugidfwSlotsOfJail(more, 2).empty());
  // lines that are no rule
  ATF_REQUIRE(ugidfwSlotsOfJail("x subject jailid 3 object mode n\n-1 subject jailid 3 object mode n\n", 3).empty());
  ATF_REQUIRE(ugidfwSlotsOfJail("ugidfw: rule 2: something\n3 subject jailid 3 object mode n\r\n", 3) == S({3}));
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, ugidfw_rule_held_to_a_jail);
  ATF_ADD_TEST_CASE(tcs, ugidfw_rules_of_a_jail_by_slot);
  ATF_ADD_TEST_CASE(tcs, format_and_split);
  ATF_ADD_TEST_CASE(tcs, merge_keeps_others_and_dedups);
  ATF_ADD_TEST_CASE(tcs, remove_takes_only_ours);
}
