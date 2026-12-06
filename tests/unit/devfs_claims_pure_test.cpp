// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.93: DevfsClaimsPure — the private devfs ruleset claim table.

#include <atf-c++.hpp>

#include <set>
#include <string>

#include "devfs_claims_pure.h"

using namespace DevfsClaimsPure;

namespace {

// A set of mount paths that are "still mounted".
struct Mounts {
  std::set<std::string> live;
  LiveFn fn() const {
    return [this](const std::string &p) { return live.count(p) > 0; };
  }
};

const std::string kAlice = "/var/run/crate/1001/jail-a/dev";
const std::string kAlice2 = "/var/run/crate/1001/jail-b/dev";
const std::string kBob   = "/var/run/crate/1002/jail-x/dev";

} // namespace

// The 1.1.71 finding: one live jail claimed every number. Re-pointing the
// same mount at a new set now drops (and hands back for delset) the old one.
ATF_TEST_CASE_WITHOUT_HEAD(one_claim_per_mount);
ATF_TEST_CASE_BODY(one_claim_per_mount) {
  Mounts m; m.live = {kAlice};
  Table t;
  for (unsigned rs = 10000; rs < 10100; rs++) {
    Undo u;
    ATF_REQUIRE(reserve(t, rs, 1001, kAlice, false, 256, m.fn(), u) == Reserve::Ok);
    auto dropped = commit(t, rs, kAlice);
    if (rs == 10000) ATF_REQUIRE(dropped.empty());
    else {
      ATF_REQUIRE_EQ(dropped.size(), (size_t)1);
      ATF_REQUIRE_EQ(dropped[0], rs - 1);
    }
  }
  ATF_REQUIRE_EQ(t.size(), (size_t)1);
  ATF_REQUIRE_EQ(t.begin()->first, 10099u);
  ATF_REQUIRE_EQ(liveClaimsOf(t, 1001, m.fn()), 1u);
}

// A failed handler (e.g. 400 for an empty `rules`) leaves no claim.
ATF_TEST_CASE_WITHOUT_HEAD(failed_handler_rolls_back);
ATF_TEST_CASE_BODY(failed_handler_rolls_back) {
  Mounts m; m.live = {kAlice};
  Table t;
  Undo u;
  ATF_REQUIRE(reserve(t, 10001, 1001, kAlice, false, 256, m.fn(), u) == Reserve::Ok);
  rollback(t, 10001, 1001, kAlice, u);
  ATF_REQUIRE(t.empty());

  // Rolling back a re-fill restores the claim that was there before.
  ATF_REQUIRE(reserve(t, 10002, 1001, kAlice, false, 256, m.fn(), u) == Reserve::Ok);
  commit(t, 10002, kAlice);
  Undo u2;
  ATF_REQUIRE(reserve(t, 10002, 1001, kAlice2, false, 256, m.fn(), u2) == Reserve::Ok);
  rollback(t, 10002, 1001, kAlice2, u2);
  ATF_REQUIRE_EQ(t.at(10002).mountPath, kAlice);
}

// Rollback never removes a claim somebody else took meanwhile.
ATF_TEST_CASE_WITHOUT_HEAD(rollback_keeps_a_newer_claim);
ATF_TEST_CASE_BODY(rollback_keeps_a_newer_claim) {
  Mounts m; m.live = {kAlice, kBob};
  Table t;
  Undo u;
  ATF_REQUIRE(reserve(t, 10003, 1001, kAlice, false, 256, m.fn(), u) == Reserve::Ok);
  t[10003] = Claim{1002, kBob};          // re-claimed after alice's mount went
  rollback(t, 10003, 1001, kAlice, u);
  ATF_REQUIRE_EQ(t.at(10003).uid, 1002u);
}

// Another uid's live jail keeps its number — root (unlimited) included.
ATF_TEST_CASE_WITHOUT_HEAD(live_foreign_claim_is_taken);
ATF_TEST_CASE_BODY(live_foreign_claim_is_taken) {
  Mounts m; m.live = {kBob};
  Table t;
  t[10004] = Claim{1002, kBob};
  Undo u;
  ATF_REQUIRE(reserve(t, 10004, 1001, kAlice, false, 256, m.fn(), u) == Reserve::Taken);
  ATF_REQUIRE(reserve(t, 10004, 0, "/var/run/crate/0/j/dev", true, 256, m.fn(), u)
              == Reserve::Taken);
  ATF_REQUIRE_EQ(t.at(10004).uid, 1002u);

  // Once bob's devfs is gone the number is free again.
  m.live.clear();
  ATF_REQUIRE(reserve(t, 10004, 1001, kAlice, false, 256, m.fn(), u) == Reserve::Ok);
  ATF_REQUIRE(u.had);
  ATF_REQUIRE_EQ(u.previous.uid, 1002u);
  // The owner re-filling its own set is not "taken".
  ATF_REQUIRE(reserve(t, 10004, 1001, kAlice, false, 256, m.fn(), u) == Reserve::Ok);
}

// A gated uid holds at most maxPerUid live claims; re-pointing a mount it
// already has does not count; root is not capped; dead mounts don't count.
ATF_TEST_CASE_WITHOUT_HEAD(per_uid_cap);
ATF_TEST_CASE_BODY(per_uid_cap) {
  Mounts m;
  Table t;
  Undo u;
  for (unsigned i = 0; i < 3; i++) {
    std::string mp = "/var/run/crate/1001/j" + std::to_string(i) + "/dev";
    m.live.insert(mp);
    ATF_REQUIRE(reserve(t, 20000 + i, 1001, mp, false, 3, m.fn(), u) == Reserve::Ok);
    commit(t, 20000 + i, mp);
  }
  std::string fourth = "/var/run/crate/1001/j3/dev";
  m.live.insert(fourth);
  ATF_REQUIRE(reserve(t, 20003, 1001, fourth, false, 3, m.fn(), u) == Reserve::QuotaExceeded);
  // Re-pointing an existing mount is fine at the cap.
  ATF_REQUIRE(reserve(t, 20010, 1001, "/var/run/crate/1001/j0/dev", false, 3, m.fn(), u)
              == Reserve::Ok);
  commit(t, 20010, "/var/run/crate/1001/j0/dev");
  ATF_REQUIRE_EQ(liveClaimsOf(t, 1001, m.fn()), 3u);
  // Root is not capped.
  ATF_REQUIRE(reserve(t, 20004, 1001, fourth, true, 3, m.fn(), u) == Reserve::Ok);
  // A jail that ended frees its share of the cap.
  t.erase(20004);
  m.live.erase("/var/run/crate/1001/j1/dev");
  ATF_REQUIRE(reserve(t, 20005, 1001, fourth, false, 3, m.fn(), u) == Reserve::Ok);
}

// 1.1.98: claims whose jail is gone are dropped and handed back for delset.
ATF_TEST_CASE_WITHOUT_HEAD(sweep_dead_claims);
ATF_TEST_CASE_BODY(sweep_dead_claims) {
  Mounts m; m.live = {kAlice};
  Table t;
  t[10001] = Claim{1001, kAlice};
  t[10002] = Claim{1003, kBob};          // bob's jail has ended
  t[10003] = Claim{0, "/var/run/crate/0/jail-r/dev"};   // so has root's
  auto dead = sweepDead(t, m.fn());
  ATF_REQUIRE_EQ(dead.size(), (size_t)2);
  ATF_REQUIRE_EQ(dead[0], 10002u);
  ATF_REQUIRE_EQ(dead[1], 10003u);
  ATF_REQUIRE_EQ(t.size(), (size_t)1);
  ATF_REQUIRE_EQ(t.count(10001), (size_t)1);
  ATF_REQUIRE(sweepDead(t, m.fn()).empty());   // nothing left to sweep
}

// 1.1.98: the on-disk form round-trips and tolerates junk.
ATF_TEST_CASE_WITHOUT_HEAD(serialize_parse_roundtrip);
ATF_TEST_CASE_BODY(serialize_parse_roundtrip) {
  Table t;
  t[10001] = Claim{1001, kAlice};
  t[59999] = Claim{0, "/var/run/crate/0/jail-r/dev"};
  auto text = serialize(t);
  ATF_REQUIRE_EQ(text, std::string(
      "10001\t1001\t" + kAlice + "\n59999\t0\t/var/run/crate/0/jail-r/dev\n"));
  auto back = parse(text);
  ATF_REQUIRE_EQ(back.size(), (size_t)2);
  ATF_REQUIRE_EQ(back.at(10001).uid, 1001u);
  ATF_REQUIRE_EQ(back.at(10001).mountPath, kAlice);
  ATF_REQUIRE_EQ(back.at(59999).uid, 0u);

  // junk lines are skipped, good ones kept
  auto mixed = parse("garbage\n10005\tx\t/p\n10006\t7\trelative\n"
                     "10007\t7\n99999999999\t1\t/p\n10008\t8\t/ok/dev");
  ATF_REQUIRE_EQ(mixed.size(), (size_t)1);
  ATF_REQUIRE_EQ(mixed.at(10008).uid, 8u);
  ATF_REQUIRE(parse("").empty());

  // a path with a tab cannot be written, so it is left out
  Table bad;
  bad[10009] = Claim{9, "/a\tb"};
  ATF_REQUIRE_EQ(serialize(bad), std::string());
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, one_claim_per_mount);
  ATF_ADD_TEST_CASE(tcs, failed_handler_rolls_back);
  ATF_ADD_TEST_CASE(tcs, rollback_keeps_a_newer_claim);
  ATF_ADD_TEST_CASE(tcs, live_foreign_claim_is_taken);
  ATF_ADD_TEST_CASE(tcs, per_uid_cap);
  ATF_ADD_TEST_CASE(tcs, sweep_dead_claims);
  ATF_ADD_TEST_CASE(tcs, serialize_parse_roundtrip);
}
