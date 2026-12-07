// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "warm_pure.h"

#include <atf-c++.hpp>

#include <string>
#include <vector>

using WarmPure::buildCloneArgv;
using WarmPure::buildPromoteArgv;
using WarmPure::buildSnapshotArgv;
using WarmPure::fullSnapshotName;
using WarmPure::validateJailName;
using WarmPure::validateSnapshotSuffix;
using WarmPure::validateTemplateDataset;
using WarmPure::warmRunCloneName;
using WarmPure::warmRunSnapshotSuffix;
using WarmPure::warmSnapshotSuffix;

// --- validateTemplateDataset ---

ATF_TEST_CASE_WITHOUT_HEAD(template_dataset_typical);
ATF_TEST_CASE_BODY(template_dataset_typical) {
  ATF_REQUIRE_EQ(validateTemplateDataset("tank/templates/firefox-warm"),
                 std::string());
  ATF_REQUIRE_EQ(validateTemplateDataset("a"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(template_dataset_invalid);
ATF_TEST_CASE_BODY(template_dataset_invalid) {
  ATF_REQUIRE(!validateTemplateDataset("").empty());
  ATF_REQUIRE(!validateTemplateDataset("/tank/templates").empty());
  ATF_REQUIRE(!validateTemplateDataset("tank/templates/").empty());
  ATF_REQUIRE(!validateTemplateDataset("tank//templates").empty());
  ATF_REQUIRE(!validateTemplateDataset("tank/../etc").empty());
  ATF_REQUIRE(!validateTemplateDataset("tank/./templates").empty());
  ATF_REQUIRE(!validateTemplateDataset("tank;rm/templates").empty());
  // ZFS namespace `:` is reserved for snapshots/bookmarks; reject.
  ATF_REQUIRE(!validateTemplateDataset("tank/templates:warm").empty());
}

// --- validateSnapshotSuffix ---

ATF_TEST_CASE_WITHOUT_HEAD(suffix_typical);
ATF_TEST_CASE_BODY(suffix_typical) {
  ATF_REQUIRE_EQ(validateSnapshotSuffix("warm-2026-05-04T12:00:00Z"),
                 std::string());
  ATF_REQUIRE_EQ(validateSnapshotSuffix("manual-baseline"), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(suffix_invalid);
ATF_TEST_CASE_BODY(suffix_invalid) {
  ATF_REQUIRE(!validateSnapshotSuffix("").empty());
  ATF_REQUIRE(!validateSnapshotSuffix(std::string(65, 'a')).empty());
  // Embedded '@' / '/' would let an attacker reach into another
  // dataset via the constructed snapshot name.
  ATF_REQUIRE(!validateSnapshotSuffix("foo@bar").empty());
  ATF_REQUIRE(!validateSnapshotSuffix("foo/bar").empty());
  // Shell metacharacter sneak-in (we feed the result to `zfs
  // snapshot` argv unquoted on the local side — the `;` would
  // not actually escape Util::execCommand's argv-style call, but
  // the validation is the documented contract).
  ATF_REQUIRE(!validateSnapshotSuffix("foo;rm").empty());
}

// --- warmSnapshotSuffix ---

ATF_TEST_CASE_WITHOUT_HEAD(suffix_canonical_epochs);
ATF_TEST_CASE_BODY(suffix_canonical_epochs) {
  ATF_REQUIRE_EQ(warmSnapshotSuffix(0),
                 std::string("warm-1970-01-01T00:00:00Z"));
  ATF_REQUIRE_EQ(warmSnapshotSuffix(946684800),
                 std::string("warm-2000-01-01T00:00:00Z"));
}

ATF_TEST_CASE_WITHOUT_HEAD(suffix_lex_sort_matches_chrono);
ATF_TEST_CASE_BODY(suffix_lex_sort_matches_chrono) {
  // Same property the backup module relies on for retention
  // pruning — without it `ls -1 | sort | head -n -N` would
  // delete the wrong snapshots.
  ATF_REQUIRE(warmSnapshotSuffix(1000000000) < warmSnapshotSuffix(2000000000));
  ATF_REQUIRE(warmSnapshotSuffix(0)          < warmSnapshotSuffix(1));
}

// --- fullSnapshotName ---

ATF_TEST_CASE_WITHOUT_HEAD(full_snapshot_name_shape);
ATF_TEST_CASE_BODY(full_snapshot_name_shape) {
  ATF_REQUIRE_EQ(
    fullSnapshotName("tank/jails/firefox", "warm-X"),
    std::string("tank/jails/firefox@warm-X"));
}

// --- argv builders ---

ATF_TEST_CASE_WITHOUT_HEAD(snapshot_argv_shape);
ATF_TEST_CASE_BODY(snapshot_argv_shape) {
  auto v = buildSnapshotArgv("tank/jails/firefox", "warm-NOW");
  ATF_REQUIRE_EQ(v.size(), (size_t)3);
  ATF_REQUIRE_EQ(v[0], std::string("/sbin/zfs"));
  ATF_REQUIRE_EQ(v[1], std::string("snapshot"));
  ATF_REQUIRE_EQ(v[2], std::string("tank/jails/firefox@warm-NOW"));
}

ATF_TEST_CASE_WITHOUT_HEAD(clone_argv_shape);
ATF_TEST_CASE_BODY(clone_argv_shape) {
  auto v = buildCloneArgv("tank/jails/firefox", "warm-NOW",
                          "tank/templates/firefox-warm");
  ATF_REQUIRE_EQ(v.size(), (size_t)4);
  ATF_REQUIRE_EQ(v[1], std::string("clone"));
  ATF_REQUIRE_EQ(v[2], std::string("tank/jails/firefox@warm-NOW"));
  ATF_REQUIRE_EQ(v[3], std::string("tank/templates/firefox-warm"));
}

ATF_TEST_CASE_WITHOUT_HEAD(promote_argv_shape);
ATF_TEST_CASE_BODY(promote_argv_shape) {
  auto v = buildPromoteArgv("tank/templates/firefox-warm");
  ATF_REQUIRE_EQ(v.size(), (size_t)3);
  ATF_REQUIRE_EQ(v[1], std::string("promote"));
  ATF_REQUIRE_EQ(v[2], std::string("tank/templates/firefox-warm"));
}

// --- Warm-base consumer-side helpers (0.7.9) ---

ATF_TEST_CASE_WITHOUT_HEAD(warm_base_jail_name_typical);
ATF_TEST_CASE_BODY(warm_base_jail_name_typical) {
  ATF_REQUIRE_EQ(validateJailName("firefox"),         std::string());
  ATF_REQUIRE_EQ(validateJailName("dev-postgres"),    std::string());
  ATF_REQUIRE_EQ(validateJailName("worker.1"),        std::string());
  ATF_REQUIRE_EQ(validateJailName("a"),               std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(warm_base_jail_name_invalid);
ATF_TEST_CASE_BODY(warm_base_jail_name_invalid) {
  ATF_REQUIRE(!validateJailName("").empty());
  ATF_REQUIRE(!validateJailName(".").empty());        // reserved
  ATF_REQUIRE(!validateJailName("..").empty());       // reserved
  ATF_REQUIRE(!validateJailName("foo/bar").empty());  // path separator
  ATF_REQUIRE(!validateJailName("foo bar").empty());  // space
  ATF_REQUIRE(!validateJailName("foo;rm").empty());   // shell meta
  ATF_REQUIRE(!validateJailName("foo`pwd`").empty()); // backtick
  // 1.1.32: shared jail-name limit (NameLimits::kJailName = 128).
  ATF_REQUIRE_EQ(validateJailName(std::string(128, 'a')), std::string());
  ATF_REQUIRE(!validateJailName(std::string(129, 'a')).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(warm_run_suffix_distinct_from_template_suffix);
ATF_TEST_CASE_BODY(warm_run_suffix_distinct_from_template_suffix) {
  // Property: warmrun-* vs warm-* — different prefixes so operators
  // can prune one without affecting the other.
  auto runSuf  = warmRunSnapshotSuffix(1767225600L);   // 2026-01-01
  auto tmplSuf = warmSnapshotSuffix(1767225600L);
  ATF_REQUIRE(runSuf.find("warmrun-") == 0);
  ATF_REQUIRE(tmplSuf.find("warm-")   == 0);
  ATF_REQUIRE(tmplSuf.find("warmrun-") == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(warm_run_suffix_canonical_epochs);
ATF_TEST_CASE_BODY(warm_run_suffix_canonical_epochs) {
  // 2026-05-04T12:00:00Z = 1777896000
  ATF_REQUIRE_EQ(warmRunSnapshotSuffix(1777896000L),
                 std::string("warmrun-2026-05-04T12:00:00Z"));
  // 1970-01-01T00:00:00Z = 0
  ATF_REQUIRE_EQ(warmRunSnapshotSuffix(0L),
                 std::string("warmrun-1970-01-01T00:00:00Z"));
}

ATF_TEST_CASE_WITHOUT_HEAD(warm_run_suffix_lex_sort_matches_chrono);
ATF_TEST_CASE_BODY(warm_run_suffix_lex_sort_matches_chrono) {
  // Cron-friendly retention property: lexicographic order = chronological.
  auto a = warmRunSnapshotSuffix(1767225600L);   // 2026-01-01
  auto b = warmRunSnapshotSuffix(1798761600L);   // 2027-01-01
  auto c = warmRunSnapshotSuffix(4102444800L);   // 2100-01-01
  ATF_REQUIRE(a < b);
  ATF_REQUIRE(b < c);
}

ATF_TEST_CASE_WITHOUT_HEAD(warm_run_clone_name_shape);
ATF_TEST_CASE_BODY(warm_run_clone_name_shape) {
  // Same naming convention as Locations::jailDirectoryPath/jail-<name>-<hex>:
  // the parent dataset's mountpoint covers the whole path, so the
  // clone's mountpoint inheritance lands the rootfs at the expected
  // jail directory automatically.
  ATF_REQUIRE_EQ(warmRunCloneName("tank/jails", "firefox", "abcd"),
                 std::string("tank/jails/jail-firefox-abcd"));
  ATF_REQUIRE_EQ(warmRunCloneName("zroot/crate", "dev-postgres", "1234"),
                 std::string("zroot/crate/jail-dev-postgres-1234"));
  // Empty parent is a runtime input we don't sanitize here — caller's
  // responsibility (it comes from getZfsDataset, not user input).
}

// 1.1.75: the trusted spec store of warm templates.
ATF_TEST_CASE_WITHOUT_HEAD(trusted_store_paths);
ATF_TEST_CASE_BODY(trusted_store_paths)
{
  ATF_REQUIRE_EQ(WarmPure::trustedStoreDir(), std::string("/var/db/crate/warm"));
  ATF_REQUIRE_EQ(WarmPure::trustedSpecPath("12345678901234567890"),
                 std::string("/var/db/crate/warm/12345678901234567890.spec"));
  ATF_REQUIRE_EQ(WarmPure::trustedThinPath("42"), std::string("/var/db/crate/warm/42.thin"));
  // only a ZFS guid names a store file: no path pieces from a dataset or `zfs get` noise
  for (const char *bad : {"", "-", "../x", "12a", "1 2", "123456789012345678901", "tank/x", "42\n"})
    ATF_REQUIRE_EQ(WarmPure::trustedSpecPath(bad), std::string(""));
  auto v = WarmPure::buildGuidArgv("tank/templates/nginx-warm");
  std::vector<std::string> want = {"/sbin/zfs", "get", "-H", "-o", "value", "guid", "tank/templates/nginx-warm"};
  ATF_REQUIRE(v == want);
}

// 1.1.106: the run clone's teardown — which dataset to promote, which
// snapshots go with `zfs destroy -r`, and what `crate clean` may destroy.
ATF_TEST_CASE_WITHOUT_HEAD(run_clone_teardown);
ATF_TEST_CASE_BODY(run_clone_teardown)
{
  const std::string c = "zroot/var/run/crate/0/jail-web-1a2b3c4d";
  {
    auto v = WarmPure::buildRunCloneSnapshotsArgv(c);
    std::vector<std::string> want = {"/sbin/zfs", "list", "-H", "-o", "name,clones", "-t", "snapshot",
                                     "-s", "createtxg", "-d", "1", c};
    ATF_REQUIRE(v == want);
    auto d = WarmPure::buildDestroyRunCloneArgv(c);
    std::vector<std::string> wantD = {"/sbin/zfs", "destroy", "-r", c};
    ATF_REQUIRE(d == wantD);
    std::vector<std::string> wantF = {"/sbin/zfs", "destroy", "-r", "-f", c};
    ATF_REQUIRE(WarmPure::buildDestroyRunCloneArgv(c, true) == wantF);
    auto o = WarmPure::buildChildDatasetsArgv("zroot/ROOT/default");
    std::vector<std::string> wantO = {"/sbin/zfs", "list", "-H", "-o", "name,origin,mountpoint", "-t", "filesystem",
                                      "-d", "1", "zroot/ROOT/default"};
    ATF_REQUIRE(o == wantO);
  }
  // no snapshots, or snapshots nobody cloned: nothing to promote
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir("", c), std::string(""));
  const std::string plain = c + "@backup-2026-12-06T10:00:00Z\t-\n" + c + "@mine\t\n";
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir(plain, c), std::string(""));
  auto snaps = WarmPure::runCloneSnapshots(plain, c);
  ATF_REQUIRE_EQ(snaps.size(), (size_t)2);
  ATF_REQUIRE_EQ(snaps[0], c + "@backup-2026-12-06T10:00:00Z");
  ATF_REQUIRE_EQ(snaps[1], c + "@mine");
  // a template warmed from the running jail: promote it
  const std::string one = plain + c + "@warm-2026-12-06T11:00:00Z\tzroot/tpl/web2\n";
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir(one, c), std::string("zroot/tpl/web2"));
  // the newest snapshot with clones wins (promoting it takes the older
  // ones along); its first plain clone is the one
  const std::string two = c + "@warm-a\tzroot/tpl/old\n" + c + "@x\t-\n"
                        + c + "@warm-b\tzroot/tpl/new1,zroot/tpl/new2\n" + c + "@y\t-\r\n";
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir(two, c), std::string("zroot/tpl/new1"));
  ATF_REQUIRE_EQ(WarmPure::runCloneSnapshots(two, c).size(), (size_t)4);
  // lines of another dataset (a child, a sibling with the same prefix)
  // and names that are not dataset names do not count
  const std::string other = c + "/data@s\tzroot/tpl/child\n" + c + "x@s\tzroot/tpl/sib\n"
                          + c + "@s\t-rf,zroot/a@b,zroot//c\n" + c + "\tzroot/tpl/no\n";
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir(other, c), std::string(""));
  ATF_REQUIRE_EQ(WarmPure::runCloneSnapshots(other, c).size(), (size_t)1);
  // a bad name is skipped, the next clone of the same snapshot is taken
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir(c + "@s\t-x,zroot/tpl/ok\n", c), std::string("zroot/tpl/ok"));
  // 1.1.109: a clone under the dataset itself (cow:) goes with -r, it is
  // not promoted — a sibling with the same prefix still is
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir(c + "@cow-1\t" + c + "/cow-1\n", c), std::string(""));
  ATF_REQUIRE_EQ(WarmPure::runCloneHeir(c + "@w\t" + c + "/cow-1," + c + "x\n", c), c + "x");

  // crate clean reads the jails directory's children once
  {
    const std::string d = "zroot/ROOT/default/jail-db-00ff00ff";
    auto m = WarmPure::parseChildDatasets("zroot/ROOT/default\t-\t/\n" + c + "\tzroot/tpl/web@warmrun-x\t/var/run/crate/0/jail-web-1a2b3c4d\r\n"
                                          + d + "\t-\t/var/run/crate/0/my dir\n"
                                          "junk line\n\tno-name\t/x\nname-only\t-\n");
    ATF_REQUIRE_EQ(m.size(), (size_t)3);
    ATF_REQUIRE_EQ(m["zroot/ROOT/default"].origin, std::string("-"));
    ATF_REQUIRE_EQ(m["zroot/ROOT/default"].mountpoint, std::string("/"));
    ATF_REQUIRE_EQ(m[c].origin, std::string("zroot/tpl/web@warmrun-x"));
    ATF_REQUIRE_EQ(m[c].mountpoint, std::string("/var/run/crate/0/jail-web-1a2b3c4d"));
    ATF_REQUIRE_EQ(m[d].mountpoint, std::string("/var/run/crate/0/my dir"));
  }

  // crate clean: "<parent>/<dirName>" mounted on that very directory — a
  // warm clone or (1.1.109) a plain run's own dataset, whatever its origin
  const std::string dir = "/var/run/crate/0/jail-web-1a2b3c4d";
  ATF_REQUIRE(WarmPure::isRunDataset(c, "jail-web-1a2b3c4d", dir, dir));
  ATF_REQUIRE(WarmPure::isRunDataset("zroot/ROOT/default/jail-web-1a2b3c4d", "jail-web-1a2b3c4d", dir, dir));
  // a jail-* directory a rootless user made in their own root names the
  // dataset of root's run of that name: its mountpoint is elsewhere
  ATF_REQUIRE(!WarmPure::isRunDataset(c, "jail-web-1a2b3c4d", dir, "/var/run/crate/1001/jail-web-1a2b3c4d"));
  ATF_REQUIRE(!WarmPure::isRunDataset(c, "jail-web-1a2b3c4d", "none", dir));
  ATF_REQUIRE(!WarmPure::isRunDataset(c, "jail-web-1a2b3c4d", "legacy", dir));
  ATF_REQUIRE(!WarmPure::isRunDataset(c, "jail-web-1a2b3c4d", "", ""));
  ATF_REQUIRE(!WarmPure::isRunDataset(c, "jail-web-ffff0000", dir, "/var/run/crate/0/jail-web-ffff0000"));   // another directory
  ATF_REQUIRE(!WarmPure::isRunDataset("zroot/home", "jail-web-1a2b3c4d", dir, dir));
  ATF_REQUIRE(!WarmPure::isRunDataset("jail-web-1a2b3c4d", "jail-web-1a2b3c4d", dir, dir));   // no parent
  ATF_REQUIRE(!WarmPure::isRunDataset("zroot/x/data-jail-web-1a2b3c4d", "jail-web-1a2b3c4d", dir, dir));
  ATF_REQUIRE(!WarmPure::isRunDataset("zroot/x/web", "web", "/j/web", "/j/web"));   // not jail-*
  ATF_REQUIRE(!WarmPure::isRunDataset("zroot/x/jail-", "jail-", "/j/jail-", "/j/jail-"));

  // 1.1.109: the unmount is forced only for a jail that is gone but dying
  {
    using JV = std::vector<std::pair<std::string, bool>>;
    const std::string mp = "/var/run/crate/0/jail-net-1a2b3c4d";
    ATF_REQUIRE(WarmPure::heldOnlyByDyingJail(JV{{"/x", false}, {mp, true}}, mp));
    ATF_REQUIRE(WarmPure::heldOnlyByDyingJail(JV{{mp, true}, {mp, true}}, mp));     // jid reused, both dying
    ATF_REQUIRE(!WarmPure::heldOnlyByDyingJail(JV{{mp, true}, {mp, false}}, mp));   // a live one too
    ATF_REQUIRE(!WarmPure::heldOnlyByDyingJail(JV{{mp, false}}, mp));
    ATF_REQUIRE(!WarmPure::heldOnlyByDyingJail(JV{{"/x", true}}, mp));              // busy for another reason
    ATF_REQUIRE(!WarmPure::heldOnlyByDyingJail(JV{}, mp));
    ATF_REQUIRE(!WarmPure::heldOnlyByDyingJail(JV{{"", true}}, ""));                 // no mountpoint read
    ATF_REQUIRE(!WarmPure::heldOnlyByDyingJail(JV{{"none", true}}, "none"));
    ATF_REQUIRE(!WarmPure::heldOnlyByDyingJail(JV{{mp + "/", true}}, mp));
  }

  // only a run's own @warmrun-* snapshot goes with it
  ATF_REQUIRE_EQ(WarmPure::runOriginSnapshot("zroot/tpl/web@warmrun-2026-12-06T09:00:00Z"),
                 std::string("zroot/tpl/web@warmrun-2026-12-06T09:00:00Z"));
  for (const char *keep : {"-", "", "zroot/tpl/web@warm-2026", "zroot/tpl/web@warmrun-", "@warmrun-x",
                           "-rf@warmrun-x", "zroot/tpl/web@backup-1"})
    ATF_REQUIRE_EQ(WarmPure::runOriginSnapshot(keep), std::string(""));
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, run_clone_teardown);
  ATF_ADD_TEST_CASE(tcs, trusted_store_paths);
  ATF_ADD_TEST_CASE(tcs, template_dataset_typical);
  ATF_ADD_TEST_CASE(tcs, template_dataset_invalid);
  ATF_ADD_TEST_CASE(tcs, suffix_typical);
  ATF_ADD_TEST_CASE(tcs, suffix_invalid);
  ATF_ADD_TEST_CASE(tcs, suffix_canonical_epochs);
  ATF_ADD_TEST_CASE(tcs, suffix_lex_sort_matches_chrono);
  ATF_ADD_TEST_CASE(tcs, full_snapshot_name_shape);
  ATF_ADD_TEST_CASE(tcs, snapshot_argv_shape);
  ATF_ADD_TEST_CASE(tcs, clone_argv_shape);
  ATF_ADD_TEST_CASE(tcs, promote_argv_shape);
  ATF_ADD_TEST_CASE(tcs, warm_base_jail_name_typical);
  ATF_ADD_TEST_CASE(tcs, warm_base_jail_name_invalid);
  ATF_ADD_TEST_CASE(tcs, warm_run_suffix_distinct_from_template_suffix);
  ATF_ADD_TEST_CASE(tcs, warm_run_suffix_canonical_epochs);
  ATF_ADD_TEST_CASE(tcs, warm_run_suffix_lex_sort_matches_chrono);
  ATF_ADD_TEST_CASE(tcs, warm_run_clone_name_shape);
}
