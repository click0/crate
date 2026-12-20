// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "runtime_paths_pure.h"

#include <atf-c++.hpp>

#include <climits>
#include <string>

using namespace RuntimePathsPure;

ATF_TEST_CASE_WITHOUT_HEAD(legacy_root_is_var_run_crate);
ATF_TEST_CASE_BODY(legacy_root_is_var_run_crate) {
  // The legacy single-tenant root path is the stable contract every
  // pre-0.9.x deployment relies on. Lock it down so a future refactor
  // doesn't silently move /var/run/crate/ -> /run/crate/ (which would
  // invalidate every operator's paths in their scripts and rc files).
  ATF_REQUIRE_EQ(legacyRoot(), std::string("/var/run/crate"));
}

ATF_TEST_CASE_WITHOUT_HEAD(per_user_root_format);
ATF_TEST_CASE_BODY(per_user_root_format) {
  ATF_REQUIRE_EQ(perUserRoot(0), std::string("/var/run/crate/0"));
  ATF_REQUIRE_EQ(perUserRoot(1000), std::string("/var/run/crate/1000"));
  ATF_REQUIRE_EQ(perUserRoot(65534), std::string("/var/run/crate/65534"));
}

ATF_TEST_CASE_WITHOUT_HEAD(per_user_root_root_uid_does_not_alias_legacy);
ATF_TEST_CASE_BODY(per_user_root_root_uid_does_not_alias_legacy) {
  // uid 0 (root) intentionally gets its own subtree; we don't fold
  // it back to the legacy /var/run/crate. The legacy root is the
  // pre-0.9.x compat surface, NOT root's per-user tree.
  ATF_REQUIRE(perUserRoot(0) != legacyRoot());
  ATF_REQUIRE_EQ(perUserRoot(0), legacyRoot() + "/0");
}

ATF_TEST_CASE_WITHOUT_HEAD(per_user_subdirs);
ATF_TEST_CASE_BODY(per_user_subdirs) {
  ATF_REQUIRE_EQ(perUserLeasesDir(1000),  std::string("/var/run/crate/1000/leases"));
  ATF_REQUIRE_EQ(perUserExportsDir(1000), std::string("/var/run/crate/1000/exports"));
  ATF_REQUIRE_EQ(perUserImportsDir(1000), std::string("/var/run/crate/1000/imports"));
  ATF_REQUIRE_EQ(perUserAuditLog(1000),   std::string("/var/run/crate/1000/audit.log"));
}

ATF_TEST_CASE_WITHOUT_HEAD(per_user_lease_file);
ATF_TEST_CASE_BODY(per_user_lease_file) {
  ATF_REQUIRE_EQ(perUserLeaseFile(1000, "alpine"),
                 std::string("/var/run/crate/1000/leases/alpine.lease"));
  ATF_REQUIRE_EQ(perUserLeaseFile(1000, "dev-01"),
                 std::string("/var/run/crate/1000/leases/dev-01.lease"));
}

ATF_TEST_CASE_WITHOUT_HEAD(per_user_lease_file_isolation);
ATF_TEST_CASE_BODY(per_user_lease_file_isolation) {
  // alice (uid 1000) and bob (uid 1001) get disjoint lease paths
  // even for the SAME jail name. This is the security invariant
  // that lets multi-tenant operators run identically-named jails.
  std::string alice = perUserLeaseFile(1000, "web");
  std::string bob   = perUserLeaseFile(1001, "web");
  ATF_REQUIRE(alice != bob);
  // Neither should be a prefix of the other (would let alice
  // probe bob's path via path-traversal-like writes).
  ATF_REQUIRE(alice.find(bob) == std::string::npos);
  ATF_REQUIRE(bob.find(alice) == std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(validate_uid_accepts_typical);
ATF_TEST_CASE_BODY(validate_uid_accepts_typical) {
  ATF_REQUIRE_EQ(validateUid(0), std::string());
  ATF_REQUIRE_EQ(validateUid(1000), std::string());
  ATF_REQUIRE_EQ(validateUid(65534), std::string());
  ATF_REQUIRE_EQ(validateUid((int64_t)INT32_MAX), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(validate_uid_rejects_negative);
ATF_TEST_CASE_BODY(validate_uid_rejects_negative) {
  ATF_REQUIRE(!validateUid(-1).empty());
  ATF_REQUIRE(!validateUid(-1000).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(validate_uid_rejects_too_big);
ATF_TEST_CASE_BODY(validate_uid_rejects_too_big) {
  ATF_REQUIRE(!validateUid((int64_t)INT32_MAX + 1).empty());
  ATF_REQUIRE(!validateUid((int64_t)1ULL << 40).empty());
}

ATF_TEST_CASE_WITHOUT_HEAD(per_user_paths_no_traversal_segments);
ATF_TEST_CASE_BODY(per_user_paths_no_traversal_segments) {
  // Defence in depth: nothing the per-user path builders produce
  // should contain `..` or doubled slashes. uids are integers so
  // injecting a traversal segment isn't possible from this entry,
  // but the assertion catches a future bug where someone adds a
  // string-based suffix.
  std::string p = perUserLeaseFile(1000, "alpine");
  ATF_REQUIRE(p.find("..") == std::string::npos);
  ATF_REQUIRE(p.find("//") == std::string::npos);
  // 1.1.41: crate(1)'s own audit fallback sits next to the daemon's
  // audit.log, under the same per-user root, with a distinct name.
  ATF_REQUIRE_EQ(perUserCrateAuditLog(1000), std::string("/var/run/crate/1000/crate-audit.log"));
  ATF_REQUIRE(perUserCrateAuditLog(1000) != perUserAuditLog(1000));
}

// --- 1.1.39: crate jail path recognition (legacy + per-user layouts) ---

ATF_TEST_CASE_WITHOUT_HEAD(crate_jail_path_both_layouts);
ATF_TEST_CASE_BODY(crate_jail_path_both_layouts) {
  // legacy / root
  ATF_REQUIRE(isCrateJailPath("/var/run/crate/jail-web-1a2b"));
  ATF_REQUIRE_EQ(crateJailDirName("/var/run/crate/jail-web-1a2b"), std::string("jail-web-1a2b"));
  // rootless per-user
  ATF_REQUIRE(isCrateJailPath("/var/run/crate/1000/jail-web-1a2b"));
  ATF_REQUIRE_EQ(crateJailDirName("/var/run/crate/1000/jail-web-1a2b"), std::string("jail-web-1a2b"));
  ATF_REQUIRE(isCrateJailPath(perUserRoot(65534) + "/jail-x-0"));
  // names may contain dots and dashes
  ATF_REQUIRE_EQ(crateJailDirName("/var/run/crate/jail-my.app-2-ffff"), std::string("jail-my.app-2-ffff"));
}

ATF_TEST_CASE_WITHOUT_HEAD(crate_jail_path_rejects_others);
ATF_TEST_CASE_BODY(crate_jail_path_rejects_others) {
  const char *bad[] = {
    "",
    "/var/run/crate",
    "/var/run/crate/",
    "/var/run/crate/jail-",                    // empty name
    "/var/run/crate/1000",                     // the per-user root itself
    "/var/run/crate/1000/leases",              // a per-user subdir, not a jail
    "/var/run/crate/alice/jail-web-1",         // non-numeric uid segment
    "/var/run/crate/1000/x/jail-web-1",        // too deep
    "/var/run/crate/jail-web-1/etc",           // inside a jail, not its root
    "/var/run/crate/chroot-create-web-1",      // create scratch dir
    "/var/run/cratex/jail-web-1",              // prefix lookalike
    "/zroot/jails/jail-web-1",
  };
  for (const char *p : bad)
    if (isCrateJailPath(p))
      ATF_FAIL(std::string("accepted: ") + p);
  ATF_REQUIRE_EQ(crateJailDirName("/var/run/crate/1000/leases"), std::string());
}

// 1.1.73: root's jail trees behind a 0700 directory; the runtime root
// searchable (0711) once no pre-1.1.73 jail tree is left in it.
ATF_TEST_CASE_WITHOUT_HEAD(root_jails_root_and_runtime_mode);
ATF_TEST_CASE_BODY(root_jails_root_and_runtime_mode) {
  ATF_REQUIRE_EQ(rootJailsRoot(), std::string("/var/run/crate/0"));
  ATF_REQUIRE_EQ(rootJailsRoot(), perUserRoot(0));
  ATF_REQUIRE_EQ(runtimeRootMode(false), 0711u);
  ATF_REQUIRE_EQ(runtimeRootMode(true), 0700u);
  for (const char *n : {"jail-web-0011aabb", "chroot-create-web-12ab34cd", "jail-web-0011aabb-cow-writable"})
    ATF_REQUIRE(isLegacyJailTreeName(n));
  for (const char *n : {"0", "1001", "control", "crated.sock", "crated-privops.sock", "spec-registry.txt",
                        "network-leases.txt", "ifaces", "web.crate", "-cow-writable", "dns-net0"})
    ATF_REQUIRE(!isLegacyJailTreeName(n));
  // a jail directory under the new root is still recognised
  ATF_REQUIRE_EQ(crateJailDirName("/var/run/crate/0/jail-web-0011aabb"), std::string("jail-web-0011aabb"));
}

// 1.1.77: whose jail a path is.
ATF_TEST_CASE_WITHOUT_HEAD(crate_jail_root_of);
ATF_TEST_CASE_BODY(crate_jail_root_of) {
  using RuntimePathsPure::crateJailRootOf;
  const std::string r0 = "/var/run/crate/0/jail-web-1a2b";
  ATF_REQUIRE_EQ(crateJailRootOf(r0), r0);
  ATF_REQUIRE_EQ(crateJailRootOf(r0 + "/tmp/.X11-unix"), r0);
  ATF_REQUIRE_EQ(crateJailRootOf("/var/run/crate/jail-web-1a2b/dev"), std::string("/var/run/crate/jail-web-1a2b"));
  ATF_REQUIRE_EQ(crateJailRootOf("/var/run/crate/1001/jail-db-9f/home/a/b"), std::string("/var/run/crate/1001/jail-db-9f"));
  // not inside a jail
  ATF_REQUIRE_EQ(crateJailRootOf("/var/run/crate/1001"), std::string());
  ATF_REQUIRE_EQ(crateJailRootOf("/var/run/crate/1001/exports/x"), std::string());
  ATF_REQUIRE_EQ(crateJailRootOf("/var/run/crate/x/jail-web/tmp"), std::string());
  ATF_REQUIRE_EQ(crateJailRootOf("/var/run/crate/0/1/jail-web/tmp"), std::string());
  ATF_REQUIRE_EQ(crateJailRootOf("/usr/jails/web/tmp"), std::string());
  ATF_REQUIRE_EQ(crateJailRootOf(""), std::string());
}

ATF_TEST_CASE_WITHOUT_HEAD(crate_jail_owner_uid);
ATF_TEST_CASE_BODY(crate_jail_owner_uid) {
  using RuntimePathsPure::crateJailOwnerUid;
  ATF_REQUIRE_EQ(crateJailOwnerUid("/var/run/crate/0/jail-web-1a2b"), (int64_t)0);
  ATF_REQUIRE_EQ(crateJailOwnerUid("/var/run/crate/1001/jail-web-1a2b"), (int64_t)1001);
  ATF_REQUIRE_EQ(crateJailOwnerUid("/var/run/crate/jail-web-1a2b"), (int64_t)0);    // legacy root
  ATF_REQUIRE_EQ(crateJailOwnerUid("/var/run/crate/99999999999/jail-web-1a2b"), (int64_t)-1);
  ATF_REQUIRE_EQ(crateJailOwnerUid("/var/run/crate/1001/x/jail-web"), (int64_t)-1);
  ATF_REQUIRE_EQ(crateJailOwnerUid("/usr/local/bastille/jails/web/root"), (int64_t)-1);
  ATF_REQUIRE_EQ(crateJailOwnerUid(""), (int64_t)-1);
}

// 1.1.80: root's GUI registry stays where it was; a user's is in the
// directory crated gives that user
ATF_TEST_CASE_WITHOUT_HEAD(gui_registry_file);
ATF_TEST_CASE_BODY(gui_registry_file) {
  using RuntimePathsPure::guiRegistryFile;
  ATF_REQUIRE_EQ(guiRegistryFile(0), std::string("/var/run/crate/ctx-gui-registry"));
  ATF_REQUIRE_EQ(guiRegistryFile(1002), std::string("/var/run/crate/1002/ctx-gui-registry"));
  ATF_REQUIRE_EQ(guiRegistryFile(65534), std::string("/var/run/crate/65534/ctx-gui-registry"));
  ATF_REQUIRE(guiRegistryFile(1002) != guiRegistryFile(1003));
}

// 1.1.129: a per-user caller's jails run from crated's root-only view of
// its root; the tree and the view name the same files
ATF_TEST_CASE_WITHOUT_HEAD(per_user_view);
ATF_TEST_CASE_BODY(per_user_view) {
  using namespace RuntimePathsPure;
  ATF_REQUIRE_EQ(viewsRoot(), std::string("/var/run/crate/.view"));
  ATF_REQUIRE_EQ(perUserView(1002), std::string("/var/run/crate/.view/1002"));
  ATF_REQUIRE_EQ(viewPathOf(1002, "/var/run/crate/1002"), std::string("/var/run/crate/.view/1002"));
  ATF_REQUIRE_EQ(viewPathOf(1002, "/var/run/crate/1002/jail-web-1a2b/dev"),
                 std::string("/var/run/crate/.view/1002/jail-web-1a2b/dev"));
  // another uid's tree, a lookalike, anything else: not in this view
  for (auto other : {"/var/run/crate/10020/jail-x-0", "/var/run/crate/1002x", "/var/run/crate/1003/jail-x-0",
                     "/var/run/crate/0/jail-x-0", "/home/alice", ""})
    ATF_REQUIRE_EQ(viewPathOf(1002, other), std::string());
  ATF_REQUIRE_EQ(treePathOf("/var/run/crate/.view/1002/jail-web-1a2b/dev"),
                 std::string("/var/run/crate/1002/jail-web-1a2b/dev"));
  ATF_REQUIRE_EQ(treePathOf("/var/run/crate/.view/1002"), std::string("/var/run/crate/1002"));
  for (auto same : {"/var/run/crate/1002/jail-x-0", "/var/run/crate/.view", "/var/run/crate/.view/",
                    "/var/run/crate/.view/x/jail-y-0", "/var/run/crate/.view/01002/jail-y-0", "/jail"})
    ATF_REQUIRE_EQ(treePathOf(same), std::string(same));
  ATF_REQUIRE_EQ(viewOwnerUid("/var/run/crate/.view/1002/jail-x-0"), 1002);
  ATF_REQUIRE_EQ(viewOwnerUid("/var/run/crate/1002/jail-x-0"), -1);

  // the kernel's path of such a jail is still a crate jail of that user
  const std::string k = "/var/run/crate/.view/1002/jail-web-1a2b";
  ATF_REQUIRE(isCrateJailPath(k));
  ATF_REQUIRE_EQ(crateJailDirName(k), std::string("jail-web-1a2b"));
  ATF_REQUIRE_EQ(crateJailOwnerUid(k), 1002);
  ATF_REQUIRE_EQ(crateJailRootOf(k + "/tmp/x"), k);
  ATF_REQUIRE_EQ(crateJailRootOf("/var/run/crate/1002/jail-web-1a2b/tmp/x"),
                 std::string("/var/run/crate/1002/jail-web-1a2b"));
  ATF_REQUIRE(!isCrateJailPath("/var/run/crate/.view/1002"));
  ATF_REQUIRE(!isCrateJailPath("/var/run/crate/.view/1002/jail-web-1a2b/dev"));
}

// 1.1.138: what counts against a per-user caller's rootless.quotas
ATF_TEST_CASE_WITHOUT_HEAD(per_user_held);
ATF_TEST_CASE_BODY(per_user_held) {
  using namespace RuntimePathsPure;
  const std::vector<MountRef> mounts = {
    {"nullfs", "/var/run/crate/1002"},                          // crated's nosuid mount on the tree
    {"nullfs", "/var/run/crate/.view/1002"},                    // and the view
    {"nullfs", "/var/run/crate/1002/jail-a-1/usr/bin"},         // the caller's
    {"nullfs", "/var/run/crate/1002/jail-a-1/usr/bin"},         // stacked: another
    {"nullfs", "/var/run/crate/.view/1002/jail-a-1/usr/bin"},   // crated's mirrors of them
    {"nullfs", "/var/run/crate/.view/1002/jail-a-1/tmp"},       // (of a tmpfs)
    {"tmpfs",  "/var/run/crate/1002/jail-a-1/tmp"},
    {"devfs",  "/var/run/crate/.view/1002/jail-a-1/dev"},       // a jail's /dev
    {"devfs",  "/var/run/crate/1002/jail-b-2/dev"},             // of a crated before 1.1.129
    {"nullfs", "/var/run/crate/10020/jail-c-3/usr/bin"},        // another uid's
    {"devfs",  "/var/run/crate/.view/1003/jail-d-4/dev"},
    {"devfs",  "/dev"},                                         // the host's
    {"nullfs", "/var/run/crate/1002x/jail-e-5/usr/bin"},        // a lookalike
    {"tmpfs",  "/var/run/crate/1002/"},                         // the root, spelt otherwise
  };
  ATF_REQUIRE_EQ(perUserMountsHeld(1002, "nullfs", mounts), 2u);
  ATF_REQUIRE_EQ(perUserMountsHeld(1002, "devfs", mounts), 2u);
  ATF_REQUIRE_EQ(perUserMountsHeld(1002, "tmpfs", mounts), 1u);
  ATF_REQUIRE_EQ(perUserMountsHeld(1003, "devfs", mounts), 1u);
  ATF_REQUIRE_EQ(perUserMountsHeld(1004, "nullfs", mounts), 0u);
  ATF_REQUIRE_EQ(perUserMountsHeld(1002, "nullfs", {}), 0u);

  const std::vector<JailRef> jails = {
    {"/var/run/crate/.view/1002/jail-a-1", false},
    {"/var/run/crate/.view/1002/jail-a-1/child", false},   // a child of its jail
    {"/var/run/crate/1002/jail-b-2", false},               // of a crated before 1.1.129
    {"/var/run/crate/.view/1002/jail-c-3", true},          // dying
    {"/var/run/crate/.view/1002", false},                  // the view itself: no one's jail
    {"/var/run/crate/.view/1003/jail-d-4", false},
    {"/var/run/crate/0/jail-e-5", false},
    {"/jails/web", false},
  };
  ATF_REQUIRE_EQ(perUserJailsHeld(1002, jails), 3u);
  ATF_REQUIRE_EQ(perUserJailsHeld(1003, jails), 1u);
  ATF_REQUIRE_EQ(perUserJailsHeld(1004, jails), 0u);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, per_user_view);   // 1.1.129
  ATF_ADD_TEST_CASE(tcs, per_user_held);   // 1.1.138
  ATF_ADD_TEST_CASE(tcs, root_jails_root_and_runtime_mode);
  ATF_ADD_TEST_CASE(tcs, crate_jail_path_both_layouts);
  ATF_ADD_TEST_CASE(tcs, crate_jail_path_rejects_others);
  ATF_ADD_TEST_CASE(tcs, legacy_root_is_var_run_crate);
  ATF_ADD_TEST_CASE(tcs, per_user_root_format);
  ATF_ADD_TEST_CASE(tcs, per_user_root_root_uid_does_not_alias_legacy);
  ATF_ADD_TEST_CASE(tcs, per_user_subdirs);
  ATF_ADD_TEST_CASE(tcs, per_user_lease_file);
  ATF_ADD_TEST_CASE(tcs, per_user_lease_file_isolation);
  ATF_ADD_TEST_CASE(tcs, validate_uid_accepts_typical);
  ATF_ADD_TEST_CASE(tcs, validate_uid_rejects_negative);
  ATF_ADD_TEST_CASE(tcs, validate_uid_rejects_too_big);
  ATF_ADD_TEST_CASE(tcs, per_user_paths_no_traversal_segments);
  ATF_ADD_TEST_CASE(tcs, crate_jail_owner_uid);
  ATF_ADD_TEST_CASE(tcs, crate_jail_root_of);
  ATF_ADD_TEST_CASE(tcs, gui_registry_file);
}
