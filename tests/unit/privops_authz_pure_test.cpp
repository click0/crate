// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_authz_pure.h"

#include <atf-c++.hpp>

#include <string>

using PrivOpsAuthzPure::Decision;
using PrivOpsAuthzPure::authorize;
using PrivOpsAuthzPure::datasetOwned;
using PrivOpsAuthzPure::decisionReason;
using PrivOpsAuthzPure::pathOwned;
using PrivOpsPure::Verb;

namespace {

// An Env scoped to uid 1000 with a per-user ZFS split configured.
PerUserEnvPure::Env env1000() {
  PerUserEnvPure::Env e;
  e.uid              = 1000;
  e.zfsPrefix        = "zroot/crate-tenants/1000";
  e.pathMasterPrefix = "/jails-tenants";        // 1.1.17
  e.pathPrefix       = "/jails-tenants/1000";   // 1.1.15
  e.loginclass       = "crate-1000";
  return e;
}

} // namespace

// --- datasetOwned ---

ATF_TEST_CASE_WITHOUT_HEAD(dataset_owned_prefix_and_descendants);
ATF_TEST_CASE_BODY(dataset_owned_prefix_and_descendants) {
  const std::string p = "zroot/crate-tenants/1000";
  ATF_REQUIRE(datasetOwned(p, p));                              // prefix root
  ATF_REQUIRE(datasetOwned(p + "/web", p));                     // descendant
  ATF_REQUIRE(datasetOwned(p + "/web/data", p));                // nested deeper
}

ATF_TEST_CASE_WITHOUT_HEAD(dataset_owned_rejects_foreign_and_substring);
ATF_TEST_CASE_BODY(dataset_owned_rejects_foreign_and_substring) {
  const std::string p = "zroot/crate-tenants/1000";
  ATF_REQUIRE(!datasetOwned("zroot/crate-tenants/1001/web", p)); // other uid
  ATF_REQUIRE(!datasetOwned("zroot/other/1000", p));             // other master
  // Slash-anchored: a longer uid that shares the prefix string must
  // not pass (".../1000" must not own ".../10001").
  ATF_REQUIRE(!datasetOwned("zroot/crate-tenants/10001", p));
  ATF_REQUIRE(!datasetOwned("zroot/crate-tenants/1000extra", p));
}

ATF_TEST_CASE_WITHOUT_HEAD(dataset_owned_empty_prefix_allows_all);
ATF_TEST_CASE_BODY(dataset_owned_empty_prefix_allows_all) {
  // No per-user ZFS split configured → nothing to gate.
  ATF_REQUIRE(datasetOwned("anything/at/all", ""));
  ATF_REQUIRE(datasetOwned("", ""));
}

// 1.1.27: a prefix that already ends in '/' must still accept its
// descendants (the separator is consumed by the prefix itself) and must
// still reject siblings — the trailing-slash bug class fixed in
// Util::safePath in 1.1.25.
ATF_TEST_CASE_WITHOUT_HEAD(owned_trailing_slash_prefix);
ATF_TEST_CASE_BODY(owned_trailing_slash_prefix) {
  const std::string p = "zroot/crate-tenants/1000/";
  ATF_REQUIRE(datasetOwned("zroot/crate-tenants/1000/web", p));
  ATF_REQUIRE(datasetOwned("zroot/crate-tenants/1000/web/data", p));
  ATF_REQUIRE(datasetOwned(p, p));
  ATF_REQUIRE(!datasetOwned("zroot/crate-tenants/10001/web", p));
  ATF_REQUIRE(!datasetOwned("zroot/crate-tenants/1001/web", p));
  const std::string pp = "/var/run/crate/1000/";
  ATF_REQUIRE(pathOwned("/var/run/crate/1000/jail-a", pp));
  ATF_REQUIRE(!pathOwned("/var/run/crate/10001/jail-a", pp));
}

// --- authorize: dataset verbs ---

ATF_TEST_CASE_WITHOUT_HEAD(authorize_attach_zfs_own_dataset);
ATF_TEST_CASE_BODY(authorize_attach_zfs_own_dataset) {
  // The dataset arm in isolation (single-trust env so the 1.1.86 jid
  // gate on the convenience overload's jid 0 does not mask it; the
  // per-user jid behaviour is attach_zfs_gates_jid_too).
  auto e = env1000();
  e.pathMasterPrefix.clear();
  e.pathPrefix.clear();
  ATF_REQUIRE(authorize(Verb::AttachZfs, "zroot/crate-tenants/1000/web", "", e)
              == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::DetachZfs, "zroot/crate-tenants/1000/web", "", e)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_attach_zfs_foreign_dataset_denied);
ATF_TEST_CASE_BODY(authorize_attach_zfs_foreign_dataset_denied) {
  auto e = env1000();
  ATF_REQUIRE(authorize(Verb::AttachZfs, "zroot/crate-tenants/1001/web", "", e)
              == Decision::DenyForeignDataset);
  ATF_REQUIRE(authorize(Verb::DetachZfs, "zroot/crate-tenants/1001/web", "", e)
              == Decision::DenyForeignDataset);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_dataset_unconfigured_split_allows);
ATF_TEST_CASE_BODY(authorize_dataset_unconfigured_split_allows) {
  // rootless on but no zfsMasterPrefix → env.zfsPrefix empty → allow.
  PerUserEnvPure::Env e;
  e.uid        = 1000;
  e.loginclass = "crate-1000";
  ATF_REQUIRE(authorize(Verb::AttachZfs, "zroot/anyones/dataset", "", e)
              == Decision::Allow);
}

// --- authorize: loginclass verbs ---

ATF_TEST_CASE_WITHOUT_HEAD(authorize_loginclass_rctl_denied_per_user);
ATF_TEST_CASE_BODY(authorize_loginclass_rctl_denied_per_user) {
  // 1.1.86: loginclass rctl is an administrator control (crated applies
  // the rctl_umbrella itself). A per-user caller — the only kind that
  // reaches authorize() — is denied set/clear for any loginclass,
  // including its own crate-<uid>, so it cannot shed its own quota.
  auto e = env1000();
  ATF_REQUIRE(authorize(Verb::SetLoginclassRctl,   "", "crate-1000", e)
              == Decision::DenyLoginclassManaged);
  ATF_REQUIRE(authorize(Verb::ClearLoginclassRctl, "", "crate-1000", e)
              == Decision::DenyLoginclassManaged);
  ATF_REQUIRE(authorize(Verb::ClearLoginclassRctl, "", "crate-1001", e)
              == Decision::DenyLoginclassManaged);
  ATF_REQUIRE(authorize(Verb::SetLoginclassRctl,   "", "", e)
              == Decision::DenyLoginclassManaged);
}

// --- authorize: ungated verbs return Allow ---

ATF_TEST_CASE_WITHOUT_HEAD(authorize_host_global_verbs_allowed);
ATF_TEST_CASE_BODY(authorize_host_global_verbs_allowed) {
  auto e = env1000();
  // Host-global verbs are not pool-scoped; they pass the per-user gate
  // (still group-gated at the socket; host-wide by design).
  // 1.1.36: add_pf_rule left this group — its anchor names a jail (see
  // pf_anchor_verbs_name_scoped); an empty anchor is now a deny.
  // 1.1.122: and then the gate closed it altogether (set_jail_pf)
  ATF_REQUIRE(authorize(Verb::AddPfRule, "", "", e)        == Decision::DenyHostFirewall);
  // 1.1.121: the free-form ipfw verbs left it too (set_jail_fw)
  ATF_REQUIRE(authorize(Verb::AddIpfwRule, "", "", e)      == Decision::DenyHostFirewall);
  ATF_REQUIRE(authorize(Verb::CreateEpair, "", "", e)      == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::ConfigureIpfwNat, "", "", e) == Decision::DenyHostFirewall);
  // configure_iface is jid-scoped (1.1.17), not host-global — see
  // configure_iface_jid_scoped; with no jid it is a deny under per-user.
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_jid_scoped_null_lookup_per_user_vs_single);
ATF_TEST_CASE_BODY(authorize_jid_scoped_null_lookup_per_user_vs_single) {
  // The 4-arg authorize() wrapper passes nullLookup(), which reports
  // every jid/name as unknown.
  //
  // 1.1.86: under a per-user split an unknown jid/name fails closed
  // (root/host jails are never registered), so these verbs deny.
  auto e = env1000();
  ATF_REQUIRE(authorize(Verb::SetRctl,        "", "", e) == Decision::DenyUnownedJid);
  ATF_REQUIRE(authorize(Verb::ClearRctl,      "", "", e) == Decision::DenyUnownedJid);
  ATF_REQUIRE(authorize(Verb::SignalJail,     "", "", e) == Decision::DenyUnownedJid);
  ATF_REQUIRE(authorize(Verb::SetJailCpuset,  "", "", e) == Decision::DenyUnownedJid);
  ATF_REQUIRE(authorize(Verb::QueryJailRctl,  "", "", e) == Decision::DenyUnownedJid);
  ATF_REQUIRE(authorize(Verb::DestroyJail,    "", "", e) == Decision::DenyForeignJailName);

  // No per-user split: the bootstrap concession still allows them, so a
  // single-trust-domain deployment keeps working as before.
  PerUserEnvPure::Env s;
  s.uid = 0;
  ATF_REQUIRE(authorize(Verb::SetRctl,        "", "", s) == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::SignalJail,     "", "", s) == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::DestroyJail,    "", "", s) == Decision::Allow);
}

// --- 1.1.13: jid/name-scoped gating via OwnerLookup ---

namespace {

using PrivOpsAuthzPure::Owner;
using PrivOpsAuthzPure::OwnerLookup;
using PrivOpsAuthzPure::Request;

// Lookup that knows exactly one (jid, name, path) -> uid mapping.
// Useful for driving the gate without pulling in the impure registry.
OwnerLookup fixedOwner(unsigned ownedJid, const std::string &ownedName,
                       uint32_t ownerUid,
                       const std::string &ownedPath = "") {
  OwnerLookup l;
  l.byJid = [ownedJid, ownerUid](unsigned jid) -> Owner {
    Owner o;
    if (jid == ownedJid) { o.known = true; o.uid = ownerUid; }
    return o;
  };
  l.byName = [ownedName, ownerUid](const std::string &name) -> Owner {
    Owner o;
    if (name == ownedName) { o.known = true; o.uid = ownerUid; }
    return o;
  };
  l.byPath = [ownedPath, ownerUid](const std::string &p) -> Owner {
    Owner o;
    if (ownedPath.empty()) return o;
    const bool exact      = (p == ownedPath);
    const bool descendant = (p.size() > ownedPath.size()
                          && p.compare(0, ownedPath.size(), ownedPath) == 0
                          && p[ownedPath.size()] == '/');
    if (exact || descendant) { o.known = true; o.uid = ownerUid; }
    return o;
  };
  return l;
}

Request reqJid(unsigned j) { Request r; r.jid = j; return r; }
Request reqName(std::string n) { Request r; r.jailName = std::move(n); return r; }
// 1.1.70: devfsRuleset is set to a private number so apply_devfs_rules
// is judged on its path here; the ruleset gate has its own tests.
Request reqPath(std::string p) {
  Request r; r.path = std::move(p); r.devfsRuleset = 12345; return r;
}

} // namespace

ATF_TEST_CASE_WITHOUT_HEAD(authorize_jid_unknown_target_denied_per_user);
ATF_TEST_CASE_BODY(authorize_jid_unknown_target_denied_per_user) {
  // 1.1.86: with a per-user split configured, an unknown jid is denied
  // — root/host jails are never registered, so the old bootstrap
  // concession (unknown -> Allow) let a tenant signal/rctl/query them.
  auto e = env1000();
  auto l = fixedOwner(/*ownedJid=*/77, /*ownedName=*/"web", /*ownerUid=*/1000);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::SignalJail,    reqJid(123), e, l)
              == Decision::DenyUnownedJid);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::SetRctl,       reqJid(123), e, l)
              == Decision::DenyUnownedJid);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::QueryJailRctl, reqJid(123), e, l)
              == Decision::DenyUnownedJid);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_jid_unknown_target_allowed_single_trust);
ATF_TEST_CASE_BODY(authorize_jid_unknown_target_allowed_single_trust) {
  // No per-user split (pathMasterPrefix empty): the single-trust-domain
  // bootstrap concession still stands — an unknown jid is allowed.
  PerUserEnvPure::Env e;
  e.uid = 0;
  auto l = fixedOwner(/*ownedJid=*/77, /*ownedName=*/"web", /*ownerUid=*/0);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::SignalJail,    reqJid(123), e, l)
              == Decision::Allow);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::QueryJailRctl, reqJid(123), e, l)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_jid_own_target_allowed);
ATF_TEST_CASE_BODY(authorize_jid_own_target_allowed) {
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000);   // owned by the caller
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::SignalJail,    reqJid(77), e, l)
              == Decision::Allow);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::SetJailCpuset, reqJid(77), e, l)
              == Decision::Allow);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::ClearRctl,     reqJid(77), e, l)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_jid_foreign_owner_denied);
ATF_TEST_CASE_BODY(authorize_jid_foreign_owner_denied) {
  // Hostile operator (uid 1000) targets jid 77 which is owned by 1001.
  // Every jid-keyed verb must deny.
  auto e = env1000();
  auto l = fixedOwner(77, "web", /*ownerUid=*/1001);
  for (Verb v : {Verb::SignalJail, Verb::SetRctl, Verb::ClearRctl,
                 Verb::SetJailCpuset, Verb::QueryJailRctl,
                 Verb::AcquireFwLease, Verb::ReleaseFwLease}) {   // 1.1.57
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqJid(77), e, l)
                == Decision::DenyForeignJid);
  }
  // and the owner is allowed through
  auto own = fixedOwner(77, "web", /*ownerUid=*/1000);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::AcquireFwLease, reqJid(77), e, own)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_destroy_jail_own_name_allowed);
ATF_TEST_CASE_BODY(authorize_destroy_jail_own_name_allowed) {
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::DestroyJail, reqName("web"), e, l)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_destroy_jail_foreign_name_denied);
ATF_TEST_CASE_BODY(authorize_destroy_jail_foreign_name_denied) {
  auto e = env1000();
  auto l = fixedOwner(77, "web", /*ownerUid=*/1001);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::DestroyJail, reqName("web"), e, l)
              == Decision::DenyForeignJailName);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_destroy_jail_unknown_name_denied_per_user);
ATF_TEST_CASE_BODY(authorize_destroy_jail_unknown_name_denied_per_user) {
  // 1.1.86: an unknown jail name is denied under a per-user split (a
  // root/host jail is "unknown"); a single-trust deployment still
  // bootstrap-allows it.
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::DestroyJail, reqName("legacy-vm"), e, l)
              == Decision::DenyForeignJailName);
  PerUserEnvPure::Env single;
  single.uid = 0;
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::DestroyJail, reqName("legacy-vm"), single, l)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_create_jail_not_keyed_on_jail_name);
ATF_TEST_CASE_BODY(authorize_create_jail_not_keyed_on_jail_name) {
  // Distinct from destroy_jail: create_jail does NOT compare the new
  // jail's name against the registry (the name is brand new). The gate
  // is the path-prefix check below; this test pins the "no name gate"
  // shape so a future refactor can't accidentally reintroduce one.
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1001);   // someone else owns "web"
  Request rq;
  rq.jailName = "brand-new";
  rq.path     = e.pathPrefix + "/brand-new";   // inside the caller's prefix
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::CreateJail, rq, e, l)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_null_callbacks_in_lookup_allow);
ATF_TEST_CASE_BODY(authorize_null_callbacks_in_lookup_allow) {
  // If a daemon hands us an OwnerLookup with no callbacks installed
  // (e.g. registry not yet initialized), every probe is treated as
  // unknown -> Allow. Mirrors nullLookup() semantics for safety.
  auto e = env1000();
  OwnerLookup empty;   // all std::function members default-constructed (null)
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::SignalJail, reqJid(77), e, empty)
              == Decision::Allow);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::DestroyJail, reqName("web"), e, empty)
              == Decision::Allow);
  // 1.1.35: with the per-user split configured an unknown path is only
  // allowed inside the caller's own slice, so probe one there.
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::MountNullfs,
                                          reqPath(e.pathPrefix + "/web/etc"),
                                          e, empty) == Decision::Allow);
}

// --- 1.1.14: path-scoped gating ---

ATF_TEST_CASE_WITHOUT_HEAD(authorize_path_own_target_allowed);
ATF_TEST_CASE_BODY(authorize_path_own_target_allowed) {
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000, "/jails/web");
  // (add_devfs_unhide_rule: refused on an owned path too since 1.1.70,
  // see devfs_unhide_rule_refused_for_tenants)
  for (Verb v : {Verb::MountNullfs, Verb::UnmountNullfs,
                 Verb::ApplyDevfsRuleset,
                 Verb::ApplyDevfsRules, Verb::MountTmpfs,      // 1.1.62, 1.1.63
                 Verb::MountDevfs}) {                          // 1.1.76
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqPath("/jails/web/dev"), e, l)
                == Decision::Allow);
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqPath("/jails/web/etc/rc.conf"), e, l)
                == Decision::Allow);
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_path_foreign_target_denied);
ATF_TEST_CASE_BODY(authorize_path_foreign_target_denied) {
  // Hostile operator (uid 1000) names a path inside a jail owned by 1001.
  auto e = env1000();
  auto l = fixedOwner(77, "web", /*ownerUid=*/1001, "/jails/web");
  for (Verb v : {Verb::MountNullfs, Verb::UnmountNullfs,
                 Verb::ApplyDevfsRuleset, Verb::AddDevfsUnhideRule,
                 Verb::ApplyDevfsRules, Verb::MountTmpfs,      // 1.1.62, 1.1.63
                 Verb::MountDevfs}) {                          // 1.1.76
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqPath("/jails/web/dev"), e, l)
                == Decision::DenyForeignPath);
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqPath("/jails/web"), e, l)
                == Decision::DenyForeignPath);
  }
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_path_unknown_target_allowed_bootstrap);
ATF_TEST_CASE_BODY(authorize_path_unknown_target_allowed_bootstrap) {
  // Path outside every registered jail — pre-1.1.14 mount points and
  // jails created before 1.1.13 fall here. 1.1.35: the bootstrap Allow
  // only survives when NO per-user path split is configured (single
  // trust domain); with the split on, see the _confined test below.
  PerUserEnvPure::Env e = env1000();
  e.pathMasterPrefix = "";
  e.pathPrefix       = "";
  auto l = fixedOwner(77, "web", 1001, "/jails/web");
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::MountNullfs,
                                          reqPath("/jails/legacy/etc"), e, l)
              == Decision::Allow);
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::ApplyDevfsRuleset,
                                          reqPath("/zpool/somewhere/dev"), e, l)
              == Decision::Allow);
  // A registry hit still decides even without the split.
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::MountNullfs,
                                          reqPath("/jails/web/etc"), e, l)
              == Decision::DenyForeignPath);
}

// 1.1.35: with path_master_prefix configured, an unknown path must lie
// inside the caller's own slice. This is what stops a tenant aiming
// mount_nullfs / unmount (MNT_FORCE) / devfs at host directories, at the
// registry file itself, at another tenant's STOPPED rootfs (forgotten
// by destroy_jail) or at the host /dev.
ATF_TEST_CASE_WITHOUT_HEAD(authorize_path_unknown_target_confined_to_caller_prefix);
ATF_TEST_CASE_BODY(authorize_path_unknown_target_confined_to_caller_prefix) {
  auto e = env1000();                                   // master = /jails-tenants
  auto l = fixedOwner(77, "web", 1000, e.pathPrefix + "/web");
  const char *outside[] = {
    "/etc",
    "/etc/master.passwd",
    "/var/db/crate",                    // the jid->owner registry lives here
    "/dev",
    "/jails-tenants",                   // the tenant root itself
    "/jails-tenants/1001/stopped",      // another tenant's dormant tree
    "/jails-tenants/1001/stopped/dev",
    "/jails-tenants/10001/x",           // uid-prefix lookalike
    "/zpool/somewhere/dev",
  };
  for (Verb v : {Verb::MountNullfs, Verb::UnmountNullfs,
                 Verb::ApplyDevfsRuleset,
                 Verb::ApplyDevfsRules, Verb::MountTmpfs,      // 1.1.62, 1.1.63
                 Verb::MountDevfs}) {                          // 1.1.76
    for (const char *p : outside)
      if (PrivOpsAuthzPure::authorize(v, reqPath(p), e, l) != Decision::DenyUnownedPath)
        ATF_FAIL(std::string("verb ") + std::to_string((int)v) + " allowed unknown path " + p);
    // Inside the caller's slice but not (yet) registered: allowed —
    // this is the create_jail -> mount window and legacy jails the
    // operator placed under their own prefix.
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqPath(e.pathPrefix + "/legacy/etc"), e, l)
                == Decision::Allow);
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqPath(e.pathPrefix), e, l)
                == Decision::Allow);
    // Registered + owned: allowed as before.
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(v, reqPath(e.pathPrefix + "/web/dev"), e, l)
                == Decision::Allow);
  }
  // The reason string is specific, not the generic "deny".
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyUnownedPath)).find("per-user path prefix")
              != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_path_substring_neighbor_not_owned);
ATF_TEST_CASE_BODY(authorize_path_substring_neighbor_not_owned) {
  // The fixedOwner lookup is slash-anchored: /jails/web does NOT own
  // /jails/webhook, so the neighbour is "unknown", never DenyForeignPath.
  // 1.1.35: unknown + outside the caller's slice -> DenyUnownedPath when
  // the split is configured; Allow when it is not.
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1001, "/jails/web");
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::MountNullfs,
                                          reqPath("/jails/webhook/etc"), e, l)
              == Decision::DenyUnownedPath);
  e.pathMasterPrefix = ""; e.pathPrefix = "";
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::MountNullfs,
                                          reqPath("/jails/webhook/etc"), e, l)
              == Decision::Allow);
}

// --- 1.1.15: pathOwned + create_jail path-prefix gate ---

ATF_TEST_CASE_WITHOUT_HEAD(path_owned_prefix_and_descendants);
ATF_TEST_CASE_BODY(path_owned_prefix_and_descendants) {
  const std::string p = "/jails-tenants/1000";
  ATF_REQUIRE(pathOwned(p, p));                              // prefix root
  ATF_REQUIRE(pathOwned(p + "/web", p));                     // child
  ATF_REQUIRE(pathOwned(p + "/web/etc", p));                 // grandchild
}

ATF_TEST_CASE_WITHOUT_HEAD(path_owned_rejects_foreign_and_substring);
ATF_TEST_CASE_BODY(path_owned_rejects_foreign_and_substring) {
  const std::string p = "/jails-tenants/1000";
  ATF_REQUIRE(!pathOwned("/jails-tenants/1001/web", p));     // other uid
  ATF_REQUIRE(!pathOwned("/elsewhere/1000", p));             // other master
  // Slash-anchored: a numerically-prefixed neighbor must not pass
  // (/...1000 must not own /...10001).
  ATF_REQUIRE(!pathOwned("/jails-tenants/10001", p));
  ATF_REQUIRE(!pathOwned("/jails-tenants/1000extra", p));
}

ATF_TEST_CASE_WITHOUT_HEAD(path_owned_empty_prefix_allows_all);
ATF_TEST_CASE_BODY(path_owned_empty_prefix_allows_all) {
  // No per-user path split configured -> nothing to gate.
  ATF_REQUIRE(pathOwned("/anything/at/all", ""));
  ATF_REQUIRE(pathOwned("", ""));
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_create_jail_inside_own_prefix);
ATF_TEST_CASE_BODY(authorize_create_jail_inside_own_prefix) {
  auto e = env1000();
  OwnerLookup empty;   // create_jail doesn't consult the registry
  Request rq;
  rq.jailName = "web";
  rq.path     = "/jails-tenants/1000/web";
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::CreateJail, rq, e, empty)
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_create_jail_outside_prefix_denied);
ATF_TEST_CASE_BODY(authorize_create_jail_outside_prefix_denied) {
  auto e = env1000();
  OwnerLookup empty;
  Request rq;
  rq.jailName = "evil";
  rq.path     = "/jails-tenants/1001/evil";   // another operator's territory
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::CreateJail, rq, e, empty)
              == Decision::DenyForeignCreatePath);

  rq.path = "/etc/passwd";                    // anywhere outside the prefix
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::CreateJail, rq, e, empty)
              == Decision::DenyForeignCreatePath);
}

ATF_TEST_CASE_WITHOUT_HEAD(authorize_create_jail_unconfigured_split_allows);
ATF_TEST_CASE_BODY(authorize_create_jail_unconfigured_split_allows) {
  // Deployment didn't set pathMasterPrefix -> env.pathPrefix is empty
  // -> nothing to gate, allow any path. Preserves the upgrade shape.
  PerUserEnvPure::Env e = env1000();
  e.pathPrefix = "";
  Request rq;
  rq.jailName = "anywhere";
  rq.path     = "/zpool/jails/anywhere";
  OwnerLookup empty;
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::CreateJail, rq, e, empty)
              == Decision::Allow);
}

// --- 1.1.17: mount_nullfs source / configure_iface / reclaim gates ---

namespace {
Request reqMount(std::string target, std::string source) {
  Request r; r.path = std::move(target); r.source = std::move(source); return r;
}
} // namespace

ATF_TEST_CASE_WITHOUT_HEAD(mount_source_allowlist);
ATF_TEST_CASE_BODY(mount_source_allowlist) {
  auto e = env1000();
  e.homePrefix = "/home/alice";
  e.shareSourcePrefixes = {"/tmp/.X11-unix"};
  auto l = fixedOwner(77, "web", 1000, "/jails-tenants/1000/web");
  auto T = "/jails-tenants/1000/web/data";
  // own slice, own home, an approved socket dir -> Allow
  ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount(T, "/jails-tenants/1000/share"), e, l)
              == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount(T, "/home/alice/data"), e, l)
              == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount(T, "/tmp/.X11-unix"), e, l)
              == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount(T, "/tmp/.X11-unix/X0"), e, l)
              == Decision::Allow);
  // 1.1.86: a host path outside slice/home/approved -> Deny (the old
  // "privops is single-trust for the host" allow is gone). /etc was the
  // mount-/etc-rw-then-edit-as-root escalation.
  ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount(T, "/etc"), e, l)
              == Decision::DenyForeignSource);
  ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount(T, "/home/bob/data"), e, l)
              == Decision::DenyForeignSource);
  ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount(T, "/var/run/user/0"), e, l)
              == Decision::DenyForeignSource);
  // no per-user split: still allowed (single-trust domain)
  PerUserEnvPure::Env s; s.uid = 0;
  auto ls = fixedOwner(77, "web", 0, "/var/run/crate/0/web");
  ATF_REQUIRE(authorize(Verb::MountNullfs,
                reqMount("/var/run/crate/0/web/data", "/etc"), s, ls) == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(mount_source_foreign_tenant_denied);
ATF_TEST_CASE_BODY(mount_source_foreign_tenant_denied) {
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000, "/jails-tenants/1000/web");
  // source reaches into uid 1001's prefix -> deny
  ATF_REQUIRE(authorize(Verb::MountNullfs,
                reqMount("/jails-tenants/1000/web/x", "/jails-tenants/1001/secret"),
                e, l) == Decision::DenyForeignSource);
  // foreign TARGET still takes precedence over the source check
  auto l2 = fixedOwner(77, "web", 1001, "/jails-tenants/1001/web");
  ATF_REQUIRE(authorize(Verb::MountNullfs,
                reqMount("/jails-tenants/1001/web/x", "/etc"), e, l2)
              == Decision::DenyForeignPath);
}

// 1.1.71: a source that CONTAINS the tenant root holds every tenant's
// slice — "/", "/var" or the root itself must not be mountable.
ATF_TEST_CASE_WITHOUT_HEAD(mount_source_above_tenant_root_denied);
ATF_TEST_CASE_BODY(mount_source_above_tenant_root_denied) {
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000, "/jails-tenants/1000/web");
  for (const char *src : {"/", "/jails-tenants"})
    ATF_REQUIRE(authorize(Verb::MountNullfs, reqMount("/jails-tenants/1000/web/x", src), e, l)
                == Decision::DenyForeignSource);
  e.pathMasterPrefix = "/var/run/crate";
  e.pathPrefix       = "/var/run/crate/1000";
  auto l2 = fixedOwner(77, "web", 1000, "/var/run/crate/1000/jail-web-0011aabb");
  for (const char *src : {"/var", "/var/run", "/var/run/crate"})
    ATF_REQUIRE(authorize(Verb::MountNullfs,
                  reqMount("/var/run/crate/1000/jail-web-0011aabb/mnt", src), e, l2)
                == Decision::DenyForeignSource);
  // a sibling that merely shares a name prefix is not an ancestor (so
  // not the "contains the tenant root" deny); 1.1.86: it is still a
  // foreign source — outside the caller's slice/home/approved list.
  ATF_REQUIRE(authorize(Verb::MountNullfs,
                reqMount("/var/run/crate/1000/jail-web-0011aabb/mnt", "/var/run/cra"), e, l2)
              == Decision::DenyForeignSource);
  // the caller's own slice is still fine
  ATF_REQUIRE(authorize(Verb::MountNullfs,
                reqMount("/var/run/crate/1000/jail-web-0011aabb/mnt", "/var/run/crate/1000/data"), e, l2)
              == Decision::Allow);
}

// 1.1.72: an all-digit name is a jid to jail(8) / ifconfig -vnet — it is
// gated as that jid, strictly (the name registry never holds it).
ATF_TEST_CASE_WITHOUT_HEAD(destroy_numeric_name_is_gated_as_jid);
ATF_TEST_CASE_BODY(destroy_numeric_name_is_gated_as_jid) {
  auto e = env1000();
  auto mine    = fixedOwner(17, "web_pid42", 1000);
  auto foreign = fixedOwner(17, "db_pid43", 1001);
  ATF_REQUIRE(authorize(Verb::DestroyJail, reqName("17"), e, mine) == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::DestroyJail, reqName("17"), e, foreign) == Decision::DenyForeignJid);
  // unregistered jid (root's CLI jails are never recorded) -> denied
  ATF_REQUIRE(authorize(Verb::DestroyJail, reqName("23"), e, mine) == Decision::DenyUnownedJid);
  // reclaim_iface_from_vnet: 1.1.137, not a per-user verb (below)
  Request rq; rq.jailName = "17"; rq.ifname = "epair3a";
  ATF_REQUIRE(authorize(Verb::ReclaimIfaceFromVnet, rq, e, foreign) == Decision::DenyVnetReclaim);
  // names keep the name gate, including names that merely contain digits
  ATF_REQUIRE(authorize(Verb::DestroyJail, reqName("web_pid42"), e, mine) == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::DestroyJail, reqName("db_pid43"), e, foreign) == Decision::DenyForeignJailName);
  // any length: jail(8) parses with strtol, "0000000017" is jid 17
  ATF_REQUIRE(authorize(Verb::DestroyJail, reqName("0000000017"), e, foreign) == Decision::DenyForeignJid);
  ATF_REQUIRE(authorize(Verb::DestroyJail, reqName("99999999999999999999"), e, mine) == Decision::DenyUnownedJid);
}

ATF_TEST_CASE_WITHOUT_HEAD(mount_source_unconfigured_allows);
ATF_TEST_CASE_BODY(mount_source_unconfigured_allows) {
  // No pathMasterPrefix -> source gate is opt-in, off.
  PerUserEnvPure::Env e; e.uid = 1000;
  ATF_REQUIRE(authorize(Verb::MountNullfs,
                reqMount("/anything", "/jails-tenants/1001/secret"), e,
                PrivOpsAuthzPure::nullLookup())
              == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(configure_iface_jid_scoped);
ATF_TEST_CASE_BODY(configure_iface_jid_scoped) {
  auto e = env1000();
  ATF_REQUIRE(authorize(Verb::ConfigureIface, reqJid(77), e, fixedOwner(77,"web",1000))
              == Decision::Allow);                              // own jid
  ATF_REQUIRE(authorize(Verb::ConfigureIface, reqJid(77), e, fixedOwner(77,"web",1001))
              == Decision::DenyForeignJid);                     // foreign jid
  ATF_REQUIRE(authorize(Verb::ConfigureIface, reqJid(999), e, fixedOwner(77,"web",1000))
              == Decision::DenyUnownedJid);                     // 1.1.86: unknown -> deny (per-user)
}

// 1.1.137: reclaim_iface_from_vnet is root's (a passthrough NIC). The
// jail's root names what is in its vnet: its own jail and its own epair
// name were what let a loopback / gif / bridge it made out to the host.
ATF_TEST_CASE_WITHOUT_HEAD(reclaim_iface_not_per_user);
ATF_TEST_CASE_BODY(reclaim_iface_not_per_user) {
  auto e = env1000();
  auto own = fixedOwner(77, "web", 1000);
  own.byIface = [](const std::string &n) -> Owner { Owner o; if (n == "epair5b") { o.known = true; o.uid = 1000; } return o; };
  Request rq; rq.ifname = "epair5b"; rq.jailName = "web";
  ATF_REQUIRE(authorize(Verb::ReclaimIfaceFromVnet, rq, e, own)
              == Decision::DenyVnetReclaim);                    // own jail, own epair
  ATF_REQUIRE(authorize(Verb::ReclaimIfaceFromVnet, reqName("web"), e, fixedOwner(77,"web",1001))
              == Decision::DenyVnetReclaim);                    // foreign jail
  ATF_REQUIRE(authorize(Verb::ReclaimIfaceFromVnet, reqName("other"), e, fixedOwner(77,"web",1000))
              == Decision::DenyVnetReclaim);                    // unknown jail
  const std::string why = decisionReason(Decision::DenyVnetReclaim);
  ATF_REQUIRE(why.find("passthrough") != std::string::npos);
  ATF_REQUIRE(why.find("destroy_jail") != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(host_global_verbs_still_allowed);
ATF_TEST_CASE_BODY(host_global_verbs_still_allowed) {
  auto e = env1000();
  auto foreign = fixedOwner(77, "web", 1001);   // someone else owns everything
  // genuinely host-global verbs are unaffected by the 1.1.17 tightening
  // (1.1.36 moved the pf anchor verbs out of this group — see below)
  for (Verb v : {Verb::TeardownIface,
                 Verb::SetIfaceUp, Verb::BridgeAddMember, Verb::CreateEpair,
                 Verb::SetIfaceMac, Verb::CreateBridge}) {   // 1.1.41
    ATF_REQUIRE(authorize(v, Request{}, e, foreign) == Decision::Allow);
  }
}


// --- 1.1.36: pf anchor verbs + attach_zfs jid ---

namespace {
Request reqAnchor(std::string a) { Request r; r.anchor = std::move(a); return r; }
} // namespace

ATF_TEST_CASE_WITHOUT_HEAD(anchor_jail_name_parsing);
ATF_TEST_CASE_BODY(anchor_jail_name_parsing) {
  using PrivOpsAuthzPure::anchorJailName;
  ATF_REQUIRE_EQ(anchorJailName("crate/web_pid123"), std::string("web_pid123"));
  ATF_REQUIRE_EQ(anchorJailName("crate/a"), std::string("a"));
  ATF_REQUIRE_EQ(anchorJailName("crate"), std::string(""));        // root anchor
  ATF_REQUIRE_EQ(anchorJailName("crate/"), std::string(""));
  ATF_REQUIRE_EQ(anchorJailName("crate/web/inner"), std::string("")); // nested deeper
  ATF_REQUIRE_EQ(anchorJailName("crates/web"), std::string(""));
  ATF_REQUIRE_EQ(anchorJailName("other/web"), std::string(""));
  ATF_REQUIRE_EQ(anchorJailName(""), std::string(""));
}

ATF_TEST_CASE_WITHOUT_HEAD(pf_anchor_verbs_name_scoped);
ATF_TEST_CASE_BODY(pf_anchor_verbs_name_scoped) {
  auto e = env1000();
  auto mine    = fixedOwner(77, "web_pid1", 1000);
  auto foreign = fixedOwner(77, "web_pid1", 1001);
  // 1.1.122: add_pf_rule / remove_pf_rule are DenyHostFirewall now
  // (pf_text_verbs_closed_set_jail_pf_gated); flush stays name-scoped
  for (Verb v : {Verb::FlushPfAnchor}) {
    // own jail's anchor -> Allow (1.1.127: crate/<jail>_u<uid>)
    ATF_REQUIRE(authorize(v, reqAnchor("crate/web_pid1_u1000"), e, mine) == Decision::Allow);
    // another tenant's jail anchor -> Deny (flush/inject into their rules)
    ATF_REQUIRE(authorize(v, reqAnchor("crate/web_pid1_u1000"), e, foreign)
                == Decision::DenyForeignAnchor);
    // 1.1.86: an unknown jail's anchor -> Deny under a per-user split
    // (checkOwnedName fails closed; the pf arm maps it to DenyForeignAnchor)
    ATF_REQUIRE(authorize(v, reqAnchor("crate/legacy_pid9_u1000"), e, foreign) == Decision::DenyForeignAnchor);
    // 1.1.127: the anchor of a root run (crate/<spec>_pid<pid>) even when
    // the tenant's own jail carries that name — the audit's route
    ATF_REQUIRE(authorize(v, reqAnchor("crate/web_pid1"), e, mine) == Decision::DenyForeignAnchor);
    // another uid's namespace, or a second spelling of one's own
    ATF_REQUIRE(authorize(v, reqAnchor("crate/web_pid1_u1001"), e, mine) == Decision::DenyForeignAnchor);
    ATF_REQUIRE(authorize(v, reqAnchor("crate/web_pid1_u01000"), e, mine) == Decision::DenyForeignAnchor);
    // not a per-jail crate anchor at all -> Deny: root "crate", nested,
    // or some unrelated host anchor; a tenant has no business there.
    ATF_REQUIRE(authorize(v, reqAnchor("crate"), e, mine) == Decision::DenyForeignAnchor);
    ATF_REQUIRE(authorize(v, reqAnchor("crate/web_pid1/x"), e, mine) == Decision::DenyForeignAnchor);
    ATF_REQUIRE(authorize(v, reqAnchor("ftp-proxy/*"), e, mine) == Decision::DenyForeignAnchor);
    ATF_REQUIRE(authorize(v, reqAnchor(""), e, mine) == Decision::DenyForeignAnchor);
  }
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyForeignAnchor)).find("anchor")
              != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(attach_zfs_gates_jid_too);
ATF_TEST_CASE_BODY(attach_zfs_gates_jid_too) {
  auto e = env1000();
  Request rq;
  rq.dataset = e.zfsPrefix + "/web";   // own dataset
  rq.jid     = 77;
  for (Verb v : {Verb::AttachZfs, Verb::DetachZfs}) {
    // own dataset + own jid -> Allow
    ATF_REQUIRE(authorize(v, rq, e, fixedOwner(77, "web", 1000)) == Decision::Allow);
    // own dataset + another tenant's jid -> Deny
    ATF_REQUIRE(authorize(v, rq, e, fixedOwner(77, "web", 1001)) == Decision::DenyForeignJid);
    // 1.1.86: own dataset + unknown jid -> Deny under a per-user split
    ATF_REQUIRE(authorize(v, rq, e, fixedOwner(78, "web", 1001)) == Decision::DenyUnownedJid);
    // foreign dataset still wins first, whatever the jid says
    Request bad = rq; bad.dataset = "zroot/crate-tenants/1001/web";
    ATF_REQUIRE(authorize(v, bad, e, fixedOwner(77, "web", 1000)) == Decision::DenyForeignDataset);
  }
}

// --- exec_in_jail (1.1.40): strict, no bootstrap concession ---

ATF_TEST_CASE_WITHOUT_HEAD(exec_in_jail_fails_closed);
ATF_TEST_CASE_BODY(exec_in_jail_fails_closed) {
  auto e = env1000();
  Request rq;
  rq.jid = 77;
  // own jid -> Allow
  ATF_REQUIRE(authorize(Verb::ExecInJail, rq, e, fixedOwner(77, "web", 1000)) == Decision::Allow);
  // another tenant's jid -> DenyForeignJid
  ATF_REQUIRE(authorize(Verb::ExecInJail, rq, e, fixedOwner(77, "web", 1001)) == Decision::DenyForeignJid);
  // UNKNOWN jid -> denied. exec_in_jail always was strict; 1.1.86 made
  // signal_jail & co. fail closed too under a per-user split.
  ATF_REQUIRE(authorize(Verb::ExecInJail, rq, e, fixedOwner(78, "web", 1000)) == Decision::DenyUnownedJid);
  ATF_REQUIRE(authorize(Verb::SignalJail, rq, e, fixedOwner(78, "web", 1000)) == Decision::DenyUnownedJid);
  // no registry wired at all -> denied too
  OwnerLookup none;
  ATF_REQUIRE(authorize(Verb::ExecInJail, rq, e, none) == Decision::DenyUnownedJid);
  ATF_REQUIRE(authorize(Verb::ExecInJail, rq, e, PrivOpsAuthzPure::nullLookup()) == Decision::DenyUnownedJid);
  // jid 0 (field missing) is simply an unknown jid -> denied
  Request zero;
  ATF_REQUIRE(authorize(Verb::ExecInJail, zero, e, fixedOwner(77, "web", 1000)) == Decision::DenyUnownedJid);
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyUnownedJid)).find("exec_in_jail")
              != std::string::npos);
}

// --- 1.1.43: interface-named verbs gated through byIface ---

namespace {
// jid/name/path all unknown; only byIface answers.
OwnerLookup ifaceOwner(const std::string &owned, uint32_t uid) {
  OwnerLookup l = PrivOpsAuthzPure::nullLookup();
  l.byIface = [owned, uid](const std::string &n) -> Owner {
    Owner o;
    if (n == owned) { o.known = true; o.uid = uid; }
    return o;
  };
  return l;
}
Request reqIface(std::string n, unsigned jid = 0, std::string jail = "") {
  Request r; r.ifname = std::move(n); r.jid = jid; r.jailName = std::move(jail); return r;
}
} // namespace

ATF_TEST_CASE_WITHOUT_HEAD(iface_verbs_gated_by_epair_owner);
ATF_TEST_CASE_BODY(iface_verbs_gated_by_epair_owner) {
  auto e = env1000();
  const Verb verbs[] = {Verb::TeardownIface, Verb::SetIfaceUp, Verb::DisableIfaceOffload,
                        Verb::SetIfaceInetAddr, Verb::SetIfaceMac,
                        Verb::BridgeAddMember, Verb::BridgeDelMember};
  for (Verb v : verbs) {
    // own epair half -> Allow
    ATF_REQUIRE(authorize(v, reqIface("epair5a"), e, ifaceOwner("epair5a", 1000)) == Decision::Allow);
    // another tenant's half -> Deny
    ATF_REQUIRE(authorize(v, reqIface("epair5a"), e, ifaceOwner("epair5a", 1001)) == Decision::DenyForeignIface);
    // 1.1.86: an unregistered half (root-made epair) -> Deny under a
    // per-user split (was bootstrap-Allow; the hole was MITM'ing a root
    // container's epair into one's own vnet).
    ATF_REQUIRE(authorize(v, reqIface("epair9b"), e, ifaceOwner("epair5a", 1001)) == Decision::DenyForeignIface);
    // a host interface by name -> refused outright for a per-user caller
    ATF_REQUIRE(authorize(v, reqIface("em0"), e, ifaceOwner("epair5a", 1000)) == Decision::DenyHostIface);
    ATF_REQUIRE(authorize(v, reqIface("bridge0"), e, ifaceOwner("epair5a", 1000)) == Decision::DenyHostIface);
    ATF_REQUIRE(authorize(v, reqIface(""), e, ifaceOwner("epair5a", 1000)) == Decision::DenyHostIface);
    // no iface registry wired (byIface null) -> unchanged host-wide behaviour
    ATF_REQUIRE(authorize(v, reqIface("em0"), e, fixedOwner(77, "web", 1001)) == Decision::Allow);
  }
  ATF_REQUIRE(PrivOpsAuthzPure::isEpairIfaceName("epair0a"));
  ATF_REQUIRE(!PrivOpsAuthzPure::isEpairIfaceName("epair0"));
  ATF_REQUIRE(!PrivOpsAuthzPure::isEpairIfaceName("em0"));
}

ATF_TEST_CASE_WITHOUT_HEAD(configure_and_reclaim_gate_both_ends);
ATF_TEST_CASE_BODY(configure_and_reclaim_gate_both_ends) {
  auto e = env1000();
  // configure_iface: own jid + own epair -> Allow; own jid + host NIC
  // -> DenyHostIface (the passthrough-any-NIC hole); foreign jid wins first.
  auto l = ifaceOwner("epair5b", 1000);
  l.byJid = [](unsigned jid) -> Owner { Owner o; if (jid == 77) { o.known = true; o.uid = 1000; } return o; };
  ATF_REQUIRE(authorize(Verb::ConfigureIface, reqIface("epair5b", 77), e, l) == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::ConfigureIface, reqIface("em0", 77), e, l) == Decision::DenyHostIface);
  auto foreignJid = l;
  foreignJid.byJid = [](unsigned jid) -> Owner { Owner o; if (jid == 77) { o.known = true; o.uid = 1001; } return o; };
  ATF_REQUIRE(authorize(Verb::ConfigureIface, reqIface("epair5b", 77), e, foreignJid) == Decision::DenyForeignJid);
  // reclaim_iface_from_vnet: 1.1.137, denied to a per-user caller
  // whatever it names (reclaim_iface_not_per_user)
  auto r = ifaceOwner("epair5b", 1001);
  r.byName = [](const std::string &n) -> Owner { Owner o; if (n == "web") { o.known = true; o.uid = 1000; } return o; };
  ATF_REQUIRE(authorize(Verb::ReclaimIfaceFromVnet, reqIface("epair5b", 0, "web"), e, r) == Decision::DenyVnetReclaim);
  ATF_REQUIRE(authorize(Verb::ReclaimIfaceFromVnet, reqIface("epair6a", 0, "web"), e, r) == Decision::DenyVnetReclaim);
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignIface)).empty());
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyHostIface)).empty());
}

// --- 1.1.70: devfs rulesets ---

ATF_TEST_CASE_WITHOUT_HEAD(devfs_rules_only_private_range);
ATF_TEST_CASE_BODY(devfs_rules_only_private_range) {
  // The hole: a tenant named ruleset 4 (devfsrules_jail, included by
  // every jail(8)-made jail) or any operator-picked number, and crated
  // ran `devfs rule -s N delset` + its own "path * unhide" there.
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000, "/jails/web");
  for (unsigned rs : {0u, 1u, 2u, 3u, 4u, 5u, 100u, 9999u, 60000u, 65535u}) {
    Request r = reqPath("/jails/web/dev");
    r.devfsRuleset = rs;
    if (PrivOpsAuthzPure::authorize(Verb::ApplyDevfsRules, r, e, l)
        != Decision::DenyForeignDevfsRuleset)
      ATF_FAIL("ruleset " + std::to_string(rs) + " was allowed");
  }
  for (unsigned rs : {10000u, 12345u, 59999u}) {
    Request r = reqPath("/jails/web/dev");
    r.devfsRuleset = rs;
    ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::ApplyDevfsRules, r, e, l) == Decision::Allow);
  }
  ATF_REQUIRE(PrivOpsAuthzPure::isPrivateDevfsRuleset(10000));
  ATF_REQUIRE(!PrivOpsAuthzPure::isPrivateDevfsRuleset(9999));
  ATF_REQUIRE(!PrivOpsAuthzPure::isPrivateDevfsRuleset(60000));
  // the path gate still comes first
  Request foreign = reqPath("/jails/other/dev");
  auto lf = fixedOwner(78, "other", 1001, "/jails/other");
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::ApplyDevfsRules, foreign, e, lf)
              == Decision::DenyForeignPath);
  // the reason names the ruleset: crate(1) retries the next number on it
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyForeignDevfsRuleset)).find("devfs ruleset")
              != std::string::npos);
}

ATF_TEST_CASE_WITHOUT_HEAD(devfs_rules_owner_of_the_ruleset);
ATF_TEST_CASE_BODY(devfs_rules_owner_of_the_ruleset) {
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000, "/jails/web");
  // 12001: tenant 1001's live jail; 12002: in use but handed out to no
  // tenant (a root run, a leftover from before a daemon restart);
  // 12003: the caller's own; anything else free.
  l.byDevfsRuleset = [](unsigned rs) -> Owner {
    Owner o;
    if (rs == 12001) { o.known = true; o.uid = 1001; }
    if (rs == 12002) { o.known = true; o.uid = 0; }
    if (rs == 12003) { o.known = true; o.uid = 1000; }
    return o;
  };
  auto at = [&](unsigned rs) {
    Request r = reqPath("/jails/web/dev");
    r.devfsRuleset = rs;
    return PrivOpsAuthzPure::authorize(Verb::ApplyDevfsRules, r, e, l);
  };
  ATF_REQUIRE(at(12001) == Decision::DenyForeignDevfsRuleset);
  ATF_REQUIRE(at(12002) == Decision::DenyForeignDevfsRuleset);
  ATF_REQUIRE(at(12003) == Decision::Allow);
  ATF_REQUIRE(at(12004) == Decision::Allow);
  // apply_devfs_ruleset (applying an existing set to one's own mount)
  // only reads the set: not gated on the number
  Request r = reqPath("/jails/web/dev");
  r.devfsRuleset = 4;
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::ApplyDevfsRuleset, r, e, l) == Decision::Allow);
}

ATF_TEST_CASE_WITHOUT_HEAD(devfs_unhide_rule_refused_for_tenants);
ATF_TEST_CASE_BODY(devfs_unhide_rule_refused_for_tenants) {
  // `devfs -m <own mount> rule add path * unhide` lands in whatever set
  // the mount uses — after apply_devfs_ruleset 4, the host's shared one.
  auto e = env1000();
  auto l = fixedOwner(77, "web", 1000, "/jails/web");
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::AddDevfsUnhideRule, reqPath("/jails/web/dev"), e, l)
              == Decision::DenyDevfsSharedRuleset);
  auto lf = fixedOwner(77, "web", 1001, "/jails/web");
  ATF_REQUIRE(PrivOpsAuthzPure::authorize(Verb::AddDevfsUnhideRule, reqPath("/jails/web/dev"), e, lf)
              == Decision::DenyForeignPath);
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyDevfsSharedRuleset)).find("apply_devfs_rules")
              != std::string::npos);
}

// --- decisionReason ---

ATF_TEST_CASE_WITHOUT_HEAD(decision_reason_non_empty);
ATF_TEST_CASE_BODY(decision_reason_non_empty) {
  ATF_REQUIRE(std::string(decisionReason(Decision::Allow)) == "allow");
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignDataset)).empty());
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignLoginclass)).empty());
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignJid)).empty());
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignJailName)).empty());
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignPath)).empty());
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignCreatePath)).empty());
  ATF_REQUIRE(!std::string(decisionReason(Decision::DenyForeignSource)).empty());
}

// 1.1.121: the free-form ipfw verbs reach the host's whole ruleset; a
// per-user caller gets its jail's rules through set_jail_fw, which is
// gated by the jail (strictly) and by the epair the rules are for
ATF_TEST_CASE_WITHOUT_HEAD(ipfw_verbs_closed_set_jail_fw_gated);
ATF_TEST_CASE_BODY(ipfw_verbs_closed_set_jail_fw_gated) {
  auto e = env1000();
  auto own = fixedOwner(77, "web", 1000);
  for (Verb v : {Verb::AddIpfwRule, Verb::RemoveIpfwRule, Verb::ConfigureIpfwNat, Verb::DeleteIpfwNat})
    ATF_REQUIRE(authorize(v, reqIface("", 77), e, own) == Decision::DenyHostFirewall);
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyHostFirewall)).find("set_jail_fw")
              != std::string::npos);

  auto l = fixedOwner(77, "web", 1000);
  l.byIface = ifaceOwner("epair5a", 1000).byIface;
  // own jail, own epair -> Allow; own jail, bridge jail (no epair) -> Allow
  ATF_REQUIRE(authorize(Verb::SetJailFw, reqIface("epair5a", 77), e, l) == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::SetJailFw, reqIface("", 77), e, l) == Decision::Allow);
  // own jail, another tenant's / an unregistered epair, a host NIC
  ATF_REQUIRE(authorize(Verb::SetJailFw, reqIface("epair9a", 77), e, l) == Decision::DenyForeignIface);
  ATF_REQUIRE(authorize(Verb::SetJailFw, reqIface("em0", 77), e, l) == Decision::DenyHostIface);
  // another tenant's jail, or one in no registry (no bootstrap Allow)
  auto theirs = fixedOwner(77, "web", 1001);
  theirs.byIface = l.byIface;
  ATF_REQUIRE(authorize(Verb::SetJailFw, reqIface("epair5a", 77), e, theirs) == Decision::DenyForeignJid);
  ATF_REQUIRE(authorize(Verb::SetJailFw, reqIface("epair5a", 78), e, l) == Decision::DenyUnownedJid);
}

// 1.1.122: pf's free-form text is closed the same way; set_jail_pf is
// gated by the jail (strictly) and by every interface it names
ATF_TEST_CASE_WITHOUT_HEAD(pf_text_verbs_closed_set_jail_pf_gated);
ATF_TEST_CASE_BODY(pf_text_verbs_closed_set_jail_pf_gated) {
  auto e = env1000();
  auto own = fixedOwner(77, "web_pid1", 1000);
  for (Verb v : {Verb::AddPfRule, Verb::RemovePfRule})
    ATF_REQUIRE(authorize(v, reqAnchor("crate/web_pid1"), e, own) == Decision::DenyHostFirewall);
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyHostFirewall)).find("set_jail_pf")
              != std::string::npos);
  ATF_REQUIRE(std::string(decisionReason(Decision::DenyUnownedJid)).find("set_jail_pf")
              != std::string::npos);

  auto l = fixedOwner(77, "web_pid1", 1000);
  l.byIface = [](const std::string &n) -> Owner {
    Owner o;
    if (n == "epair5a" || n == "epair6a") { o.known = true; o.uid = 1000; }
    if (n == "epair9a") { o.known = true; o.uid = 1001; }
    return o;
  };
  auto req = [](std::vector<std::string> ifs, unsigned jid) {
    Request r; r.jid = jid; r.ifnames = std::move(ifs); return r;
  };
  // own jail: no interface (a bridge jail's SNAT), own epairs
  ATF_REQUIRE(authorize(Verb::SetJailPf, req({}, 77), e, l) == Decision::Allow);
  ATF_REQUIRE(authorize(Verb::SetJailPf, req({"epair5a", "epair6a"}, 77), e, l) == Decision::Allow);
  // one foreign / unregistered half, or a host NIC, in the list
  ATF_REQUIRE(authorize(Verb::SetJailPf, req({"epair5a", "epair9a"}, 77), e, l) == Decision::DenyForeignIface);
  ATF_REQUIRE(authorize(Verb::SetJailPf, req({"epair7a"}, 77), e, l) == Decision::DenyForeignIface);
  ATF_REQUIRE(authorize(Verb::SetJailPf, req({"epair5a", "em0"}, 77), e, l) == Decision::DenyHostIface);
  // another tenant's jail, or one in no registry
  auto theirs = fixedOwner(77, "web_pid1", 1001);
  theirs.byIface = l.byIface;
  ATF_REQUIRE(authorize(Verb::SetJailPf, req({"epair5a"}, 77), e, theirs) == Decision::DenyForeignJid);
  ATF_REQUIRE(authorize(Verb::SetJailPf, req({}, 78), e, l) == Decision::DenyUnownedJid);
}

// 1.1.126 (the privops audit): a per-user split without a zfs prefix
// gave every dataset to every caller
ATF_TEST_CASE_WITHOUT_HEAD(zfs_fails_closed_without_a_prefix);
ATF_TEST_CASE_BODY(zfs_fails_closed_without_a_prefix) {
  auto e = env1000();
  e.zfsPrefix.clear();
  Request rq;
  rq.dataset = "zroot/crate-tenants/1001/web";   // another tenant's
  rq.jid = 77;
  for (Verb v : {Verb::AttachZfs, Verb::DetachZfs})
    ATF_REQUIRE(authorize(v, rq, e, fixedOwner(77, "web", 1000)) == Decision::DenyForeignDataset);
  // no per-user split at all (no path_master_prefix): as before
  e.pathMasterPrefix.clear();
  ATF_REQUIRE(authorize(Verb::AttachZfs, rq, e, fixedOwner(77, "web", 1000)) == Decision::Allow);
}

ATF_INIT_TEST_CASES(tcs) {
  ATF_ADD_TEST_CASE(tcs, zfs_fails_closed_without_a_prefix);   // 1.1.126
  ATF_ADD_TEST_CASE(tcs, ipfw_verbs_closed_set_jail_fw_gated);   // 1.1.121
  ATF_ADD_TEST_CASE(tcs, pf_text_verbs_closed_set_jail_pf_gated);   // 1.1.122
  ATF_ADD_TEST_CASE(tcs, devfs_rules_only_private_range);          // 1.1.70
  ATF_ADD_TEST_CASE(tcs, devfs_rules_owner_of_the_ruleset);        // 1.1.70
  ATF_ADD_TEST_CASE(tcs, devfs_unhide_rule_refused_for_tenants);   // 1.1.70
  ATF_ADD_TEST_CASE(tcs, owned_trailing_slash_prefix);
  ATF_ADD_TEST_CASE(tcs, dataset_owned_prefix_and_descendants);
  ATF_ADD_TEST_CASE(tcs, dataset_owned_rejects_foreign_and_substring);
  ATF_ADD_TEST_CASE(tcs, dataset_owned_empty_prefix_allows_all);
  ATF_ADD_TEST_CASE(tcs, authorize_attach_zfs_own_dataset);
  ATF_ADD_TEST_CASE(tcs, authorize_attach_zfs_foreign_dataset_denied);
  ATF_ADD_TEST_CASE(tcs, authorize_dataset_unconfigured_split_allows);
  ATF_ADD_TEST_CASE(tcs, authorize_loginclass_rctl_denied_per_user);
  ATF_ADD_TEST_CASE(tcs, authorize_host_global_verbs_allowed);
  ATF_ADD_TEST_CASE(tcs, authorize_jid_scoped_null_lookup_per_user_vs_single);
  ATF_ADD_TEST_CASE(tcs, authorize_jid_unknown_target_denied_per_user);
  ATF_ADD_TEST_CASE(tcs, authorize_jid_unknown_target_allowed_single_trust);
  ATF_ADD_TEST_CASE(tcs, authorize_jid_own_target_allowed);
  ATF_ADD_TEST_CASE(tcs, authorize_jid_foreign_owner_denied);
  ATF_ADD_TEST_CASE(tcs, authorize_destroy_jail_own_name_allowed);
  ATF_ADD_TEST_CASE(tcs, authorize_destroy_jail_foreign_name_denied);
  ATF_ADD_TEST_CASE(tcs, authorize_destroy_jail_unknown_name_denied_per_user);
  ATF_ADD_TEST_CASE(tcs, authorize_create_jail_not_keyed_on_jail_name);
  ATF_ADD_TEST_CASE(tcs, authorize_null_callbacks_in_lookup_allow);
  ATF_ADD_TEST_CASE(tcs, authorize_path_own_target_allowed);
  ATF_ADD_TEST_CASE(tcs, authorize_path_foreign_target_denied);
  ATF_ADD_TEST_CASE(tcs, authorize_path_unknown_target_allowed_bootstrap);
  ATF_ADD_TEST_CASE(tcs, authorize_path_substring_neighbor_not_owned);
  ATF_ADD_TEST_CASE(tcs, path_owned_prefix_and_descendants);
  ATF_ADD_TEST_CASE(tcs, path_owned_rejects_foreign_and_substring);
  ATF_ADD_TEST_CASE(tcs, path_owned_empty_prefix_allows_all);
  ATF_ADD_TEST_CASE(tcs, authorize_create_jail_inside_own_prefix);
  ATF_ADD_TEST_CASE(tcs, authorize_create_jail_outside_prefix_denied);
  ATF_ADD_TEST_CASE(tcs, authorize_create_jail_unconfigured_split_allows);
  ATF_ADD_TEST_CASE(tcs, mount_source_allowlist);
  ATF_ADD_TEST_CASE(tcs, mount_source_foreign_tenant_denied);
  ATF_ADD_TEST_CASE(tcs, mount_source_above_tenant_root_denied);
  ATF_ADD_TEST_CASE(tcs, mount_source_unconfigured_allows);
  ATF_ADD_TEST_CASE(tcs, destroy_numeric_name_is_gated_as_jid);
  ATF_ADD_TEST_CASE(tcs, configure_iface_jid_scoped);
  ATF_ADD_TEST_CASE(tcs, reclaim_iface_not_per_user);   // 1.1.137
  ATF_ADD_TEST_CASE(tcs, host_global_verbs_still_allowed);
  ATF_ADD_TEST_CASE(tcs, decision_reason_non_empty);
  ATF_ADD_TEST_CASE(tcs, authorize_path_unknown_target_confined_to_caller_prefix);
  ATF_ADD_TEST_CASE(tcs, anchor_jail_name_parsing);
  ATF_ADD_TEST_CASE(tcs, pf_anchor_verbs_name_scoped);
  ATF_ADD_TEST_CASE(tcs, attach_zfs_gates_jid_too);
  ATF_ADD_TEST_CASE(tcs, exec_in_jail_fails_closed);
  ATF_ADD_TEST_CASE(tcs, iface_verbs_gated_by_epair_owner);
  ATF_ADD_TEST_CASE(tcs, configure_and_reclaim_gate_both_ends);
}
